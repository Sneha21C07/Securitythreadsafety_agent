"""Lightweight Java structure model shared by the rule packs (comments/strings blanked, line numbers preserved)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import List, Optional, Tuple

from cragent.engine.parsers import strip_comments_and_strings

_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:public|protected|private|static|final|synchronized|abstract|native|default)\s+)*"
    r"(?:<[^>]+>\s+)?(?:[\w.<>\[\],?]+(?:\s*<[^{};]*?>)?\s+)?(\w+)\s*\(([^;{}]*)\)\s*(?:throws\s+[\w.,\s]+)?\{"
)
_FIELD_RE = re.compile(
    r"^\s*((?:(?:public|protected|private|static|final|volatile|transient)\s+)*)"
    r"([\w.]+(?:\s*<[^;=]*>)?(?:\[\])*)\s+(\w+)\s*(?:=\s*(.+?))?;\s*$"
)
_CLASS_RE = re.compile(r"\b(?:class|enum|record|interface)\s+(\w+)")
_LOOP_RE = re.compile(r"\b(?:for|while)\s*\(|\bdo\s*\{|\.forEach\s*\(")
_ANNOTATION_RE = re.compile(r"@(\w+)")
_NOT_METHODS = {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "else", "try", "do"}


@dataclass
class JavaMethod:
    name: str
    start_line: int
    end_line: int
    body: str
    annotations: List[str] = field(default_factory=list)
    is_constructor: bool = False


@dataclass
class JavaField:
    name: str
    type: str
    line: int
    modifiers: List[str]
    initializer: str
    annotations: List[str]

    @property
    def is_static(self) -> bool:
        return "static" in self.modifiers

    @property
    def is_final(self) -> bool:
        return "final" in self.modifiers


def block_end(text: str, open_index: int) -> int:
    """Index just past the brace matching text[open_index]; len(text) if unbalanced."""
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index + 1
    return len(text)


class JavaSource:
    def __init__(self, path: str, text: Optional[str] = None):
        self.path = str(path)
        raw = text if text is not None else Path(path).read_text(encoding="utf-8", errors="replace")
        self.text = raw.replace("\r\n", "\n").replace("\r", "\n")
        self.clean = strip_comments_and_strings(self.text, "java")
        self.lines = self.text.split("\n")
        self.clean_lines = self.clean.split("\n")

    def line_of(self, offset: int) -> int:
        return self.clean.count("\n", 0, offset) + 1

    def snippet(self, line: int, before: int = 1, after: int = 2) -> str:
        start, end = max(1, line - before), min(len(self.lines), line + after)
        return "\n".join(f"{number}: {self.lines[number - 1]}" for number in range(start, end + 1))

    def annotations_before(self, line: int) -> List[str]:
        """Annotations between the previous statement/block boundary and the given declaration line."""
        line_start = sum(len(item) + 1 for item in self.clean_lines[:line - 1])
        boundary = max(self.clean.rfind(char, 0, line_start) for char in ";{}")
        return _ANNOTATION_RE.findall(self.clean[boundary + 1:line_start])

    @cached_property
    def class_name(self) -> Optional[str]:
        match = _CLASS_RE.search(self.clean)
        return match.group(1) if match else None

    @cached_property
    def class_annotations(self) -> List[str]:
        match = _CLASS_RE.search(self.clean)
        return self.annotations_before(self.line_of(match.start())) if match else []

    @cached_property
    def line_depths(self) -> List[int]:
        """Brace depth at the start of each line."""
        depths, depth = [], 0
        for line in self.clean_lines:
            depths.append(depth)
            depth += line.count("{") - line.count("}")
        return depths

    @cached_property
    def methods(self) -> List[JavaMethod]:
        result: List[JavaMethod] = []
        for match in _METHOD_RE.finditer(self.clean):
            name = match.group(1)
            if name in _NOT_METHODS:
                continue
            open_index = self.clean.index("{", match.end() - 1)
            end = block_end(self.clean, open_index)
            start_line = self.line_of(match.start(1))
            result.append(JavaMethod(
                name=name,
                start_line=start_line,
                end_line=self.line_of(end - 1),
                body=self.clean[open_index:end],
                annotations=self.annotations_before(start_line),
                is_constructor=name == self.class_name,
            ))
        return result

    def method_at(self, line: int) -> Optional[JavaMethod]:
        candidates = [method for method in self.methods if method.start_line <= line <= method.end_line]
        return max(candidates, key=lambda method: method.start_line) if candidates else None

    @cached_property
    def fields(self) -> List[JavaField]:
        result: List[JavaField] = []
        for index, line in enumerate(self.clean_lines):
            if self.line_depths[index] != 1:
                continue
            match = _FIELD_RE.match(line)
            if not match or match.group(3) in _NOT_METHODS:
                continue
            result.append(JavaField(
                name=match.group(3),
                type=re.sub(r"\s+", "", match.group(2)),
                line=index + 1,
                modifiers=match.group(1).split(),
                initializer=(match.group(4) or "").strip(),
                annotations=self.annotations_before(index + 1),
            ))
        return result

    @cached_property
    def loops(self) -> List[Tuple[int, str]]:
        """(offset of the opening brace, body) for every loop, including forEach lambdas."""
        result: List[Tuple[int, str]] = []
        for match in _LOOP_RE.finditer(self.clean):
            open_index = self.clean.find("{", match.start())
            if open_index < 0:
                continue
            header = self.clean[match.end():open_index]
            allowed_semicolons = 2 if match.group(0).startswith("for") else 0
            if header.count(";") > allowed_semicolons or "}" in header:
                continue
            result.append((open_index, self.clean[open_index:block_end(self.clean, open_index)]))
        return result


def is_test_path(path: str) -> bool:
    return "/src/test/" in str(path).replace("\\", "/")


def finding(source: JavaSource, line: int, category: str, rule: str, severity: str,
            reason: str, recommendation: str) -> dict:
    return {
        "file": source.path,
        "line": line,
        "category": category,
        "rule": rule,
        "severity": severity,
        "reason": reason,
        "recommendation": recommendation,
        "code_snippet": source.snippet(line),
    }
