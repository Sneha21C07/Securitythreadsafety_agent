"""Deterministic AI-generated code quality ('slop') checks for Java, Python, and JS/TS."""
from __future__ import annotations

import ast
import re
from typing import Any, Dict, List

_EMPTY_CATCH_RX = re.compile(
    r"\bcatch\s*\([^)]*\)\s*\{\s*(?://[^\n]*\n\s*|/\*[\s\S]*?\*/\s*)*\}",
    re.MULTILINE,
)
_UNSUPPORTED_THROW_RX = re.compile(
    r"""\bthrow\s+new\s+(?:UnsupportedOperationException|Error)\s*\(\s*(?:['"][^'"]*(?:not\s+implemented|todo|stub)[^'"]*['"])?\s*\)""",
    re.IGNORECASE,
)
_PLACEHOLDER_COMMENT_RX = re.compile(
    r"(?://|#)\s*(?:TODO\s*:?\s*(?:implement|replace|add|fix|wire)|FIXME\b|placeholder\s+(?:only|implementation|value|response)|stub(?:bed)?\s+(?:implementation|method|function)|replace\s+with\s+(?:real|actual))",
    re.IGNORECASE,
)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet(lines: List[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:240]
    return ""


def _scan_python(text: str, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return findings

    abstract_or_protocol_bases = {"Protocol", "ABC", "ABCMeta", "Exception", "BaseException", "ValueError", "RuntimeError"}

    def _is_protocol_or_abc_class(cls_node: ast.ClassDef) -> bool:
        for base in cls_node.bases:
            name = getattr(base, "id", None) or getattr(base, "attr", None)
            if name in abstract_or_protocol_bases:
                return True
        return False

    def _is_stub_body(body: List[ast.stmt]) -> bool:
        stmts = [
            s for s in body
            if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
        ]
        if len(stmts) != 1:
            return False
        only = stmts[0]
        if isinstance(only, ast.Pass):
            return True
        if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
            return True
        if isinstance(only, ast.Raise) and isinstance(only.exc, ast.Call):
            exc_name = getattr(only.exc.func, "id", None) or getattr(only.exc.func, "attr", None)
            if exc_name == "NotImplementedError":
                return True
        return False

    class _Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self._in_abstract_class = False

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            prev = self._in_abstract_class
            self._in_abstract_class = _is_protocol_or_abc_class(node)
            self.generic_visit(node)
            self._in_abstract_class = prev

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._check_fn(node)
            self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._check_fn(node)
            self.generic_visit(node)

        def _check_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            if self._in_abstract_class:
                return
            decs = {getattr(d, "id", None) or getattr(d, "attr", None) for d in node.decorator_list}
            if "abstractmethod" in decs or "overload" in decs:
                return
            if _is_stub_body(node.body):
                findings.append({
                    "rule": "AI-STUB-IMPLEMENTATION",
                    "severity": "Medium",
                    "title": f"Stub function '{node.name}()' has no real implementation",
                    "file": file_path,
                    "line": node.lineno,
                    "snippet": _snippet(lines, node.lineno),
                    "remediation": "Implement the function body or remove unused placeholder code.",
                })

        def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append({
                    "rule": "AI-EMPTY-ERROR-HANDLER",
                    "severity": "Medium",
                    "title": "Silent error swallowing in empty except block",
                    "file": file_path,
                    "line": node.lineno,
                    "snippet": _snippet(lines, node.lineno),
                    "remediation": "Log the exception with context or re-raise instead of silently passing.",
                })
            self.generic_visit(node)

    _Visitor().visit(tree)
    return findings


def scan_file(path: str, language: str = "") -> List[Dict[str, Any]]:
    """Scan a single source file for AI-generated quality defects ('slop')."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return []

    lines = text.splitlines()
    findings: List[Dict[str, Any]] = []
    lang = language.lower()
    if not lang:
        lower = path.lower()
        if lower.endswith((".py", ".pyi")):
            lang = "python"
        elif lower.endswith(".java"):
            lang = "java"
        elif lower.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")):
            lang = "javascript"

    if lang == "python":
        findings.extend(_scan_python(text, lines, path))
    elif lang in ("java", "javascript"):
        for match in _EMPTY_CATCH_RX.finditer(text):
            ln = _line_of(text, match.start())
            findings.append({
                "rule": "AI-EMPTY-ERROR-HANDLER",
                "severity": "Medium",
                "title": "Silent error swallowing in empty catch block",
                "file": path,
                "line": ln,
                "snippet": _snippet(lines, ln),
                "remediation": "Handle or log the caught exception instead of an empty catch block.",
            })
        for match in _UNSUPPORTED_THROW_RX.finditer(text):
            ln = _line_of(text, match.start())
            findings.append({
                "rule": "AI-STUB-IMPLEMENTATION",
                "severity": "Medium",
                "title": "Stub method throws unimplemented/unsupported exception",
                "file": path,
                "line": ln,
                "snippet": _snippet(lines, ln),
                "remediation": "Complete the method implementation before merging to production.",
            })

    for match in _PLACEHOLDER_COMMENT_RX.finditer(text):
        ln = _line_of(text, match.start())
        findings.append({
            "rule": "AI-PLACEHOLDER-COMMENT",
            "severity": "Low",
            "title": "Unfinished placeholder/stub comment in production code",
            "file": path,
            "line": ln,
            "snippet": _snippet(lines, ln),
            "remediation": "Resolve the placeholder or track it in an issue tracker rather than leaving stub code.",
        })

    return findings
