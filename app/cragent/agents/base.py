"""Agent contract: each agent owns one analysis capability and reports through the common model."""
from __future__ import annotations

import importlib.util
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cragent.engine.config import Config
from cragent.engine.discovery import FileRef
from cragent.engine.logging_setup import get_logger
from cragent.engine.response_model import ERROR, UNAVAILABLE, AgentRun, StandardFinding

LOGGER = get_logger("agents")


@dataclass
class ScanContext:
    root: str
    config: Config
    files: List[FileRef]
    _line_counts: Dict[str, int] = field(default_factory=dict, repr=False)

    @property
    def settings(self) -> Dict[str, Any]:
        return self.config.data.get("vulnerability_scan", {}) or {}

    @property
    def timeout(self) -> int:
        return int(self.settings.get("command_timeout_seconds", 180))

    def paths(self, language: Optional[str] = None) -> List[str]:
        return [ref.path for ref in self.files if language is None or ref.language == language]

    def relpath(self, path: Any) -> str:
        try:
            return Path(str(path)).resolve().relative_to(Path(self.root).resolve()).as_posix()
        except (OSError, ValueError):
            return str(path or "").replace("\\", "/")

    def kloc(self, language: Optional[str] = None) -> float:
        total = 0
        for ref in self.files:
            if language and ref.language != language:
                continue
            if ref.path not in self._line_counts:
                try:
                    with open(ref.path, "rb") as handle:
                        self._line_counts[ref.path] = handle.read().count(b"\n") + 1
                except OSError:
                    self._line_counts[ref.path] = 0
            total += self._line_counts[ref.path]
        return round(total / 1000.0, 3)


@dataclass
class AgentOutcome:
    status: str
    findings: List[StandardFinding] = field(default_factory=list)
    detail: str = ""


class Agent:
    name = ""
    category = ""
    tool = ""
    description = ""
    enabled_setting: Optional[str] = None
    selected = True

    def enabled(self, ctx: ScanContext) -> bool:
        return True if not self.enabled_setting else bool(ctx.settings.get(self.enabled_setting, True))

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        return None

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        raise NotImplementedError

    def run(self, ctx: ScanContext) -> Tuple[AgentRun, List[StandardFinding]]:
        """Never raises: a failing agent is reported, not allowed to abort the scan."""
        started = time.perf_counter()
        reason = self.unavailable_reason(ctx)
        if reason:
            outcome = AgentOutcome(UNAVAILABLE, detail=reason)
        else:
            try:
                outcome = self.execute(ctx)
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception("agent %s failed", self.name)
                outcome = AgentOutcome(ERROR, detail=f"{type(exc).__name__}: {exc}"[:500])
        for finding in outcome.findings:
            finding.agent = self.name
            finding.tool = finding.tool or self.tool
            finding.category = finding.category or self.category
        run = AgentRun(
            name=self.name,
            category=self.category,
            tool=self.tool,
            status=outcome.status,
            duration_seconds=round(time.perf_counter() - started, 2),
            findings_count=len(outcome.findings),
            detail=outcome.detail,
        )
        return run, outcome.findings


def find_executable(command: str) -> Optional[str]:
    return command if Path(command).is_file() else shutil.which(command)


def has_python_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None
