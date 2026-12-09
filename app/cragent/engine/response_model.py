"""Common response model shared by every agent, the scorecard and the report renderers."""
from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "3.0"

CRITICAL, HIGH, MEDIUM, LOW = "Critical", "High", "Medium", "Low"
SEVERITIES = (CRITICAL, HIGH, MEDIUM, LOW)
SEVERITY_RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

THREAD_SAFETY, SECURITY, PERFORMANCE = "Thread-Safety", "Security", "Performance"
CATEGORIES = (THREAD_SAFETY, SECURITY, PERFORMANCE)

COMPLETE, PARTIAL, SKIPPED = "complete", "partial", "skipped"
UNAVAILABLE, ERROR, DISABLED = "unavailable", "error", "disabled"
# Statuses that mean the agent actually looked at the code (skipped = nothing applicable to scan).
EVALUATED_STATUSES = frozenset({COMPLETE, PARTIAL, SKIPPED})

# The engine reports Critical/Major/Minor; external tools use their own vocabularies.
_SEVERITY_ALIASES = {
    "critical": CRITICAL, "blocker": CRITICAL,
    "high": HIGH, "major": HIGH, "error": HIGH,
    "medium": MEDIUM, "moderate": MEDIUM, "warning": MEDIUM,
    "low": LOW, "minor": LOW, "info": LOW, "note": LOW,
}


def normalize_severity(value: Any) -> str:
    return _SEVERITY_ALIASES.get(str(value or "").strip().lower(), MEDIUM)


def severity_counts(findings: List["StandardFinding"]) -> Dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


@dataclass
class StandardFinding:
    agent: str
    tool: str
    category: str
    severity: str
    rule_id: str
    title: str
    file: str = ""
    line: Optional[int] = None
    remediation: str = ""
    description: str = ""
    code_snippet: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    id: str = ""
    fingerprint: str = ""

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        try:
            self.line = int(self.line) if self.line and int(self.line) > 0 else None
        except (TypeError, ValueError):
            self.line = None
        self.file = str(self.file or "").replace("\\", "/")
        self.title = str(self.title or self.rule_id)[:300]
        self.code_snippet = str(self.code_snippet or "").strip()[:1000]

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}" if self.line else self.file

    @property
    def is_package(self) -> bool:
        """True for dependency findings, whose 'file' is a package name rather than a path."""
        return bool(self.metadata.get("installed_version")) or ":" in self.file

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class AgentRun:
    name: str
    category: str
    tool: str
    status: str
    duration_seconds: float = 0.0
    findings_count: int = 0
    detail: str = ""


@dataclass
class CategoryScore:
    name: str
    weight: float
    score: Optional[float]
    grade: str
    findings_count: int
    by_severity: Dict[str, int]
    agents: List[str]
    note: str = ""


@dataclass
class ScanReport:
    scan_id: str
    generated_at: str
    duration_seconds: float
    target: Dict[str, Any]
    gate: str
    gate_reasons: List[str]
    overall_score: Optional[float]
    grade: str
    coverage: float
    categories: List[CategoryScore]
    agents: List[AgentRun]
    findings: List[StandardFinding]
    summary: Dict[str, Any]
    inventory: Dict[str, Any]
    tools: Dict[str, Optional[str]]
    suppressed: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    @property
    def findings_by_severity(self) -> Dict[str, int]:
        return severity_counts(self.findings)

    def category(self, name: str) -> Optional[CategoryScore]:
        return next((item for item in self.categories if item.name == name), None)

    def to_dict(self) -> Dict[str, Any]:
        data = dataclasses.asdict(self)
        data["total_findings"] = len(self.findings)
        data["findings_by_severity"] = self.findings_by_severity
        return data

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)
