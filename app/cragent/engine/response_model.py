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

# Finding types used to group and label findings in every report (stored in ``metadata['type']``).
TYPE_SECRET = "Secret exposure"
TYPE_OWASP = "OWASP vulnerability"
TYPE_DEPENDENCY_CVE = "Dependency CVE"
TYPE_DEPENDENCY_POLICY = "Dependency policy"
TYPE_THREAD_SAFETY = "Thread-safety issue"
TYPE_PERFORMANCE = "Performance issue"
TYPE_LIFECYCLE = "Dependency lifecycle"
TYPE_LICENSE = "License & IP compliance"
TYPE_SUPPLY_CHAIN = "Supply-chain posture"
TYPE_CODE_QUALITY = "Code quality"
FINDING_TYPES = (
    TYPE_SECRET, TYPE_OWASP, TYPE_DEPENDENCY_CVE, TYPE_DEPENDENCY_POLICY, TYPE_THREAD_SAFETY, TYPE_PERFORMANCE,
    TYPE_LIFECYCLE, TYPE_LICENSE, TYPE_SUPPLY_CHAIN, TYPE_CODE_QUALITY,
)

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

    @property
    def is_secret(self) -> bool:
        rule = self.rule_id.upper()
        return any(marker in rule for marker in SECRET_MARKERS)

    @property
    def finding_type(self) -> str:
        """Report grouping label; set once by triage.classify, derived on the fly for unclassified findings."""
        return str(self.metadata.get("type") or classify_type(self))

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


SECRET_MARKERS = ("CREDENTIAL", "GITLEAKS", "SECRET", "PASSWORD", "API-KEY", "TOKEN")
_LICENSE_PREFIXES = ("LICENSE-", "IP-")
_LIFECYCLE_RULES = frozenset({"DEPRECATED-PACKAGE", "YANKED-RELEASE", "INACTIVE-PROJECT", "RELOCATED-ARTIFACT",
                              "OUTDATED-PACKAGE", "END-OF-LIFE", "END-OF-LIFE-SOON"})


def classify_type(finding: "StandardFinding") -> str:
    rule = finding.rule_id.upper()
    origin = str(finding.metadata.get("finding_type") or "")
    if finding.is_secret:
        return TYPE_SECRET
    if finding.category == THREAD_SAFETY:
        return TYPE_THREAD_SAFETY
    if finding.agent == "ai_quality" or rule.startswith("AI-"):
        return TYPE_CODE_QUALITY
    if finding.category == PERFORMANCE:
        return TYPE_PERFORMANCE
    if rule.startswith(_LICENSE_PREFIXES) or finding.agent == "source_ip":
        return TYPE_LICENSE
    if rule == "BANNED-PACKAGE" or origin == "dependency_policy":
        return TYPE_DEPENDENCY_POLICY
    if origin == "lifecycle" or rule in _LIFECYCLE_RULES or finding.agent == "dependency_lifecycle":
        return TYPE_LIFECYCLE
    if rule.startswith("SCORECARD-") or finding.agent == "openssf_scorecard":
        return TYPE_SUPPLY_CHAIN
    if finding.is_package:
        return TYPE_DEPENDENCY_CVE
    return TYPE_OWASP


@dataclass
class AgentRun:
    name: str
    category: str
    tool: str
    status: str
    duration_seconds: float = 0.0
    findings_count: int = 0
    detail: str = ""
    checks: Dict[str, Any] = field(default_factory=dict)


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
    # Findings that cost points; the rest (unconfirmed, informational, non-scoring types) are reported only.
    scored_findings: int = 0
    result_status: str = "NOT AVAILABLE TO SCAN"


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

    def agent_results(self) -> List[Dict[str, Any]]:
        results = []
        for run in self.agents:
            findings = [item for item in self.findings if item.category == run.category and (
                item.agent == run.name or (run.tool and run.tool in item.metadata.get("detected_by", []))
            )]
            if findings:
                status = "FAIL"
            elif run.status == COMPLETE:
                status = "PASS"
            else:
                status = "NOT AVAILABLE TO SCAN"
            results.append({**dataclasses.asdict(run), "result_status": status, "reported_findings": len(findings)})
        return results

    def check_results(self) -> List[Dict[str, Any]]:
        lifecycle = next((run for run in self.agents if run.name == "dependency_lifecycle"), None)
        source_ip = next((run for run in self.agents if run.name == "source_ip"), None)
        deprecated = [item for item in self.findings if item.rule_id == "DEPRECATED-PACKAGE"]
        indicators = [item for item in self.findings if item.rule_id.startswith("IP-")]
        coverage = (lifecycle.checks.get("deprecated_packages") or {}) if lifecycle else {}
        source_available = bool(source_ip and source_ip.status == COMPLETE)
        results = []
        for name, findings, available, detail in (
            ("Deprecated packages (npm)", deprecated, bool(coverage.get("available")),
             str(coverage.get("detail") or "npm deprecation check not available")),
            ("Unauthorized code indicators", indicators, source_available,
             "Selected copyright and license headers only; cannot establish authorization."),
        ):
            results.append({"name": name, "result_status": "FAIL" if findings else "PASS" if available
                            else "NOT AVAILABLE TO SCAN", "findings": len(findings),
                            "finding_ids": [item.id for item in findings], "detail": detail})
        return results

    def to_dict(self) -> Dict[str, Any]:
        data = dataclasses.asdict(self)
        data["agents"] = self.agent_results()
        data["check_results"] = self.check_results()
        data["total_findings"] = len(self.findings)
        data["findings_by_severity"] = self.findings_by_severity
        return data

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)
