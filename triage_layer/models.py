"""Typed data model for the triage layer: verdicts, triaged findings, package groups, metrics and the report."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

TRIAGED_SCHEMA_VERSION = "3.1-triaged"

TRUE_POSITIVE = "TRUE_POSITIVE"
NEEDS_REVIEW = "NEEDS_REVIEW"
FALSE_POSITIVE = "FALSE_POSITIVE"
VERDICTS = (TRUE_POSITIVE, NEEDS_REVIEW, FALSE_POSITIVE)

TRACK_SOURCE = "source_code"
TRACK_DEPENDENCY = "dependency"

DIRECT_DEPENDENCY = "direct_dependency"
TRANSITIVE_DEPENDENCY = "transitive_dependency"
UNKNOWN_DEPENDENCY_SCOPE = "unknown"

# SARIF 2.1.0 suppression kinds.
SUPPRESSION_IN_SOURCE = "inSource"
SUPPRESSION_EXTERNAL = "external"

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


@dataclass
class Suppression:
    """Why a finding is filtered; serialised into SARIF ``result.suppressions``."""

    kind: str
    justification: str
    status: str = "accepted"
    source: str = "triage_layer"
    approver: Optional[str] = None
    expires_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {key: value for key, value in dataclasses.asdict(self).items() if value is not None}


@dataclass
class TriagedFinding:
    id: str
    fingerprint: str
    track: str
    scanner: str
    category: str
    severity: str
    rule_id: str
    file: str
    line: Optional[int]
    verdict: str
    confidence: float
    segregation_reason: str
    reason_code: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    suppression: Optional[Suppression] = None
    dependency_scope: Optional[str] = None
    package_group: Optional[str] = None
    # The untouched cragent finding, kept for zero-mutation auditability.
    original: Dict[str, Any] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"unknown verdict {self.verdict!r}")
        self.confidence = round(min(1.0, max(0.0, float(self.confidence))), 2)

    @property
    def is_filtered(self) -> bool:
        return self.verdict == FALSE_POSITIVE

    def to_dict(self) -> Dict[str, Any]:
        data = dataclasses.asdict(self)
        data["suppression"] = self.suppression.to_dict() if self.suppression else None
        return data


@dataclass
class PackageUpgradeGroup:
    """All CVEs on one package version, rolled up so scoring counts the package once."""

    key: str
    package: str
    installed_version: str
    ecosystem: str
    dependency_scope: str
    manifests: List[str] = field(default_factory=list)
    highest_severity: str = "Low"
    highest_confirmed_severity: Optional[str] = None
    cve_count: int = 0
    confirmed_cve_count: int = 0
    cve_ids: List[str] = field(default_factory=list)
    finding_ids: List[str] = field(default_factory=list)
    fixed_versions: List[str] = field(default_factory=list)
    recommended_fixed_version: Optional[str] = None
    verdicts: Dict[str, int] = field(default_factory=lambda: {verdict: 0 for verdict in VERDICTS})

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class TriageMetrics:
    total_findings: int = 0
    source_findings: int = 0
    dependency_findings: int = 0
    by_verdict: Dict[str, int] = field(default_factory=lambda: {verdict: 0 for verdict in VERDICTS})
    by_reason: Dict[str, int] = field(default_factory=dict)
    package_upgrade_groups: int = 0
    triage_duration_ms: float = 0.0
    ms_per_1000_findings: float = 0.0
    index_duration_ms: float = 0.0
    repo_files_indexed: int = 0
    files_cached: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    cache_evictions: int = 0
    files_skipped: int = 0
    degraded_mode: bool = False
    degraded_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class TriagedReport:
    source: Dict[str, Any]
    source_sha256: str
    generated_at: str
    engine: Dict[str, Any]
    findings: List[TriagedFinding]
    package_groups: List[PackageUpgradeGroup]
    metrics: TriageMetrics
    scorecard: Dict[str, Any]
    warnings: List[str] = field(default_factory=list)

    @property
    def gate(self) -> str:
        return str(self.scorecard.get("gate") or "PASS")

    def bucket(self, verdict: str) -> List[TriagedFinding]:
        return [item for item in self.findings if item.verdict == verdict]

    def to_dict(self) -> Dict[str, Any]:
        # Every original key is kept verbatim (including the raw ``findings``); triage output is additive.
        data = dict(self.source)
        data["schema_version"] = TRIAGED_SCHEMA_VERSION
        data["source_schema_version"] = self.source.get("schema_version")
        data["source_report_sha256"] = self.source_sha256
        data["triage"] = {
            "generated_at": self.generated_at,
            "engine": self.engine,
            "telemetry": self.metrics.to_dict(),
            "scorecard": self.scorecard,
            "buckets": {verdict: [item.id for item in self.bucket(verdict)] for verdict in VERDICTS},
            "package_upgrade_groups": [group.to_dict() for group in self.package_groups],
            "findings": [item.to_dict() for item in self.findings],
            "warnings": list(self.warnings),
        }
        return data
