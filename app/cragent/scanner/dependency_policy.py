"""Dependency governance policy: license compliance, banned packages, and advisory escalations."""
from __future__ import annotations

import datetime as dt
import fnmatch
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Pattern, Sequence, Tuple

from cragent.engine.config import Config, ConfigError, load_mapping
from cragent.engine.http_client import HttpClientError
from cragent.engine.response_model import SECURITY, SEVERITIES, SEVERITY_RANK, StandardFinding, normalize_severity
from cragent.engine.versions import matches as version_matches
from cragent.engine.versions import validate_specifiers
from cragent.scanner.registry_metadata import RegistryMetadata

DECISIONS = ("allow", "review", "deny")
_DECISION_RANK = {"allow": 0, "review": 1, "deny": 2}
_TOKEN_RX = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[^\s()]+", re.IGNORECASE)


@dataclass
class LicenseException:
    package: str
    license_glob: str
    reason: str
    expires: Optional[dt.date] = None

    def active(self, today: dt.date) -> bool:
        return self.expires is None or self.expires >= today

    def matches(self, package_name: str, spdx: str, today: dt.date) -> bool:
        return (
            self.active(today)
            and fnmatch.fnmatchcase(package_name.lower(), self.package.lower())
            and fnmatch.fnmatchcase(spdx.lower(), self.license_glob.lower())
        )


@dataclass
class LicensePolicy:
    enabled: bool = True
    max_packages: int = 3000
    deny: List[str] = field(default_factory=list)
    review: List[str] = field(default_factory=list)
    allow: List[str] = field(default_factory=list)
    unlisted: str = "review"
    unknown: str = "review"
    multiple_declared: str = "OR"
    severities: Dict[str, str] = field(default_factory=lambda: {"deny": "High", "review": "Low", "unknown": "Low"})
    exceptions: List[LicenseException] = field(default_factory=list)


@dataclass
class BannedPackageRule:
    ecosystem: str
    package: str
    versions: Optional[str]
    severity: str
    reason: str
    replacement: str = ""

    def matches(self, ecosystem: str, name: str, version: str) -> bool:
        return (
            ecosystem.lower() == self.ecosystem.lower()
            and fnmatch.fnmatchcase(name.lower(), self.package.lower())
            and version_matches(version, self.versions)
        )


@dataclass
class AdvisoryEscalation:
    rule: str = "*"
    agent: str = "*"
    severity: str = "Critical"
    title_prefix: str = ""
    reason: str = ""

    def matches(self, finding: StandardFinding) -> bool:
        return (
            fnmatch.fnmatchcase(finding.rule_id.lower(), self.rule.lower())
            and fnmatch.fnmatchcase(finding.agent.lower(), self.agent.lower())
        )


@dataclass
class DependencyPolicy:
    licenses: LicensePolicy
    aliases: Dict[str, str] = field(default_factory=dict)
    alias_patterns: List[Tuple[Pattern[str], str]] = field(default_factory=list)
    banned_packages: List[BannedPackageRule] = field(default_factory=list)
    advisory_escalations: List[AdvisoryEscalation] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: str = "<dependency policy>") -> "DependencyPolicy":
        lic_raw = data.get("licenses") or {}
        unlisted = str(lic_raw.get("unlisted", "review")).lower()
        unknown = str(lic_raw.get("unknown", "review")).lower()
        if unlisted not in DECISIONS or unknown not in DECISIONS:
            raise ConfigError(f"{source}: unlisted/unknown must be one of {DECISIONS}")
        multi = str(lic_raw.get("multiple_declared", "OR")).upper()
        if multi not in ("OR", "AND"):
            raise ConfigError(f"{source}: multiple_declared must be OR or AND")

        sev_raw = lic_raw.get("severities") or {"deny": "High", "review": "Low", "unknown": "Low"}
        severities = {str(k): normalize_severity(v) for k, v in sev_raw.items()}
        for key in ("deny", "review", "unknown"):
            if key not in severities or severities[key] not in SEVERITIES:
                raise ConfigError(f"{source}: invalid license severity for {key!r}")

        exceptions: List[LicenseException] = []
        for item in lic_raw.get("exceptions") or []:
            if not isinstance(item, dict) or not item.get("package") or not item.get("license"):
                raise ConfigError(f"{source}: license exception needs package and license ({item})")
            expires: Optional[dt.date] = None
            if item.get("expires"):
                try:
                    expires = dt.date.fromisoformat(str(item["expires"])[:10])
                except ValueError as exc:
                    raise ConfigError(f"{source}: invalid exception expires date {item['expires']!r}") from exc
            exceptions.append(
                LicenseException(
                    package=str(item["package"]),
                    license_glob=str(item["license"]),
                    reason=str(item.get("reason") or "Approved exception"),
                    expires=expires,
                )
            )

        licenses = LicensePolicy(
            enabled=bool(lic_raw.get("enabled", True)),
            max_packages=max(0, int(lic_raw.get("max_packages", 3000))),
            deny=[str(x) for x in lic_raw.get("deny") or []],
            review=[str(x) for x in lic_raw.get("review") or []],
            allow=[str(x) for x in lic_raw.get("allow") or []],
            unlisted=unlisted,
            unknown=unknown,
            multiple_declared=multi,
            severities=severities,
            exceptions=exceptions,
        )

        aliases = {
            " ".join(str(k).strip().lower().split()): str(v).strip()
            for k, v in (data.get("aliases") or {}).items()
        }
        alias_patterns: List[Tuple[Pattern[str], str]] = []
        for item in data.get("alias_patterns") or []:
            try:
                pattern = re.compile(str(item["pattern"]), re.IGNORECASE)
                spdx = str(item["spdx"]).strip()
            except (KeyError, TypeError, re.error) as exc:
                raise ConfigError(f"{source}: invalid alias_pattern {item!r}: {exc}") from exc
            alias_patterns.append((pattern, spdx))

        banned: List[BannedPackageRule] = []
        for item in data.get("banned_packages") or []:
            if not isinstance(item, dict) or not item.get("ecosystem") or not item.get("package"):
                raise ConfigError(f"{source}: banned_packages entry needs ecosystem and package ({item})")
            ver = item.get("versions")
            try:
                validate_specifiers(ver)
            except ValueError as exc:
                raise ConfigError(f"{source}: {exc}") from exc
            banned.append(
                BannedPackageRule(
                    ecosystem=str(item["ecosystem"]),
                    package=str(item["package"]),
                    versions=str(ver) if ver is not None else None,
                    severity=normalize_severity(item.get("severity", "High")),
                    reason=str(item.get("reason") or "Banned package"),
                    replacement=str(item.get("replacement") or ""),
                )
            )

        escalations: List[AdvisoryEscalation] = []
        for item in data.get("advisory_escalations") or []:
            if not isinstance(item, dict) or not item.get("severity"):
                raise ConfigError(f"{source}: advisory_escalations entry needs severity ({item})")
            escalations.append(
                AdvisoryEscalation(
                    rule=str(item.get("rule") or "*"),
                    agent=str(item.get("agent") or "*"),
                    severity=normalize_severity(item["severity"]),
                    title_prefix=str(item.get("title_prefix") or ""),
                    reason=str(item.get("reason") or ""),
                )
            )

        return cls(
            licenses=licenses,
            aliases=aliases,
            alias_patterns=alias_patterns,
            banned_packages=banned,
            advisory_escalations=escalations,
        )

    @classmethod
    def load(cls, path: str) -> "DependencyPolicy":
        return cls.from_dict(load_mapping(path), path)

    @classmethod
    def from_config(cls, config: Config) -> Optional["DependencyPolicy"]:
        section = config.section("dependency_policy")
        if section.get("enabled") is False:
            return None
        path = config.resolve_path(section.get("policy_file") or "dependency-policy.yaml")
        if not path:
            return None
        return cls.load(path)

    def normalize_license(self, raw: str) -> str:
        collapsed = " ".join(str(raw or "").strip().split())
        if not collapsed:
            return ""
        lowered = collapsed.lower()
        if lowered in self.aliases:
            return self.aliases[lowered]
        for pattern, spdx in self.alias_patterns:
            if pattern.search(collapsed):
                return spdx
        return collapsed

    def classify_spdx_id(self, spdx_id: str, package_name: str, today: Optional[dt.date] = None) -> str:
        now = today or dt.date.today()
        for exc in self.licenses.exceptions:
            if exc.matches(package_name, spdx_id, now):
                return "allow"
        low = spdx_id.lower()
        if any(fnmatch.fnmatchcase(low, pat.lower()) for pat in self.licenses.deny):
            return "deny"
        if any(fnmatch.fnmatchcase(low, pat.lower()) for pat in self.licenses.review):
            return "review"
        if any(fnmatch.fnmatchcase(low, pat.lower()) for pat in self.licenses.allow):
            return "allow"
        return self.licenses.unlisted

    def evaluate_expression(self, expr: str, package_name: str, today: Optional[dt.date] = None) -> str:
        tokens = _TOKEN_RX.findall(expr)
        if not tokens:
            return self.licenses.unknown

        pos = 0

        def peek() -> Optional[str]:
            return tokens[pos] if pos < len(tokens) else None

        def consume() -> str:
            nonlocal pos
            tok = tokens[pos]
            pos += 1
            return tok

        def parse_or() -> str:
            left = parse_and()
            while (peek() or "").upper() == "OR":
                consume()
                right = parse_and()
                left = left if _DECISION_RANK[left] <= _DECISION_RANK[right] else right
            return left

        def parse_and() -> str:
            left = parse_atom()
            while (peek() or "").upper() == "AND":
                consume()
                right = parse_atom()
                left = left if _DECISION_RANK[left] >= _DECISION_RANK[right] else right
            return left

        def parse_atom() -> str:
            tok = peek()
            if tok == "(":
                consume()
                val = parse_or()
                if peek() == ")":
                    consume()
                return val
            if tok is None or tok in (")", "AND", "OR"):
                return self.licenses.unknown
            base = consume()
            if (peek() or "").upper() == "WITH":
                consume()
                exc_tok = consume() if peek() not in (None, "(", ")", "AND", "OR") else ""
                full = f"{base} WITH {exc_tok}".strip()
                return self.classify_spdx_id(full, package_name, today)
            return self.classify_spdx_id(base, package_name, today)

        return parse_or()


def apply_advisory_escalations(findings: Iterable[StandardFinding], policy: Optional[DependencyPolicy]) -> int:
    if policy is None or not policy.advisory_escalations:
        return 0
    escalated = 0
    for finding in findings:
        for esc in policy.advisory_escalations:
            if not esc.matches(finding):
                continue
            changed = False
            if SEVERITY_RANK[esc.severity] < SEVERITY_RANK[finding.severity]:
                finding.severity = esc.severity
                changed = True
            if esc.title_prefix and not finding.title.startswith(esc.title_prefix):
                finding.title = f"{esc.title_prefix}{finding.title}"[:300]
                changed = True
            if esc.reason:
                finding.metadata["escalation_reason"] = esc.reason
            if changed:
                escalated += 1
            break
    return escalated


@dataclass
class PolicyResult:
    findings: List[StandardFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    checked: int = 0


class DependencyPolicyEvaluator:
    def __init__(
        self,
        policy: DependencyPolicy,
        metadata: RegistryMetadata,
        today: Optional[dt.date] = None,
        max_workers: int = 8,
    ) -> None:
        self.policy = policy
        self.metadata = metadata
        self.today = today or dt.date.today()
        self.max_workers = max(1, max_workers)

    def _extract_licenses(self, package: Dict[str, str]) -> List[str]:
        ecosystem = package["ecosystem"].lower()
        name = package["name"]
        version = package["version"]
        raw: List[str] = []

        if ecosystem == "npm":
            doc = self.metadata.npm_version(name, version) or {}
            lic = doc.get("license")
            if isinstance(lic, str):
                raw.append(lic)
            elif isinstance(lic, dict) and lic.get("type"):
                raw.append(str(lic["type"]))
            for item in doc.get("licenses") or []:
                if isinstance(item, str):
                    raw.append(item)
                elif isinstance(item, dict) and item.get("type"):
                    raw.append(str(item["type"]))
        elif ecosystem == "pypi":
            info = self.metadata.pypi_release(name, version) or {}
            if info.get("license"):
                lic_text = str(info["license"]).strip()
                if lic_text and lic_text.upper() != "UNKNOWN" and len(lic_text) <= 120:
                    raw.append(lic_text)
            for clf in info.get("classifiers") or []:
                if str(clf).startswith("License :: "):
                    raw.append(str(clf).split("::")[-1].strip())
        elif ecosystem == "maven" and ":" in name:
            group, artifact = name.split(":", 1)
            raw.extend(self.metadata.maven_licenses(group, artifact, version))

        normalized: List[str] = []
        for item in raw:
            norm = self.policy.normalize_license(item)
            if norm and norm not in normalized:
                normalized.append(norm)
        return normalized

    def evaluate(self, packages: Sequence[Dict[str, str]]) -> PolicyResult:
        result = PolicyResult()
        unique: Dict[Tuple[str, str, str], Dict[str, str]] = {}
        for item in packages:
            unique.setdefault((item["ecosystem"].lower(), item["name"].lower(), item["version"]), item)

        all_packages = list(unique.values())
        for pkg in all_packages:
            for rule in self.policy.banned_packages:
                if rule.matches(pkg["ecosystem"], pkg["name"], pkg["version"]):
                    remediation = (
                        f"Replace {pkg['name']} with {rule.replacement}."
                        if rule.replacement else f"Remove banned package {pkg['name']}."
                    )
                    result.findings.append(
                        StandardFinding(
                            agent="",
                            tool="",
                            category=SECURITY,
                            severity=rule.severity,
                            rule_id="BANNED-PACKAGE",
                            title=f"Banned package {pkg['name']} ({pkg['version']}): {rule.reason}",
                            file=pkg["name"],
                            remediation=remediation,
                            metadata={
                                "finding_type": "dependency_policy",
                                "ecosystem": pkg["ecosystem"],
                                "installed_version": pkg["version"],
                                "manifest": pkg.get("manifest", ""),
                                "reason": rule.reason,
                                "replacement": rule.replacement,
                            },
                        )
                    )

        if not self.policy.licenses.enabled:
            result.checked = len(all_packages)
            return result

        selected = all_packages[: self.policy.licenses.max_packages]
        skipped = len(all_packages) - len(selected)
        if skipped:
            result.notes.append(f"{skipped} package(s) not license-checked (max_packages={self.policy.licenses.max_packages})")

        def check_license(pkg: Dict[str, str]) -> Tuple[Optional[StandardFinding], Optional[str]]:
            try:
                declared = self._extract_licenses(pkg)
            except HttpClientError as exc:
                return None, f"{pkg['name']}: {exc}"

            if not declared:
                decision = self.policy.licenses.unknown
                if decision == "allow":
                    return None, None
                rule_id = "LICENSE-UNKNOWN"
                sev = self.policy.licenses.severities["unknown"]
                title = f"No license metadata found for {pkg['name']} ({pkg['version']})"
                remediation = "Verify the package license manually and add an approved exception if permitted."
                expr = ""
            else:
                joiner = f" {self.policy.licenses.multiple_declared} "
                expr = joiner.join(f"({item})" if (" " in item and not item.startswith("(")) else item for item in declared)
                decision = self.policy.evaluate_expression(expr, pkg["name"], self.today)
                if decision == "allow":
                    return None, None
                rule_id = "LICENSE-DENIED" if decision == "deny" else "LICENSE-REVIEW"
                sev = self.policy.licenses.severities[decision]
                verb = "denied" if decision == "deny" else "requires legal review"
                title = f"Package {pkg['name']} ({pkg['version']}) license '{expr}' {verb}"
                remediation = (
                    "Replace the dependency with a permissively licensed alternative or obtain a time-boxed legal exception."
                    if decision == "deny"
                    else "Confirm license compatibility with Legal or record an approved exception."
                )

            return (
                StandardFinding(
                    agent="",
                    tool="",
                    category=SECURITY,
                    severity=sev,
                    rule_id=rule_id,
                    title=title,
                    file=pkg["name"],
                    remediation=remediation,
                    metadata={
                        "finding_type": "dependency_policy",
                        "ecosystem": pkg["ecosystem"],
                        "installed_version": pkg["version"],
                        "manifest": pkg.get("manifest", ""),
                        "declared_licenses": declared,
                        "license_expression": expr,
                        "decision": decision,
                    },
                ),
                None,
            )

        with ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="policy") as pool:
            for finding, error in pool.map(check_license, selected):
                if finding is not None:
                    result.findings.append(finding)
                if error:
                    result.errors.append(error)

        result.checked = len(selected)
        return result
