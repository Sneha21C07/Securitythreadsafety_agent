"""Lifecycle checks: deprecated / yanked / inactive / relocated packages and end-of-life frameworks and runtimes."""
from __future__ import annotations

import datetime as dt
import fnmatch
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Pattern, Sequence, Tuple

from cragent.engine.config import ConfigError, load_mapping
from cragent.engine.http_client import HttpClientError
from cragent.engine.response_model import SECURITY, SEVERITIES, StandardFinding
from cragent.engine.versions import release_cycle, version_key
from cragent.scanner.registry_metadata import RegistryMetadata
from cragent.scanner.vulnerability import _is_ignored

RULES = ("DEPRECATED-PACKAGE", "YANKED-RELEASE", "INACTIVE-PROJECT", "RELOCATED-ARTIFACT", "OUTDATED-PACKAGE",
         "END-OF-LIFE", "END-OF-LIFE-SOON")
_MAX_RUNTIME_FILE_BYTES = 1_048_576


@dataclass
class ProductRule:
    product: str
    label: str
    ecosystem: str
    packages: List[str]

    def matches(self, ecosystem: str, name: str) -> bool:
        return ecosystem.lower() == self.ecosystem.lower() and any(
            fnmatch.fnmatchcase(name.lower(), pattern.lower()) for pattern in self.packages)


@dataclass
class RuntimeSource:
    files: List[str]
    pattern: Pattern[str]


@dataclass
class RuntimeRule:
    product: str
    label: str
    sources: List[RuntimeSource]


@dataclass
class LifecyclePolicy:
    checks: Dict[str, bool]
    severities: Dict[str, str]
    max_packages: int
    eol_warning_days: int
    inactive_classifiers: List[str]
    products: List[ProductRule] = field(default_factory=list)
    runtimes: List[RuntimeRule] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: str = "<lifecycle policy>") -> "LifecyclePolicy":
        severities = {str(key): str(value).title() for key, value in (data.get("severities") or {}).items()}
        missing = [rule for rule in RULES if rule not in severities]
        invalid = [f"{key}={value}" for key, value in severities.items() if value not in SEVERITIES]
        if missing or invalid:
            raise ConfigError(f"{source}: severities missing {missing} or invalid {invalid}")
        products = []
        for item in data.get("products") or []:
            if not isinstance(item, dict) or not item.get("product") or not item.get("ecosystem") or not item.get("packages"):
                raise ConfigError(f"{source}: product entries need product, ecosystem and packages ({item})")
            products.append(ProductRule(str(item["product"]), str(item.get("label") or item["product"]),
                                        str(item["ecosystem"]), [str(p) for p in item["packages"]]))
        runtimes = []
        for item in data.get("runtimes") or []:
            if not isinstance(item, dict) or not item.get("product") or not item.get("sources"):
                raise ConfigError(f"{source}: runtime entries need product and sources ({item})")
            sources = []
            for entry in item["sources"]:
                try:
                    pattern = re.compile(str(entry["pattern"]), re.MULTILINE)
                except (KeyError, TypeError, re.error) as exc:
                    raise ConfigError(f"{source}: invalid runtime pattern for {item['product']}: {exc}") from exc
                if pattern.groups < 1 or not entry.get("files"):
                    raise ConfigError(f"{source}: runtime sources need files and a capture group ({entry})")
                sources.append(RuntimeSource([str(name) for name in entry["files"]], pattern))
            runtimes.append(RuntimeRule(str(item["product"]), str(item.get("label") or item["product"]), sources))
        return cls(
            checks={str(key): bool(value) for key, value in (data.get("checks") or {}).items()},
            severities=severities,
            max_packages=max(0, int(data.get("max_packages", 3000))),
            eol_warning_days=max(0, int(data.get("eol_warning_days", 180))),
            inactive_classifiers=[str(item) for item in data.get("pypi_inactive_classifiers") or []],
            products=products,
            runtimes=runtimes,
        )

    @classmethod
    def load(cls, path: str) -> "LifecyclePolicy":
        return cls.from_dict(load_mapping(path), path)

    def enabled(self, check: str) -> bool:
        return self.checks.get(check, True)


@dataclass
class RuntimeDetection:
    rule: RuntimeRule
    version: str
    file: str
    line: int


@dataclass
class LifecycleResult:
    findings: List[StandardFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    checked: int = 0


def _parse_eol(value: Any) -> Tuple[bool, Optional[dt.date]]:
    """(is end-of-life flag set, end-of-life date if known)."""
    if value is True:
        return True, None
    if not value:
        return False, None
    try:
        return False, dt.date.fromisoformat(str(value)[:10])
    except ValueError:
        return False, None


class LifecycleChecker:
    def __init__(self, policy: LifecyclePolicy, metadata: RegistryMetadata, today: Optional[dt.date] = None,
                 max_workers: int = 8) -> None:
        self.policy = policy
        self.metadata = metadata
        self.today = today or dt.date.today()
        self.max_workers = max(1, max_workers)
        self._cycles: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        self._lock = threading.Lock()

    # end-of-life
    def _product_cycles(self, product: str) -> Optional[List[Dict[str, Any]]]:
        with self._lock:
            if product in self._cycles:
                return self._cycles[product]
        cycles = self.metadata.eol_cycles(product)
        with self._lock:
            self._cycles[product] = cycles
        return cycles

    def eol_status(self, product: str, version: str) -> Optional[Dict[str, Any]]:
        cycles = self._product_cycles(product)
        if not cycles:
            return None
        cycle = release_cycle(version, [str(item.get("cycle")) for item in cycles])
        entry = next((item for item in cycles if str(item.get("cycle")) == cycle), None)
        if entry is None:
            return None
        flagged, date = _parse_eol(entry.get("eol"))
        if flagged or (date is not None and date < self.today):
            state = "END-OF-LIFE"
        elif date is not None and date <= self.today + dt.timedelta(days=self.policy.eol_warning_days):
            state = "END-OF-LIFE-SOON"
        else:
            return None
        supported = [item for item in cycles if not _parse_eol(item.get("eol"))[0]
                     and (_parse_eol(item.get("eol"))[1] is None or _parse_eol(item.get("eol"))[1] > self.today)]
        target = max(supported, key=lambda item: version_key(str(item.get("cycle"))), default=None)
        return {"state": state, "cycle": cycle, "eol_date": date.isoformat() if date else None,
                "latest_in_cycle": entry.get("latest"),
                "supported_cycle": str(target.get("cycle")) if target else None,
                "supported_latest": target.get("latest") if target else None}

    def _eol_finding(self, label: str, product: str, version: str, status: Dict[str, Any], file: str,
                     line: Optional[int], metadata: Dict[str, Any]) -> StandardFinding:
        rule = status["state"]
        when = f"on {status['eol_date']}" if status["eol_date"] else "(date not published)"
        verb = "reached end of life" if rule == "END-OF-LIFE" else "reaches end of life"
        upgrade = (f"Upgrade to {label} {status['supported_cycle']}"
                   + (f" (latest {status['supported_latest']})" if status["supported_latest"] else "")
                   if status["supported_cycle"] else f"Move to a supported {label} release")
        return StandardFinding(
            agent="", tool="", category=SECURITY, severity=self.policy.severities[rule], rule_id=rule,
            title=f"{label} {status['cycle']} {verb} {when}", file=file, line=line,
            remediation=f"{upgrade}; end-of-life releases receive no security fixes.",
            metadata={"finding_type": "lifecycle", "product": product, "installed_version": version, **status,
                      **metadata},
        )

    # packages
    def check_packages(self, packages: Sequence[Dict[str, str]]) -> LifecycleResult:
        result = LifecycleResult()
        unique: Dict[Tuple[str, str, str], Dict[str, str]] = {}
        for item in packages:
            unique.setdefault((item["ecosystem"].lower(), item["name"].lower(), item["version"]), item)
        selected = list(unique.values())[: self.policy.max_packages]
        skipped = len(unique) - len(selected)
        if skipped:
            result.notes.append(f"{skipped} package(s) not checked (max_packages={self.policy.max_packages})")
        seen_products: set = set()
        product_lock = threading.Lock()

        def check(package: Dict[str, str]) -> Tuple[List[StandardFinding], Optional[str]]:
            try:
                found = self._registry_checks(package)
                for rule in self.policy.products if self.policy.enabled("end_of_life") else []:
                    if not rule.matches(package["ecosystem"], package["name"]):
                        continue
                    status = self.eol_status(rule.product, package["version"])
                    with product_lock:
                        key = (rule.product, status["cycle"] if status else None)
                        if status is None or key in seen_products:
                            continue
                        seen_products.add(key)
                    found.append(self._eol_finding(
                        rule.label, rule.product, package["version"], status, package["name"], None,
                        {"ecosystem": package["ecosystem"], "manifest": package.get("manifest", "")}))
                return found, None
            except HttpClientError as exc:
                return [], f"{package['name']}: {exc}"

        with ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="lifecycle") as pool:
            for findings, error in pool.map(check, selected):
                result.findings.extend(findings)
                if error:
                    result.errors.append(error)
        result.checked = len(selected)
        return result

    def _registry_checks(self, package: Dict[str, str]) -> List[StandardFinding]:
        ecosystem, name, version = package["ecosystem"].lower(), package["name"], package["version"]
        base = {"finding_type": "lifecycle", "installed_version": version, "ecosystem": package["ecosystem"],
                "manifest": package.get("manifest", "")}
        findings: List[StandardFinding] = []

        def add(rule: str, title: str, remediation: str, **extra: Any) -> None:
            findings.append(StandardFinding(
                agent="", tool="", category=SECURITY, severity=self.policy.severities[rule], rule_id=rule,
                title=title, file=name, line=None, remediation=remediation, metadata={**base, **extra}))

        if ecosystem == "npm" and self.policy.enabled("npm_deprecated"):
            document = self.metadata.npm_version(name, version)
            if not document or document.get("error"):
                raise HttpClientError(f"npm metadata unavailable for {name}@{version}")
            message = document.get("deprecated")
            if message:
                add("DEPRECATED-PACKAGE", f"{name}@{version} is deprecated: {str(message)[:200]}",
                    "Replace the package or upgrade to a non-deprecated version.", deprecation=str(message)[:1000])
        elif ecosystem == "pypi" and (self.policy.enabled("pypi_yanked") or self.policy.enabled("pypi_inactive")):
            info = self.metadata.pypi_release(name, version) or {}
            if self.policy.enabled("pypi_yanked") and info.get("yanked"):
                reason = str(info.get("yanked_reason") or "no reason given")
                add("YANKED-RELEASE", f"{name}=={version} was yanked from PyPI: {reason[:200]}",
                    "Pin a release that has not been yanked.", yanked_reason=reason[:1000])
            classifiers = set(info.get("classifiers") or [])
            inactive = sorted(classifiers.intersection(self.policy.inactive_classifiers))
            if self.policy.enabled("pypi_inactive") and inactive:
                add("INACTIVE-PROJECT", f"{name} is marked inactive on PyPI ({inactive[0]})",
                    "Plan a migration to a maintained alternative.", classifiers=inactive)
        elif ecosystem == "maven" and self.policy.enabled("maven_relocation") and ":" in name:
            group, artifact = name.split(":", 1)
            pom = self.metadata.maven_pom(group, artifact, version)
            if pom is not None and pom.relocation:
                target = ":".join(part for part in (pom.relocation.get("groupId") or group,
                                                    pom.relocation.get("artifactId") or artifact,
                                                    pom.relocation.get("version") or version) if part)
                add("RELOCATED-ARTIFACT", f"{name}:{version} has been relocated to {target}",
                    f"Depend on {target} directly. {pom.relocation.get('message') or ''}".strip(),
                    relocated_to=target)
        if self.policy.enabled("outdated_packages"):
            latest: Optional[str] = None
            if ecosystem == "npm":
                latest = self.metadata.npm_latest(name)
            elif ecosystem == "pypi":
                latest = self.metadata.pypi_latest(name)
            elif ecosystem == "maven" and ":" in name:
                group, artifact = name.split(":", 1)
                latest = self.metadata.maven_latest(group, artifact)
            if latest:
                installed_key = version_key(version)
                latest_key = version_key(latest)
                if installed_key[0] and latest_key[0] and latest_key[1] == 1 and installed_key < latest_key:
                    major_behind = installed_key[0][0] < latest_key[0][0]
                    add(
                        "OUTDATED-PACKAGE",
                        f"{name} {version} is behind latest release {latest}",
                        f"Upgrade {name} from {version} to {latest}.",
                        latest_version=latest,
                        fixed_version=latest,
                        major_behind=major_behind,
                    )
        return findings

    # runtimes
    def detect_runtimes(self, root: str, ignore_patterns: Sequence[str]) -> List[RuntimeDetection]:
        detections: List[RuntimeDetection] = []
        if not self.policy.enabled("runtimes") or not self.policy.runtimes:
            return detections
        for relative, path in _walk(root, ignore_patterns):
            name = os.path.basename(relative)
            for rule in self.policy.runtimes:
                for source in rule.sources:
                    if not any(fnmatch.fnmatch(name.lower(), pattern.lower()) for pattern in source.files):
                        continue
                    text = _read_small(path)
                    if text is None:
                        continue
                    for match in source.pattern.finditer(text):
                        version = next((group for group in match.groups() if group), None)
                        if version:
                            detections.append(RuntimeDetection(rule, version, relative,
                                                               text.count("\n", 0, match.start()) + 1))
        return detections

    def check_runtimes(self, root: str, ignore_patterns: Sequence[str]) -> LifecycleResult:
        result = LifecycleResult()
        reported = set()
        for detection in self.detect_runtimes(root, ignore_patterns):
            try:
                status = self.eol_status(detection.rule.product, detection.version)
            except HttpClientError as exc:
                result.errors.append(f"{detection.rule.product}: {exc}")
                continue
            result.checked += 1
            key = (detection.rule.product, detection.file, status["cycle"] if status else None)
            if status is None or key in reported:
                continue
            reported.add(key)
            result.findings.append(self._eol_finding(
                detection.rule.label, detection.rule.product, detection.version, status, detection.file,
                detection.line, {"runtime": True}))
        return result


def _walk(root: str, ignore_patterns: Sequence[str]) -> Iterator[Tuple[str, str]]:
    root_path = Path(root).resolve()
    for current, directories, filenames in os.walk(root_path):
        relative_dir = Path(current).relative_to(root_path).as_posix()
        directories[:] = [name for name in sorted(directories)
                          if not _is_ignored(f"{relative_dir}/{name}".strip("/"), ignore_patterns)]
        for filename in sorted(filenames):
            relative = filename if relative_dir == "." else f"{relative_dir}/{filename}"
            if not _is_ignored(relative, ignore_patterns):
                yield relative, os.path.join(current, filename)


def _read_small(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > _MAX_RUNTIME_FILE_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None
