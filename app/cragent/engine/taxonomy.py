"""OWASP Top 10 / CWE classification of findings and per-category coverage, driven by security-taxonomy.yaml."""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from cragent.engine.config import Config, ConfigError, load_mapping
from cragent.engine.response_model import EVALUATED_STATUSES, SEVERITIES, AgentRun, StandardFinding

_CWE_RX = re.compile(r"^\s*(?:CWE\s*[-:]?\s*)?(\d{1,5})\b", re.IGNORECASE)
_OWASP_RX = re.compile(r"\bA\s*0?(\d{1,2})\s*(?::\s*(\d{4}))?", re.IGNORECASE)
_UNSET = object()


def normalize_cwe(value: Any) -> Optional[str]:
    match = _CWE_RX.match(str(value)) if value is not None else None
    return f"CWE-{int(match.group(1))}" if match else None


def normalize_owasp(value: Any, edition: str) -> Optional[str]:
    """``A03:2021 - Injection`` / ``A3`` -> ``A03:2021``; ids from other editions are dropped."""
    match = _OWASP_RX.search(str(value or ""))
    if not match:
        return None
    year = match.group(2) or edition
    return f"A{int(match.group(1)):02d}:{year}" if year == edition else None


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


@dataclass
class TaxonomyMapping:
    agent: str = "*"
    rule: str = "*"
    tool: str = "*"
    owasp: Any = _UNSET
    cwe: List[str] = field(default_factory=list)

    def matches(self, finding: StandardFinding) -> bool:
        return (fnmatch.fnmatchcase(finding.agent.lower(), self.agent.lower())
                and fnmatch.fnmatchcase(finding.rule_id.lower(), self.rule.lower())
                and fnmatch.fnmatchcase(finding.tool.lower(), self.tool.lower()))


class SecurityTaxonomy:
    def __init__(self, edition: str, categories: List[Dict[str, Any]], mappings: List[TaxonomyMapping],
                 cwe_to_owasp: Dict[str, str], scope: Sequence[str]) -> None:
        self.edition = edition
        self.categories = categories
        self.mappings = mappings
        self.cwe_to_owasp = cwe_to_owasp
        self.scope = set(scope)
        self._by_id = {item["id"]: item for item in categories}

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: str = "<taxonomy>") -> "SecurityTaxonomy":
        edition = str(data.get("edition") or "").strip()
        if not re.fullmatch(r"\d{4}", edition):
            raise ConfigError(f"{source}: 'edition' must be a year such as 2021")
        categories: List[Dict[str, Any]] = []
        for item in data.get("categories") or []:
            identifier = normalize_owasp((item or {}).get("id"), edition)
            if not identifier or not item.get("name"):
                raise ConfigError(f"{source}: every category needs an id for edition {edition} and a name ({item})")
            categories.append({"id": identifier, "name": str(item["name"]), "url": str(item.get("url") or ""),
                               "detectors": [str(name) for name in item.get("detectors") or []]})
        if not categories:
            raise ConfigError(f"{source}: no OWASP categories defined")
        known = {item["id"] for item in categories}

        mappings: List[TaxonomyMapping] = []
        for item in data.get("mappings") or []:
            if not isinstance(item, dict):
                raise ConfigError(f"{source}: mapping entries must be mappings ({item!r})")
            owasp: Any = _UNSET
            if "owasp" in item:
                owasp = None if item["owasp"] is None else normalize_owasp(item["owasp"], edition)
                if item["owasp"] is not None and owasp not in known:
                    raise ConfigError(f"{source}: unknown OWASP id {item['owasp']!r} in mapping {item}")
            cwe = [normalize_cwe(value) for value in _as_list(item.get("cwe"))]
            if None in cwe:
                raise ConfigError(f"{source}: invalid CWE in mapping {item}")
            mappings.append(TaxonomyMapping(str(item.get("agent") or "*"), str(item.get("rule") or "*"),
                                            str(item.get("tool") or "*"), owasp, cwe))

        cwe_to_owasp: Dict[str, str] = {}
        for owasp_id, cwes in (data.get("cwe_to_owasp") or {}).items():
            category = normalize_owasp(owasp_id, edition)
            if category not in known:
                raise ConfigError(f"{source}: cwe_to_owasp references unknown category {owasp_id!r}")
            for value in _as_list(cwes):
                cwe = normalize_cwe(value)
                if cwe is None:
                    raise ConfigError(f"{source}: invalid CWE {value!r} under {owasp_id}")
                cwe_to_owasp.setdefault(cwe, category)
        return cls(edition, categories, mappings, cwe_to_owasp, data.get("scope_categories") or ["Security"])

    @classmethod
    def from_config(cls, config: Config) -> Optional["SecurityTaxonomy"]:
        settings = config.section("taxonomy")
        if settings.get("enabled") is False:
            return None
        path = config.resolve_path(settings.get("file") or "security-taxonomy.yaml")
        return cls.from_dict(load_mapping(path), path)

    # classification
    def classify(self, finding: StandardFinding) -> Tuple[List[str], List[str]]:
        metadata = finding.metadata or {}
        owasp = [item for item in (normalize_owasp(value, self.edition) for value in _as_list(metadata.get("owasp")))
                 if item in self._by_id]
        cwe = [item for item in (normalize_cwe(value) for value in _as_list(metadata.get("cwe"))) if item]
        mapping = next((item for item in self.mappings if item.matches(finding)), None)
        explicit_none = False
        if mapping is not None:
            cwe += mapping.cwe
            if not owasp and mapping.owasp is not _UNSET:
                explicit_none = mapping.owasp is None
                owasp = [] if explicit_none else [mapping.owasp]
        if not owasp and not explicit_none:
            owasp = [self.cwe_to_owasp[item] for item in cwe if item in self.cwe_to_owasp][:1]
        return sorted(set(owasp)), list(dict.fromkeys(cwe))

    def apply(self, findings: Iterable[StandardFinding]) -> None:
        for finding in findings:
            if finding.category not in self.scope:
                continue
            owasp, cwe = self.classify(finding)
            finding.metadata["owasp"] = owasp
            finding.metadata["cwe"] = cwe

    def category_name(self, owasp_id: str) -> str:
        return self._by_id.get(owasp_id, {}).get("name", owasp_id)

    def coverage(self, findings: Sequence[StandardFinding], runs: Sequence[AgentRun]) -> Dict[str, Any]:
        evaluated = {run.name for run in runs if run.status in EVALUATED_STATUSES}
        selected = {run.name for run in runs}
        mapped_agents: Dict[str, set] = {item["id"]: set(item["detectors"]) for item in self.categories}
        for mapping in self.mappings:
            if mapping.owasp not in (_UNSET, None) and "*" not in mapping.agent:
                mapped_agents[mapping.owasp].add(mapping.agent)
        rows = []
        for category in self.categories:
            members = [item for item in findings if category["id"] in (item.metadata.get("owasp") or [])]
            detectors = sorted(mapped_agents[category["id"]] & selected) or sorted(mapped_agents[category["id"]])
            ran = sorted(set(detectors) & evaluated)
            if members:
                status = "findings"
            elif ran:
                status = "clean"
            elif detectors:
                status = "not_evaluated"
            else:
                status = "no_automated_detection"
            by_severity = {severity: 0 for severity in SEVERITIES}
            for item in members:
                by_severity[item.severity] += 1
            rows.append({"id": category["id"], "name": category["name"], "url": category["url"],
                         "findings": len(members), "by_severity": by_severity, "detectors": detectors,
                         "detectors_run": ran, "status": status})
        unclassified = sum(1 for item in findings if item.category in self.scope and not item.metadata.get("owasp"))
        return {"edition": self.edition, "categories": rows, "unclassified_security_findings": unclassified}
