"""Triage agent: applies suppressions, merges duplicate findings across tools, ranks risk and proposes next actions."""
from __future__ import annotations

import datetime as dt
import fnmatch
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cragent.engine.response_model import CATEGORIES, SEVERITY_RANK, StandardFinding

REPOSITORY_SUPPRESSIONS = ".cragent-suppressions.yml"
_INLINE_MARKER = re.compile(r"cragent:ignore(?:\[([^\]]*)\])?", re.IGNORECASE)
_SECRET_MARKERS = ("CREDENTIAL", "GITLEAKS", "SECRET", "PASSWORD", "API-KEY", "TOKEN")
_RISK_WEIGHT = {"Critical": 10, "High": 5, "Medium": 2, "Low": 1}


def load_suppressions(config_data: Dict[str, Any], root: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Valid, unexpired suppression rules from the scanner config and the scanned repository."""
    entries = [(item, "config") for item in (config_data.get("suppressions") or [])]
    warnings: List[str] = []
    repo_file = Path(root) / REPOSITORY_SUPPRESSIONS
    if repo_file.is_file():
        try:
            import yaml

            data = yaml.safe_load(repo_file.read_text(encoding="utf-8")) or []
            if isinstance(data, dict):
                data = data.get("suppressions") or []
            entries += [(item, REPOSITORY_SUPPRESSIONS) for item in data]
        except Exception as exc:  # noqa: BLE001 - a broken suppression file must not stop the scan
            warnings.append(f"{REPOSITORY_SUPPRESSIONS} ignored: {exc}")

    rules: List[Dict[str, Any]] = []
    today = dt.date.today()
    for item, origin in entries:
        if not isinstance(item, dict) or not str(item.get("reason") or "").strip() \
                or not (item.get("rule") or item.get("path")):
            warnings.append(f"suppression from {origin} ignored: needs 'reason' and 'rule' or 'path' ({item})")
            continue
        expires = item.get("expires")
        if expires:
            try:
                if dt.date.fromisoformat(str(expires)) < today:
                    warnings.append(f"suppression for {item.get('rule') or item.get('path')} expired on {expires}")
                    continue
            except ValueError:
                warnings.append(f"suppression from {origin} ignored: invalid expires date {expires!r}")
                continue
        rules.append({"rule": str(item.get("rule") or "*"), "path": str(item.get("path") or "*"),
                      "reason": str(item["reason"]).strip(), "origin": origin})
    return rules, warnings


def apply_suppressions(
    findings: List[StandardFinding], root: str, rules: List[Dict[str, Any]],
) -> Tuple[List[StandardFinding], List[Dict[str, Any]]]:
    kept: List[StandardFinding] = []
    suppressed: List[Dict[str, Any]] = []
    root_path = Path(root).resolve()
    cache: Dict[str, List[str]] = {}
    for finding in findings:
        reason = _inline_reason(finding, root_path, cache) or _rule_reason(finding, rules)
        if reason is None:
            kept.append(finding)
            continue
        suppressed.append({"rule_id": finding.rule_id, "severity": finding.severity, "category": finding.category,
                           "location": finding.location, "title": finding.title, "agent": finding.agent,
                           "reason": reason})
    return kept, suppressed


def _inline_reason(finding: StandardFinding, root: Path, cache: Dict[str, List[str]]) -> Optional[str]:
    if not finding.line or not finding.file or finding.is_package:
        return None
    if finding.file not in cache:
        path = (root / finding.file).resolve()
        try:
            path.relative_to(root)
            cache[finding.file] = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except (OSError, ValueError):
            cache[finding.file] = []
    lines = cache[finding.file]
    for number in (finding.line, finding.line - 1):
        if 1 <= number <= len(lines):
            match = _INLINE_MARKER.search(lines[number - 1])
            if match:
                ids = {item.strip().lower() for item in (match.group(1) or "").split(",") if item.strip()}
                if not ids or finding.rule_id.lower() in ids:
                    return "inline cragent:ignore comment"
    return None


def _rule_reason(finding: StandardFinding, rules: List[Dict[str, Any]]) -> Optional[str]:
    for rule in rules:
        if fnmatch.fnmatch(finding.rule_id.lower(), rule["rule"].lower()) \
                and fnmatch.fnmatch(finding.file.lower(), rule["path"].lower()):
            return f"{rule['reason']} ({rule['origin']})"
    return None


def _family(finding: StandardFinding) -> str:
    rule = finding.rule_id.upper()
    # Gitleaks and the built-in credential rule describe the same leak under different rule ids.
    return "secret" if any(marker in rule for marker in _SECRET_MARKERS) else finding.rule_id


def _sort_key(finding: StandardFinding) -> Tuple[Any, ...]:
    category = CATEGORIES.index(finding.category) if finding.category in CATEGORIES else len(CATEGORIES)
    return SEVERITY_RANK[finding.severity], category, finding.file, finding.line or 0, finding.rule_id


def deduplicate(findings: List[StandardFinding]) -> List[StandardFinding]:
    merged: Dict[Tuple[Any, ...], StandardFinding] = {}
    for finding in findings:
        key = (finding.category, finding.file.lower(), finding.line or 0, _family(finding))
        existing = merged.get(key)
        if existing is None:
            finding.metadata.setdefault("detected_by", [finding.tool])
            merged[key] = finding
            continue
        sources = existing.metadata.setdefault("detected_by", [existing.tool])
        if finding.tool not in sources:
            sources.append(finding.tool)
        if SEVERITY_RANK[finding.severity] < SEVERITY_RANK[existing.severity]:
            existing.severity = finding.severity
    ordered = sorted(merged.values(), key=_sort_key)
    for index, finding in enumerate(ordered, start=1):
        finding.id = f"F-{index:04d}"
    return ordered


def summarize(findings: List[StandardFinding], top: int = 10) -> Dict[str, Any]:
    top_risks = [
        {"id": item.id, "severity": item.severity, "category": item.category,
         "title": item.title, "location": item.location}
        for item in findings if item.severity in ("Critical", "High")
    ][:top]

    by_file: Dict[str, Dict[str, Any]] = {}
    for item in findings:
        if not item.file or item.is_package:
            continue
        entry = by_file.setdefault(item.file, {"file": item.file, "risk": 0, "findings": 0, "critical_high": 0})
        entry["risk"] += _RISK_WEIGHT[item.severity]
        entry["findings"] += 1
        entry["critical_high"] += item.severity in ("Critical", "High")
    hotspots = sorted(by_file.values(), key=lambda entry: (-entry["risk"], entry["file"]))[:5]

    groups: Dict[Tuple[str, str], List[StandardFinding]] = defaultdict(list)
    for item in findings:
        group_key = f"pkg:{item.file.lower()}" if item.is_package else _family(item)
        groups[(item.category, group_key)].append(item)
    ranked = sorted(groups.values(), key=lambda group: (SEVERITY_RANK[group[0].severity], -len(group)))
    actions = []
    for group in ranked[:8]:
        lead = group[0]
        if lead.is_package:
            installed = lead.metadata.get("installed_version") or ""
            version_tag = f" ({installed})" if installed else ""
            issue = f"Vulnerable dependency {lead.file}{version_tag}"
            fixed_versions = [
                str(item.metadata.get("fixed_version"))
                for item in group if item.metadata.get("fixed_version")
            ]
            if fixed_versions:
                latest_fix = max(
                    fixed_versions,
                    key=lambda v: [int(p) if p.isdigit() else 0 for p in re.split(r"[^0-9]+", v)],
                )
                action = f"Upgrade {lead.file} to {latest_fix} or later."
            else:
                action = lead.remediation or "Review advisories and upgrade to a non-affected version."
        else:
            issue = lead.title if _family(lead) != "secret" else "Exposed secrets or hardcoded credentials"
            action = lead.remediation or "Review and remediate."
        actions.append({
            "severity": lead.severity,
            "category": lead.category,
            "issue": issue,
            "occurrences": len(group),
            "action": action,
        })

    return {"top_risks": top_risks, "hotspots": hotspots, "actions": actions}
