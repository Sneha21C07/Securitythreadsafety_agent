"""Turns agent results into category scores, an overall score and a quality gate decision."""
from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Tuple

from cragent.engine.response_model import (
    CATEGORIES,
    CRITICAL,
    ERROR,
    EVALUATED_STATUSES,
    PERFORMANCE,
    SECURITY,
    SEVERITY_RANK,
    THREAD_SAFETY,
    UNAVAILABLE,
    AgentRun,
    CategoryScore,
    StandardFinding,
    severity_counts,
)

DEFAULTS: Dict[str, Any] = {
    "category_weights": {THREAD_SAFETY: 40, SECURITY: 40, PERFORMANCE: 20},
    # Code-quality categories scale their penalty budget with code size; security does not,
    # because one leaked secret is equally serious in a small or a large repository.
    "density_categories": [THREAD_SAFETY, PERFORMANCE],
    "severity_penalties": {
        "code": {"Critical": 15, "High": 7, "Medium": 3, "Low": 1},
        "security": {"Critical": 40, "High": 15, "Medium": 5, "Low": 1},
    },
    "penalty_budget_per_kloc": 30,
    "min_kloc": 1.0,
    "gate": {
        "min_overall_score": 80,
        "min_category_score": 60,
        "blocking_severities": [CRITICAL],
        "fail_on_incomplete": False,
    },
}


def _merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def scorecard_settings(config_data: Dict[str, Any]) -> Dict[str, Any]:
    return _merge(DEFAULTS, config_data.get("scorecard") or {})


def grade(score: Optional[float]) -> str:
    if score is None:
        return "N/A"
    for threshold, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= threshold:
            return letter
    return "F"


def score_categories(
    findings: List[StandardFinding],
    runs: List[AgentRun],
    kloc_by_category: Dict[str, float],
    settings: Dict[str, Any],
) -> List[CategoryScore]:
    density = set(settings["density_categories"])
    results: List[CategoryScore] = []
    for name in CATEGORIES:
        category_runs = [run for run in runs if run.category == name]
        evaluated = [run for run in category_runs if run.status in EVALUATED_STATUSES]
        not_run = [run.name for run in category_runs if run.status not in EVALUATED_STATUSES]
        category_findings = [item for item in findings if item.category == name]

        score: Optional[float] = None
        note = ""
        if not evaluated:
            note = "not evaluated: no agent for this category could run"
        else:
            table = settings["severity_penalties"]["code" if name in density else "security"]
            code_penalty = sum(float(table.get(item.severity, 0)) for item in category_findings if not item.is_package)
            pkg_worst: Dict[Tuple[str, str], str] = {}
            for item in category_findings:
                if not item.is_package:
                    continue
                pkg_key = (item.file.lower(), str(item.metadata.get("installed_version") or ""))
                prev = pkg_worst.get(pkg_key)
                if prev is None or SEVERITY_RANK.get(item.severity, 99) < SEVERITY_RANK.get(prev, 99):
                    pkg_worst[pkg_key] = item.severity
            pkg_penalty = sum(float(table.get(sev, 0)) for sev in pkg_worst.values())
            penalty = code_penalty + pkg_penalty
            if name in density:
                budget = max(float(settings["min_kloc"]), kloc_by_category.get(name, 0.0)) \
                    * float(settings["penalty_budget_per_kloc"])
            else:
                budget = 100.0
            score = round(max(0.0, 100.0 * (1.0 - penalty / budget)), 1)
            if not_run:
                note = f"partial coverage: {', '.join(not_run)} did not run"

        results.append(CategoryScore(
            name=name,
            weight=float(settings["category_weights"].get(name, 0)),
            score=score,
            grade=grade(score),
            findings_count=len(category_findings),
            by_severity=severity_counts(category_findings),
            agents=[run.name for run in category_runs],
            note=note,
        ))
    return results


def overall_score(categories: List[CategoryScore]) -> Optional[float]:
    scored = [item for item in categories if item.score is not None and item.weight > 0]
    total_weight = sum(item.weight for item in scored)
    if not total_weight:
        return None
    return round(sum(item.score * item.weight for item in scored) / total_weight, 1)


def evaluate_gate(
    overall: Optional[float],
    categories: List[CategoryScore],
    findings: List[StandardFinding],
    runs: List[AgentRun],
    settings: Dict[str, Any],
    strict: bool = False,
) -> Tuple[str, List[str]]:
    gate = settings["gate"]
    reasons: List[str] = []
    if overall is None:
        reasons.append("no category could be evaluated")
    elif overall < float(gate["min_overall_score"]):
        reasons.append(f"overall score {overall} is below {gate['min_overall_score']}")

    for item in categories:
        if item.score is not None and item.score < float(gate["min_category_score"]):
            reasons.append(f"{item.name} score {item.score} is below {gate['min_category_score']}")

    counts = severity_counts(findings)
    for severity in gate["blocking_severities"]:
        count = counts.get(str(severity).title(), 0)
        if count:
            reasons.append(f"{count} {str(severity).title()} finding(s) present")

    if strict or gate.get("fail_on_incomplete"):
        incomplete = [run.name for run in runs if run.status in (ERROR, UNAVAILABLE)]
        if incomplete:
            reasons.append(f"agents did not complete: {', '.join(incomplete)}")

    return ("FAIL" if reasons else "PASS"), reasons
