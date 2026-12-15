"""Turns agent results into category scores, an overall score and a quality gate decision."""
from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Tuple

from cragent.engine.response_model import (
    CATEGORIES,
    CRITICAL,
    ERROR,
    EVALUATED_STATUSES,
    HIGH,
    MEDIUM,
    PERFORMANCE,
    SECURITY,
    SEVERITY_RANK,
    THREAD_SAFETY,
    TYPE_CODE_QUALITY,
    TYPE_LICENSE,
    TYPE_LIFECYCLE,
    TYPE_SUPPLY_CHAIN,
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
    # Only these findings cost points; everything else is still reported but never lowers the score or the gate.
    "scored_severities": [CRITICAL, HIGH, MEDIUM],
    "scored_verdicts": ["TRUE_POSITIVE", "NEEDS_REVIEW"],
    # Unconfirmed findings below this triage confidence are treated as noise.
    "min_triage_confidence": 0.5,
    "non_scoring_types": [TYPE_CODE_QUALITY, TYPE_SUPPLY_CHAIN, TYPE_LICENSE, TYPE_LIFECYCLE],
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


def penalty_score(penalty: float, budget: float) -> float:
    fraction = max(0.0, penalty) / budget
    score = 100.0 * (1.0 - fraction) if fraction <= 0.5 else 50.0 / (2.0 * fraction)
    return max(0.1, round(score, 1))


def score_exclusion(finding: StandardFinding, settings: Dict[str, Any]) -> Optional[str]:
    """Why a finding must not cost points (false positive, noise, informational, non-scoring type), or None."""
    if finding.metadata.get("version_provenance") == "temporary_resolution":
        return "resolved at scan time; deployed version is unconfirmed"
    triage = finding.metadata.get("triage") or {}
    verdict = triage.get("verdict")
    if verdict and verdict not in set(settings.get("scored_verdicts") or [verdict]):
        return f"triage verdict {verdict}"
    confidence = triage.get("confidence")
    min_confidence = float(settings.get("min_triage_confidence") or 0.0)
    if verdict and verdict != "TRUE_POSITIVE" and isinstance(confidence, (int, float)) and confidence < min_confidence:
        return f"low triage confidence {confidence:.2f} (likely noise)"
    scored_severities = {str(item).title() for item in settings.get("scored_severities") or [CRITICAL, HIGH, MEDIUM]}
    if finding.severity not in scored_severities:
        return f"{finding.severity} severity is informational"
    if finding.finding_type in set(settings.get("non_scoring_types") or []):
        return f"{finding.finding_type} findings are informational"
    return None


def scored_findings(findings: List[StandardFinding], settings: Dict[str, Any]) -> List[StandardFinding]:
    return [item for item in findings if score_exclusion(item, settings) is None]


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
        penalized: List[StandardFinding] = []
        for item in category_findings:
            reason = score_exclusion(item, settings)
            item.metadata["scored"] = reason is None
            if reason is None:
                item.metadata.pop("not_scored_reason", None)
                penalized.append(item)
            else:
                item.metadata["not_scored_reason"] = reason

        score: Optional[float] = None
        note = ""
        if not evaluated:
            note = "not evaluated: no agent for this category could run"
        else:
            table = settings["severity_penalties"]["code" if name in density else "security"]
            code_penalty = sum(float(table.get(item.severity, 0)) for item in penalized if not item.is_package)
            pkg_worst: Dict[Tuple[str, str], str] = {}
            for item in penalized:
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
            score = penalty_score(penalty, budget)
            if not_run:
                note = f"partial coverage: {', '.join(not_run)} did not run"

        blocking = {str(value).title() for value in settings["gate"]["blocking_severities"]}
        if score is None:
            result_status = "NOT AVAILABLE TO SCAN"
        elif score < float(settings["gate"]["min_category_score"]) or any(
            item.severity in blocking for item in penalized
        ):
            result_status = "FAIL"
        elif not any(run.status == "complete" for run in category_runs) or any(
            run.status in ("partial", ERROR, UNAVAILABLE) for run in category_runs
        ):
            result_status = "NOT AVAILABLE TO SCAN"
        else:
            result_status = "PASS"

        results.append(CategoryScore(
            name=name,
            weight=float(settings["category_weights"].get(name, 0)),
            score=score,
            grade=grade(score),
            findings_count=len(category_findings),
            by_severity=severity_counts(category_findings),
            agents=[run.name for run in category_runs],
            note=note,
            scored_findings=len(penalized),
            result_status=result_status,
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

    counts = severity_counts(scored_findings(findings, settings))
    for severity in gate["blocking_severities"]:
        count = counts.get(str(severity).title(), 0)
        if count:
            reasons.append(f"{count} {str(severity).title()} finding(s) present")

    if strict or gate.get("fail_on_incomplete"):
        incomplete = [run.name for run in runs if run.status in (ERROR, UNAVAILABLE)]
        if incomplete:
            reasons.append(f"agents did not complete: {', '.join(incomplete)}")

    return ("FAIL" if reasons else "PASS"), reasons
