"""Builds the ``code-risk-scan/v1`` result that Copilot Studio reads back from the scan-result GitHub issue.

Usage (from the workflow): ``python -m cragent.engine.scan_result --reports-dir reports --body-out body.md``.
The payload is additive-only: existing keys keep their meaning, new keys (where/suggestion) are appended.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cragent.engine.response_model import FINDING_TYPES, StandardFinding, classify_type

SCHEMA = "code-risk-scan/v1"
MAX_FINDINGS = 50
MAX_BODY_CHARS = 60000
DEFAULT_THRESHOLD = 80
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _result_status(value: Any) -> str:
    status = str(value or "").upper()
    return status if status in {"PASS", "FAIL"} else "NOT AVAILABLE TO SCAN"


def map_category(name: Any) -> str:
    normalized = "".join(ch if ch.isalnum() else "_" for ch in str(name or "").lower())
    if "thread" in normalized:
        return "thread_safety"
    if "security" in normalized:
        return "security"
    if "perf" in normalized:
        return "performance"
    return normalized


def find_report(reports_dir: str) -> Optional[Path]:
    """Newest cragent JSON report in ``reports_dir`` (triage-layer outputs are skipped)."""
    directory = Path(reports_dir)
    if not directory.is_dir():
        return None
    candidates = [path for path in directory.glob("*.json") if not path.name.endswith("triaged.json")]
    return max(candidates, key=lambda path: path.stat().st_mtime, default=None)


def read_threshold(config_path: Optional[str]) -> int:
    if not config_path or not Path(config_path).is_file():
        return DEFAULT_THRESHOLD
    try:
        import yaml

        data = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
        return int(((data.get("scorecard") or {}).get("gate") or {}).get("min_overall_score", DEFAULT_THRESHOLD))
    except Exception:  # noqa: BLE001 - a malformed config must not hide the scan result
        return DEFAULT_THRESHOLD


def _type_of(item: Dict[str, Any]) -> str:
    metadata = item.get("metadata") or {}
    if metadata.get("type"):
        return str(metadata["type"])
    return classify_type(StandardFinding(
        agent=str(item.get("agent") or ""), tool=str(item.get("tool") or ""), category=str(item.get("category") or ""),
        severity=item.get("severity"), rule_id=str(item.get("rule_id") or ""), title=str(item.get("title") or ""),
        file=str(item.get("file") or ""), metadata=dict(metadata),
    ))


def _identity(item: Dict[str, Any]) -> List[Tuple[Any, ...]]:
    metadata = item.get("metadata") or {}
    keys: List[Tuple[Any, ...]] = [("loc", str(item.get("rule_id") or ""), str(item.get("file") or "").lower(),
                                    item.get("line") or 0, str(metadata.get("installed_version") or ""))]
    if item.get("fingerprint"):
        keys.append(("fp", str(item.get("category") or ""), str(item["fingerprint"]).lower()))
    return keys


def unique_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Drop exact repeats so the same finding is never listed twice in the result."""
    seen: set = set()
    unique: List[Dict[str, Any]] = []
    for item in findings:
        keys = _identity(item)
        if any(key in seen for key in keys):
            continue
        seen.update(keys)
        unique.append(item)
    return unique


def _finding(item: Dict[str, Any]) -> Dict[str, Any]:
    metadata = item.get("metadata") or {}
    where = metadata.get("where") or {}
    line = item.get("line")
    line = line if isinstance(line, int) and line > 0 else 0
    snippet = str(item.get("code_snippet") or "").strip().splitlines()
    entry = {
        # v1 keys (unchanged contract)
        "severity": str(item.get("severity") or "").lower(),
        "category": map_category(item.get("category")),
        "rule": str(item.get("rule_id") or ""),
        "tool": str(item.get("tool") or ""),
        "file": str(where.get("file") or item.get("file") or ""),
        "line": line,
        "message": str(item.get("title") or item.get("rule_id") or "")[:300],
        # where + suggestion
        "id": str(item.get("id") or ""),
        "location": str(where.get("location") or item.get("file") or ""),
        "url": where.get("url"),
        "code": snippet[0][:160] if snippet else "",
        "suggestion": str(item.get("remediation") or "")[:500],
        "type": _type_of(item),
    }
    fix = metadata.get("fix")
    if isinstance(fix, dict):
        # Ordered: code_fix first, then mitigation; upgrade is the last resort.
        entry["fix"] = {key: str(fix.get(key) or "")[:500] for key in ("code_fix", "mitigation", "upgrade")}
    if metadata.get("scored") is False:
        entry["scored"] = False
    if metadata.get("version_provenance"):
        entry["version_provenance"] = metadata["version_provenance"]
    if where.get("package"):
        entry["package"] = where["package"]
    verdict = (metadata.get("triage") or {}).get("verdict")
    if verdict:
        entry["verdict"] = verdict
    return entry


def build_result(
    *,
    report: Optional[Dict[str, Any]],
    request_id: str,
    target_url: str,
    target_ref: str,
    run_url: str,
    valid: bool,
    validation_error: str = "",
    scan_exit_code: str = "",
    scan_error: str = "",
    threshold: int = DEFAULT_THRESHOLD,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "schema": SCHEMA,
        "request_id": request_id,
        "target_url": target_url,
        "target_ref": target_ref or None,
        "target_sha": None,
        "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "run_url": run_url,
        "status": "failed",
        "error": "",
        "score": None,
        "gate": None,
        "kloc": None,
        "counts": None,
        "categories": [],
        "findings": [],
    }
    if not valid:
        result["error"] = validation_error or "Input validation failed"
        return result
    if report is None:
        detail = f": {scan_error.strip()[:300]}" if scan_error.strip() else ""
        result["error"] = f"Scan failed to produce a report (exit code: {scan_exit_code or 'unknown'}){detail}"
        return result

    findings = unique_findings(report.get("findings") or [])
    by_severity = report.get("findings_by_severity") or {}
    counts = {name.lower(): int(by_severity.get(name, 0) or 0) for name in ("Critical", "High", "Medium", "Low")}
    if not any(counts.values()):
        for item in findings:
            key = str(item.get("severity") or "").lower()
            if key in counts:
                counts[key] += 1

    ordered = sorted(findings, key=lambda item: (_SEVERITY_RANK.get(str(item.get("severity") or "").lower(), 99),
                                                 str(item.get("id") or "")))
    by_type: Dict[str, int] = {}
    for item in findings:
        label = _type_of(item)
        by_type[label] = by_type.get(label, 0) + 1
    type_order = {name: position for position, name in enumerate(FINDING_TYPES)}
    score = report.get("overall_score")
    kloc = (report.get("inventory") or {}).get("kloc")
    target = report.get("target") or {}
    result.update({
        "target_ref": target.get("branch") or target_ref or None,
        "target_sha": target.get("commit"),
        "status": "completed",
        "score": score if isinstance(score, (int, float)) else None,
        "gate": {"passed": report.get("gate") == "PASS", "threshold": threshold},
        "gate_reasons": list(report.get("gate_reasons") or []),
        "kloc": kloc if isinstance(kloc, (int, float)) else 0,
        "counts": counts,
        "counts_by_type": dict(sorted(by_type.items(), key=lambda pair: (type_order.get(pair[0], 99), pair[0]))),
        "check_results": list(report.get("check_results") or []),
        "categories": [
            {"name": map_category(item.get("name")),
             "score": item.get("score") if isinstance(item.get("score"), (int, float)) else None,
             "findings": int(item.get("findings_count") or 0),
             "result_status": _result_status(item.get("result_status"))}
            for item in report.get("categories") or []
        ],
        "agents": [
            {"name": item.get("name"), "category": map_category(item.get("category")),
             "status": item.get("status"), "result_status": _result_status(item.get("result_status")),
             "findings": int(item.get("reported_findings") or 0), "detail": item.get("detail") or ""}
            for item in report.get("agents") or []
        ],
        "total_findings": len(findings),
        "findings": [_finding(item) for item in ordered[:MAX_FINDINGS]],
    })
    return result


def summary_line(result: Dict[str, Any]) -> str:
    run_link = f"[Run URL]({result['run_url']})"
    if result["status"] != "completed":
        return f"Scan failed: {result['error'] or 'Unknown error'} | {run_link}"
    gate = "PASSED" if (result.get("gate") or {}).get("passed") else "FAILED"
    score = f"{result['score']:g}/100" if result.get("score") is not None else "N/A"
    counts = result.get("counts") or {}
    return (f"Score: {score} | Quality Gate: {gate} | Critical: {counts.get('critical', 0)}, "
            f"High: {counts.get('high', 0)} | {run_link}")


def issue_body(result: Dict[str, Any], max_chars: int = MAX_BODY_CHARS) -> str:
    """Summary line plus the machine-readable JSON block; findings are trimmed until the body fits."""
    result = dict(result, findings=list(result.get("findings") or []))

    def render() -> str:
        payload = json.dumps(result, ensure_ascii=False).replace("-->", "-- >")
        checks = result.get("check_results") or []
        lines = [summary_line(result)]
        if checks:
            lines += ["", "### Requested Checks", "", "| Check | Result | Findings | Coverage |",
                      "| --- | --- | ---: | --- |"]
            for item in checks:
                lines.append(f"| {_md(item.get('name'))} | {_md(item.get('result_status'))} | "
                             f"{int(item.get('findings') or 0)} | {_md(item.get('detail'))} |")
        lines += ["", f"<!-- run-result-json\n{payload}\nrun-result-json -->"]
        return "\n".join(lines)

    body = render()
    while len(body) >= max_chars and result["findings"]:
        result["findings"].pop()
        body = render()
    return body


def _md(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def step_summary(result: Dict[str, Any]) -> str:
    """Human-readable Markdown for ``$GITHUB_STEP_SUMMARY``: where each finding is and how to fix it."""
    lines = ["## Code risk scan", "", summary_line(result), ""]
    for reason in result.get("gate_reasons") or []:
        lines.append(f"- {_md(reason)}")
    findings = result.get("findings") or []
    if findings:
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for item in findings:
            groups.setdefault(str(item.get("type") or "Other"), []).append(item)
        order = {name: position for position, name in enumerate(FINDING_TYPES)}
        for label, items in sorted(groups.items(), key=lambda pair: (order.get(pair[0], 99), pair[0])):
            lines += ["", f"### {_md(label)} ({len(items)})", "",
                      "| # | Severity | Where | Issue | Suggestion |", "| --- | --- | --- | --- | --- |"]
            for item in items:
                where = f"`{_md(item['file'])}`" + (f":{item['line']}" if item["line"] else "")
                if item.get("url"):
                    where = f"[{where}]({item['url']})"
                lines.append(f"| {_md(item['id'])} | {item['severity']} | {where} | {_md(item['message'])} | "
                             f"{_md(item['suggestion']) or '-'} |")
        if result.get("total_findings", 0) > len(findings):
            lines.append(f"\n{result['total_findings'] - len(findings)} more finding(s) in the uploaded reports.")
    if result.get("check_results"):
        lines += ["", "## Requested Checks", "", "| Check | Result | Findings | Finding IDs | Coverage |",
                  "| --- | --- | ---: | --- | --- |"]
        for item in result["check_results"]:
            lines.append(f"| {_md(item.get('name'))} | {_md(item.get('result_status'))} | "
                         f"{int(item.get('findings') or 0)} | {_md(', '.join(item.get('finding_ids') or []) or '-')} | "
                         f"{_md(item.get('detail'))} |")
    if result.get("categories"):
        lines += ["", "## Category Results", "", "| Category | Result | Score | Findings |", "| --- | --- | ---: | ---: |"]
        for item in result["categories"]:
            score = item.get("score")
            lines.append(f"| {_md(item.get('name'))} | {_md(item.get('result_status'))} | "
                         f"{score if score is not None else 'N/A'} | {item.get('findings', 0)} |")
    if result.get("agents"):
        lines += ["", "## Agent Results", "", "PASS: no retained findings from a completed scan. "
              "FAIL: retained findings. NOT AVAILABLE TO SCAN: the scan did not complete; see scan status and detail.", "",
                    "| Agent | Category | Result | Scan status | Findings | Detail |",
                    "| --- | --- | --- | --- | ---: | --- |"]
        for item in result["agents"]:
            lines.append(f"| {_md(item.get('name'))} | {_md(item.get('category'))} | "
                        f"{_md(item.get('result_status'))} | {_md(item.get('status'))} | {item.get('findings', 0)} | "
                        f"{_md(item.get('detail'))} |")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m cragent.engine.scan_result", description=__doc__.splitlines()[0])
    parser.add_argument("--reports-dir", default="reports")
    parser.add_argument("--report", help="explicit cragent JSON report (default: newest in --reports-dir)")
    parser.add_argument("--config", help="scanner.yaml used for the gate threshold")
    parser.add_argument("--request-id", default="")
    parser.add_argument("--target-url", default="")
    parser.add_argument("--target-ref", default="")
    parser.add_argument("--run-url", default="")
    parser.add_argument("--valid", default="true", help="'true' when the request passed input validation")
    parser.add_argument("--validation-error", default="")
    parser.add_argument("--scan-exit-code", default="")
    parser.add_argument("--scan-error", default="", help="scanner error message shown when no report exists")
    parser.add_argument("--json-out", help="write the result JSON here")
    parser.add_argument("--body-out", help="write the issue body here")
    parser.add_argument("--summary-out", help="append a Markdown summary here (e.g. $GITHUB_STEP_SUMMARY)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    valid = args.valid.strip().lower() == "true"
    report: Optional[Dict[str, Any]] = None
    path = Path(args.report) if args.report else find_report(args.reports_dir)
    if valid and path and path.is_file():
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"warning: could not parse {path}: {exc}", file=sys.stderr)
    result = build_result(
        report=report, request_id=args.request_id, target_url=args.target_url, target_ref=args.target_ref,
        run_url=args.run_url, valid=valid, validation_error=args.validation_error,
        scan_exit_code=args.scan_exit_code, scan_error=args.scan_error, threshold=read_threshold(args.config),
    )
    outputs: List[tuple] = [(args.json_out, json.dumps(result, indent=2, ensure_ascii=False), "w"),
                            (args.body_out, issue_body(result), "w"),
                            (args.summary_out, step_summary(result), "a")]
    for target, content, mode in outputs:
        if target:
            with open(target, mode, encoding="utf-8") as handle:
                handle.write(content)
    print(summary_line(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
