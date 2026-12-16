"""Renders a ScanReport as HTML (people), JSON (machines), Markdown (PR comments) and SARIF (GitHub code scanning)."""
from __future__ import annotations

import hashlib
import html
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cragent.engine.logging_setup import get_logger
from cragent.engine.response_model import CATEGORIES, FINDING_TYPES, SECURITY, SEVERITIES, ScanReport, StandardFinding

SUPPORTED_FORMATS = ("html", "json", "md", "sarif")
LOGGER = get_logger("report")

_SEVERITY_COLORS = {"Critical": "#b31d28", "High": "#d73a49", "Medium": "#e36209", "Low": "#6a737d"}
_GRADE_COLORS = {"A": "#22863a", "B": "#28a745", "C": "#dbab09", "D": "#e36209", "F": "#d73a49", "N/A": "#6a737d"}
_STATUS_COLORS = {
    "complete": "#22863a", "partial": "#dbab09", "skipped": "#6a737d",
    "unavailable": "#e36209", "error": "#d73a49", "disabled": "#959da5",
}
_RESULT_COLORS = {"PASS": "#22863a", "FAIL": "#d73a49", "NOT AVAILABLE TO SCAN": "#e36209"}

_CSS = """
body { font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; background: #fafbfc; color: #24292e; line-height: 1.5; }
.container { max-width: 1400px; margin: 24px auto; background: #fff; padding: 32px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,.1); }
a { text-decoration: none; color: #464feb; }
a:hover { text-decoration: underline; }
table { border-collapse: collapse; width: 100%; margin: 12px 0 24px; font-size: 14px; }
tr th, tr td { border: 1px solid #e6e6e6; padding: 8px 10px; vertical-align: top; text-align: left; }
tr th { background-color: #f5f5f5; font-weight: 600; }
h2 { border-bottom: 1px solid #e6e6e6; padding-bottom: 6px; margin-top: 32px; }
.header { display: flex; justify-content: space-between; align-items: flex-start; gap: 24px; }
.meta { color: #586069; font-size: 13px; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 3px; color: #fff; font-size: 12px; font-weight: 600; white-space: nowrap; }
.gate { font-size: 18px; padding: 8px 16px; border-radius: 6px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-top: 24px; }
.card { border: 1px solid #e6e6e6; border-radius: 6px; padding: 16px; background: #f6f8fa; }
.card .label { font-size: 12px; color: #586069; text-transform: uppercase; letter-spacing: .5px; }
.card .value { font-size: 30px; font-weight: 700; }
.card .sub { font-size: 12px; color: #586069; }
.reasons { background: #ffeef0; border: 1px solid #f97583; border-radius: 6px; padding: 12px 16px; margin-top: 16px; }
details summary { cursor: pointer; font-weight: 600; }
pre { background: #24292e; color: #f6f8fa; padding: 8px; border-radius: 4px; font-size: 12px; overflow-x: auto; }
code { background: #f0f2f5; padding: 1px 4px; border-radius: 3px; font-size: 85%; }
"""


def _e(value: object) -> str:
    return html.escape(str(value if value is not None else ""))


def _badge(text: str, color: str) -> str:
    return f'<span class="badge" style="background:{color}">{_e(text)}</span>'


def _score_text(score: Optional[float]) -> str:
    return "N/A" if score is None else f"{score:g}"


def group_by_type(findings: Iterable[StandardFinding]) -> List[Tuple[str, List[StandardFinding]]]:
    """Findings grouped by finding type, in report order (known types first, then any custom ones)."""
    groups: Dict[str, List[StandardFinding]] = {}
    for finding in findings:
        groups.setdefault(finding.finding_type, []).append(finding)
    order = {name: position for position, name in enumerate(FINDING_TYPES)}
    return sorted(groups.items(), key=lambda pair: (order.get(pair[0], len(order)), pair[0]))


def group_by_category(findings: Iterable[StandardFinding]) -> List[Tuple[str, List[StandardFinding]]]:
    groups: Dict[str, List[StandardFinding]] = {}
    for finding in findings:
        groups.setdefault(finding.category, []).append(finding)
    order = {name: position for position, name in enumerate(CATEGORIES)}
    return sorted(groups.items(), key=lambda pair: (order.get(pair[0], len(order)), pair[0]))


def _agent_results_by_category(report: ScanReport) -> List[Tuple[str, List[Dict[str, Any]]]]:
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for result in report.agent_results():
        groups.setdefault(result["category"], []).append(result)
    order = {name: position for position, name in enumerate(CATEGORIES)}
    return sorted(groups.items(), key=lambda pair: (order.get(pair[0], len(order)), pair[0]))


def _finding_notes(finding: StandardFinding) -> List[str]:
    notes: List[str] = []
    adjusted = finding.metadata.get("severity_adjusted")
    if adjusted:
        notes.append(f"severity lowered from {adjusted.get('from')}: {adjusted.get('reason')}")
    if finding.metadata.get("scored") is False:
        notes.append(f"not scored ({finding.metadata.get('not_scored_reason') or 'informational'})")
    return notes


def _source_link(report: ScanReport, finding: StandardFinding) -> str:
    where = finding.metadata.get("where") or {}
    if where.get("url"):
        return f'<a href="{_e(where["url"])}">{_e(where.get("location") or finding.location)}</a>'
    repository, commit = report.target.get("repository"), report.target.get("commit")
    if not (repository and commit and finding.file) or finding.is_package:
        return _e(where.get("location") or finding.location)
    anchor = f"#L{finding.line}" if finding.line else ""
    url = f"https://github.com/{repository}/blob/{commit}/{finding.file}{anchor}"
    return f'<a href="{_e(url)}">{_e(finding.location)}</a>'


def to_html(report: ScanReport) -> str:
    target = report.target
    title = target.get("repository") or target.get("display") or "scan"
    gate_color = "#22863a" if report.gate == "PASS" else "#d73a49"
    target_html = (
        f'<a href="{_e(target["url"])}">{_e(target["url"])}</a>' if target.get("url") else _e(target.get("display"))
    )
    commit = (target.get("commit") or "")[:12]

    cards = [
        f'<div class="card"><div class="label">Overall</div>'
        f'<div class="value" style="color:{_GRADE_COLORS[report.grade]}">{_score_text(report.overall_score)}</div>'
        f'<div class="sub">Grade {report.grade} &middot; coverage {report.coverage:.0%}</div></div>'
    ]
    for category in report.categories:
        counts = ", ".join(f"{count} {severity}" for severity, count in category.by_severity.items() if count) or "no findings"
        cards.append(
            f'<div class="card"><div class="label">{_e(category.name)} &middot; weight {category.weight:g}</div>'
            f'<div class="value" style="color:{_GRADE_COLORS[category.grade]}">{_score_text(category.score)}</div>'
            f'<div class="sub">{_e(category.result_status)} &middot; Grade {category.grade} &middot; {_e(counts)}</div>'
            + (f'<div class="sub">{_e(category.note)}</div>' if category.note else "")
            + "</div>"
        )

    reasons = ""
    if report.gate_reasons:
        items = "".join(f"<li>{_e(reason)}</li>" for reason in report.gate_reasons)
        reasons = f'<div class="reasons"><strong>Quality gate failed because:</strong><ul>{items}</ul></div>'

    summary = report.summary
    risk_rows = "".join(
        f"<tr><td>{_e(item['id'])}</td><td>{_badge(item['severity'], _SEVERITY_COLORS[item['severity']])}</td>"
        f"<td>{_e(item.get('type') or item['category'])}</td><td>{_e(item['title'])}</td>"
        f"<td><code>{_e(item['location'])}</code></td></tr>"
        for item in summary.get("top_risks", [])
    ) or '<tr><td colspan="5">No Critical or High findings.</td></tr>'
    hotspot_rows = "".join(
        f"<tr><td><code>{_e(item['file'])}</code></td><td>{item['risk']}</td><td>{item['findings']}</td>"
        f"<td>{item['critical_high']}</td></tr>"
        for item in summary.get("hotspots", [])
    ) or '<tr><td colspan="4">No hotspots.</td></tr>'
    action_rows = "".join(
        f"<tr><td>{_badge(item['severity'], _SEVERITY_COLORS[item['severity']])}</td>"
        f"<td>{_e(item.get('type') or item['category'])}</td>"
        f"<td>{_e(item['issue'])}</td><td>{item['occurrences']}</td><td>{_e(item['action'])}</td></tr>"
        for item in summary.get("actions", [])
    ) or '<tr><td colspan="5">Nothing to action.</td></tr>'
    type_rows = "".join(
        f"<tr><td>{_e(category)}</td><td>{_e(finding_type)}</td><td>{len(items)}</td>"
        + "".join(f"<td>{sum(item.severity == severity for item in items)}</td>" for severity in SEVERITIES)
        + "</tr>"
        for category, category_findings in group_by_category(report.findings)
        for finding_type, items in group_by_type(category_findings)
    ) or f'<tr><td colspan="{3 + len(SEVERITIES)}">No findings.</td></tr>'

    agent_sections = []
    for category, results in _agent_results_by_category(report):
        rows = "".join(
            f"<tr><td><code>{_e(item['name'])}</code></td>"
            f"<td>{_badge(item['result_status'], _RESULT_COLORS.get(item['result_status'], '#6a737d'))}</td>"
            f"<td>{_badge(item['status'], _STATUS_COLORS.get(item['status'], '#6a737d'))}</td>"
            f"<td>{item['reported_findings']}</td><td>{_e(item['tool'])}</td><td>{_e(item['detail'])}</td></tr>"
            for item in results
        )
        agent_sections.append(
            f"<h3>{_e(category)}</h3><table><tr><th>Agent</th><th>Result</th><th>Scan status</th>"
            f"<th>Retained findings</th><th>Tool</th><th>Coverage detail</th></tr>{rows}</table>"
        )
    agent_coverage = "".join(agent_sections) or "<p>No agents ran.</p>"
    check_rows = "".join(
        f"<tr><td>{_e(item['name'])}</td><td>{_e(item['result_status'])}</td>"
        f"<td>{item['findings']}</td><td>{_e(', '.join(item['finding_ids']) or '-')}</td>"
        f"<td>{_e(item['detail'])}</td></tr>"
        for item in report.check_results()
    )

    sections: List[str] = []
    for category, category_findings in group_by_category(report.findings):
        sections.append(f"<h3>{_e(category)} ({len(category_findings)})</h3>")
        for finding_type, items in group_by_type(category_findings):
            rows = []
            for finding in items:
                snippet = (
                    f"<details><summary>snippet</summary><pre>{_e(finding.code_snippet)}</pre></details>"
                    if finding.code_snippet else ""
                )
                detected_by = ", ".join(finding.metadata.get("detected_by", [finding.tool]))
                versions = ""
                if finding.metadata.get("installed_version"):
                    version_label = "resolved at scan time" if finding.metadata.get("version_provenance") == "temporary_resolution" else "installed"
                    versions = f"<div class=\"meta\">{version_label} {_e(finding.metadata['installed_version'])}"
                    if finding.metadata.get("fixed_version"):
                        versions += f" &rarr; fixed {_e(finding.metadata['fixed_version'])}"
                    versions += "</div>"
                taxonomy_tags = [*(finding.metadata.get("owasp") or []), *(finding.metadata.get("cwe") or [])]
                taxonomy_html = (
                    f"<div class=\"meta\">{_e(', '.join(str(t) for t in taxonomy_tags))}</div>"
                    if taxonomy_tags else ""
                )
                notes_html = "".join(f"<div class=\"meta\">{_e(note)}</div>" for note in _finding_notes(finding))
                rows.append(
                    f"<tr><td>{_e(finding.id)}</td><td>{_badge(finding.severity, _SEVERITY_COLORS[finding.severity])}</td>"
                    f"<td>{_e(finding.category)}</td>"
                    f"<td><code>{_e(finding.rule_id)}</code>{taxonomy_html}</td><td>{_source_link(report, finding)}{versions}</td>"
                    f"<td>{_e(finding.title)}{notes_html}{snippet}</td><td>{_e(finding.remediation)}</td>"
                    f"<td>{_e(detected_by)}</td></tr>"
                )
            sections.append(
                f"<details open><summary>{_e(finding_type)} ({len(items)})</summary><table>"
                "<tr><th>ID</th><th>Severity</th><th>Category</th><th>Rule</th><th>Where (file:line)</th><th>Issue</th>"
                "<th>Suggested fix</th><th>Detected by</th></tr>"
                + "".join(rows) + "</table></details>"
            )
    findings_html = "".join(sections) or "<p>No findings.</p>"

    tool_rows = "".join(
        f"<tr><td>{_e(name)}</td><td>{_badge('found', '#22863a') if path else _badge('missing', '#e36209')}</td>"
        f"<td><code>{_e(path or '')}</code></td></tr>"
        for name, path in report.tools.items()
    )
    inventory = report.inventory
    languages = ", ".join(f"{name} {count}" for name, count in inventory.get("languages", {}).items()) or "none"
    warnings = "".join(f"<li>{_e(item)}</li>" for item in report.warnings)
    suppressed_rows = "".join(
        f"<tr><td>{_badge(item.get('severity') or 'Unknown', _SEVERITY_COLORS.get(item.get('severity'), '#6a737d'))}</td>"
        f"<td><code>{_e(item.get('rule_id'))}</code></td>"
        f"<td><code>{_e(item.get('location') or item.get('file'))}</code></td>"
        f"<td>{_e(item.get('title') or item.get('rule_id'))}</td><td>{_e(item.get('reason'))}</td></tr>"
        for item in report.suppressed
    )
    suppressed_html = (
        f"<details><summary>Suppressed findings ({len(report.suppressed)})</summary><table>"
        f"<tr><th>Severity</th><th>Rule</th><th>Location</th><th>Issue</th><th>Reason</th></tr>{suppressed_rows}</table></details>"
        if report.suppressed else ""
    )

    owasp_html = ""
    owasp_data = summary.get("owasp_top_10")
    if isinstance(owasp_data, dict) and owasp_data.get("categories"):
        owasp_rows = "".join(
            f"<tr><td><code>{_e(cat['id'])}</code></td><td>{_e(cat['name'])}</td>"
            f"<td>{_e(cat['status'])}</td><td>{cat['findings']}</td>"
            f"<td>{_e(', '.join(cat.get('detectors_run') or []) or '-')}</td></tr>"
            for cat in owasp_data["categories"]
        )
        owasp_html = (
            f"<h2>OWASP Top 10 ({_e(owasp_data.get('edition', '2021'))})</h2>"
            "<table><tr><th>ID</th><th>Category</th><th>Status</th><th>Findings</th><th>Detectors run</th></tr>"
            f"{owasp_rows}</table>"
        )

    annotation_html = ""
    ann_data = summary.get("code_annotation")
    if isinstance(ann_data, dict) and ann_data.get("total"):
        annotation_html = (
            "<h2>Code Authorship (Informational)</h2>"
            f"<p class='meta'>JS/TS files analysed: {ann_data['total']} &middot; "
            f"Human: {ann_data.get('human', 0)} &middot; "
            f"Mixed: {ann_data.get('mixed', 0)} &middot; "
            f"AI-leaning: {ann_data.get('ai_generated', 0)} (non-scoring)</p>"
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Code Risk Report - {_e(title)}</title><style>{_CSS}</style></head>
<body><div class="container">
<div class="header">
  <div>
    <h1 style="margin:0">Code Risk Report</h1>
    <div>{target_html}</div>
    <div class="meta">branch {_e(target.get('branch') or '-')} &middot; commit <code>{_e(commit or '-')}</code>
      &middot; generated {_e(report.generated_at)} &middot; {report.duration_seconds:.1f}s &middot; scan {_e(report.scan_id)}</div>
  </div>
  <div class="badge gate" style="background:{gate_color}">Quality gate: {_e(report.gate)}</div>
</div>
<p><strong>{_e(summary.get('headline', ''))}</strong></p>
{reasons}
<h2>Agent Results by Category</h2>
<p>PASS means a completed scan found no retained findings. FAIL means retained findings were reported. NOT AVAILABLE TO SCAN means the check did not complete or did not apply; scan status and coverage detail explain why.</p>
{agent_coverage}
<div class="cards">{''.join(cards)}</div>

<h2>Top risks</h2>
<table><tr><th>ID</th><th>Severity</th><th>Type</th><th>Issue</th><th>Location</th></tr>{risk_rows}</table>
<h2>Findings by category and type</h2>
<table><tr><th>Category</th><th>Type</th><th>Total</th>{''.join(f'<th>{_e(severity)}</th>' for severity in SEVERITIES)}</tr>{type_rows}</table>
<h2>Recommended actions</h2>
<table><tr><th>Severity</th><th>Type</th><th>Issue</th><th>Occurrences</th><th>Action</th></tr>{action_rows}</table>
<h2>Hotspot files</h2>
<table><tr><th>File</th><th>Risk score</th><th>Findings</th><th>Critical/High</th></tr>{hotspot_rows}</table>

{owasp_html}
{annotation_html}

<h2>Findings ({len(report.findings)})</h2>
{findings_html}
{suppressed_html}

<h2>Scan inventory</h2>
<p class="meta">{inventory.get('files_scanned', 0)} source file(s), {inventory.get('kloc', 0)} KLOC ({_e(languages)})</p>
<table><tr><th>Tool</th><th>Status</th><th>Path</th></tr>{tool_rows}</table>
{f'<h2>Warnings</h2><ul>{warnings}</ul>' if warnings else ''}
<h2>Requested Checks</h2>
<table><tr><th>Check</th><th>Result</th><th>Findings</th><th>Finding IDs</th><th>Coverage</th></tr>{check_rows}</table>
</div></body></html>
"""


def _md(text: object) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def to_markdown(report: ScanReport, max_findings: int = 200) -> str:
    target = report.target
    lines = [
        f"# Code Risk Report: {target.get('repository') or target.get('display')}",
        "",
        f"**Quality gate: {report.gate}** | Overall **{_score_text(report.overall_score)}** (grade {report.grade}) "
        f"| coverage {report.coverage:.0%} | commit `{(target.get('commit') or '-')[:12]}`",
        "",
        report.summary.get("headline", ""),
        "",
    ]
    if report.gate_reasons:
        lines += ["Gate failed because:", *[f"- {reason}" for reason in report.gate_reasons], ""]
    lines += ["## Agent Results by Category", "",
              "PASS means a completed scan found no retained findings. FAIL means retained findings were reported. "
              "NOT AVAILABLE TO SCAN means the check did not complete or did not apply; scan status and coverage detail explain why.", ""]
    agent_groups = _agent_results_by_category(report)
    if not agent_groups:
        lines.append("No agents ran.")
    for category, results in agent_groups:
        lines += [f"### {category}", "", "| Agent | Result | Scan status | Retained findings | Tool | Coverage detail |",
                  "| --- | --- | --- | ---: | --- | --- |"]
        for item in results:
            lines.append(f"| `{_md(item['name'])}` | {item['result_status']} | {item['status']} | "
                         f"{item['reported_findings']} | {_md(item['tool'])} | {_md(item['detail'])} |")
    lines += ["", "## Category Scores", "", "| Category | Result | Score | Grade | Weight | Findings | "
              + " | ".join(SEVERITIES) + " |",
              "| --- | --- | ---: | :---: | ---: | ---: | " + " | ".join("---:" for _ in SEVERITIES) + " |"]
    for category in report.categories:
        lines.append(
            f"| {category.name} | {category.result_status} | {_score_text(category.score)} | {category.grade} | "
            f"{category.weight:g} | {category.findings_count} | "
            + " | ".join(str(category.by_severity[severity]) for severity in SEVERITIES) + " |"
        )
    if report.summary.get("actions"):
        lines += ["", "## Recommended actions", ""]
        for item in report.summary["actions"]:
            lines.append(f"- **{item['severity']}** {item.get('type') or item['category']}: {_md(item['issue'])} "
                         f"({item['occurrences']}x) - {_md(item['action'])}")
    ann_data = report.summary.get("code_annotation")
    if isinstance(ann_data, dict) and ann_data.get("total"):
        lines += [
            "", "## Code Authorship (Informational, Non-Scoring)", "",
            f"- JS/TS files analysed: {ann_data['total']} "
            f"(Human: {ann_data.get('human', 0)}, Mixed: {ann_data.get('mixed', 0)}, "
            f"AI-leaning: {ann_data.get('ai_generated', 0)})",
        ]
    lines += ["", f"## Findings by Category ({len(report.findings)})", "",
              "| Category | Type | Total | " + " | ".join(SEVERITIES) + " |",
              "| --- | --- | ---: | " + " | ".join("---:" for _ in SEVERITIES) + " |"]
    for category, category_findings in group_by_category(report.findings):
        for finding_type, items in group_by_type(category_findings):
            counts = {severity: sum(item.severity == severity for item in items) for severity in SEVERITIES}
            lines.append(f"| {category} | {finding_type} | {len(items)} | "
                         + " | ".join(str(counts[severity]) for severity in SEVERITIES) + " |")
    shown = 0
    for category, category_findings in group_by_category(report.findings):
        if shown >= max_findings:
            break
        lines += ["", f"### {category} ({len(category_findings)})"]
        for finding_type, items in group_by_type(category_findings):
            if shown >= max_findings:
                break
            lines += ["", f"#### {finding_type} ({len(items)})", "",
                      "| ID | Severity | Category | Rule | File | Line | Issue | Suggestion |",
                      "| --- | --- | --- | --- | --- | ---: | --- | --- |"]
            for finding in items[:max_findings - shown]:
                where = finding.metadata.get("where") or {}
                file_text = _md(where.get("file") or finding.file)
                file_cell = f"[`{file_text}`]({where['url']})" if where.get("url") else f"`{file_text}`"
                if where.get("package"):
                    file_cell += f" ({_md(where['package'])})"
                line = where.get("line", finding.line)
                issue = " ".join([finding.title, *(f"_({note})_" for note in _finding_notes(finding))])
                lines.append(f"| {finding.id} | {finding.severity} | {finding.category} | `{_md(finding.rule_id)}` | "
                             f"{file_cell} | {line or '-'} | {_md(issue)} | {_md(finding.remediation) or '-'} |")
                shown += 1
    if len(report.findings) > max_findings:
        lines.append(f"\n{len(report.findings) - max_findings} more finding(s) in the JSON report.")
    if report.suppressed:
        lines += ["", f"{len(report.suppressed)} finding(s) suppressed (see the JSON/HTML report for reasons)."]
    lines += ["", "## Requested Checks", "", "| Check | Result | Findings | Finding IDs | Coverage |",
              "| --- | --- | ---: | --- | --- |"]
    for item in report.check_results():
        lines.append(f"| {_md(item['name'])} | {item['result_status']} | {item['findings']} | "
                     f"{_md(', '.join(item['finding_ids']) or '-')} | {_md(item['detail'])} |")
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
_SECURITY_SEVERITY = {"Critical": "9.5", "High": "8.0", "Medium": "5.5", "Low": "3.0"}


def to_sarif(report: ScanReport) -> str:
    """SARIF 2.1.0; findings without a file location (e.g. unmapped packages) are omitted."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for finding in report.findings:
        uri = finding.metadata.get("manifest") if finding.is_package else finding.file
        if not uri:
            continue
        tags = [finding.category.lower(), finding.finding_type.lower()] + (["security"] if finding.category == SECURITY else [])
        rule = rules.setdefault(finding.rule_id, {
            "id": finding.rule_id,
            "name": re.sub(r"[^A-Za-z0-9]+", "", finding.rule_id.title()) or finding.rule_id,
            "shortDescription": {"text": finding.title[:200]},
            "help": {"text": finding.remediation or finding.title},
            "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
            "properties": {"tags": tags, "precision": "medium"},
        })
        if finding.category == SECURITY:
            current = float(rule["properties"].get("security-severity", "0"))
            rule["properties"]["security-severity"] = str(max(current, float(_SECURITY_SEVERITY[finding.severity])))
        message = finding.title if finding.file == uri else f"{finding.file}: {finding.title}"
        fp = finding.fingerprint or hashlib.sha256(
            f"{finding.rule_id}|{uri}|{(finding.code_snippet or '').strip()}".encode("utf-8")
        ).hexdigest()[:16]
        results.append({
            "ruleId": finding.rule_id,
            "level": _SARIF_LEVEL[finding.severity],
            "message": {"text": f"{message}. {finding.remediation}".strip()},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": finding.line or 1},
            }}],
            "partialFingerprints": {
                "cragentFinding/v1": fp,
                "primaryLocationLineHash": fp,
            },
            "properties": {"severity": finding.severity, "category": finding.category, "type": finding.finding_type,
                           "detectedBy": finding.metadata.get("detected_by", [finding.tool])},
        })
    run: Dict[str, Any] = {
        "tool": {"driver": {"name": "cragent", "version": report.schema_version, "rules": list(rules.values())}},
        "automationDetails": {"id": f"cragent/{report.scan_id}"},
        "results": results,
    }
    if report.target.get("url") and report.target.get("commit"):
        run["versionControlProvenance"] = [{
            "repositoryUri": report.target["url"], "revisionId": report.target["commit"],
            **({"branch": report.target["branch"]} if report.target.get("branch") else {}),
        }]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }, indent=2)


render_sarif = to_sarif


def report_basename(report: ScanReport) -> str:
    name = report.target.get("repository") or Path(str(report.target.get("display") or "scan")).name or "scan"
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "scan"
    stamp = datetime.fromisoformat(report.generated_at).strftime("%Y%m%d-%H%M%S")
    return f"{slug}-{stamp}"


def write_reports(report: ScanReport, out_dir: str, formats: Iterable[str]) -> List[Path]:
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    base = report_basename(report)
    renderers = {"html": to_html, "json": lambda item: item.to_json(), "md": to_markdown, "sarif": to_sarif}
    written: List[Path] = []
    failed: List[str] = []
    for fmt in formats:
        path = directory / f"{base}.{fmt}"
        try:
            path.write_text(renderers[fmt](report), encoding="utf-8")
            written.append(path)
        except Exception as exc:  # noqa: BLE001
            LOGGER.exception("rendering %s report failed", fmt)
            failed.append(f"{fmt}: {type(exc).__name__}: {exc}")
    if not written:
        raise RuntimeError("no report format could be rendered: " + "; ".join(failed))
    for message in failed:
        print(f"warning: {message}", file=sys.stderr)
    return written
