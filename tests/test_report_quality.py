"""Impact-based severity, strict deduplication, fair scoring, type grouping and fix ordering."""
from __future__ import annotations

import unittest

from cragent.agents import triage
from cragent.engine import fix_advisor, scan_result
from cragent.engine.report_render import to_html, to_markdown
from cragent.engine.response_model import (
    COMPLETE,
    PARTIAL,
    UNAVAILABLE,
    PERFORMANCE,
    SECURITY,
    THREAD_SAFETY,
    AgentRun,
    ScanReport,
    StandardFinding,
)
from cragent.engine.scorecard import DEFAULTS, evaluate_gate, score_categories

RUNS = [AgentRun("a", name, "t", COMPLETE) for name in (THREAD_SAFETY, SECURITY, PERFORMANCE)]


def _f(category, severity, rule, title=None, file="src/A.java", line=10, tool="t", agent="a", snippet="",
       remediation="", metadata=None):
    return StandardFinding(agent=agent, tool=tool, category=category, severity=severity, rule_id=rule,
                           title=title or rule, file=file, line=line, code_snippet=snippet,
                           remediation=remediation, metadata=dict(metadata or {}))


def _pkg(rule, severity="High", title="Vuln", fixed="2.0", aliases=None, cwe=None, tool="OSV"):
    return StandardFinding(agent="osv_dependencies", tool=tool, category=SECURITY, severity=severity, rule_id=rule,
                           title=title, file="com.fasterxml.jackson.core:jackson-databind", line=None,
                           remediation=f"Upgrade to {fixed} or later. {title}",
                           metadata={"installed_version": "2.9.0", "fixed_version": fixed,
                                     "aliases": list(aliases or []), "cwe": list(cwe or []), "manifest": "pom.xml"})


class ImpactSeverityTests(unittest.TestCase):
    def test_critical_is_reserved_for_crash_or_data_leak(self):
        findings = [
            _f(THREAD_SAFETY, "Critical", "stateful_shared_java_field", "Shared field 'X' uses a stateful type"),
            _f(THREAD_SAFETY, "Critical", "lock_order", "Inconsistent lock acquisition order: a then b"),
            _f(PERFORMANCE, "High", "load_all_then_filter", "findAll() then filter in memory"),
            _f(PERFORMANCE, "High", "unbounded_thread_pool", "Unbounded thread pool"),
            _f(SECURITY, "Critical", "SEC-XML-EXTERNAL-ENTITY", "XML parser allows external entities"),
            _f(SECURITY, "Critical", "SEC-WEAK-CIPHER", "Weak cipher DES"),
            _f(SECURITY, "High", "LICENSE-DENIED", "license GPL denied", file="org.x:y",
               metadata={"installed_version": "1", "finding_type": "dependency_policy"}),
        ]
        triage.classify(findings)
        severities = {item.rule_id: item.severity for item in findings}
        self.assertEqual(severities["stateful_shared_java_field"], "High")
        self.assertEqual(severities["lock_order"], "Critical")          # deadlock hangs the app
        self.assertEqual(severities["load_all_then_filter"], "Medium")
        self.assertEqual(severities["unbounded_thread_pool"], "High")   # OOM risk keeps the scanner severity
        self.assertEqual(severities["SEC-XML-EXTERNAL-ENTITY"], "Critical")
        self.assertEqual(severities["SEC-WEAK-CIPHER"], "High")
        self.assertEqual(severities["LICENSE-DENIED"], "Medium")
        self.assertEqual(findings[0].metadata["severity_adjusted"]["from"], "Critical")
        self.assertEqual(findings[1].metadata["impact"], "crash")
        self.assertEqual(findings[6].metadata["type"], "License & IP compliance")

    def test_occurrence_count_never_raises_severity(self):
        findings = [_f(PERFORMANCE, "Medium", "n_plus_one_call", file=f"src/F{n}.java") for n in range(50)]
        triage.classify(findings)
        merged = triage.deduplicate(findings)
        self.assertEqual({item.severity for item in merged}, {"Medium"})
        action = triage.summarize(merged)["actions"][0]
        self.assertEqual((action["severity"], action["occurrences"]), ("Medium", 50))


class DeduplicationTests(unittest.TestCase):
    def test_confirmed_dependency_takes_precedence_over_temporary_resolution(self):
        for temporary_first in (True, False):
            temporary = _pkg("CVE-1", title="Potential issue", tool="osv-scanner")
            temporary.metadata["version_provenance"] = "temporary_resolution"
            confirmed = _pkg("CVE-1", title="Confirmed issue", tool="OSV")
            confirmed.metadata["manifest"] = "package-lock.json"
            findings = [temporary, confirmed] if temporary_first else [confirmed, temporary]
            merged = triage.deduplicate(findings)
            self.assertEqual(len(merged), 1)
            self.assertNotEqual(merged[0].metadata.get("version_provenance"), "temporary_resolution")
            self.assertEqual(merged[0].title, "Confirmed issue")
            self.assertEqual(merged[0].metadata["manifest"], "package-lock.json")

    def test_same_issue_from_several_tools_is_listed_once(self):
        findings = [
            _f(SECURITY, "High", "SEC-SQL-INJECTION", "SQL built by concatenation", tool="built-in rules",
               snippet='stmt.execute("select " + id);'),
            _f(SECURITY, "High", "java.lang.security.audit.sqli.jdbc-sqli", "Detected SQL injection", tool="Semgrep"),
            _f(SECURITY, "High", "SEC-SQL-INJECTION", "SQL built by concatenation", tool="built-in rules"),
            _f(SECURITY, "High", "SEC-SQL-INJECTION", "SQL built by concatenation", line=40),
        ]
        merged = triage.deduplicate(findings)
        self.assertEqual(len(merged), 2)
        first = next(item for item in merged if item.line == 10)
        self.assertEqual(first.metadata["detected_by"], ["built-in rules", "Semgrep"])
        self.assertEqual(first.metadata["also_reported_as"], ["java.lang.security.audit.sqli.jdbc-sqli"])

    def test_advisory_aliases_merge_across_scanners(self):
        merged = triage.deduplicate([
            _pkg("GHSA-aaaa", aliases=["CVE-2020-1"]),
            _pkg("CVE-2020-1", severity="Critical", tool="Dependency-Check"),
            _pkg("CVE-2020-2"),
        ])
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0].severity, "Critical")
        self.assertEqual(len({item.id for item in merged}), 2)

    def test_scan_result_never_repeats_a_finding(self):
        item = {"id": "F-0001", "severity": "High", "category": "Security", "rule_id": "R", "file": "a.py", "line": 3,
                "title": "t", "metadata": {"type": "OWASP vulnerability"}}
        result = scan_result.build_result(report={"findings": [item, dict(item)], "overall_score": 90},
                                          request_id="r", target_url="", target_ref="", run_url="u", valid=True)
        self.assertEqual(result["total_findings"], 1)
        self.assertEqual(result["findings"][0]["type"], "OWASP vulnerability")
        self.assertEqual(result["counts_by_type"], {"OWASP vulnerability": 1})


class FairScoringTests(unittest.TestCase):
    def _security_score(self, findings):
        return next(c for c in score_categories(findings, RUNS, {}, DEFAULTS) if c.name == SECURITY)

    def test_temporary_resolution_is_not_scored(self):
        finding = _pkg("CVE-1", severity="Critical")
        finding.metadata["version_provenance"] = "temporary_resolution"
        category = self._security_score([finding])
        self.assertEqual(category.score, 100.0)
        self.assertFalse(finding.metadata["scored"])

    def test_many_high_findings_decrease_score_without_zero(self):
        findings = [_f(SECURITY, "High", f"RULE-{number}", line=number + 1) for number in range(10)]
        fewer = self._security_score(findings[:7]).score
        more = self._security_score(findings).score
        self.assertGreater(fewer, more)
        self.assertGreater(more, 0)
        self.assertLess(more, 60)

    def test_noise_informational_and_governance_items_do_not_cost_points(self):
        noise = _f(SECURITY, "Critical", "SEC-SQL-INJECTION",
                   metadata={"triage": {"verdict": "NEEDS_REVIEW", "confidence": 0.42}})
        low = _f(SECURITY, "Low", "CFG-DEBUG-ENABLED", line=2)
        license_item = _f(SECURITY, "Medium", "LICENSE-REVIEW", file="org.x:y", line=None,
                          metadata={"installed_version": "1"})
        category = self._security_score([noise, low, license_item])
        self.assertEqual((category.score, category.scored_findings, category.findings_count), (100.0, 0, 3))
        self.assertEqual(noise.metadata["scored"], False)
        self.assertIn("noise", noise.metadata["not_scored_reason"])
        gate, reasons = evaluate_gate(100.0, [category], [noise, low, license_item], RUNS, DEFAULTS)
        self.assertEqual((gate, reasons), ("PASS", []))

    def test_confirmed_and_plausible_findings_are_scored(self):
        confirmed = _f(SECURITY, "High", "SEC-SQL-INJECTION",
                       metadata={"triage": {"verdict": "TRUE_POSITIVE", "confidence": 0.9}})
        plausible = _f(SECURITY, "Medium", "SEC-CSRF-DISABLED", line=5,
                       metadata={"triage": {"verdict": "NEEDS_REVIEW", "confidence": 0.6}})
        self.assertEqual(self._security_score([confirmed, plausible]).score, 80.0)  # 100 - 15 - 5


class FixOrderTests(unittest.TestCase):
    def test_dependency_advice_leads_with_mitigation_and_ends_with_upgrade(self):
        finding = _pkg("GHSA-x", title="Deserialization of untrusted data via polymorphic typing", cwe=["CWE-502"])
        fix_advisor.enrich([finding], {})
        plan = finding.metadata["fix"]
        self.assertIn("polymorphic", plan["mitigation"].lower())
        self.assertFalse(finding.remediation.lower().startswith("upgrade"))
        self.assertTrue(finding.remediation.endswith("to 2.0 or later."))
        self.assertLess(finding.remediation.index("PolymorphicTypeValidator"), finding.remediation.index("Upgrade"))

    def test_unknown_advisory_still_gets_a_workaround_before_upgrade(self):
        finding = _pkg("GHSA-y", title="Improper input handling")
        fix_advisor.enrich([finding], {})
        self.assertTrue(finding.remediation.startswith("Check whether the code calls the affected"))

    def test_upgrade_sentences_in_scanner_advice_move_last(self):
        finding = _f(SECURITY, "High", "SEMGREP-X", "Unsafe YAML load",
                     remediation="Upgrade PyYAML to 6.0. Use yaml.safe_load for untrusted input.")
        fix_advisor.enrich([finding], {})
        self.assertTrue(finding.remediation.startswith("Use yaml.safe_load"))
        self.assertTrue(finding.remediation.endswith("Upgrade PyYAML to 6.0."))

    def test_upgrade_only_advice_gets_a_code_fix_first(self):
        finding = _f(SECURITY, "High", "B506", "Use of unsafe yaml load", remediation="Upgrade to the latest version.")
        fix_advisor.enrich([finding], {})
        self.assertIn("safe loaders", finding.metadata["fix"]["code_fix"])
        self.assertTrue(finding.remediation.endswith("Upgrade to the latest version."))

    def test_summary_action_for_packages_puts_upgrade_last(self):
        findings = triage.deduplicate([_pkg("CVE-1", title="XXE in parser"), _pkg("CVE-2", fixed="2.5")])
        fix_advisor.enrich(findings, {})
        action = triage.summarize(findings)["actions"][0]["action"]
        self.assertTrue(action.endswith("upgrade com.fasterxml.jackson.core:jackson-databind to 2.5 or later."))
        self.assertIn("external entity", action)


class TypeGroupingTests(unittest.TestCase):
    def test_markdown_groups_findings_by_type(self):
        findings = [
            _f(SECURITY, "High", "GITLEAKS-aws", "AWS key", tool="Gitleaks"),
            _f(THREAD_SAFETY, "High", "shared_state", "Shared mutable field", line=3),
            _pkg("CVE-9"),
            _f(SECURITY, "High", "SEC-SQL-INJECTION", "SQLi", line=20),
        ]
        triage.classify(findings)
        findings = triage.deduplicate(findings)
        report = ScanReport(scan_id="s", generated_at="2026-01-01T00:00:00+00:00", duration_seconds=0.0,
                            target={"display": "x"}, gate="PASS", gate_reasons=[], overall_score=90.0, grade="A",
                            coverage=1.0, categories=[], agents=[], findings=findings,
                            summary=triage.summarize(findings), inventory={}, tools={})
        markdown = to_markdown(report)
        headings = [line for line in markdown.splitlines() if line.startswith("### ")]
        self.assertEqual(headings, ["### Thread-Safety (1)", "### Security (3)"])
        type_headings = [line for line in markdown.splitlines() if line.startswith("#### ")]
        self.assertEqual(type_headings, ["#### Thread-safety issue (1)", "#### Secret exposure (1)",
                         "#### OWASP vulnerability (1)", "#### Dependency CVE (1)"])
        self.assertIn("| Security | Secret exposure | 1 |", markdown)
        self.assertEqual([row["type"] for row in report.summary["by_type"]],
                         ["Secret exposure", "OWASP vulnerability", "Dependency CVE", "Thread-safety issue"])


class AgentResultsTests(unittest.TestCase):
    def test_requested_checks_report_coverage_and_retained_findings(self):
        lifecycle = AgentRun("dependency_lifecycle", SECURITY, "registry", COMPLETE,
                             checks={"deprecated_packages": {"available": False, "detail": "0 resolved packages"}})
        source = AgentRun("source_ip", SECURITY, "ip rules", COMPLETE)
        report = ScanReport(scan_id="s", generated_at="2026-01-01T00:00:00+00:00", duration_seconds=0,
                            target={}, gate="PASS", gate_reasons=[], overall_score=100, grade="A", coverage=1,
                            categories=[], agents=[lifecycle, source], findings=[], summary={}, inventory={}, tools={})
        checks = report.check_results()
        self.assertEqual(checks[0]["result_status"], "NOT AVAILABLE TO SCAN")
        self.assertEqual(checks[1]["result_status"], "PASS")
        self.assertIn("cannot establish authorization", checks[1]["detail"])
        lifecycle.checks["deprecated_packages"]["available"] = True
        self.assertEqual(report.check_results()[0]["result_status"], "PASS")
        source.status = PARTIAL
        self.assertEqual(report.check_results()[1]["result_status"], "NOT AVAILABLE TO SCAN")
        deprecated = _pkg("DEPRECATED-PACKAGE", title="Deprecated package")
        deprecated.id = "F-0001"
        indicator = _f(SECURITY, "High", "IP-COPYLEFT-HEADER", agent="source_ip")
        indicator.id = "F-0002"
        report.findings = [deprecated, indicator]
        checks = report.check_results()
        self.assertEqual([item["result_status"] for item in checks], ["FAIL", "FAIL"])
        self.assertEqual([item["finding_ids"] for item in checks], [["F-0001"], ["F-0002"]])
        payload = report.to_dict()
        result = scan_result.build_result(report=payload, request_id="", target_url="", target_ref="",
                                          run_url="", valid=True)
        for content in (to_html(report), to_markdown(report), scan_result.step_summary(result),
                        scan_result.issue_body(result)):
            self.assertIn("Deprecated packages (npm)", content)
            self.assertIn("Unauthorized code indicators", content)
        self.assertIn("F-0002", scan_result.step_summary(result))
        self.assertEqual(result["check_results"], checks)

    def test_agent_check_coverage_is_serialized(self):
        run = AgentRun("dependency_lifecycle", SECURITY, "registry", COMPLETE,
                       checks={"deprecated_packages": {"available": False}})
        report = ScanReport(scan_id="s", generated_at="2026-01-01T00:00:00+00:00", duration_seconds=0,
                            target={}, gate="PASS", gate_reasons=[], overall_score=100, grade="A", coverage=1,
                            categories=[], agents=[run], findings=[], summary={}, inventory={}, tools={})
        self.assertFalse(report.to_dict()["agents"][0]["checks"]["deprecated_packages"]["available"])

    def test_partial_agent_with_findings_still_fails(self):
        run = AgentRun("detector", SECURITY, "scanner", PARTIAL)
        finding = _f(SECURITY, "High", "SEC-SQL-INJECTION", agent="detector", tool="scanner")
        report = ScanReport(scan_id="s", generated_at="2026-01-01T00:00:00+00:00", duration_seconds=0,
                            target={}, gate="FAIL", gate_reasons=[], overall_score=85, grade="B", coverage=0.5,
                            categories=[], agents=[run], findings=[finding], summary={}, inventory={}, tools={})
        result = report.agent_results()[0]
        self.assertEqual((result["result_status"], result["status"], result["reported_findings"]), ("FAIL", PARTIAL, 1))

    def test_legacy_result_labels_are_normalized(self):
        report = {"findings": [], "categories": [{"name": SECURITY, "result_status": "INCOMPLETE"}],
                  "agents": [{"name": "old", "category": SECURITY, "status": "partial",
                              "result_status": "INCOMPLETE"}]}
        result = scan_result.build_result(report=report, request_id="", target_url="", target_ref="",
                                          run_url="", valid=True)
        self.assertEqual(result["categories"][0]["result_status"], "NOT AVAILABLE TO SCAN")
        self.assertEqual(result["agents"][0]["result_status"], "NOT AVAILABLE TO SCAN")
        self.assertEqual(result["agents"][0]["status"], "partial")

    def test_outcomes_are_reported_without_claiming_unavailable_agents_pass(self):
        runs = [AgentRun("detector", SECURITY, "scanner", COMPLETE),
                AgentRun("clean", SECURITY, "clean tool", COMPLETE),
                AgentRun("missing", SECURITY, "missing tool", UNAVAILABLE),
                AgentRun("partial", PERFORMANCE, "partial tool", PARTIAL)]
        finding = _f(SECURITY, "High", "SEC-SQL-INJECTION", agent="detector", tool="scanner")
        categories = score_categories([finding], runs, {}, DEFAULTS)
        report = ScanReport(scan_id="s", generated_at="2026-01-01T00:00:00+00:00", duration_seconds=0,
                            target={}, gate="PASS", gate_reasons=[], overall_score=90, grade="A", coverage=0.5,
                            categories=categories, agents=runs, findings=[finding], summary={}, inventory={}, tools={})
        agents = {item["name"]: item for item in report.to_dict()["agents"]}
        self.assertEqual((agents["detector"]["result_status"], agents["detector"]["reported_findings"]), ("FAIL", 1))
        self.assertEqual(agents["clean"]["result_status"], "PASS")
        self.assertEqual(agents["missing"]["result_status"], "NOT AVAILABLE TO SCAN")
        self.assertEqual(agents["partial"]["result_status"], "NOT AVAILABLE TO SCAN")
        self.assertEqual(agents["partial"]["status"], PARTIAL)
        self.assertEqual(next(item for item in categories if item.name == SECURITY).result_status, "NOT AVAILABLE TO SCAN")
        for content in (to_html(report), to_markdown(report)):
            self.assertIn("Category Scores" if content.startswith("#") else "Agent Results by Category", content)
            self.assertIn("NOT AVAILABLE TO SCAN", content)
            self.assertLess(content.index("Agent Results by Category"), content.index("Category Scores")
                            if content.startswith("#") else content.index("<div class=\"cards\">"))
        result = scan_result.build_result(report=report.to_dict(), request_id="", target_url="", target_ref="",
                                          run_url="", valid=True)
        self.assertEqual(result["agents"][0]["result_status"], "FAIL")
        self.assertIn("| detector | security | FAIL | complete | 1 |", scan_result.step_summary(result))


if __name__ == "__main__":
    unittest.main()
