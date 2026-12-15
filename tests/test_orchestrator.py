from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cragent.agents import triage
from cragent.engine.repo_source import SourceError, open_source, parse_github_url
from cragent.engine.report_render import to_html, to_markdown, write_reports
from cragent.engine.response_model import (
    COMPLETE,
    DISABLED,
    PERFORMANCE,
    SECURITY,
    THREAD_SAFETY,
    UNAVAILABLE,
    AgentRun,
    StandardFinding,
)
from cragent.engine.scorecard import DEFAULTS, evaluate_gate, overall_score, score_categories
from cragent.orchestrator import run_scan, select_agents

JAVA_SOURCE = """package demo;

import java.text.SimpleDateFormat;
import java.util.List;

public class OrderService {
    private static SimpleDateFormat FORMAT = new SimpleDateFormat("yyyy");
    private String password = "SuperSecretValue123";

    public void process(List<String> ids) {
        Cipher cipher = Cipher.getInstance("DES"); // cragent:ignore[SEC-WEAK-CIPHER]
        for (String id : ids) {
            StringBuilder builder = new StringBuilder();
            repository.findAll();
        }
    }
}
"""


def _finding(category, severity, rule, tool="tool", file="src/A.java", line=10):
    return StandardFinding(agent="a", tool=tool, category=category, severity=severity,
                           rule_id=rule, title=rule, file=file, line=line)


class GitHubUrlTests(unittest.TestCase):
    def test_accepts_canonical_urls(self):
        self.assertEqual(parse_github_url("https://github.com/my-org/my.repo"), ("my-org", "my.repo"))
        self.assertEqual(parse_github_url("https://github.com/my-org/service.git/"), ("my-org", "service"))

    def test_rejects_unsafe_or_unsupported_urls(self):
        for url in (
            "http://github.com/org/repo",
            "https://gitlab.com/org/repo",
            "https://token@github.com/org/repo",
            "https://github.com/org/repo/tree/main",
            "https://github.com/org/repo?x=1",
            "git@github.com:org/repo.git",
        ):
            with self.subTest(url=url), self.assertRaises(SourceError):
                open_source(url)

    def test_rejects_missing_directory(self):
        with self.assertRaises(SourceError):
            open_source(str(Path(tempfile.gettempdir()) / "does-not-exist-cragent"))


class ScorecardTests(unittest.TestCase):
    def test_scores_gate_and_partial_coverage(self):
        runs = [
            AgentRun("thread_safety", THREAD_SAFETY, "engine", COMPLETE),
            AgentRun("secure_code_patterns", SECURITY, "rules", COMPLETE),
            AgentRun("java_performance", PERFORMANCE, "hot", UNAVAILABLE),
        ]
        findings = [_finding(THREAD_SAFETY, "Critical", "shared_state"), _finding(SECURITY, "High", "SEC-SQL-INJECTION")]
        categories = score_categories(findings, runs, {THREAD_SAFETY: 2.0}, DEFAULTS)
        scores = {item.name: item.score for item in categories}

        self.assertEqual(scores[THREAD_SAFETY], 75.0)  # 15 penalty / (2 KLOC * 30)
        self.assertEqual(scores[SECURITY], 85.0)       # 100 - 15
        self.assertIsNone(scores[PERFORMANCE])
        self.assertEqual(overall_score(categories), 80.0)

        gate, reasons = evaluate_gate(80.0, categories, findings, runs, DEFAULTS)
        self.assertEqual(gate, "FAIL")
        self.assertTrue(any("Critical" in reason for reason in reasons))
        _, strict_reasons = evaluate_gate(80.0, categories, findings, runs, DEFAULTS, strict=True)
        self.assertTrue(any("java_performance" in reason for reason in strict_reasons))


class TriageTests(unittest.TestCase):
    def test_merges_same_secret_reported_by_two_tools(self):
        findings = [
            _finding(SECURITY, "High", "SEC-HARDCODED-CREDENTIAL", tool="built-in rules"),
            _finding(SECURITY, "Critical", "GITLEAKS-generic-api-key", tool="Gitleaks"),
            _finding(THREAD_SAFETY, "Medium", "lazy_init", line=20),
        ]
        merged = triage.deduplicate(findings)

        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0].severity, "Critical")
        self.assertEqual(merged[0].metadata["detected_by"], ["built-in rules", "Gitleaks"])
        self.assertEqual([item.id for item in merged], ["F-0001", "F-0002"])
        summary = triage.summarize(merged)
        self.assertEqual(summary["hotspots"][0]["file"], "src/A.java")
        self.assertEqual(summary["actions"][0]["issue"], "Exposed secrets or hardcoded credentials")

    def test_unknown_agent_names_are_rejected(self):
        with self.assertRaises(ValueError):
            select_agents(only=["thread_safty"])

    def test_groups_package_vulnerabilities_in_scorecard_and_actions(self):
        pkg_findings = [
            StandardFinding(
                agent="osv_dependencies", tool="OSV.dev", category=SECURITY,
                severity=sev, rule_id=f"GHSA-{i}", title="Vuln",
                file="org.apache.tomcat.embed:tomcat-embed-core", line=None,
                metadata={"installed_version": "10.1.16", "fixed_version": fix},
            )
            for i, (sev, fix) in enumerate([
                ("High", "10.1.25"),
                ("Medium", "10.1.20"),
                ("Medium", "10.1.30"),
            ])
        ]
        runs = [AgentRun("osv_dependencies", SECURITY, "OSV.dev", COMPLETE)]
        categories = score_categories(pkg_findings, runs, {}, DEFAULTS)
        sec = next(c for c in categories if c.name == SECURITY)
        # Counted once at worst severity (High = 15 penalty -> 85.0), not 15+5+5=25.
        self.assertEqual(sec.score, 85.0)

        summary = triage.summarize(triage.deduplicate(pkg_findings))
        self.assertEqual(len(summary["actions"]), 1)
        self.assertEqual(summary["actions"][0]["occurrences"], 3)
        self.assertIn("10.1.16", summary["actions"][0]["issue"])
        self.assertIn("10.1.30", summary["actions"][0]["action"])


class EndToEndTests(unittest.TestCase):
    def test_local_scan_produces_scored_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "src" / "main" / "java" / "demo"
            source.mkdir(parents=True)
            (source / "OrderService.java").write_text(JAVA_SOURCE, encoding="utf-8")
            tests = Path(temporary) / "src" / "test" / "java" / "demo"
            tests.mkdir(parents=True)
            (tests / "OrderServiceTest.java").write_text(JAVA_SOURCE, encoding="utf-8")

            report = run_scan(
                temporary,
                only=["thread_safety", "java_performance", "secure_code_patterns"],
                max_parallel=3,
            )
            written = write_reports(report, str(Path(temporary) / "out"), ["html", "json", "md", "sarif"])
            payload = json.loads(written[1].read_text(encoding="utf-8"))
            sarif = json.loads(written[3].read_text(encoding="utf-8"))

        statuses = {run.name: run.status for run in report.agents}
        self.assertEqual(statuses["thread_safety"], COMPLETE)
        self.assertEqual(statuses["owasp_dependency_check"], DISABLED)
        self.assertEqual(report.coverage, 1.0)
        self.assertEqual(report.gate, "FAIL")

        rules = {item.rule_id for item in report.findings}
        self.assertIn("stateful_shared_java_field", rules)
        self.assertIn("SEC-HARDCODED-CREDENTIAL", rules)
        self.assertIn("n_plus_one_call", rules)
        # Severity is impact-based: a shared non-thread-safe field cannot crash the app or leak data -> not Critical.
        self.assertFalse([item for item in report.findings if item.severity == "Critical"])
        shared = next(item for item in report.findings if item.rule_id == "stateful_shared_java_field")
        self.assertEqual((shared.severity, shared.metadata["severity_adjusted"]["from"]), ("High", "Critical"))
        self.assertEqual(shared.metadata["type"], "Thread-safety issue")
        # Two High credentials: secrets are scanned in test code too.
        self.assertEqual(report.category(SECURITY).score, 70.0)
        self.assertLess(report.category(THREAD_SAFETY).score, 100)

        self.assertEqual(payload["total_findings"], len(report.findings))
        self.assertEqual([path.suffix for path in written], [".html", ".json", ".md", ".sarif"])
        self.assertEqual(len(sarif["runs"][0]["results"]), len(report.findings))
        self.assertEqual([item["rule_id"] for item in report.suppressed], ["SEC-WEAK-CIPHER"])
        code_findings = [item for item in report.findings if item.category != SECURITY]
        self.assertFalse([item for item in code_findings if "src/test" in item.file])
        page = to_html(report)
        self.assertIn("color: #464feb;", page)
        self.assertIn("Quality gate: FAIL", page)
        self.assertIn("| Thread-Safety |", to_markdown(report))

    def test_triage_segregation_filters_false_positives_and_supports_confirmed_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            src = Path(temporary) / "src" / "main" / "java" / "demo"
            src.mkdir(parents=True)
            # Synchronized method -> ThreadSafetyAgent flags shared field, FindingSegregator proves SYNCHRONIZED FP
            # Placeholder secret -> SecureCodePatternAgent flags credential, FindingSegregator proves PLACEHOLDER_SECRET FP
            (src / "SafeController.java").write_text(
                "package demo;\n"
                "@RestController\n"
                "public class SafeController {\n"
                '    // Cipher.getInstance("DES");\n'
                '    private String password = "RealProdSecret987654321";\n'
                "}\n",
                encoding="utf-8",
            )
            report = run_scan(
                temporary,
                only=["secure_code_patterns"],
                max_parallel=2,
            )
            self.assertIn("triage", report.summary)
            self.assertGreaterEqual(report.summary["triage"]["false_positive"], 1)
            self.assertTrue(any(s.get("reason_code") == "COMMENT" for s in report.suppressed))
            for item in report.findings:
                self.assertNotEqual(item.metadata.get("triage", {}).get("verdict"), "FALSE_POSITIVE")

            confirmed_report = run_scan(
                temporary,
                only=["secure_code_patterns"],
                confirmed_only=True,
                max_parallel=2,
            )
            self.assertGreaterEqual(len(confirmed_report.findings), 1)
            for item in confirmed_report.findings:
                self.assertEqual(item.metadata.get("triage", {}).get("verdict"), "TRUE_POSITIVE")


class ResilienceTests(unittest.TestCase):
    def _scan(self, temporary):
        (Path(temporary) / "A.java").write_text(JAVA_SOURCE, encoding="utf-8")
        return run_scan(temporary, only=["secure_code_patterns"], max_parallel=1)

    def test_triage_layer_failure_degrades_instead_of_crashing(self):
        with tempfile.TemporaryDirectory() as temporary, \
                patch("cragent.orchestrator._segregate_findings", side_effect=IndexError("boom")):
            report = self._scan(temporary)
        self.assertTrue(report.findings)
        self.assertNotIn("triage", report.summary)
        self.assertTrue(any(w.startswith("triage layer failed (IndexError") for w in report.warnings))

    def test_enrichment_failure_degrades_instead_of_crashing(self):
        with tempfile.TemporaryDirectory() as temporary, \
                patch("cragent.orchestrator.fix_advisor.enrich", side_effect=KeyError("x")):
            report = self._scan(temporary)
        self.assertTrue(report.findings)
        self.assertTrue(any(w.startswith("fix advisor failed") for w in report.warnings))

    def test_one_broken_format_does_not_lose_the_others(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = self._scan(temporary)
            with patch("cragent.engine.report_render.to_html", side_effect=KeyError("severity")):
                written = write_reports(report, str(Path(temporary) / "out"), ["html", "json", "sarif"])
            self.assertEqual([path.suffix for path in written], [".json", ".sarif"])
            with patch("cragent.engine.report_render.to_html", side_effect=KeyError("severity")), \
                    self.assertRaises(RuntimeError):
                write_reports(report, str(Path(temporary) / "out2"), ["html"])


if __name__ == "__main__":
    unittest.main()
