from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from cragent import orchestrator
from cragent.agents.base import _pinned
from cragent.engine import fix_advisor, scan_result
from cragent.engine.report_render import to_markdown
from cragent.engine.response_model import PERFORMANCE, SECURITY, THREAD_SAFETY, StandardFinding
from cragent.orchestrator import run_scan

TARGET = {"repository": "acme/shop", "commit": "abc123"}

JAVA_SOURCE = """package demo;

public class Dao {
    private String password = "SuperSecretValue123";
}
"""


def _finding(rule, title, category=SECURITY, file="src/Dao.java", line=12, remediation="", metadata=None):
    return StandardFinding(agent="a", tool="t", category=category, severity="High", rule_id=rule, title=title,
                           file=file, line=line, remediation=remediation, metadata=dict(metadata or {}))


class FixAdvisorTests(unittest.TestCase):
    def test_keeps_scanner_remediation(self):
        finding = _finding("SEC-SQL-INJECTION", "SQLi", remediation="Use PreparedStatement.")
        fix_advisor.enrich([finding], TARGET)
        self.assertEqual(finding.remediation, "Use PreparedStatement.")

    def test_fills_missing_or_echoed_remediation_by_rule_and_title(self):
        bandit = _finding("B608", "Possible SQL injection vector through string-based query construction.")
        echoed = _finding("B105", "Possible hardcoded password: 'x'", remediation="Possible hardcoded password: 'x'")
        fix_advisor.enrich([bandit, echoed], TARGET)
        self.assertIn("parameterized", bandit.remediation)
        self.assertIn("secret manager", echoed.remediation)

    def test_category_default_when_nothing_matches(self):
        finding = _finding("X-1", "Odd pattern", category=PERFORMANCE)
        fix_advisor.enrich([finding], TARGET)
        self.assertIn("hot path", finding.remediation)
        finding = _finding("X-2", "Odd pattern", category=THREAD_SAFETY)
        fix_advisor.enrich([finding], TARGET)
        self.assertIn("lock", finding.remediation)

    def test_where_links_source_line(self):
        finding = _finding("R", "t", file="src/My File.java", line=7)
        fix_advisor.enrich([finding], TARGET)
        where = finding.metadata["where"]
        self.assertEqual((where["file"], where["line"], where["location"]), ("src/My File.java", 7, "src/My File.java:7"))
        self.assertEqual(where["url"], "https://github.com/acme/shop/blob/abc123/src/My%20File.java#L7")

    def test_where_for_dependency_points_at_manifest(self):
        finding = _finding("CVE-2024-1", "vuln", file="org.yaml:snakeyaml", line=None,
                           metadata={"installed_version": "1.0", "fixed_version": "2.0", "manifest": "pom.xml"})
        fix_advisor.enrich([finding], TARGET)
        where = finding.metadata["where"]
        self.assertEqual(where["file"], "pom.xml")
        self.assertEqual(where["package"], "org.yaml:snakeyaml")
        self.assertIn("2.0", finding.remediation)

    def test_no_url_without_commit_or_with_traversal(self):
        self.assertIsNone(fix_advisor.where(_finding("R", "t"), {"repository": "a/b"})["url"])
        self.assertIsNone(fix_advisor.where(_finding("R", "t", file="../etc/passwd"), TARGET)["url"])


class ScanResultTests(unittest.TestCase):
    def _report(self):
        return {
            "gate": "FAIL", "gate_reasons": ["1 Critical finding(s)"], "overall_score": 55.0,
            "target": {"branch": "main", "commit": "abc123"}, "inventory": {"kloc": 1.5},
            "findings_by_severity": {"Critical": 1, "High": 0, "Medium": 1, "Low": 0},
            "categories": [{"name": "Thread-Safety", "score": 90.0, "findings_count": 1}],
            "findings": [
                {"id": "F-0002", "severity": "Medium", "category": "Thread-Safety", "rule_id": "shared_state",
                 "tool": "engine", "file": "src/A.java", "line": 3, "title": "Shared field", "remediation": "Lock it",
                 "code_snippet": "3: private int n;\n4: x", "metadata": {"where": {"file": "src/A.java", "line": 3,
                 "location": "src/A.java:3", "url": "https://github.com/a/b/blob/abc123/src/A.java#L3"}}},
                {"id": "F-0001", "severity": "Critical", "category": "Security", "rule_id": "CVE-1", "tool": "OSV",
                 "file": "lodash", "line": None, "title": "Proto pollution", "remediation": "Upgrade to 4.17.21",
                 "metadata": {"where": {"file": "package.json", "line": None, "package": "lodash",
                                        "location": "package.json (lodash)", "url": None},
                              "triage": {"verdict": "TRUE_POSITIVE"}}},
            ],
        }

    def test_completed_result_keeps_v1_contract_and_adds_where_and_suggestion(self):
        result = scan_result.build_result(report=self._report(), request_id="r1", target_url="https://github.com/a/b",
                                          target_ref="", run_url="https://run", valid=True, threshold=80)
        self.assertEqual(result["schema"], "code-risk-scan/v1")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["counts"], {"critical": 1, "high": 0, "medium": 1, "low": 0})
        self.assertEqual(result["gate"], {"passed": False, "threshold": 80})
        self.assertEqual(result["gate_reasons"], ["1 Critical finding(s)"])
        self.assertEqual(result["categories"][0]["name"], "thread_safety")
        first, second = result["findings"]
        self.assertEqual((first["severity"], first["file"], first["line"], first["package"]),
                         ("critical", "package.json", 0, "lodash"))
        self.assertEqual(first["verdict"], "TRUE_POSITIVE")
        self.assertEqual((second["location"], second["suggestion"], second["code"]),
                         ("src/A.java:3", "Lock it", "3: private int n;"))
        for key in ("severity", "category", "rule", "tool", "file", "line", "message"):
            self.assertIn(key, second)

    def test_failed_results(self):
        invalid = scan_result.build_result(report=None, request_id="r", target_url="", target_ref="", run_url="u",
                                           valid=False, validation_error="Missing required target_url")
        self.assertEqual((invalid["status"], invalid["error"]), ("failed", "Missing required target_url"))
        missing = scan_result.build_result(report=None, request_id="r", target_url="", target_ref="", run_url="u",
                                           valid=True, scan_exit_code="2",
                                           scan_error="git clone failed for a/b (private repositories require GITHUB_TOKEN)")
        self.assertIn("exit code: 2", missing["error"])
        self.assertIn("private repositories require GITHUB_TOKEN", missing["error"])

    def test_fallback_tool_installs_are_pinned(self):
        self.assertEqual(_pinned(["bandit", "pip-audit", "unknown-tool"])[2], "unknown-tool")
        for spec in _pinned(["bandit", "pip-audit"]):
            self.assertRegex(spec, r"^[\w-]+==\d")

    def test_issue_body_is_parseable_and_bounded(self):
        report = self._report()
        report["findings"] = report["findings"] * 40
        result = scan_result.build_result(report=report, request_id="r", target_url="", target_ref="",
                                          run_url="u", valid=True)
        body = scan_result.issue_body(result, max_chars=4000)
        self.assertLess(len(body), 4000)
        self.assertTrue(body.startswith("Score: 55/100 | Quality Gate: FAILED"))
        payload = body.split("<!-- run-result-json\n", 1)[1].split("\nrun-result-json -->", 1)[0]
        self.assertEqual(json.loads(payload)["request_id"], "r")

    def test_cli_writes_outputs_from_newest_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            reports.mkdir()
            (reports / "x.json").write_text(json.dumps(self._report()), encoding="utf-8")
            (reports / "triaged.json").write_text("{}", encoding="utf-8")
            out = Path(tmp) / "result.json"
            summary = Path(tmp) / "summary.md"
            with contextlib.redirect_stdout(io.StringIO()):
                code = scan_result.main(["--reports-dir", str(reports), "--request-id", "r9",
                                         "--json-out", str(out), "--summary-out", str(summary)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["status"], "completed")
            self.assertIn("| F-0002 | medium | [`src/A.java`:3]", summary.read_text(encoding="utf-8"))


class CliAndReportTests(unittest.TestCase):
    def test_cli_main_scans_local_directory_and_writes_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "src").mkdir(parents=True)
            (root / "src" / "Dao.java").write_text(JAVA_SOURCE, encoding="utf-8")
            out = Path(tmp) / "out"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = orchestrator.main([str(root), "--only", "secure_code_patterns", "--format", "json,md",
                                          "--out-dir", str(out)])
            self.assertEqual(code, 0)
            data = json.loads(next(out.glob("*.json")).read_text(encoding="utf-8"))
            self.assertTrue(data["findings"])
            for finding in data["findings"]:
                self.assertIn("where", finding["metadata"])
                self.assertTrue(finding["remediation"])
            self.assertIn("| File | Line | Issue | Suggestion |", next(out.glob("*.md")).read_text(encoding="utf-8"))

    def test_cli_usage_errors_return_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(orchestrator.main([]), 2)
            self.assertEqual(orchestrator.main([".", "--format", "pdf"]), 2)

    def test_markdown_lists_file_line_and_suggestion(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dao.java").write_text(JAVA_SOURCE, encoding="utf-8")
            report = run_scan(tmp, only=["secure_code_patterns"])
        markdown = to_markdown(report)
        row = next(line for line in markdown.splitlines() if "`Dao.java`" in line)
        self.assertRegex(row, r"\| `Dao\.java` \| 4 \|")


if __name__ == "__main__":
    unittest.main()
