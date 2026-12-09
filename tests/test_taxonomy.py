from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cragent.engine.config import Config
from cragent.engine.response_model import COMPLETE, SECURITY, THREAD_SAFETY, AgentRun, StandardFinding
from cragent.engine.taxonomy import SecurityTaxonomy, normalize_cwe, normalize_owasp
from cragent.orchestrator import run_scan


class TaxonomyTests(unittest.TestCase):
    def test_normalizes_cwe_and_owasp(self):
        self.assertEqual(normalize_cwe("89"), "CWE-89")
        self.assertEqual(normalize_cwe("cwe-0079: XSS"), "CWE-79")
        self.assertIsNone(normalize_cwe("not-a-cwe"))
        self.assertEqual(normalize_owasp("A3", "2021"), "A03:2021")
        self.assertEqual(normalize_owasp("A01:2021 - Broken Access Control", "2021"), "A01:2021")
        self.assertIsNone(normalize_owasp("A01:2017", "2021"))

    def test_loads_default_config_and_classifies_findings(self):
        config = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"))
        taxonomy = SecurityTaxonomy.from_config(config)
        self.assertIsNotNone(taxonomy)

        findings = [
            StandardFinding(agent="secure_code_patterns", tool="built-in rules", category=SECURITY,
                            severity="High", rule_id="SEC-SQL-INJECTION", title="SQLi"),
            StandardFinding(agent="osv_dependencies", tool="OSV.dev", category=SECURITY,
                            severity="Critical", rule_id="MAL-2026-0001", title="Malware"),
            StandardFinding(agent="dependency_policy", tool="policy", category=SECURITY,
                            severity="High", rule_id="LICENSE-DENIED", title="AGPL-3.0-only"),
            StandardFinding(agent="semgrep", tool="Semgrep", category=SECURITY,
                            severity="Medium", rule_id="custom.ssrf", title="SSRF",
                            metadata={"cwe": ["CWE-918"]}),
            StandardFinding(agent="thread_safety", tool="engine", category=THREAD_SAFETY,
                            severity="High", rule_id="shared_state", title="Shared state"),
        ]
        taxonomy.apply(findings)

        self.assertEqual(findings[0].metadata["owasp"], ["A03:2021"])
        self.assertEqual(findings[0].metadata["cwe"], ["CWE-89"])
        self.assertEqual(findings[1].metadata["owasp"], ["A08:2021"])
        self.assertEqual(findings[2].metadata["owasp"], [])
        self.assertEqual(findings[3].metadata["owasp"], ["A10:2021"])
        self.assertNotIn("owasp", findings[4].metadata)

        runs = [AgentRun("secure_code_patterns", SECURITY, "rules", COMPLETE)]
        cov = taxonomy.coverage(findings, runs)
        self.assertEqual(cov["edition"], "2021")
        a03 = next(c for c in cov["categories"] if c["id"] == "A03:2021")
        self.assertEqual(a03["status"], "findings")
        self.assertEqual(a03["findings"], 1)

    def test_run_scan_populates_taxonomy_and_owasp_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "App.java").write_text(
                'public class App { String password = "SuperSecretValue123"; void f() { Cipher.getInstance("DES"); } }\n',
                encoding="utf-8",
            )
            report = run_scan(str(root), only=["secure_code_patterns"])
            self.assertIn("owasp_top_10", report.summary)
            self.assertTrue(report.findings)
            self.assertIn("owasp", report.findings[0].metadata)
            self.assertIn("cwe", report.findings[0].metadata)


if __name__ == "__main__":
    unittest.main()
