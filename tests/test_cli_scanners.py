from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cragent.agents.base import ScanContext
from cragent.agents.security_agents import OpenSsfScorecardAgent, OsvScannerAgent
from cragent.engine.config import Config
from cragent.engine.response_model import COMPLETE, CRITICAL, HIGH, MEDIUM, PARTIAL, SECURITY, SKIPPED, StandardFinding
from cragent.scanner.cli_scanners import (
    parse_osv_scanner_json,
    parse_scorecard_json,
    run_openssf_scorecard,
    run_osv_scanner,
    run_osv_with_npm_resolution,
)


class CliScannersTests(unittest.TestCase):
    def test_parse_osv_scanner_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload = {
                "results": [
                    {
                        "source": {"path": str(Path(tmp) / "go.mod"), "type": "lockfile"},
                        "packages": [
                            {
                                "package": {"name": "github.com/gin-gonic/gin", "version": "1.7.0", "ecosystem": "Go"},
                                "vulnerabilities": [
                                    {
                                        "id": "GO-2023-1234",
                                        "summary": "Path traversal in Gin",
                                        "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-22"]},
                                        "affected": [
                                            {
                                                "package": {"name": "github.com/gin-gonic/gin", "ecosystem": "Go"},
                                                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.9.1"}]}],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
            findings = parse_osv_scanner_json(payload, tmp)
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.agent, "osv_scanner")
            self.assertEqual(f.severity, CRITICAL)
            self.assertEqual(f.rule_id, "GO-2023-1234")
            self.assertEqual(f.metadata["fixed_version"], "1.9.1")
            self.assertEqual(f.metadata["manifest"], "go.mod")
            self.assertEqual(f.metadata["cwe"], ["CWE-22"])

    def test_run_osv_scanner_handles_no_lockfiles(self):
        completed = subprocess.CompletedProcess(args=["osv-scanner"], returncode=128, stdout="", stderr="No packages")
        with mock.patch("cragent.scanner.cli_scanners.subprocess.run", return_value=completed):
            status, findings, _ = run_osv_scanner(".", "osv-scanner", 30)
        self.assertEqual(status, SKIPPED)
        self.assertEqual(findings, [])

    def test_temporary_npm_resolution_is_isolated_and_unconfirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = Path(tmp) / "package.json"
            original.write_text(json.dumps({"scripts": {"install": "danger"},
                                            "dependencies": {"lodash": "^4.0.0", "bad": "file:../secret"}}),
                                encoding="utf-8")
            finding = StandardFinding(agent="osv_scanner", tool="osv-scanner", category=SECURITY,
                                      severity=HIGH, rule_id="CVE-1", title="vulnerable", file="lodash",
                                      metadata={"installed_version": "4.0.0"})

            def npm_run(args, **kwargs):
                generated = Path(kwargs["cwd"])
                manifest = json.loads((generated / "package.json").read_text(encoding="utf-8"))
                self.assertNotIn("scripts", manifest)
                self.assertEqual(manifest["dependencies"], {"lodash": "^4.0.0"})
                self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
                self.assertIn("--ignore-scripts", args)
                (generated / "package-lock.json").write_text("{}", encoding="utf-8")
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

            with mock.patch("cragent.scanner.cli_scanners.shutil.which", return_value="npm"), \
                 mock.patch("cragent.scanner.cli_scanners.subprocess.run", side_effect=npm_run), \
                 mock.patch("cragent.scanner.cli_scanners.run_osv_scanner",
                            side_effect=[(SKIPPED, [], "no lockfiles"), (COMPLETE, [finding], "1 finding")]), \
                 mock.patch.dict(os.environ, {"GITHUB_TOKEN": "secret"}):
                status, findings, detail = run_osv_with_npm_resolution(tmp, "osv-scanner", 30, ["package.json"])
            self.assertEqual(status, PARTIAL)
            self.assertEqual(findings[0].metadata["version_provenance"], "temporary_resolution")
            self.assertEqual(findings[0].metadata["manifest"], "package.json")
            self.assertIn("deployed versions unconfirmed", detail)
            self.assertFalse((Path(tmp) / "package-lock.json").exists())
            self.assertIn("scripts", json.loads(original.read_text(encoding="utf-8")))

    def test_unavailable_npm_does_not_claim_complete(self):
        with mock.patch("cragent.scanner.cli_scanners.run_osv_scanner", return_value=(SKIPPED, [], "no lockfiles")), \
             mock.patch("cragent.scanner.cli_scanners.shutil.which", return_value=None):
            status, _, detail = run_osv_with_npm_resolution(".", "osv-scanner", 30, ["package.json"])
        self.assertEqual(status, PARTIAL)
        self.assertIn("npm unavailable", detail)

    def test_existing_lockfile_and_offline_mode_do_not_resolve(self):
        with mock.patch("cragent.scanner.cli_scanners.run_osv_scanner", return_value=(COMPLETE, [], "clean")), \
             mock.patch("cragent.scanner.cli_scanners.subprocess.run") as npm:
            result = run_osv_with_npm_resolution(".", "osv-scanner", 30, ["package.json", "package-lock.json"])
            self.assertEqual(result[0], COMPLETE)
            result = run_osv_with_npm_resolution(".", "osv-scanner", 30, ["package.json"], offline=True)
            self.assertEqual(result[0], PARTIAL)
            self.assertIn("offline mode", result[2])
            npm.assert_not_called()

    def test_parse_scorecard_json_and_runner(self):
        payload = {
            "score": 5.2,
            "checks": [
                {"name": "Pinned-Dependencies", "score": 2, "reason": "unpinned GitHub Actions",
                 "documentation": {"short": "Pin dependencies by hash", "url": "https://example.com/pin"}},
                {"name": "Branch-Protection", "score": 5, "reason": "weak protection"},
                {"name": "Maintained", "score": 10, "reason": "active"},
                {"name": "CI-Tests", "score": -1, "reason": "not applicable"},
            ],
        }
        findings = parse_scorecard_json(payload, min_score=7)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].rule_id, "SCORECARD-PINNED_DEPENDENCIES")
        self.assertEqual(findings[0].severity, HIGH)
        self.assertEqual(findings[1].rule_id, "SCORECARD-BRANCH_PROTECTION")
        self.assertEqual(findings[1].severity, MEDIUM)

        completed = subprocess.CompletedProcess(args=["scorecard"], returncode=0, stdout=json.dumps(payload), stderr="")
        with mock.patch("cragent.scanner.cli_scanners.extract_github_repo", return_value="org/repo"), \
             mock.patch.dict(os.environ, {"GITHUB_TOKEN": "dummy"}, clear=False), \
             mock.patch("cragent.scanner.cli_scanners.subprocess.run", return_value=completed):
            status, run_findings, detail = run_openssf_scorecard(".", "scorecard", 30)
        self.assertEqual(status, COMPLETE)
        self.assertEqual(len(run_findings), 2)
        self.assertIn("org/repo", detail)

    def test_scanner_enabled_and_scorecard_disabled_in_scanner_yaml(self):
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"))
        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=tmp, config=cfg, files=[])
            self.assertTrue(OsvScannerAgent().enabled(ctx))
            self.assertFalse(OpenSsfScorecardAgent().enabled(ctx))


if __name__ == "__main__":
    unittest.main()
