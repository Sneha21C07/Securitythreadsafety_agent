from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from cragent.agents import triage
from cragent.agents.base import Agent, AgentOutcome, ScanContext, find_executable
from cragent.engine.config import Config
from cragent.engine.discovery import git_diff_files
from cragent.engine.report_render import render_sarif
from cragent.engine.response_model import (
    COMPLETE,
    ERROR,
    SECURITY,
    THREAD_SAFETY,
    ScanReport,
    StandardFinding,
)
from cragent.orchestrator import DEFAULT_CONFIG, _run_agents, build_parser, run_scan
from cragent.scanner import vulnerability as vuln


class WorkflowConfigurationTests(unittest.TestCase):
    def test_keyless_nvd_update_uses_bounded_rate_limit_retries(self):
        path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "run-from-app.yml"
        workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        steps = workflow["jobs"]["dependency-data"]["steps"]
        update = next(step for step in steps if step.get("name") == "Update NVD data without an API key")
        script = update["run"]
        self.assertIn("--nvdApiDelay 12000", script)
        self.assertIn("--nvdMaxRetryCount 15", script)
        self.assertIn("for attempt in 1 2 3", script)
        self.assertIn("429", script)
        self.assertGreater(script.index(".cragent-updated"), script.index("exit 1"))


class _SlowAgent(Agent):
    name = "slow_agent"
    category = SECURITY
    tool = "slow"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        time.sleep(2.0)
        return AgentOutcome(COMPLETE)


class _CrashingAgent(Agent):
    name = "crashing_agent"
    category = SECURITY
    tool = "crash"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        raise RuntimeError("boom")


class _FastAgent(Agent):
    name = "fast_agent"
    category = SECURITY
    tool = "fast"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        return AgentOutcome(
            COMPLETE,
            [
                StandardFinding(
                    agent=self.name,
                    tool=self.tool,
                    category=SECURITY,
                    severity="High",
                    rule_id="FAST-RULE-1",
                    title="Fast finding",
                    file="src/App.java",
                    line=1,
                    code_snippet="badCall();",
                )
            ],
            "1 finding",
        )


class _HungCpuAgent(Agent):
    name = "hung_cpu_agent"
    category = SECURITY
    tool = "hung"
    cpu_bound = True

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        time.sleep(2.5)
        Path(ctx.root, "finished.marker").write_text("x", encoding="utf-8")
        return AgentOutcome(COMPLETE)


class AgentIsolationAndTimeoutTests(unittest.TestCase):
    def test_hung_process_agent_is_killed_at_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=tmp, config=Config.load(str(DEFAULT_CONFIG)), files=[])
            runs, _ = _run_agents([_HungCpuAgent()], ctx, max_parallel=1, progress=None, agent_timeout_sec=0.5)
            time.sleep(3.5)
            self.assertFalse(Path(tmp, "finished.marker").exists(), "timed-out worker kept running")
        self.assertEqual(runs[0].status, ERROR)
        self.assertIn("timed out", runs[0].detail)
    def test_timeout_and_crash_are_isolated_per_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=tmp, config=Config.load(str(DEFAULT_CONFIG)), files=[])
            agents = [_SlowAgent(), _CrashingAgent(), _FastAgent()]
            runs, findings = _run_agents(agents, ctx, max_parallel=3, progress=None, agent_timeout_sec=0.3)

        by_name = {run.name: run for run in runs}
        self.assertEqual(by_name["slow_agent"].status, ERROR)
        self.assertIn("timed out", by_name["slow_agent"].detail)
        self.assertEqual(by_name["crashing_agent"].status, ERROR)
        self.assertIn("RuntimeError: boom", by_name["crashing_agent"].detail)
        self.assertEqual(by_name["fast_agent"].status, COMPLETE)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "FAST-RULE-1")


class DiffBaseDiscoveryTests(unittest.TestCase):
    def test_git_diff_files_restricts_to_modified_and_added_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            kept = root / "src" / "Changed.java"
            kept.write_text("class Changed {}", encoding="utf-8")
            untracked = root / "src" / "Unchanged.java"
            untracked.write_text("class Unchanged {}", encoding="utf-8")

            completed = subprocess.CompletedProcess(
                ["git"], 0, stdout="src/Changed.java\nsrc/Deleted.java\n", stderr=""
            )
            with patch("cragent.engine.discovery.shutil.which", return_value="git"), \
                 patch("cragent.engine.discovery.subprocess.run", return_value=completed) as run_mock:
                changed, warnings = git_diff_files(tmp, "origin/main")

        self.assertEqual(warnings, [])
        self.assertEqual(changed, [os.path.abspath(str(kept))])
        self.assertIn("origin/main...HEAD", run_mock.call_args.args[0])

    def test_run_scan_with_diff_base_only_scans_changed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "Changed.java").write_text(
                'public class Changed { String password = "HardcodedPassword123"; }\n',
                encoding="utf-8",
            )
            (src / "Unchanged.java").write_text(
                'public class Unchanged { String password = "OtherPassword456"; }\n',
                encoding="utf-8",
            )
            with patch(
                "cragent.orchestrator.git_diff_files",
                return_value=([str(src / "Changed.java")], []),
            ):
                report = run_scan(
                    tmp,
                    only=["secure_code_patterns"],
                    diff_base="origin/main",
                )

        files = {f.file for f in report.findings}
        self.assertIn("src/Changed.java", files)
        self.assertNotIn("src/Unchanged.java", files)
        self.assertEqual(report.inventory["files_scanned"], 1)


class FingerprintAndKnowledgeBaseTests(unittest.TestCase):
    def test_fingerprint_is_stable_across_line_shifts_and_suppresses_via_kb(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            target = root / "src" / "Service.java"
            target.write_text(
                "package demo;\n\nclass Service {\n    MessageDigest md = MessageDigest.getInstance(\"MD5\");\n}\n",
                encoding="utf-8",
            )
            finding_v1 = StandardFinding(
                agent="a",
                tool="t",
                category=SECURITY,
                severity="High",
                rule_id="SEC-WEAK-HASH",
                title="Weak hash",
                file="src/Service.java",
                line=4,
            )
            triage.populate_fingerprints([finding_v1], tmp)
            expected_fp = hashlib.sha256(
                b'SEC-WEAK-HASH|src/Service.java|MessageDigest md = MessageDigest.getInstance("MD5");'
            ).hexdigest()[:16]
            self.assertEqual(finding_v1.fingerprint, expected_fp)

            # Shift the vulnerable line down by 3 lines
            target.write_text(
                "package demo;\n\n// comment 1\n// comment 2\n// comment 3\n"
                "class Service {\n    MessageDigest md = MessageDigest.getInstance(\"MD5\");\n}\n",
                encoding="utf-8",
            )
            finding_v2 = StandardFinding(
                agent="a",
                tool="t",
                category=SECURITY,
                severity="High",
                rule_id="SEC-WEAK-HASH",
                title="Weak hash",
                file="src/Service.java",
                line=7,
            )
            triage.populate_fingerprints([finding_v2], tmp)
            self.assertEqual(finding_v2.fingerprint, finding_v1.fingerprint)

            kb_file = root / "knowledge_base.json"
            kb_file.write_text(
                json.dumps({"suppressed_fingerprints": [{"fingerprint": expected_fp, "reason": "accepted in KB"}]}),
                encoding="utf-8",
            )
            kb_rules, kb_warnings = triage.load_kb_suppressions(str(kb_file))
            self.assertEqual(kb_warnings, [])
            kept, suppressed = triage.apply_suppressions([finding_v2], tmp, kb_rules)
            self.assertEqual(kept, [])
            self.assertEqual(len(suppressed), 1)
            self.assertEqual(suppressed[0]["fingerprint"], expected_fp)

    def test_kb_and_repository_suppressions_honour_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb_file = root / "knowledge_base.json"
            kb_file.write_text(json.dumps({"suppressions": [
                {"fingerprint": "aaaa1111bbbb2222", "reason": "active", "expires_at": "2999-01-01"},
                {"fingerprint": "cccc3333dddd4444", "reason": "expired", "expires_at": "2000-01-01"},
                {"fingerprint": "eeee5555ffff6666", "reason": "bad date", "expires_at": "next year"},
                {"fingerprint": "1111222233334444", "reason": "revoked", "status": "revoked"},
            ]}), encoding="utf-8")
            kb_rules, kb_warnings = triage.load_kb_suppressions(str(kb_file))
            self.assertEqual([rule["fingerprint"] for rule in kb_rules], ["aaaa1111bbbb2222"])
            self.assertEqual(len(kb_warnings), 2)
            self.assertTrue(any("expired on 2000-01-01" in item for item in kb_warnings))

            (root / ".cragent-suppressions.yml").write_text(
                "- rule: SEC-WEAK-HASH\n  reason: legacy\n  expires_at: \"2000-01-01\"\n", encoding="utf-8")
            rules, warnings = triage.load_suppressions({}, tmp)
            self.assertEqual(rules, [])
            self.assertTrue(any("expired" in item for item in warnings))


class CrossPlatformAndOfflineTests(unittest.TestCase):
    def test_find_executable_resolves_windows_extensions(self):
        with tempfile.TemporaryDirectory() as tmp:
            cmd = Path(tmp) / "mytool.cmd"
            cmd.write_text("@echo off\n", encoding="utf-8")
            with patch("cragent.agents.base.os.name", "nt"), \
                 patch("cragent.agents.base.shutil.which", side_effect=lambda name: str(cmd) if name == "mytool.cmd" else None):
                resolved = find_executable("mytool")
        self.assertEqual(resolved, str(cmd))

    def test_offline_osv_db_returns_matching_advisory(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "osv.json"
            db_file.write_text(
                json.dumps([
                    {
                        "id": "GHSA-test-1234",
                        "summary": "Offline advisory",
                        "affected": [
                            {"package": {"ecosystem": "PyPI", "name": "requests"}, "versions": ["2.19.0"]}
                        ],
                    }
                ]),
                encoding="utf-8",
            )
            status, findings, error = vuln._query_osv_offline(
                [{"name": "requests", "ecosystem": "PyPI", "version": "2.19.0", "manifest": "requirements.txt"}],
                str(db_file),
            )
        self.assertEqual(status, "complete")
        self.assertIsNone(error)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "GHSA-test-1234")


class SarifAndCliTests(unittest.TestCase):
    def test_render_sarif_v210_includes_fingerprint_in_partial_fingerprints(self):
        finding = StandardFinding(
            agent="thread_safety",
            tool="cragent engine",
            category=THREAD_SAFETY,
            severity="Critical",
            rule_id="shared_state",
            title="Unsynchronized mutable static field",
            file="src/Cache.java",
            line=12,
            remediation="Use ConcurrentHashMap",
            code_snippet="private static Map<String, String> CACHE = new HashMap<>();",
        )
        triage.populate_fingerprints([finding])
        report = ScanReport(
            scan_id="scan123",
            generated_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            duration_seconds=0.5,
            target={"url": "https://github.com/org/repo", "commit": "abc123", "branch": "main"},
            gate="FAIL",
            gate_reasons=[],
            overall_score=60.0,
            grade="D",
            coverage=1.0,
            categories=[],
            agents=[],
            findings=[finding],
            summary={},
            inventory={},
            tools={},
        )
        sarif = json.loads(render_sarif(report))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        res = sarif["runs"][0]["results"][0]
        self.assertEqual(res["partialFingerprints"]["cragentFinding/v1"], finding.fingerprint)
        self.assertEqual(res["partialFingerprints"]["primaryLocationLineHash"], finding.fingerprint)

    def test_cli_accepts_diff_base_kb_path_and_sarif_format(self):
        args = build_parser().parse_args(
            [".", "--diff-base", "origin/main", "--kb-path", "kb.json", "--format", "sarif"]
        )
        self.assertEqual(args.diff_base, "origin/main")
        self.assertEqual(args.kb_path, "kb.json")
        self.assertEqual(args.format, "sarif")


if __name__ == "__main__":
    unittest.main()
