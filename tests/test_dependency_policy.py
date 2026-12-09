from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from cragent.agents.base import ScanContext
from cragent.agents.security_agents import DependencyPolicyAgent
from cragent.engine.config import Config
from cragent.engine.http_client import CachingHttpClient, HttpSettings
from cragent.engine.response_model import COMPLETE, CRITICAL, HIGH, LOW, SECURITY, SKIPPED, StandardFinding
from cragent.scanner.dependency_policy import (
    DependencyPolicy,
    DependencyPolicyEvaluator,
    apply_advisory_escalations,
)
from cragent.scanner.registry_metadata import RegistryEndpoints, RegistryMetadata


def _fake_transport(responses):
    def transport(url, headers, timeout):
        for prefix, (status, payload) in responses.items():
            if url.startswith(prefix):
                body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                return status, body
        return 404, b""
    return transport


class DependencyPolicyTests(unittest.TestCase):
    def _load_default(self) -> DependencyPolicy:
        path = Path(__file__).resolve().parents[1] / "config" / "dependency-policy.yaml"
        return DependencyPolicy.load(str(path))

    def test_loads_default_policy_and_normalizes_licenses(self):
        policy = self._load_default()
        self.assertEqual(policy.normalize_license("The Apache Software License, Version 2.0"), "Apache-2.0")
        self.assertEqual(policy.normalize_license("https://opensource.org/licenses/mit"), "MIT")
        self.assertEqual(policy.normalize_license("GNU General Public License v3.0"), "GPL-3.0-only")

    def test_spdx_expression_evaluation_and_exceptions(self):
        policy = self._load_default()
        self.assertEqual(policy.evaluate_expression("MIT OR GPL-3.0-only", "pkg"), "allow")
        self.assertEqual(policy.evaluate_expression("MIT AND GPL-3.0-only", "pkg"), "deny")
        self.assertEqual(policy.evaluate_expression("CDDL-1.1 OR GPL-2.0-only WITH Classpath-exception-2.0", "pkg"), "review")
        self.assertEqual(policy.evaluate_expression("AGPL-3.0-only", "pkg"), "deny")

        custom = DependencyPolicy.from_dict({
            "licenses": {
                "deny": ["AGPL-*"],
                "review": ["LGPL-*"],
                "allow": ["MIT"],
                "exceptions": [
                    {"package": "org.hibernate:*", "license": "LGPL-*", "reason": "Legal ok", "expires": "2099-01-01"},
                    {"package": "old:lib", "license": "AGPL-*", "reason": "Expired", "expires": "2020-01-01"},
                ],
            }
        })
        today = dt.date(2026, 12, 8)
        self.assertEqual(custom.evaluate_expression("LGPL-2.1-only", "org.hibernate:hibernate-core", today), "allow")
        self.assertEqual(custom.evaluate_expression("AGPL-3.0-only", "old:lib", today), "deny")

    def test_evaluator_detects_banned_packages_and_licenses(self):
        policy = self._load_default()
        pom_agpl = b"""<project><licenses><license><name>GNU Affero General Public License v3.0</name></license></licenses></project>"""
        responses = {
            "https://registry.npmjs.org/event-stream/3.3.6": (200, {"license": "MIT"}),
            "https://registry.npmjs.org/good-mit/1.0.0": (200, {"license": "MIT"}),
            "https://pypi.org/pypi/pycrypto/2.6.1/json": (200, {"info": {"license": "Public Domain"}}),
            "https://repo1.maven.org/maven2/com/agpl/agpl-lib/1.0.0/agpl-lib-1.0.0.pom": (200, pom_agpl),
        }
        client = CachingHttpClient(HttpSettings(cache_dir=tempfile.mkdtemp()), transport=_fake_transport(responses))
        evaluator = DependencyPolicyEvaluator(policy, RegistryMetadata(client, RegistryEndpoints()), max_workers=2)

        packages = [
            {"ecosystem": "npm", "name": "event-stream", "version": "3.3.6", "manifest": "package-lock.json"},
            {"ecosystem": "npm", "name": "good-mit", "version": "1.0.0", "manifest": "package-lock.json"},
            {"ecosystem": "PyPI", "name": "pycrypto", "version": "2.6.1", "manifest": "requirements.txt"},
            {"ecosystem": "Maven", "name": "com.agpl:agpl-lib", "version": "1.0.0", "manifest": "pom.xml"},
            {"ecosystem": "npm", "name": "no-meta-pkg", "version": "0.1.0", "manifest": "package-lock.json"},
        ]
        res = evaluator.evaluate(packages)
        by_rule = [(f.rule_id, f.file, f.severity) for f in res.findings]
        self.assertIn(("BANNED-PACKAGE", "event-stream", CRITICAL), by_rule)
        self.assertIn(("BANNED-PACKAGE", "pycrypto", HIGH), by_rule)
        self.assertIn(("LICENSE-DENIED", "com.agpl:agpl-lib", HIGH), by_rule)
        self.assertIn(("LICENSE-UNKNOWN", "no-meta-pkg", LOW), by_rule)
        self.assertFalse(any(f.file == "good-mit" for f in res.findings))

    def test_advisory_escalations(self):
        policy = self._load_default()
        f = StandardFinding(
            agent="osv_dependencies", tool="OSV.dev", category=SECURITY,
            severity="Medium", rule_id="MAL-2026-9999", title="evil-pkg backdoor",
            file="evil-pkg",
        )
        count = apply_advisory_escalations([f], policy)
        self.assertEqual(count, 1)
        self.assertEqual(f.severity, CRITICAL)
        self.assertTrue(f.title.startswith("Malicious package: "))
        self.assertIn("escalation_reason", f.metadata)

    def test_agent_skips_without_packages_and_runs_with_manifest(self):
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"),
                          overrides={"registries": {"offline": True}})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=tmp, config=cfg, files=[])
            self.assertEqual(DependencyPolicyAgent().execute(ctx).status, SKIPPED)

            (Path(tmp) / "requirements.txt").write_text("pycrypto==2.6.1\n", encoding="utf-8")
            ctx2 = ScanContext(root=tmp, config=cfg, files=[])
            outcome = DependencyPolicyAgent().execute(ctx2)
            self.assertEqual(outcome.status, COMPLETE)
            self.assertTrue(any(f.rule_id == "BANNED-PACKAGE" for f in outcome.findings))


if __name__ == "__main__":
    unittest.main()
