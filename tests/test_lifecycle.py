from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cragent.agents.base import ScanContext
from cragent.agents.security_agents import DependencyLifecycleAgent
from cragent.engine.config import Config
from cragent.engine.http_client import CachingHttpClient, HttpSettings
from cragent.engine.response_model import COMPLETE, SKIPPED
from cragent.scanner.lifecycle import LifecycleChecker, LifecyclePolicy, LifecycleResult
from cragent.scanner.registry_metadata import RegistryEndpoints, RegistryMetadata


def _fake_transport(responses):
    def transport(url, headers, timeout):
        for prefix, (status, payload) in responses.items():
            if url.startswith(prefix):
                body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                return status, body
        return 404, b""
    return transport


class LifecycleTests(unittest.TestCase):
    def test_loads_default_lifecycle_policy(self):
        policy_path = Path(__file__).resolve().parents[1] / "config" / "lifecycle-policy.yaml"
        policy = LifecyclePolicy.load(str(policy_path))
        self.assertTrue(policy.enabled("npm_deprecated"))
        self.assertTrue(policy.enabled("end_of_life"))
        self.assertGreater(len(policy.products), 0)
        self.assertGreater(len(policy.runtimes), 0)

    def test_detects_deprecated_yanked_relocated_and_eol(self):
        policy_path = Path(__file__).resolve().parents[1] / "config" / "lifecycle-policy.yaml"
        policy = LifecyclePolicy.load(str(policy_path))

        pom_xml = b"""<project><distributionManagement><relocation>
            <groupId>com.new</groupId><artifactId>new-art</artifactId><version>2.0.0</version>
            <message>Use com.new:new-art</message>
        </relocation></distributionManagement></project>"""

        responses = {
            "https://registry.npmjs.org/request/2.88.2": (200, {"deprecated": "request has been deprecated"}),
            "https://pypi.org/pypi/oldpkg/1.0.0/json": (200, {
                "info": {
                    "yanked": True,
                    "yanked_reason": "security issue",
                    "classifiers": ["Development Status :: 7 - Inactive"],
                }
            }),
            "https://repo1.maven.org/maven2/com/old/old-art/1.0.0/old-art-1.0.0.pom": (200, pom_xml),
            "https://endoflife.date/api/spring-boot.json": (200, [
                {"cycle": "2.7", "eol": "2023-11-24", "latest": "2.7.18"},
                {"cycle": "3.3", "eol": "2027-06-30", "latest": "3.3.5"},
            ]),
            "https://endoflife.date/api/nodejs.json": (200, [
                {"cycle": "16", "eol": "2023-09-11", "latest": "16.20.2"},
                {"cycle": "22", "eol": "2027-04-30", "latest": "22.11.0"},
            ]),
        }
        client = CachingHttpClient(HttpSettings(cache_dir=tempfile.mkdtemp()), transport=_fake_transport(responses))
        meta = RegistryMetadata(client, RegistryEndpoints())
        checker = LifecycleChecker(policy, meta, today=dt.date(2026, 12, 8), max_workers=2)

        packages = [
            {"ecosystem": "npm", "name": "request", "version": "2.88.2", "manifest": "package-lock.json"},
            {"ecosystem": "PyPI", "name": "oldpkg", "version": "1.0.0", "manifest": "requirements.txt"},
            {"ecosystem": "Maven", "name": "com.old:old-art", "version": "1.0.0", "manifest": "pom.xml"},
            {"ecosystem": "Maven", "name": "org.springframework.boot:spring-boot", "version": "2.7.10", "manifest": "pom.xml"},
        ]
        res = checker.check_packages(packages)
        rules = {f.rule_id for f in res.findings}
        self.assertIn("DEPRECATED-PACKAGE", rules)
        self.assertIn("YANKED-RELEASE", rules)
        self.assertIn("INACTIVE-PROJECT", rules)
        self.assertIn("RELOCATED-ARTIFACT", rules)
        self.assertIn("END-OF-LIFE", rules)

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".nvmrc").write_text("16\n", encoding="utf-8")
            rt_res = checker.check_runtimes(tmp, [])
            self.assertEqual(len(rt_res.findings), 1)
            self.assertEqual(rt_res.findings[0].rule_id, "END-OF-LIFE")

    def test_agent_skips_when_no_manifests_or_runtimes(self):
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"),
                          overrides={"registries": {"offline": True}})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=tmp, config=cfg, files=[])
            outcome = DependencyLifecycleAgent().execute(ctx)
            self.assertEqual(outcome.status, SKIPPED)

    def test_agent_runs_offline_on_runtime_declaration(self):
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"),
                          overrides={"registries": {"offline": True}})
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".nvmrc").write_text("18\n", encoding="utf-8")
            ctx = ScanContext(root=tmp, config=cfg, files=[])
            outcome = DependencyLifecycleAgent().execute(ctx)
            self.assertEqual(outcome.status, COMPLETE)
            self.assertFalse(outcome.checks["deprecated_packages"]["available"])

    def test_deprecation_coverage_requires_available_registry_metadata(self):
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}', encoding="utf-8")
            client = CachingHttpClient(HttpSettings(cache_dir=str(Path(tmp) / "cache")),
                                       transport=_fake_transport({}))
            ctx = ScanContext(root=tmp, config=cfg, files=[])
            with patch("cragent.agents.security_agents._registry_metadata",
                       return_value=RegistryMetadata(client, RegistryEndpoints())):
                outcome = DependencyLifecycleAgent().execute(ctx)
            self.assertFalse(outcome.checks["deprecated_packages"]["available"])
            self.assertTrue(outcome.detail)

    def test_deprecation_coverage_uses_resolved_npm_versions(self):
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"))
        responses = {
            "https://registry.npmjs.org/lodash/4.17.15": (200, {"deprecated": "Use a supported version"}),
            "https://registry.npmjs.org/lodash/latest": (200, {"version": "4.17.21"}),
        }
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}', encoding="utf-8")
            client = CachingHttpClient(HttpSettings(cache_dir=str(Path(tmp) / "cache")),
                                       transport=_fake_transport(responses))
            ctx = ScanContext(root=tmp, config=cfg, files=[])
            with patch("cragent.agents.security_agents._registry_metadata",
                       return_value=RegistryMetadata(client, RegistryEndpoints())):
                run, findings = DependencyLifecycleAgent().run(ctx)
            self.assertTrue(run.checks["deprecated_packages"]["available"])
            self.assertTrue(any(finding.rule_id == "DEPRECATED-PACKAGE" for finding in findings))

    def test_runtime_scan_does_not_imply_deprecation_coverage(self):
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "package.json").write_text('{"dependencies": {"lodash": "^4.17.0"}}', encoding="utf-8")
            ctx = ScanContext(root=tmp, config=cfg, files=[])
            with patch.object(LifecycleChecker, "check_runtimes", return_value=LifecycleResult(checked=1)):
                outcome = DependencyLifecycleAgent().execute(ctx)
            self.assertEqual(outcome.status, COMPLETE)
            self.assertFalse(outcome.checks["deprecated_packages"]["available"])

    def test_detects_outdated_packages_for_npm_pypi_and_maven(self):
        policy_path = Path(__file__).resolve().parents[1] / "config" / "lifecycle-policy.yaml"
        policy = LifecyclePolicy.load(str(policy_path))
        maven_meta = b"<metadata><versioning><release>2.17.2</release></versioning></metadata>"
        responses = {
            "https://registry.npmjs.org/lodash/4.17.15": (200, {"version": "4.17.15"}),
            "https://registry.npmjs.org/lodash/latest": (200, {"version": "4.17.21"}),
            "https://pypi.org/pypi/requests/json": (200, {"info": {"version": "2.32.3"}}),
            "https://repo1.maven.org/maven2/com/fasterxml/jackson/core/jackson-databind/maven-metadata.xml": (
                200, maven_meta
            ),
        }
        client = CachingHttpClient(HttpSettings(cache_dir=tempfile.mkdtemp()), transport=_fake_transport(responses))
        meta = RegistryMetadata(client, RegistryEndpoints())
        checker = LifecycleChecker(policy, meta, today=dt.date(2026, 12, 8), max_workers=2)

        packages = [
            {"ecosystem": "npm", "name": "lodash", "version": "4.17.15", "manifest": "package-lock.json"},
            {"ecosystem": "PyPI", "name": "requests", "version": "2.32.3", "manifest": "requirements.txt"},
            {"ecosystem": "Maven", "name": "com.fasterxml.jackson.core:jackson-databind",
             "version": "1.14.0", "manifest": "pom.xml"},
        ]
        res = checker.check_packages(packages)
        outdated = {f.file: f for f in res.findings if f.rule_id == "OUTDATED-PACKAGE"}
        self.assertIn("lodash", outdated)
        self.assertEqual(outdated["lodash"].metadata["latest_version"], "4.17.21")
        self.assertFalse(outdated["lodash"].metadata["major_behind"])
        self.assertNotIn("requests", outdated)
        self.assertIn("com.fasterxml.jackson.core:jackson-databind", outdated)
        self.assertTrue(outdated["com.fasterxml.jackson.core:jackson-databind"].metadata["major_behind"])


if __name__ == "__main__":
    unittest.main()
