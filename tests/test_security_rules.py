from __future__ import annotations

import datetime as dt
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cragent.agents import triage
from cragent.engine.config import Config
from cragent.engine.report_render import to_sarif
from cragent.engine.response_model import SECURITY, THREAD_SAFETY, ScanReport, StandardFinding
from cragent.scanner import config_security, maven_resolver
from cragent.scanner.vulnerability import _pattern_findings

ROOT = Path(__file__).resolve().parents[1]

JAVA_SECURITY = """class Sec {
  void run() {
    Cipher c = Cipher.getInstance("AES");
    MessageDigest d = MessageDigest.getInstance("MD5");
    http.csrf().disable();
    http.authorizeRequests().anyRequest().permitAll();
    String token = Long.toString(new Random().nextLong());
    log.info("login {}", password);
    mapper.activateDefaultTyping(validator);
    em.createNativeQuery("select * from t where id = " + id);
    builder.setHostnameVerifier(NoopHostnameVerifier.INSTANCE);
  }
}
@CrossOrigin
class Api {}
"""

APPLICATION_YML = """spring:
  datasource:
    url: jdbc:postgresql://db/app?sslmode=disable
    password: SuperSecret123
  h2:
    console:
      enabled: true
  jpa:
    open-in-view: true
    show-sql: true
management:
  endpoints:
    web:
      exposure:
        include:
          - health
          - env
server:
  error:
    include-stacktrace: always
other:
  password: ${DB_PASSWORD}
"""

DOCKERFILE = """FROM maven:3.9 AS build
RUN mvn package
FROM eclipse-temurin
ENV API_KEY=abc123
ADD https://example.com/agent.jar /agent.jar
RUN curl -s https://get.example.com | sh
"""


def _finding(rule, file="src/A.java", line=3, category=SECURITY):
    return StandardFinding(agent="a", tool="t", category=category, severity="High", rule_id=rule, title=rule,
                           file=file, line=line, remediation="fix")


class SecurePatternTests(unittest.TestCase):
    def test_java_security_rules(self):
        config = Config.load(str(ROOT / "config" / "scanner.yaml"))
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "src" / "main" / "java" / "Sec.java"
            source.parent.mkdir(parents=True)
            source.write_text(JAVA_SECURITY, encoding="utf-8")
            test_copy = Path(temporary) / "src" / "test" / "java" / "SecTest.java"
            test_copy.parent.mkdir(parents=True)
            test_copy.write_text(JAVA_SECURITY, encoding="utf-8")
            findings = _pattern_findings(temporary, config)

        production = {(item["rule_id"], item["line_number"]) for item in findings if "src/main" in item["package_or_file"]}
        self.assertTrue({
            ("SEC-WEAK-CIPHER", 3), ("SEC-WEAK-HASH", 4), ("SEC-CSRF-DISABLED", 5), ("SEC-PERMIT-ALL-REQUESTS", 6),
            ("SEC-INSECURE-RANDOM", 7), ("SEC-SENSITIVE-DATA-LOGGED", 8), ("SEC-UNSAFE-DESERIALIZATION", 9),
            ("SEC-SQL-INJECTION", 10), ("SEC-TLS-VALIDATION-DISABLED", 11), ("SEC-CORS-ANY-ORIGIN", 14),
        }.issubset(production))
        self.assertFalse([item for item in findings if "src/test" in item["package_or_file"]])

    def test_logging_rule_ignores_values_that_do_not_expose_the_secret(self):
        config = Config.load(str(ROOT / "config" / "scanner.yaml"))
        source = (
            'LOGGER.info("clone authenticated=%s", repo, bool(token))\n'
            'log.debug("length {}", len(password))\n'
            'log.info("masked {}", maskSecret(apiKey))\n'
            'log.info("raw {}", token)\n'
        )
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / "svc.py").write_text(source, encoding="utf-8")
            findings = _pattern_findings(temporary, config)
        lines = [item["line_number"] for item in findings if item["rule_id"] == "SEC-SENSITIVE-DATA-LOGGED"]
        self.assertEqual(lines, [4])


class ConfigSecurityTests(unittest.TestCase):
    def test_spring_yaml_dockerfile_and_properties(self):
        with tempfile.TemporaryDirectory() as temporary:
            resources = Path(temporary) / "src" / "main" / "resources"
            resources.mkdir(parents=True)
            (resources / "application.yml").write_text(APPLICATION_YML, encoding="utf-8")
            (resources / "application-prod.properties").write_text(
                "spring.datasource.password=prodpass99\nlogging.level.root=DEBUG\n", encoding="utf-8")
            (Path(temporary) / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
            findings, examined = config_security.scan_repository(temporary, [".git/"])

        found = {(item["rule"], item["file"].rsplit("/", 1)[-1], item["line"]) for item in findings}
        self.assertEqual(examined, 3)
        self.assertTrue({
            ("CFG-INSECURE-DB-TRANSPORT", "application.yml", 3),
            ("CFG-PLAINTEXT-SECRET", "application.yml", 4),
            ("CFG-H2-CONSOLE", "application.yml", 7),
            ("CFG-OPEN-IN-VIEW", "application.yml", 9),
            ("CFG-SHOW-SQL", "application.yml", 10),
            ("CFG-ACTUATOR-EXPOSED", "application.yml", 17),
            ("CFG-ERROR-DETAILS", "application.yml", 20),
            ("CFG-PLAINTEXT-SECRET", "application-prod.properties", 1),
            ("CFG-VERBOSE-ROOT-LOGGING", "application-prod.properties", 2),
            ("DOCKER-UNPINNED-BASE-IMAGE", "Dockerfile", 3),
            ("DOCKER-SECRET-IN-IMAGE", "Dockerfile", 4),
            ("DOCKER-ADD-REMOTE-URL", "Dockerfile", 5),
            ("DOCKER-CURL-PIPE-SHELL", "Dockerfile", 6),
            ("DOCKER-RUNS-AS-ROOT", "Dockerfile", 3),
        }.issubset(found), found)
        self.assertNotIn(("CFG-PLAINTEXT-SECRET", "application.yml", 22), found)
        self.assertNotIn(("DOCKER-UNPINNED-BASE-IMAGE", "Dockerfile", 1), found)


class MavenResolverTests(unittest.TestCase):
    def test_parses_dependency_list_output(self):
        output = (
            "The following files have been resolved:\n"
            "   org.springframework:spring-core:jar:6.1.2:compile -- module spring.core\n"
            "   io.netty:netty-codec:jar:linux-x86_64:4.1.100.Final:runtime\n"
            "   com.example:sibling:jar:1.0-SNAPSHOT:compile\n"
            "   junit:junit:jar:4.13.2:test\n"
        )
        packages = maven_resolver.parse_dependency_list(output, "pom.xml")
        self.assertEqual({(item["name"], item["version"]) for item in packages}, {
            ("org.springframework:spring-core", "6.1.2"), ("io.netty:netty-codec", "4.1.100.Final"),
        })

    def test_refuses_repositories_with_build_extensions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pom.xml").write_text("<project><build><extensions><extension/></extensions></build></project>")
            with patch("cragent.scanner.maven_resolver.shutil.which", return_value="mvn"), \
                 patch("cragent.scanner.maven_resolver.subprocess.run") as run:
                packages, note = maven_resolver.resolve(temporary, ["pom.xml"], {})
        self.assertIsNone(packages)
        self.assertIn("extensions", note)
        run.assert_not_called()

    def test_runs_system_mvn_once_per_top_level_pom(self):
        def fake_run(command, **kwargs):
            output = next(item.split("=", 1)[1] for item in command if item.startswith("-DoutputFile="))
            Path(output).write_text("   org.yaml:snakeyaml:jar:1.33:compile\n", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pom.xml").write_text("<project/>")
            (root / "module").mkdir()
            (root / "module" / "pom.xml").write_text("<project/>")
            with patch("cragent.scanner.maven_resolver.shutil.which", return_value="/usr/bin/mvn"), \
                 patch("cragent.scanner.maven_resolver.subprocess.run", side_effect=fake_run) as run:
                packages, note = maven_resolver.resolve(temporary, ["pom.xml", "module/pom.xml"], {})
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][0], "/usr/bin/mvn")
        self.assertEqual(packages[0]["name"], "org.yaml:snakeyaml")
        self.assertIn("1 Maven package", note)


class SuppressionTests(unittest.TestCase):
    def test_inline_config_repository_and_expired_rules(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            (root / "src" / "A.java").write_text(
                "a\n// cragent:ignore[SEC-WEAK-HASH]\nhash();\nother();\n", encoding="utf-8")
            (root / ".cragent-suppressions.yml").write_text(
                "- rule: shared_state\n  path: 'src/*'\n  reason: reviewed, guarded by caller\n"
                "- rule: SEC-*\n  reason: expired\n  expires: 2000-01-01\n"
                "- rule: lazy_init\n", encoding="utf-8")
            config = {"suppressions": [{"rule": "SEC-SQL-*", "path": "src/A.java", "reason": "false positive"}]}
            rules, warnings = triage.load_suppressions(config, temporary)
            findings = [
                _finding("SEC-WEAK-HASH", line=3),
                _finding("SEC-WEAK-CIPHER", line=3),
                _finding("shared_state", line=4, category=THREAD_SAFETY),
                _finding("SEC-SQL-INJECTION", line=4),
            ]
            kept, suppressed = triage.apply_suppressions(findings, temporary, rules)

        self.assertEqual([item.rule_id for item in kept], ["SEC-WEAK-CIPHER"])
        self.assertEqual(len(suppressed), 3)
        self.assertEqual(len(warnings), 2)  # expired entry + entry without a reason
        self.assertTrue(any("expired" in item for item in warnings))


class SarifTests(unittest.TestCase):
    def test_sarif_structure_and_package_locations(self):
        code = _finding("SEC-WEAK-HASH", line=7)
        package = _finding("CVE-2024-1", file="org.yaml:snakeyaml", line=None)
        package.metadata.update({"manifest": "pom.xml", "installed_version": "1.33"})
        orphan = _finding("CVE-2024-2", file="left-pad", line=None)
        orphan.metadata["installed_version"] = "1.0.0"
        report = ScanReport(
            scan_id="abc", generated_at=dt.datetime.now(dt.timezone.utc).isoformat(), duration_seconds=1,
            target={"url": "https://github.com/o/r", "commit": "deadbeef", "branch": "main"},
            gate="FAIL", gate_reasons=[], overall_score=50.0, grade="F", coverage=1.0, categories=[], agents=[],
            findings=[code, package, orphan], summary={}, inventory={}, tools={},
        )
        sarif = json.loads(to_sarif(report))
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(run["results"]), 2)
        locations = [item["locations"][0]["physicalLocation"] for item in run["results"]]
        self.assertEqual(locations[0]["artifactLocation"]["uri"], "src/A.java")
        self.assertEqual(locations[0]["region"]["startLine"], 7)
        self.assertEqual(locations[1]["artifactLocation"]["uri"], "pom.xml")
        rule = next(item for item in run["tool"]["driver"]["rules"] if item["id"] == "SEC-WEAK-HASH")
        self.assertEqual(rule["properties"]["security-severity"], "8.0")
        self.assertIn("security", rule["properties"]["tags"])


if __name__ == "__main__":
    unittest.main()
