"""Tests for the triage layer (finding verification and noise filtering)."""
from __future__ import annotations

import contextlib
import copy
import datetime as dt
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from triage_layer import cli
from triage_layer.fp_segregator import (
    FindingSegregator,
    SourceCache,
    SourceFile,
    TriageInputError,
    TriageOptions,
    compute_fingerprint,
    non_production_marker,
    record_false_positive,
    recommend_fixed_version,
    to_sarif,
)
from triage_layer.models import (
    DIRECT_DEPENDENCY,
    FALSE_POSITIVE,
    NEEDS_REVIEW,
    TRANSITIVE_DEPENDENCY,
    TRIAGED_SCHEMA_VERSION,
    TRUE_POSITIVE,
)

TODAY = dt.date(2026, 12, 8)
UNREFERENCED = "Vulnerable component subsystem not referenced in repository code or configuration"


# -- helpers --------------------------------------------------------------------------------------------------------

def _write(root: Path, rel: str, text: str) -> str:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return text


def _line(text: str, needle: str) -> int:
    for number, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return number
    raise AssertionError(f"{needle!r} not found")


def _finding(rule_id: str, file: str, line: Optional[int] = None, *, agent: str = "secure_code_patterns",
             category: str = "Security", severity: str = "High", title: Optional[str] = None,
             snippet: str = "", metadata: Optional[Dict[str, Any]] = None, fingerprint: str = "") -> Dict[str, Any]:
    return {
        "agent": agent, "tool": agent, "category": category, "severity": severity, "rule_id": rule_id,
        "title": title or rule_id, "file": file, "line": line, "remediation": "", "description": "",
        "code_snippet": snippet, "metadata": metadata or {}, "id": "", "fingerprint": fingerprint,
    }


def _dependency(package: str, version: str, cve: str, title: str, severity: str = "High",
                fixed: Optional[str] = None, agent: str = "osv_dependencies") -> Dict[str, Any]:
    finding = _finding(cve, package, None, agent=agent, severity=severity, title=title,
                       metadata={"cve_id": cve, "installed_version": version, "fixed_version": fixed})
    finding["remediation"] = f"Upgrade to {fixed} or later. {title}" if fixed else title
    finding["fingerprint"] = compute_fingerprint(cve, package, "")
    return finding


def _report(findings: List[Dict[str, Any]], scores: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    for index, item in enumerate(findings, start=1):
        item["id"] = item["id"] or f"F-{index:04d}"
        item["fingerprint"] = item["fingerprint"] or compute_fingerprint(
            item["rule_id"], item["file"], (item["code_snippet"] or "").split("\n")[0])
    scores = scores or {"Thread-Safety": 50.0, "Security": 0.0, "Performance": 70.0}
    return {
        "schema_version": "3.0",
        "scan_id": "a1b2c3d4e5f6",
        "generated_at": "2026-12-01T10:00:00+00:00",
        "duration_seconds": 12.5,
        "target": {"display": "https://github.com/Sneha21C07/getRepo", "url": "https://github.com/Sneha21C07/getRepo",
                   "repository": "Sneha21C07/getRepo", "branch": "main",
                   "commit": "13c7a151161f16f222c364252f1d2aa626be367e"},
        "gate": "FAIL", "gate_reasons": ["Security score 0.0 is below 60"], "overall_score": 34.0, "grade": "F",
        "coverage": 1.0,
        "categories": [{"name": name, "weight": weight, "score": scores[name], "grade": "F", "findings_count": 0,
                        "by_severity": {}, "agents": [], "note": ""}
                       for name, weight in (("Thread-Safety", 40.0), ("Security", 40.0), ("Performance", 20.0))],
        "agents": [{"name": "thread_safety", "category": "Thread-Safety", "tool": "cragent engine",
                    "status": "complete", "duration_seconds": 1.0, "findings_count": 0, "detail": ""}],
        "findings": findings,
        "summary": {"headline": "fixture"},
        "inventory": {"files_scanned": 4, "kloc": 0.2, "languages": {"Java": 4}},
        "tools": {},
        "suppressed": [],
        "warnings": [],
        "total_findings": len(findings),
    }


def _triage(root: Optional[Path], findings: List[Dict[str, Any]], kb: Optional[str] = None,
            today: dt.date = TODAY, **options: Any):
    segregator = FindingSegregator(str(root) if root else None, kb_path=kb,
                                   options=TriageOptions(today=today, **options))
    return segregator.triage(_report(findings))


def _one(root: Optional[Path], finding: Dict[str, Any], **kwargs: Any):
    return _triage(root, [finding], **kwargs).findings[0]


class _TempRepo(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()


# -- Sneha21C07/getRepo fixture -------------------------------------------------------------------------------------

POM = """<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.1.0</version>
  </parent>
  <groupId>com.example</groupId>
  <artifactId>repo1-user-query-service</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-maven-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>
"""

CONTROLLER = """package com.example.query;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.File;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private static final AtomicInteger REQUESTS = new AtomicInteger();
    private final Map<String, String> users = new HashMap<>();
    private final Object lock = new Object();

    // Previously: Runtime.getRuntime().exec("rm -rf " + userId);
    @GetMapping
    public String byQuery(@RequestParam String userId, @RequestParam String department) throws Exception {
        REQUESTS.incrementAndGet();
        synchronized (lock) {
            users.put(userId, department);
        }
        ObjectMapper mapper = new ObjectMapper();
        File out = new File(userId + "User-Detail.json");
        mapper.writeValue(out, users.get(userId));
        return department;
    }

    @GetMapping("/{userId}/{department}")
    public String byPath(@PathVariable String userId, @PathVariable String department, List<String> ids) {
        for (String id : ids) {
            ObjectMapper perItem = new ObjectMapper();
            users.get(id);
        }
        return userId;
    }
}
"""

REPOSITORY = """package com.example.query;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public class UserRepository {
    private static final String FIND_USER = "SELECT name FROM users WHERE id = ?";
    private final Connection connection;

    public UserRepository(Connection connection) {
        this.connection = connection;
    }

    public String find(String id) throws Exception {
        PreparedStatement statement = connection.prepareStatement(FIND_USER);
        statement.setString(1, id);
        ResultSet rs = statement.executeQuery();
        return rs.next() ? rs.getString(1) : null;
    }
}
"""

APPLICATION = """package com.example.query;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class QueryApplication {
    public static void main(String[] args) {
        SpringApplication.run(QueryApplication.class, args);
    }
}
"""

PROPERTIES = """server.port=8080
spring.datasource.password=CHANGEME
management.endpoints.web.exposure.include=*
"""

README = "# Repo 1: User Query Service\nNo JSP views, no AJP connector, no WebSocket endpoints.\n"

TOMCAT = "org.apache.tomcat.embed:tomcat-embed-core"
TOMCAT_SUBSYSTEM_CVES = [
    ("Critical", "Apache Tomcat AJP connector allows file read and inclusion (Ghostcat)"),
    ("High", "Apache Tomcat JSP compilation race condition on case-insensitive file systems"),
    ("High", "Apache Tomcat JspServlet improper handling of crafted requests"),
    ("Medium", "Apache Tomcat WebDAV servlet discloses resources via crafted PROPFIND"),
    ("High", "Apache Tomcat Windows installer untrusted search path"),
    ("High", "Apache Tomcat CGIServlet command injection with enableCmdLineArguments"),
]
TOMCAT_GENERIC_KINDS = [
    "HTTP/2 stream reset denial of service", "request smuggling via malformed chunked trailer headers",
    "improper input validation of the HTTP request line", "open redirect in FORM authentication",
    "incomplete cleanup of recycled request objects", "uncontrolled resource consumption in multipart upload",
    "information disclosure via error report valve", "session fixation after authentication",
    "TLS handshake out-of-memory", "security constraint bypass for pre/post resources",
    "rewrite rule bypass via encoded paths",
]
TOMCAT_FIXES = ["10.1.25", "10.1.34", "9.0.98", "11.0.2", "10.1.40"]
GENERIC_KINDS = ["uncontrolled resource consumption", "deserialization of untrusted data",
                 "improper input validation", "path traversal in resource handling",
                 "denial of service via deeply nested input"]
OTHER_PACKAGES = [  # (package, version, generic CVE count, subsystem CVEs)
    ("org.apache.tomcat.embed:tomcat-embed-websocket", "10.1.8", 0, [
        ("High", "Apache Tomcat WebSocket client hostname verification missing"),
        ("Medium", "Apache Tomcat WebSocket denial of service via crafted frames"),
        ("Medium", "Apache Tomcat WebSocket memory leak on connection close")]),
    ("org.apache.tomcat.embed:tomcat-embed-el", "10.1.8", 1, []),
    ("org.springframework:spring-webmvc", "6.0.9", 3, [
        ("Medium", "Spring Framework XsltView processes external entities (XXE)")]),
    ("org.springframework:spring-web", "6.0.9", 6, []),
    ("org.springframework:spring-core", "6.0.9", 3, []),
    ("org.springframework:spring-beans", "6.0.9", 2, []),
    ("org.springframework:spring-expression", "6.0.9", 0, [
        ("Medium", "Spring Framework SpEL expression denial of service"),
        ("Medium", "Spring Expression Language nested expression resource exhaustion"),
        ("High", "SpEL evaluation of crafted expressions exhausts memory")]),
    ("org.springframework:spring-context", "6.0.9", 2, []),
    ("com.fasterxml.jackson.core:jackson-databind", "2.15.0", 6, []),
    ("org.yaml:snakeyaml", "1.33", 5, []),
    ("ch.qos.logback:logback-core", "1.4.7", 3, []),
    ("ch.qos.logback:logback-classic", "1.4.7", 2, []),
    ("org.springframework.boot:spring-boot", "3.1.0", 2, []),
    ("com.fasterxml.jackson.core:jackson-core", "2.15.0", 2, []),
]


def write_getrepo_checkout(root: Path) -> Dict[str, str]:
    files = {
        "pom.xml": POM,
        "README.md": README,
        ".gitignore": "target/\n*.log\n",
        "mvnw.cmd": "@REM Maven wrapper\n",
        "src/main/java/com/example/query/UserController.java": CONTROLLER,
        "src/main/java/com/example/query/UserRepository.java": REPOSITORY,
        "src/main/java/com/example/query/QueryApplication.java": APPLICATION,
        "src/main/resources/application.properties": PROPERTIES,
    }
    for rel, text in files.items():
        _write(root, rel, text)
    return files


def getrepo_findings() -> List[Dict[str, Any]]:
    """Synthetic 94-finding report modelled on the cragent scan of Sneha21C07/getRepo (IDs are not real CVEs)."""
    controller = "src/main/java/com/example/query/UserController.java"
    repository = "src/main/java/com/example/query/UserRepository.java"
    props = "src/main/resources/application.properties"
    source = [
        _finding("java-path-traversal-file-write", controller, _line(CONTROLLER, "new File(userId"), agent="semgrep",
                 title="User input flows into a File path (path traversal)"),
        _finding("stateful_shared_java_field", controller, _line(CONTROLLER, "users = new HashMap"),
                 agent="thread_safety", category="Thread-Safety", severity="Medium"),
        _finding("non_atomic_counter", controller, _line(CONTROLLER, "AtomicInteger REQUESTS"),
                 agent="thread_safety", category="Thread-Safety", severity="Medium"),
        _finding("stateful_shared_java_field", controller, _line(CONTROLLER, "users.put(userId"),
                 agent="thread_safety", category="Thread-Safety", severity="Medium"),
        _finding("heavy_object_per_call", controller, _line(CONTROLLER, "mapper = new ObjectMapper"),
                 agent="java_performance", category="Performance", severity="Medium",
                 title="Expensive, thread-safe object (ObjectMapper) is rebuilt on every call"),
        _finding("hot_path_allocation", controller, _line(CONTROLLER, "perItem = new ObjectMapper"),
                 agent="java_performance", category="Performance", severity="Medium",
                 title="Expensive allocation inside a loop"),
        _finding("SEC-UNSAFE-CODE-EXECUTION", controller, _line(CONTROLLER, "// Previously"),
                 title="Runtime.exec with dynamic input"),
        _finding("GITLEAKS-generic-password", props, _line(PROPERTIES, "password="), agent="gitleaks",
                 title="Generic password"),
        _finding("CFG-ACTUATOR-EXPOSED", props, _line(PROPERTIES, "exposure.include"), agent="config_security",
                 severity="Medium", title="All actuator endpoints are exposed over HTTP"),
        _finding("SEC-SQL-INJECTION", repository, _line(REPOSITORY, "executeQuery()"),
                 title="SQL built from untrusted input"),
        _finding("stateful_shared_java_field", "src/test/java/com/example/query/UserControllerTest.java", 12,
                 agent="thread_safety", category="Thread-Safety", severity="Medium"),
    ]
    dependencies: List[Dict[str, Any]] = []
    serial = iter(range(10001, 20000))
    for severity, title in TOMCAT_SUBSYSTEM_CVES:
        dependencies.append(_dependency(TOMCAT, "10.1.8", f"CVE-2099-{next(serial)}", title, severity, "10.1.25"))
    for index in range(33):
        kind = TOMCAT_GENERIC_KINDS[index % len(TOMCAT_GENERIC_KINDS)]
        dependencies.append(_dependency(
            TOMCAT, "10.1.8", f"CVE-2099-{next(serial)}", f"Apache Tomcat {kind} (variant {index})",
            "High" if index % 4 == 0 else "Medium", TOMCAT_FIXES[index % len(TOMCAT_FIXES)]))
    for package, version, generic, subsystem in OTHER_PACKAGES:
        artifact = package.split(":")[1]
        for severity, title in subsystem:
            dependencies.append(_dependency(package, version, f"CVE-2099-{next(serial)}", title, severity))
        for index in range(generic):
            dependencies.append(_dependency(
                package, version, f"CVE-2099-{next(serial)}",
                f"{artifact}: {GENERIC_KINDS[index % len(GENERIC_KINDS)]} (variant {index})",
                "High" if index % 2 == 0 else "Medium", f"{version.split('.')[0]}.99.0"))
    return source + dependencies


class GetRepoFixtureTests(_TempRepo):
    def setUp(self) -> None:
        super().setUp()
        write_getrepo_checkout(self.root)
        self.findings = getrepo_findings()
        self.report = _report(self.findings)
        self.result = FindingSegregator(str(self.root), options=TriageOptions(today=TODAY)).triage(self.report)
        self.by_title = {item.original["title"]: item for item in self.result.findings}

    def test_fixture_has_94_findings_and_39_tomcat_cves(self) -> None:
        self.assertEqual(len(self.findings), 94)
        self.assertEqual(sum(item["file"] == TOMCAT for item in self.findings), 39)
        self.assertEqual(self.result.metrics.total_findings, 94)
        self.assertEqual(self.result.metrics.dependency_findings, 83)
        self.assertEqual(self.result.metrics.source_findings, 11)
        self.assertFalse(self.result.metrics.degraded_mode)

    def test_unused_optional_subsystem_cves_are_downgraded(self) -> None:
        subsystem_titles = [title for _, title in TOMCAT_SUBSYSTEM_CVES] + [
            title for _, _, _, items in OTHER_PACKAGES for _, title in items]
        self.assertEqual(len(subsystem_titles), 13)
        for title in subsystem_titles:
            item = self.by_title[title]
            self.assertEqual(item.verdict, NEEDS_REVIEW, title)
            self.assertEqual(item.confidence, 0.42, title)
            self.assertEqual(item.segregation_reason, UNREFERENCED, title)
            self.assertEqual(item.evidence["reachability"], "unreferenced")
        self.assertEqual(self.by_title[TOMCAT_SUBSYSTEM_CVES[0][1]].evidence["subsystems"], ["tomcat-ajp"])
        self.assertIn("tomcat-windows-installer",
                      self.by_title["Apache Tomcat Windows installer untrusted search path"].evidence["subsystems"])
        self.assertEqual(self.result.metrics.by_reason["SUBSYSTEM_UNREFERENCED"], 13)

    def test_generic_dependency_cves_stay_true_positive(self) -> None:
        dependency = [item for item in self.result.findings if item.track == "dependency"]
        confirmed = [item for item in dependency if item.verdict == TRUE_POSITIVE]
        self.assertEqual(len(confirmed), 70)
        self.assertTrue(all(item.reason_code == "DEPENDENCY_CONFIRMED" for item in confirmed))

    def test_tomcat_cves_roll_up_into_one_package_upgrade_group(self) -> None:
        groups = {group.package: group for group in self.result.package_groups}
        tomcat = groups[TOMCAT]
        self.assertEqual(tomcat.cve_count, 39)
        self.assertEqual(len(tomcat.cve_ids), 39)
        self.assertEqual(tomcat.confirmed_cve_count, 33)
        self.assertEqual(tomcat.highest_severity, "Critical")
        self.assertEqual(tomcat.highest_confirmed_severity, "High")
        self.assertEqual(tomcat.recommended_fixed_version, "10.1.40")
        self.assertEqual(tomcat.dependency_scope, TRANSITIVE_DEPENDENCY)
        self.assertEqual(tomcat.verdicts[NEEDS_REVIEW], 6)
        self.assertEqual(sum(group.package == TOMCAT for group in self.result.package_groups), 1)
        self.assertEqual(len(self.result.package_groups), 15)

    def test_direct_and_transitive_dependencies_are_tagged(self) -> None:
        groups = {group.package: group for group in self.result.package_groups}
        self.assertEqual(groups["com.fasterxml.jackson.core:jackson-databind"].dependency_scope, DIRECT_DEPENDENCY)
        self.assertEqual(groups["org.yaml:snakeyaml"].dependency_scope, TRANSITIVE_DEPENDENCY)
        self.assertEqual(groups["com.fasterxml.jackson.core:jackson-databind"].manifests, ["pom.xml"])

    def test_source_findings_are_segregated(self) -> None:
        expected = {
            "java-path-traversal-file-write": (TRUE_POSITIVE, "CALIBRATED_SCORE"),
            "non_atomic_counter": (FALSE_POSITIVE, "THREAD_SAFE_PRIMITIVE"),
            "heavy_object_per_call": (NEEDS_REVIEW, "CALIBRATED_SCORE"),
            "hot_path_allocation": (NEEDS_REVIEW, "CALIBRATED_SCORE"),
            "SEC-UNSAFE-CODE-EXECUTION": (FALSE_POSITIVE, "COMMENT"),
            "GITLEAKS-generic-password": (FALSE_POSITIVE, "PLACEHOLDER_SECRET"),
            "CFG-ACTUATOR-EXPOSED": (NEEDS_REVIEW, "CALIBRATED_SCORE"),
            "SEC-SQL-INJECTION": (FALSE_POSITIVE, "PARAMETERIZED"),
        }
        source = [item for item in self.result.findings if item.track == "source_code"]
        for item in source:
            if item.rule_id in expected:
                self.assertEqual((item.verdict, item.reason_code), expected[item.rule_id], item.rule_id)
        shared = {item.reason_code: item.verdict for item in source if item.rule_id == "stateful_shared_java_field"}
        self.assertEqual(shared, {"CALIBRATED_SCORE": NEEDS_REVIEW, "SYNCHRONIZED": FALSE_POSITIVE,
                                  "NON_PRODUCTION_PATH": FALSE_POSITIVE})
        traversal = next(item for item in source if item.rule_id == "java-path-traversal-file-write")
        self.assertEqual(traversal.confidence, 0.92)
        self.assertEqual(traversal.evidence["adjustments"][0]["signal"], "external_attack_surface")

    def test_scorecard_counts_each_package_once_and_preserves_original(self) -> None:
        scorecard = self.result.scorecard
        security = next(item for item in scorecard["categories"] if item["name"] == "Security")
        self.assertEqual(security["packages_counted_once"], 13)
        self.assertEqual(scorecard["original"]["overall_score"], 34.0)
        self.assertIn(scorecard["gate"], ("PASS", "FAIL"))

    def test_readme_and_wrapper_scripts_are_not_indicators(self) -> None:
        summary = self.result.engine["repository_index"]
        self.assertIn("pom.xml", summary["manifests"])
        ajp = self.by_title[TOMCAT_SUBSYSTEM_CVES[0][1]]
        self.assertEqual(ajp.evidence["indicator_hits"], {"tomcat-ajp": []})

    def test_zero_mutation_of_source_report(self) -> None:
        pristine = copy.deepcopy(_report(getrepo_findings()))
        report = _report(getrepo_findings())
        result = FindingSegregator(str(self.root), options=TriageOptions(today=TODAY)).triage(report)
        self.assertEqual(report, pristine)
        output = result.to_dict()
        self.assertEqual(output["schema_version"], TRIAGED_SCHEMA_VERSION)
        self.assertEqual(output["source_schema_version"], "3.0")
        self.assertEqual(output["findings"], pristine["findings"])
        self.assertEqual(output["gate"], pristine["gate"])
        self.assertEqual(len(output["triage"]["findings"]), 94)
        self.assertEqual(sum(len(ids) for ids in output["triage"]["buckets"].values()), 94)
        json.dumps(output)


class ReachabilityIndicatorTests(_TempRepo):
    def _verdict(self, title: str) -> str:
        finding = _dependency(TOMCAT, "10.1.8", "CVE-2099-1", title)
        return _one(self.root, finding).verdict

    def setUp(self) -> None:
        super().setUp()
        write_getrepo_checkout(self.root)

    def test_jsp_view_keeps_jsp_cve_confirmed(self) -> None:
        _write(self.root, "src/main/webapp/WEB-INF/views/home.jsp", "<html></html>\n")
        self.assertEqual(self._verdict("Apache Tomcat JSP compilation race condition"), TRUE_POSITIVE)

    def test_jasper_dependency_keeps_jsp_cve_confirmed(self) -> None:
        _write(self.root, "pom.xml", POM.replace(
            "</dependencies>", "<dependency><groupId>org.apache.tomcat.embed</groupId>"
                               "<artifactId>tomcat-embed-jasper</artifactId></dependency></dependencies>"))
        self.assertEqual(self._verdict("Apache Tomcat JSP compilation race condition"), TRUE_POSITIVE)

    def test_ajp_connector_config_keeps_ajp_cve_confirmed(self) -> None:
        _write(self.root, "src/main/resources/application.yml", "server:\n  tomcat:\n    ajp:\n      port: 8009\n")
        self.assertEqual(self._verdict("Apache Tomcat AJP connector file inclusion"), TRUE_POSITIVE)

    def test_gradle_wrapper_bat_is_not_a_windows_indicator(self) -> None:
        _write(self.root, "gradlew.bat", "@echo off\n")
        self.assertEqual(self._verdict("Apache Tomcat Windows installer untrusted search path"), NEEDS_REVIEW)
        _write(self.root, "deploy/service.bat", "@echo off\n")
        self.assertEqual(self._verdict("Apache Tomcat Windows installer untrusted search path"), TRUE_POSITIVE)

    def test_gitignored_and_scanner_ignored_paths_are_not_indexed(self) -> None:
        _write(self.root, ".gitignore", "generated-views/\n")
        _write(self.root, "generated-views/home.jsp", "<html></html>\n")
        _write(self.root, "target/classes/legacy.jsp", "<html></html>\n")
        self.assertEqual(self._verdict("Apache Tomcat JspServlet issue"), NEEDS_REVIEW)

    def test_spel_usage_keeps_spel_cve_confirmed(self) -> None:
        _write(self.root, "src/main/java/com/example/query/Expr.java",
               "class Expr { Object v = new SpelExpressionParser().parseExpression(\"1+1\"); }\n")
        self.assertEqual(self._verdict("Spring Framework SpEL expression denial of service"), TRUE_POSITIVE)


class DegradedModeTests(unittest.TestCase):
    def test_report_only_mode_degrades_cleanly(self) -> None:
        result = _triage(None, getrepo_findings())
        self.assertTrue(result.metrics.degraded_mode)
        self.assertIn("report-only", result.metrics.degraded_reason)
        self.assertEqual(result.to_dict()["triage"]["telemetry"]["degraded_mode"], True)
        ajp = next(item for item in result.findings if "Ghostcat" in item.original["title"])
        self.assertEqual(ajp.verdict, TRUE_POSITIVE)
        self.assertIn("not evaluated", ajp.evidence["reachability"])
        test_path = next(item for item in result.findings if "/src/test/" in "/" + item.file)
        self.assertEqual(test_path.reason_code, "NON_PRODUCTION_PATH")
        tomcat = next(group for group in result.package_groups if group.package == TOMCAT)
        self.assertEqual(tomcat.cve_count, 39)
        self.assertEqual(tomcat.dependency_scope, "unknown")

    def test_missing_target_directory_degrades(self) -> None:
        result = _triage(Path("/nonexistent/checkout/for/triage"), getrepo_findings()[:3])
        self.assertTrue(result.metrics.degraded_mode)
        self.assertIn("not available", result.metrics.degraded_reason)

    def test_snippet_comment_detected_without_source(self) -> None:
        finding = _finding("SEC-UNSAFE-CODE-EXECUTION", "src/A.java", 3, snippet="// Runtime.getRuntime().exec(cmd);")
        self.assertEqual(_one(None, finding).reason_code, "COMMENT")


class ParserRobustnessTests(unittest.TestCase):
    SNIPPETS = [
        "", "{", "}", "(", "((({{{", "})();", "({})", "(function(){})();", "(async () => {})();",
        "@Annotation {", "@A @B(x=1) static {", "if (", "class {", "new {", "x => {", "-> {",
        "synchronized {", "with (a) {", "'unterminated {", "/* unterminated {", "`template ${ {`",
        "\x00{", "\ufeff{", "for (;;) {", "def f(:\n    with x:\n", "@ {", "@\n{", "( ) {", "\n\n{\n",
    ]

    def test_parser_never_raises_on_odd_input(self) -> None:
        for name in ("x.java", "x.js", "x.ts", "x.py"):
            for snippet in self.SNIPPETS:
                with self.subTest(name=name, snippet=snippet):
                    SourceFile(name, snippet)

    def test_parser_handles_this_repository(self) -> None:
        root = Path(__file__).resolve().parents[1]
        for path in root.rglob("*"):
            if path.suffix in (".py", ".js", ".java") and not {".venv", "venv", ".git"} & set(path.parts):
                with self.subTest(path=str(path)):
                    SourceFile(path.name, path.read_text(encoding="utf-8", errors="replace"))


# -- Track A: structural checks -------------------------------------------------------------------------------------

class StructuralTests(_TempRepo):
    def test_js_headers_starting_with_paren_do_not_crash_triage(self) -> None:
        source = _write(self.root, "web/app.js",
                        "(function () {\n  with (ctx) { run(); }\n})();\n"
                        "(async () => {\n  await lock.lock();\n})();\n"
                        "({\n  handler() { return 1; }\n});\n")
        finding = _finding("SEC-UNSAFE-CODE-EXECUTION", "web/app.js", _line(source, "run();"))
        result = _triage(self.root, [finding])
        self.assertEqual(len(result.findings), 1)
        self.assertFalse(any("could not parse" in warning for warning in result.warnings))

    def test_java_line_and_block_comments_and_javadoc(self) -> None:
        text = _write(self.root, "src/main/java/A.java", (
            "class A {\n"
            "    // Runtime.getRuntime().exec(cmd);\n"
            "    /*\n"
            "     stmt.executeQuery(\"SELECT \" + id);\n"
            "     */\n"
            "    /**\n"
            "     * Example: new File(userInput)\n"
            "     */\n"
            "    void run(String cmd) { Runtime.getRuntime().exec(cmd); }\n"
            "}\n"))
        for needle in ("// Runtime", "stmt.executeQuery", "Example: new File"):
            finding = _finding("SEC-UNSAFE-CODE-EXECUTION", "src/main/java/A.java", _line(text, needle))
            result = _one(self.root, finding)
            self.assertEqual((result.verdict, result.reason_code, result.confidence),
                             (FALSE_POSITIVE, "COMMENT", 0.05), needle)
        real = _one(self.root, _finding("SEC-UNSAFE-CODE-EXECUTION", "src/main/java/A.java", _line(text, "void run")))
        self.assertNotEqual(real.verdict, FALSE_POSITIVE)

    def test_python_docstring_and_comment(self) -> None:
        text = _write(self.root, "app/run.py", (
            "import os\n\n"
            "def run(cmd):\n"
            "    \"\"\"Example:\n"
            "        os.system(cmd)\n"
            "    \"\"\"\n"
            "    # os.system(cmd)\n"
            "    return os.system(cmd)\n"))
        docstring = _one(self.root, _finding("B605", "app/run.py", _line(text, "        os.system"), agent="bandit"))
        self.assertEqual(docstring.reason_code, "DOCSTRING")
        comment = _one(self.root, _finding("B605", "app/run.py", _line(text, "# os.system"), agent="bandit"))
        self.assertEqual(comment.reason_code, "COMMENT")
        live = _one(self.root, _finding("B605", "app/run.py", _line(text, "return os.system"), agent="bandit"))
        self.assertNotIn(live.reason_code, ("DOCSTRING", "COMMENT"))

    def test_dead_branches(self) -> None:
        _write(self.root, "src/main/java/D.java", (
            "class D {\n"
            "    void m(String cmd) throws Exception {\n"
            "        if (false) {\n"
            "            Runtime.getRuntime().exec(cmd);\n"
            "        }\n"
            "        Runtime.getRuntime().exec(cmd);\n"
            "    }\n"
            "}\n"))
        python = _write(self.root, "app/dead.py", "import os\n\ndef m(cmd):\n    if False:\n        os.system(cmd)\n")
        dead = _one(self.root, _finding("SEC-UNSAFE-CODE-EXECUTION", "src/main/java/D.java", 4))
        self.assertEqual(dead.reason_code, "DEAD_BRANCH")
        live = _one(self.root, _finding("SEC-UNSAFE-CODE-EXECUTION", "src/main/java/D.java", 6))
        self.assertNotEqual(live.reason_code, "DEAD_BRANCH")
        py = _one(self.root, _finding("B605", "app/dead.py", _line(python, "os.system"), agent="bandit"))
        self.assertEqual(py.reason_code, "DEAD_BRANCH")

    def test_non_production_paths(self) -> None:
        for path in ("src/test/java/AT.java", "tests/test_api.py", "web/__tests__/a.js", "src/mocks/Repo.java",
                     "src/fixtures/data.py", "docs/examples/demo.py", "conftest.py", "src/main/java/FooTest.java",
                     "web/src/app.component.Spec.ts", "src/sample/Demo.java"):
            self.assertIsNotNone(non_production_marker(path), path)
            result = _one(None, _finding("SEC-WEAK-HASH", path, 3))
            self.assertEqual((result.verdict, result.reason_code), (FALSE_POSITIVE, "NON_PRODUCTION_PATH"), path)
        for path in ("src/main/java/Latest.java", "src/main/java/contest/App.java", "testing/app.py"):
            self.assertIsNone(non_production_marker(path), path)

    def test_inline_suppression_comment_is_in_source(self) -> None:
        text = _write(self.root, "src/main/java/I.java", (
            "class I {\n"
            "    void a(String c) throws Exception { Runtime.getRuntime().exec(c); } // nosec\n"
            "    void b(String c) throws Exception { Runtime.getRuntime().exec(c + \"// nosec\"); }\n"
            "}\n"))
        suppressed = _one(self.root, _finding("SEC-UNSAFE-CODE-EXECUTION", "src/main/java/I.java", 2))
        self.assertEqual(suppressed.reason_code, "INLINE_SUPPRESSION")
        self.assertEqual(suppressed.suppression.kind, "inSource")
        in_string = _one(self.root, _finding("SEC-UNSAFE-CODE-EXECUTION", "src/main/java/I.java", _line(text, "void b")))
        self.assertNotEqual(in_string.reason_code, "INLINE_SUPPRESSION")


# -- Track A: guards, sanitizers and static input ------------------------------------------------------------------

THREADS = """package demo;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

public class Registry {
    private static final AtomicInteger COUNT = new AtomicInteger();
    private static final String NAME = "registry";
    private static final List<String> KINDS = List.of("a", "b");
    private final Map<String, String> cache = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> counts = new HashMap<>();
    private final List<String> items = new ArrayList<>();
    private final ReentrantLock lock = new ReentrantLock();

    public synchronized void add(String value) {
        items.add(value);
    }

    public void put(String key, String value) {
        cache.put(key, value);
    }

    public void guarded(String value) {
        lock.lock();
        try {
            items.add(value);
        } finally {
            lock.unlock();
        }
    }

    public void block(String value) {
        synchronized (items) {
            items.remove(value);
        }
    }

    public void unguarded(String value) {
        items.add(value);
    }
}
"""


class ThreadSafetyGuardTests(_TempRepo):
    path = "src/main/java/demo/Registry.java"

    def _check(self, needle: str, rule: str = "stateful_shared_java_field") -> Any:
        _write(self.root, self.path, THREADS)
        return _one(self.root, _finding(rule, self.path, _line(THREADS, needle), agent="thread_safety",
                                        category="Thread-Safety", severity="Medium"))

    def test_guards_route_to_false_positive(self) -> None:
        cases = {
            "AtomicInteger COUNT": "THREAD_SAFE_PRIMITIVE",
            "cache = new ConcurrentHashMap": "THREAD_SAFE_PRIMITIVE",
            "cache.put(key": "THREAD_SAFE_PRIMITIVE",
            "String NAME": "IMMUTABLE_CONSTANT",
            "KINDS = List.of": "IMMUTABLE_CONSTANT",
        }
        for needle, code in cases.items():
            result = self._check(needle)
            self.assertEqual((result.verdict, result.reason_code), (FALSE_POSITIVE, code), needle)
            self.assertLessEqual(result.confidence, 0.20)

    def test_synchronized_method_block_and_reentrant_lock(self) -> None:
        lines = THREADS.splitlines()
        sync_method = lines.index("    public synchronized void add(String value) {") + 2
        explicit = lines.index("        lock.lock();") + 3
        sync_block = _line(THREADS, "items.remove(value)")
        _write(self.root, self.path, THREADS)
        for line, code in ((sync_method, "SYNCHRONIZED"), (explicit, "EXPLICIT_LOCK"), (sync_block, "SYNCHRONIZED")):
            result = _one(self.root, _finding("stateful_shared_java_field", self.path, line, agent="thread_safety",
                                              category="Thread-Safety"))
            self.assertEqual((result.verdict, result.reason_code), (FALSE_POSITIVE, code), line)

    def test_unguarded_and_misleading_cases_are_not_cleared(self) -> None:
        unguarded = len(THREADS.splitlines()) - 2
        _write(self.root, self.path, THREADS)
        result = _one(self.root, _finding("stateful_shared_java_field", self.path, unguarded, agent="thread_safety",
                                          category="Thread-Safety"))
        self.assertEqual(result.verdict, NEEDS_REVIEW)
        self.assertEqual(self._check("Map<String, AtomicInteger> counts").reason_code, "CALIBRATED_SCORE")
        lock_order = self._check("items.remove(value)", rule="lock_order_inversion")
        self.assertEqual(lock_order.reason_code, "CALIBRATED_SCORE")

    def test_python_with_lock(self) -> None:
        text = _write(self.root, "app/counter.py", (
            "import threading\n\n"
            "class Counter:\n"
            "    def __init__(self):\n"
            "        self._lock = threading.Lock()\n"
            "        self.count = 0\n\n"
            "    def inc(self):\n"
            "        with self._lock:\n"
            "            self.count += 1\n\n"
            "    def dec(self):\n"
            "        self.count -= 1\n"))
        guarded = _one(self.root, _finding("non_atomic_counter", "app/counter.py", _line(text, "count += 1"),
                                           agent="thread_safety", category="Thread-Safety"))
        self.assertEqual(guarded.reason_code, "SYNCHRONIZED")
        unguarded = _one(self.root, _finding("non_atomic_counter", "app/counter.py", _line(text, "count -= 1"),
                                             agent="thread_safety", category="Thread-Safety"))
        self.assertEqual(unguarded.verdict, NEEDS_REVIEW)


class SecurityProofTests(_TempRepo):
    def test_prepared_statement_and_static_sql(self) -> None:
        dao = _write(self.root, "src/main/java/demo/Dao.java", (
            "package demo;\n"
            "public class Dao {\n"
            "    private static final String FIND = \"SELECT * FROM users WHERE id = ?\";\n"
            "    String find(java.sql.Connection c, String id) throws Exception {\n"
            "        java.sql.PreparedStatement ps = c.prepareStatement(FIND);\n"
            "        ps.setString(1, id);\n"
            "        java.sql.ResultSet rs = ps.executeQuery();\n"
            "        c.createStatement().executeQuery(\"SELECT 1\");\n"
            "        String local = \"SELECT count(*) \" + \"FROM users\";\n"
            "        c.createStatement().executeQuery(local);\n"
            "        c.createStatement().executeQuery(\"SELECT * FROM users WHERE id = \" + id);\n"
            "        return null;\n"
            "    }\n"
            "}\n"))
        path = "src/main/java/demo/Dao.java"
        expected = {
            "prepareStatement(FIND)": ("STATIC_INPUT", "constant FIND"),
            "ps.executeQuery()": ("PARAMETERIZED", None),
            "executeQuery(\"SELECT 1\")": ("STATIC_INPUT", "string literal"),
            "executeQuery(local)": ("STATIC_INPUT", "local local assigned only from string literals"),
        }
        for needle, (code, detail) in expected.items():
            result = _one(self.root, _finding("SEC-SQL-INJECTION", path, _line(dao, needle)))
            self.assertEqual((result.verdict, result.reason_code), (FALSE_POSITIVE, code), needle)
            if detail:
                self.assertEqual(result.evidence["static_input"], detail)
        concatenated = _one(self.root, _finding("SEC-SQL-INJECTION", path, _line(dao, "\" + id);")))
        self.assertNotEqual(concatenated.verdict, FALSE_POSITIVE)

    def test_python_and_javascript_interpolation_is_not_static(self) -> None:
        _write(self.root, "app/db.py", (
            "def q(cursor, uid):\n"
            "    cursor.execute(\"SELECT * FROM t WHERE id = %s\", (uid,))\n"
            "    cursor.execute(f\"SELECT * FROM t WHERE id = {uid}\")\n"
            "    cursor.execute(\"SELECT * FROM t WHERE id = %s\" % uid)\n"))
        js = _write(self.root, "web/db.js", "function q(db, id) {\n  return db.query(`SELECT * FROM u WHERE id = ${id}`);\n}\n")
        static = _one(self.root, _finding("B608", "app/db.py", 2, agent="bandit", title="SQL injection"))
        self.assertEqual(static.reason_code, "STATIC_INPUT")
        for line in (3, 4):
            result = _one(self.root, _finding("B608", "app/db.py", line, agent="bandit", title="SQL injection"))
            self.assertNotEqual(result.verdict, FALSE_POSITIVE, line)
        template = _one(self.root, _finding("javascript-sql-injection", "web/db.js", _line(js, "db.query"),
                                            agent="semgrep"))
        self.assertNotEqual(template.verdict, FALSE_POSITIVE)

    def test_sanitizers(self) -> None:
        java = _write(self.root, "src/main/java/demo/View.java", (
            "class View {\n"
            "    void render(javax.servlet.http.HttpServletResponse response, String name) throws Exception {\n"
            "        response.getWriter().write(HtmlUtils.htmlEscape(name));\n"
            "        response.getWriter().write(name);\n"
            "    }\n"
            "}\n"))
        py = _write(self.root, "app/views.py", (
            "import bleach, shlex, subprocess\n\n"
            "def show(comment):\n"
            "    safe = bleach.clean(comment)\n"
            "    return render_template_string(safe)\n\n"
            "def run(path):\n"
            "    subprocess.run(\"ls \" + shlex.quote(path), shell=True)\n"))
        escaped = _one(self.root, _finding("java-xss-reflected", "src/main/java/demo/View.java",
                                           _line(java, "htmlEscape"), agent="semgrep"))
        self.assertEqual(escaped.reason_code, "SANITIZER")
        raw = _one(self.root, _finding("java-xss-reflected", "src/main/java/demo/View.java",
                                       _line(java, "write(name)"), agent="semgrep"))
        self.assertNotEqual(raw.verdict, FALSE_POSITIVE)
        assigned = _one(self.root, _finding("python-ssti", "app/views.py", _line(py, "render_template_string"),
                                            agent="semgrep", title="Server-side template injection"))
        self.assertEqual(assigned.reason_code, "SANITIZER")
        quoted = _one(self.root, _finding("python-subprocess-shell-true", "app/views.py", _line(py, "shlex.quote"),
                                          agent="semgrep"))
        self.assertEqual(quoted.reason_code, "SANITIZER")

    def test_weak_crypto_static_literal_is_not_cleared(self) -> None:
        java = _write(self.root, "src/main/java/demo/C.java",
                      "class C { Object c() throws Exception { return javax.crypto.Cipher.getInstance(\"DES\"); } }\n")
        result = _one(self.root, _finding("SEC-WEAK-CIPHER", "src/main/java/demo/C.java", _line(java, "DES")))
        self.assertEqual(result.reason_code, "CALIBRATED_SCORE")


class SecretTests(_TempRepo):
    def test_dummy_and_placeholder_secrets(self) -> None:
        props = _write(self.root, "src/main/resources/application.properties", (
            "db.password=CHANGEME\n"
            "api.key=EXAMPLE-KEY-123\n"
            "jwt.secret=${JWT_SECRET}\n"
            "db.url=jdbc:postgresql://localhost:5432/app\n"
            "aws.secret=kQ9vX2mZ7rT4wY8uP1sL6nB3cF5hJ0aD\n"))
        path = "src/main/resources/application.properties"
        for needle in ("CHANGEME", "EXAMPLE", "JWT_SECRET", "localhost"):
            result = _one(self.root, _finding("GITLEAKS-generic-api-key", path, _line(props, needle), agent="gitleaks"))
            self.assertEqual((result.verdict, result.reason_code), (FALSE_POSITIVE, "PLACEHOLDER_SECRET"), needle)
            self.assertNotIn("kQ9vX2", json.dumps(result.to_dict()["evidence"]))
        real = _one(self.root, _finding("GITLEAKS-generic-api-key", path, _line(props, "aws.secret"), agent="gitleaks"))
        self.assertEqual((real.verdict, real.confidence), (TRUE_POSITIVE, 0.92))

    def test_template_env_file_and_secrets_in_tests(self) -> None:
        _write(self.root, ".env.example", "API_TOKEN=abc123\n")
        template = _one(self.root, _finding("GITLEAKS-generic-api-key", ".env.example", 1, agent="gitleaks"))
        self.assertEqual(template.reason_code, "PLACEHOLDER_SECRET")
        _write(self.root, "src/test/resources/app.properties", "token=Zx81kLmQ0pRt7sVb2nWc\n")
        leaked = _one(self.root, _finding("GITLEAKS-generic-api-key", "src/test/resources/app.properties", 1,
                                          agent="gitleaks"))
        self.assertEqual(leaked.verdict, TRUE_POSITIVE)  # a real credential leaks from test code too


class PerformanceProofTests(_TempRepo):
    SOURCE = """package demo;

public class Perf {
    private static final Pattern P;
    static {
        P = Pattern.compile("a+");
    }

    @PostConstruct
    public void init() {
        mapper = new ObjectMapper();
    }

    @Bean
    public RestTemplate restTemplate() {
        return new RestTemplate();
    }

    public void process(List<String> ids) {
        Pattern single = Pattern.compile("x");
        for (String id : ids) {
            Pattern p = Pattern.compile(id);
        }
        ids.forEach(id -> {
            repository.findById(id);
        });
        ids.stream().map(id -> repository.findById(id)).count();
        while (running)
            repository.poll();
    }
}
"""

    def _check(self, needle: str, rule: str) -> Any:
        _write(self.root, "src/main/java/demo/Perf.java", self.SOURCE)
        return _one(self.root, _finding(rule, "src/main/java/demo/Perf.java", _line(self.SOURCE, needle),
                                        agent="java_performance", category="Performance", severity="Medium"))

    def test_initialization_contexts(self) -> None:
        self.assertEqual(self._check("Pattern.compile(\"a+\")", "regex_compiled_in_loop").reason_code,
                         "PERF_INIT_CONTEXT")
        self.assertEqual(self._check("mapper = new ObjectMapper", "heavy_object_per_call").evidence["context"],
                         "@PostConstruct")
        self.assertEqual(self._check("return new RestTemplate", "http_client_per_call").evidence["context"], "@Bean")

    def test_outside_and_inside_loops(self) -> None:
        outside = self._check("Pattern single", "regex_compiled_in_loop")
        self.assertEqual((outside.verdict, outside.reason_code, outside.confidence),
                         (FALSE_POSITIVE, "PERF_OUTSIDE_LOOP", 0.20))
        for needle, rule in (("Pattern p = Pattern.compile(id)", "regex_compiled_in_loop"),
                             ("        repository.findById(id);", "remote_call_in_loop"),
                             ("ids.stream()", "remote_call_in_loop"),
                             ("repository.poll()", "remote_call_in_loop")):
            self.assertEqual(self._check(needle, rule).reason_code, "CALIBRATED_SCORE", needle)


class ScoringTests(_TempRepo):
    def test_attack_surface_and_core_package_raise_confidence(self) -> None:
        path = "src/main/java/com/acme/api/OrderController.java"
        text = _write(self.root, path, "@RestController\nclass OrderController {\n  Object x = Math.random();\n}\n")
        result = _one(self.root, _finding("java-insecure-random", path, _line(text, "Math.random"), agent="semgrep"))
        self.assertEqual((result.verdict, result.confidence), (TRUE_POSITIVE, 1.0))
        signals = {item["signal"] for item in result.evidence["adjustments"]}
        self.assertEqual(signals, {"external_attack_surface", "core_package"})

    def test_internal_cli_utility_is_penalised(self) -> None:
        text = _write(self.root, "scripts/cleanup.py", "import random\nx = random.random()\n\n"
                                                       "if __name__ == \"__main__\":\n    print(x)\n")
        result = _one(self.root, _finding("B311", "scripts/cleanup.py", _line(text, "random.random"), agent="bandit"))
        self.assertEqual((result.verdict, result.confidence), (FALSE_POSITIVE, 0.40))
        self.assertEqual(result.evidence["adjustments"][0]["signal"], "internal_utility")

    def test_baseline_routes_to_needs_review(self) -> None:
        text = _write(self.root, "src/main/java/demo/Svc.java", "class Svc {\n  java.util.List<String> l;\n}\n")
        result = _one(self.root, _finding("stateful_shared_java_field", "src/main/java/demo/Svc.java",
                                          _line(text, "List<String>"), agent="thread_safety", category="Thread-Safety"))
        self.assertEqual((result.verdict, result.confidence), (NEEDS_REVIEW, 0.55))


# -- governance -----------------------------------------------------------------------------------------------------

class GovernanceTests(_TempRepo):
    FP = "aaaa1111bbbb2222"

    def _kb(self, entries: List[Dict[str, Any]]) -> str:
        path = Path(self._tmp.name) / "knowledge_base.json"
        path.write_text(json.dumps({"suppressions": entries}), encoding="utf-8")
        return str(path)

    def _finding(self) -> Dict[str, Any]:
        return _finding("SEC-WEAK-HASH", "src/main/java/A.java", 3, fingerprint=self.FP)

    def test_active_suppression_routes_to_false_positive(self) -> None:
        kb = self._kb([{"fingerprint": self.FP, "reason": "Validated non-exploitable by AppSec", "approver": "alice",
                        "expires_at": "2027-03-01"}])
        result = _one(self.root, self._finding(), kb=kb)
        self.assertEqual((result.verdict, result.reason_code, result.confidence),
                         (FALSE_POSITIVE, "GOVERNANCE_SUPPRESSED", 0.0))
        self.assertEqual(result.suppression.kind, "external")
        self.assertEqual(result.suppression.approver, "alice")
        self.assertIn("alice", result.segregation_reason)

    def test_expired_suppression_reopens_as_needs_review(self) -> None:
        kb = self._kb([{"fingerprint": self.FP, "reason": "Accepted for release 1.0", "expires_at": "2026-12-01"}])
        result = _one(self.root, self._finding(), kb=kb)
        self.assertEqual((result.verdict, result.reason_code), (NEEDS_REVIEW, "GOVERNANCE_EXPIRED"))
        self.assertIn("2026-12-01", result.segregation_reason)
        self.assertIsNone(result.suppression)
        still_active = _one(self.root, self._finding(), kb=kb, today=dt.date(2026, 11, 30))
        self.assertEqual(still_active.verdict, FALSE_POSITIVE)

    def test_newer_entry_wins_and_invalid_expiry_fails_closed(self) -> None:
        kb = self._kb([{"fingerprint": self.FP, "reason": "old approval", "expires_at": "2025-01-01"},
                       {"fingerprint": self.FP, "reason": "renewed approval", "expires_at": "2027-06-01"}])
        self.assertEqual(_one(self.root, self._finding(), kb=kb).verdict, FALSE_POSITIVE)
        bad = self._kb([{"fingerprint": self.FP, "reason": "typo in date", "expires_at": "next year"}])
        result = _triage(self.root, [self._finding()], kb=bad)
        self.assertEqual(result.findings[0].verdict, NEEDS_REVIEW)
        self.assertTrue(any("invalid expiry" in warning for warning in result.warnings))

    def test_repository_suppressions_file_honours_expires_at(self) -> None:
        _write(self.root, ".cragent-suppressions.yml", (
            "suppressions:\n"
            f"  - fingerprint: \"{self.FP}\"\n"
            "    reason: \"Accepted risk for legacy endpoint\"\n"
            "    expires_at: \"2020-01-01\"\n"))
        self.assertEqual(_one(self.root, self._finding()).reason_code, "GOVERNANCE_EXPIRED")

    def test_malformed_knowledge_base_is_an_input_error(self) -> None:
        path = Path(self._tmp.name) / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(TriageInputError):
            FindingSegregator(str(self.root), kb_path=str(path))

    def test_record_false_positive_appends_auditable_entry(self) -> None:
        kb = str(Path(self._tmp.name) / "kb" / "knowledge_base.json")
        entry = record_false_positive(kb, self.FP.upper(), "Input is a server-side constant", "bob", 90,
                                      rule_id="SEC-WEAK-HASH", today=TODAY)
        self.assertEqual(entry["expires_at"], "2027-03-08")
        record_false_positive(kb, "cccc3333dddd4444", "Second approved suppression", "carol", 30, today=TODAY)
        data = json.loads(Path(kb).read_text(encoding="utf-8"))
        self.assertEqual([item["fingerprint"] for item in data["suppressions"]], [self.FP, "cccc3333dddd4444"])
        self.assertEqual(_one(self.root, self._finding(), kb=kb).reason_code, "GOVERNANCE_SUPPRESSED")
        for args in (("zz-not-hex", "valid reason text", "bob", 90), (self.FP, "short", "bob", 90),
                     (self.FP, "valid reason text", "", 90), (self.FP, "valid reason text", "bob", 400)):
            with self.assertRaises(TriageInputError):
                record_false_positive(kb, *args)


# -- SARIF ----------------------------------------------------------------------------------------------------------

class SarifTests(_TempRepo):
    def test_suppressions_are_serialised(self) -> None:
        write_getrepo_checkout(self.root)
        text = _write(self.root, "src/main/java/S.java", "class S {\n  void a(String c) throws Exception {\n"
                                                         "    Runtime.getRuntime().exec(c); // nosec\n  }\n}\n")
        findings = getrepo_findings() + [_finding("SEC-UNSAFE-CODE-EXECUTION", "src/main/java/S.java",
                                                  _line(text, "nosec"))]
        result = FindingSegregator(str(self.root), options=TriageOptions(today=TODAY)).triage(_report(findings))
        sarif = json.loads(json.dumps(to_sarif(result)))
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(findings))
        by_id = {item["properties"]["findingId"]: item for item in results}
        for triaged in result.findings:
            sarif_result = by_id[triaged.id]
            self.assertEqual(sarif_result["properties"]["verdict"], triaged.verdict)
            if triaged.verdict == FALSE_POSITIVE:
                suppression = sarif_result["suppressions"][0]
                self.assertIn(suppression["kind"], ("inSource", "external"))
                self.assertEqual(suppression["justification"], triaged.segregation_reason)
                self.assertEqual(suppression["status"], "accepted")
            else:
                self.assertNotIn("suppressions", sarif_result)
        inline = by_id[result.findings[-1].id]
        self.assertEqual(inline["suppressions"][0]["kind"], "inSource")
        tomcat = next(item for item in results if item["properties"].get("packageGroup") == f"{TOMCAT.lower()}@10.1.8")
        self.assertEqual(tomcat["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "pom.xml")
        self.assertFalse(sarif["runs"][0]["invocations"][0]["properties"]["degradedMode"])


# -- scorecard, versions, cache -------------------------------------------------------------------------------------

class ScorecardTests(unittest.TestCase):
    def test_temporarily_resolved_version_is_unconfirmed_and_not_scored(self) -> None:
        finding = _dependency(TOMCAT, "10.1.8", "CVE-2099-1", "Apache Tomcat issue", "High")
        finding["metadata"]["version_provenance"] = "temporary_resolution"
        result = _triage(None, [finding])
        self.assertEqual(result.findings[0].verdict, NEEDS_REVIEW)
        self.assertEqual(result.findings[0].reason_code, "TEMPORARY_VERSION")
        security = next(item for item in result.scorecard["categories"] if item["name"] == "Security")
        self.assertEqual(security["score"], 100.0)

    def test_many_confirmed_findings_do_not_floor_security_score(self) -> None:
        findings = [_dependency(f"pkg{number}", "1.0", f"CVE-2099-{number}", "vulnerability", "High")
                    for number in range(10)]
        result = _triage(None, findings)
        security = next(item for item in result.scorecard["categories"] if item["name"] == "Security")
        self.assertGreater(security["score"], 0)
        self.assertLess(security["score"], 60)
        self.assertEqual(result.scorecard["gate"], "FAIL")

    def test_security_penalises_package_once(self) -> None:
        findings = [_dependency(TOMCAT, "10.1.8", f"CVE-2099-{n}", f"Apache Tomcat issue {n}", "High") for n in range(39)]
        result = _triage(None, findings)
        security = next(item for item in result.scorecard["categories"] if item["name"] == "Security")
        self.assertEqual(security["score"], 85.0)  # one High package (15), not 39 x 15
        self.assertEqual(security["packages_counted_once"], 1)
        self.assertEqual(len(result.package_groups), 1)

    def test_gate_fails_only_on_true_positive_blocking_severity(self) -> None:
        critical_fp = _finding("SEC-UNSAFE-CODE-EXECUTION", "src/test/java/A.java", 3, severity="Critical")
        self.assertEqual(_triage(None, [critical_fp]).scorecard["gate"], "PASS")
        critical_tp = _finding("GITLEAKS-aws-access-token", "src/main/resources/a.properties", 1, agent="gitleaks",
                               severity="Critical")
        scorecard = _triage(None, [critical_tp]).scorecard
        self.assertEqual(scorecard["gate"], "FAIL")
        self.assertTrue(any("Critical" in reason for reason in scorecard["gate_reasons"]))

    def test_kloc_scaling_for_code_categories(self) -> None:
        findings = [_finding("stateful_shared_java_field", f"src/main/java/A{n}.java", 3, agent="thread_safety",
                             category="Thread-Safety", severity="Critical") for n in range(3)]
        for item in findings:
            item["agent"] = "gitleaks"  # force TRUE_POSITIVE baseline so the score reflects all three
        report = _report(findings)
        report["inventory"]["kloc"] = 3.0
        result = FindingSegregator(None, options=TriageOptions(today=TODAY)).triage(report)
        thread = next(item for item in result.scorecard["categories"] if item["name"] == "Thread-Safety")
        self.assertEqual(thread["score"], 50.0)  # 3 x 15 penalty over a 3 KLOC x 30 budget


class VersionTests(unittest.TestCase):
    def test_recommended_fixed_version_prefers_installed_major(self) -> None:
        self.assertEqual(recommend_fixed_version("10.1.8", TOMCAT_FIXES), "10.1.40")
        self.assertEqual(recommend_fixed_version("2.15.0", ["2.15.1", "2.16.0-rc1", "2.16.0"]), "2.16.0")
        self.assertEqual(recommend_fixed_version("1.33", ["2.0"]), "2.0")
        self.assertIsNone(recommend_fixed_version("1.0", []))


class SourceCacheTests(_TempRepo):
    def test_lru_eviction_and_skips(self) -> None:
        for name in ("a", "b", "c"):
            _write(self.root, f"{name}.py", "x = 1\n")
        (self.root / "big.js").write_text("x" * 2_000_000, encoding="utf-8")
        (self.root / "bin.py").write_bytes(b"\x00\x01binary")
        _write(self.root, "app.min.js", "var a=1;")
        cache = SourceCache(self.root.resolve(), max_files=2)
        for name in ("a.py", "b.py", "c.py", "a.py"):
            self.assertIsNotNone(cache.get(name))
        self.assertEqual(len(cache), 2)
        self.assertGreaterEqual(cache.evictions, 2)
        self.assertIsNone(cache.get("big.js"))
        self.assertIsNone(cache.get("bin.py"))
        self.assertIsNone(cache.get("app.min.js"))
        self.assertIsNone(cache.get("../outside.py"))
        self.assertEqual(cache.skipped, 3)


class PerformanceBudgetTests(_TempRepo):
    def test_1000_findings_within_budget(self) -> None:
        body = "\n".join(f"    void m{n}(java.util.List<String> ids) {{\n        for (String id : ids) {{\n"
                         f"            repo.find(id);\n        }}\n    }}" for n in range(60))
        findings = []
        for index in range(20):
            path = f"src/main/java/demo/S{index}.java"
            text = _write(self.root, path, f"package demo;\n\npublic class S{index} {{\n{body}\n}}\n")
            total = len(text.splitlines())
            for offset in range(50):
                findings.append(_finding("stateful_shared_java_field", path, 3 + (offset * 7) % (total - 4),
                                         agent="thread_safety", category="Thread-Safety"))
        report = _report(findings)
        segregator = FindingSegregator(str(self.root), options=TriageOptions(today=TODAY))
        segregator.triage(report)  # cold run parses and caches 20 files
        started = time.perf_counter()
        runs = [segregator.triage(report) for _ in range(3)]  # best of 3 filters scheduler/GC jitter
        elapsed_ms = (time.perf_counter() - started) * 1000
        warm = min(runs, key=lambda item: item.metrics.ms_per_1000_findings)
        self.assertEqual(warm.metrics.total_findings, 1000)
        self.assertEqual(warm.metrics.cache_misses, 20)
        self.assertLess(warm.metrics.ms_per_1000_findings, 50.0, warm.metrics.ms_per_1000_findings)
        self.assertLess(elapsed_ms, 3000.0)


# -- CLI ------------------------------------------------------------------------------------------------------------

class CliTests(_TempRepo):
    def _run(self, *argv: str) -> int:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                return cli.main(list(argv))
            except SystemExit as exc:  # argparse usage errors
                return int(exc.code)

    def _report_file(self, findings: List[Dict[str, Any]], name: str = "report.json") -> str:
        path = Path(self._tmp.name) / name
        path.write_text(json.dumps(_report(findings)), encoding="utf-8")
        return str(path)

    def test_pass_writes_triaged_report_and_sarif(self) -> None:
        text = _write(self.root, "src/main/java/A.java", "class A {\n  // Runtime.getRuntime().exec(c);\n}\n")
        report = self._report_file([_finding("SEC-UNSAFE-CODE-EXECUTION", "src/main/java/A.java",
                                             _line(text, "exec"), severity="Critical")])
        out, sarif = Path(self._tmp.name) / "out" / "triaged.json", Path(self._tmp.name) / "out" / "triaged.sarif"
        code = self._run("--report", report, "--target", str(self.root), "--out", str(out), "--sarif-out", str(sarif),
                         "--fail-on-gate")
        self.assertEqual(code, cli.EXIT_PASS)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], "3.1-triaged")
        self.assertEqual(len(data["source_report_sha256"]), 64)
        self.assertEqual(data["triage"]["buckets"]["FALSE_POSITIVE"], ["F-0001"])
        self.assertEqual(data["findings"][0]["rule_id"], "SEC-UNSAFE-CODE-EXECUTION")
        self.assertEqual(json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"][0]["suppressions"][0]["kind"],
                         "external")

    def test_gate_failure_exit_code(self) -> None:
        report = self._report_file([_finding("GITLEAKS-aws-access-token", "src/main/resources/a.properties", 1,
                                             agent="gitleaks", severity="Critical")])
        out = str(Path(self._tmp.name) / "t.json")
        self.assertEqual(self._run("--report", report, "--out", out, "--fail-on-gate"), cli.EXIT_GATE_FAILED)
        self.assertEqual(self._run("--report", report, "--out", out), cli.EXIT_PASS)
        scanner_yaml = str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml")
        self.assertEqual(self._run("--report", report, "--out", out, "--config", scanner_yaml, "--fail-on-gate"),
                         cli.EXIT_GATE_FAILED)

    def test_invalid_input_exit_code(self) -> None:
        broken = Path(self._tmp.name) / "broken.json"
        broken.write_text("{", encoding="utf-8")
        old = Path(self._tmp.name) / "old.json"
        old.write_text(json.dumps({"schema_version": "2.0", "findings": []}), encoding="utf-8")
        triaged = Path(self._tmp.name) / "triaged.json"
        triaged.write_text(json.dumps({"schema_version": "3.1-triaged", "findings": []}), encoding="utf-8")
        bad_rules = Path(self._tmp.name) / "rules.yaml"
        bad_rules.write_text("subsystems:\n  - id: x\n    signatures: ['(unclosed']\n    indicators: {tokens: [a]}\n",
                             encoding="utf-8")
        good = self._report_file([])
        self.assertEqual(self._run("--report", str(broken)), cli.EXIT_INVALID)
        self.assertEqual(self._run("--report", str(old)), cli.EXIT_INVALID)
        self.assertEqual(self._run("--report", str(triaged)), cli.EXIT_INVALID)
        self.assertEqual(self._run("--report", str(Path(self._tmp.name) / "missing.json")), cli.EXIT_INVALID)
        self.assertEqual(self._run(), cli.EXIT_INVALID)
        self.assertEqual(self._run("--report", good, "--rules", str(bad_rules)), cli.EXIT_INVALID)
        self.assertEqual(self._run("--report", good, "--kb-path", str(broken)), cli.EXIT_INVALID)
        self.assertEqual(self._run("--report", good, "--bogus-flag"), cli.EXIT_INVALID)

    def test_record_fp_flow(self) -> None:
        finding = _finding("SEC-WEAK-HASH", "src/main/java/A.java", 3, fingerprint="abcdef0123456789")
        report = self._report_file([finding])
        kb = str(Path(self._tmp.name) / "knowledge_base.json")
        code = self._run("--record-fp", "abcdef0123456789", "--reason", "MD5 used for cache keys only",
                         "--approver", "dana", "--expires-days", "90", "--kb-path", kb, "--report", report)
        self.assertEqual(code, cli.EXIT_PASS)
        entry = json.loads(Path(kb).read_text(encoding="utf-8"))["suppressions"][0]
        self.assertEqual((entry["approver"], entry["rule_id"], entry["status"]), ("dana", "SEC-WEAK-HASH", "suppressed"))
        out = str(Path(self._tmp.name) / "t.json")
        self.assertEqual(self._run("--report", report, "--kb-path", kb, "--out", out), cli.EXIT_PASS)
        triaged = json.loads(Path(out).read_text(encoding="utf-8"))["triage"]["findings"][0]
        self.assertEqual(triaged["reason_code"], "GOVERNANCE_SUPPRESSED")
        self.assertEqual(self._run("--record-fp", "abcdef0123456789", "--reason", "short", "--approver", "dana",
                                   "--kb-path", kb), cli.EXIT_INVALID)
        self.assertEqual(self._run("--record-fp", "abcdef0123456789", "--reason", "long enough reason",
                                   "--approver", "dana"), cli.EXIT_INVALID)
        self.assertEqual(self._run("--record-fp", "ffff0000ffff0000", "--reason", "long enough reason",
                                   "--approver", "dana", "--kb-path", kb, "--report", report), cli.EXIT_INVALID)


if __name__ == "__main__":
    unittest.main()
