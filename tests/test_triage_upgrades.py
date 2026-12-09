from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from triage_layer.fp_segregator import (
    DEPENDENCY_SCANNERS,
    SCANNER_BASELINES,
    FindingSegregator,
    SourceFile,
    TriageOptions,
    compute_fingerprint,
)
from triage_layer.models import FALSE_POSITIVE, NEEDS_REVIEW, TRUE_POSITIVE


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _line(text: str, needle: str) -> int:
    for idx, ln in enumerate(text.splitlines(), start=1):
        if needle in ln:
            return idx
    raise AssertionError(f"{needle!r} not found")


def _report(findings):
    for i, f in enumerate(findings, start=1):
        f.setdefault("id", f"F-{i:04d}")
        f.setdefault("fingerprint", compute_fingerprint(f["rule_id"], f["file"], ""))
    return {
        "schema_version": "3.0",
        "scan_id": "test123",
        "generated_at": "2026-12-08T00:00:00+00:00",
        "duration_seconds": 1.0,
        "target": {"display": "repo"},
        "gate": "FAIL",
        "gate_reasons": [],
        "overall_score": 50.0,
        "grade": "F",
        "coverage": 1.0,
        "categories": [
            {"name": n, "weight": w, "score": 50.0, "grade": "F", "findings_count": 0, "by_severity": {}, "agents": [], "note": ""}
            for n, w in (("Thread-Safety", 40.0), ("Security", 40.0), ("Performance", 20.0))
        ],
        "agents": [],
        "findings": findings,
        "summary": {"headline": "test"},
        "inventory": {"files_scanned": 2, "kloc": 0.1, "languages": {"Java": 1}},
        "tools": {},
        "suppressed": [],
        "warnings": [],
        "total_findings": len(findings),
    }


class TriageUpgradesTests(unittest.TestCase):
    def test_new_agents_registered_in_baselines_and_dependency_scanners(self):
        for agent in ("access_control", "source_ip", "dependency_lifecycle", "dependency_policy", "osv_scanner", "openssf_scorecard"):
            self.assertIn(agent, SCANNER_BASELINES)
        for dep in ("osv_scanner", "dependency_lifecycle", "dependency_policy"):
            self.assertIn(dep, DEPENDENCY_SCANNERS)

    def test_cross_file_sanitizer_propagation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "src/SanitizerUtil.java", """package demo;
public class SanitizerUtil {
    public static String cleanForHtml(String raw) {
        return HtmlUtils.htmlEscape(raw);
    }
}
""")
            ctrl = """package demo;
public class PageController {
    public void render(String userInput) {
        String safe = SanitizerUtil.cleanForHtml(userInput);
        writeln(safe);
    }
}
"""
            _write(root, "src/PageController.java", ctrl)
            ln = _line(ctrl, "writeln(safe);")
            finding = {
                "agent": "semgrep", "tool": "Semgrep", "category": "Security", "severity": "High",
                "rule_id": "xss-writeln", "title": "XSS injection via writeln", "file": "src/PageController.java",
                "line": ln, "remediation": "", "description": "", "code_snippet": "writeln(safe);", "metadata": {},
            }
            triaged = FindingSegregator(str(root), options=TriageOptions()).triage(_report([finding]))
            res = triaged.findings[0]
            self.assertEqual(res.verdict, FALSE_POSITIVE)
            self.assertEqual(res.reason_code, "CROSS_FILE_SANITIZER")

    def test_cross_file_caller_guarded_and_callee_synchronized(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            caller = """package demo;
public class ServiceCaller {
    private final Object lock = new Object();
    private final CacheRepo repo = new CacheRepo();
    public void run() {
        synchronized (lock) {
            repo.updateUnsafe();
        }
    }
}
"""
            callee = """package demo;
import java.util.HashMap;
public class CacheRepo {
    private HashMap<String, String> cache = new HashMap<>();
    public void updateUnsafe() {
        cache.put("k", "v");
    }
}
"""
            _write(root, "src/ServiceCaller.java", caller)
            _write(root, "src/CacheRepo.java", callee)
            ln = _line(callee, 'cache.put("k", "v");')
            finding = {
                "agent": "thread_safety", "tool": "cragent engine", "category": "Thread-Safety", "severity": "High",
                "rule_id": "unsynchronized_map", "title": "Shared HashMap access", "file": "src/CacheRepo.java",
                "line": ln, "remediation": "", "description": "", "code_snippet": 'cache.put("k", "v");', "metadata": {},
            }
            triaged = FindingSegregator(str(root), options=TriageOptions()).triage(_report([finding]))
            res = triaged.findings[0]
            self.assertEqual(res.verdict, FALSE_POSITIVE)
            self.assertEqual(res.reason_code, "CALLER_GUARDED")

    def test_npm_and_pypi_cve_reachability_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "package.json", '{"dependencies": {"lodash": "4.17.15"}}')
            _write(root, "src/index.js", "const _ = require('lodash'); console.log(_.chunk([1,2], 1));\n")
            _write(root, "requirements.txt", "pyyaml==5.3.1\n")
            _write(root, "app.py", "import yaml\ndata = yaml.load(raw, Loader=yaml.FullLoader)\n")

            f_lodash = {
                "agent": "osv_scanner", "tool": "osv-scanner", "category": "Security", "severity": "High",
                "rule_id": "GHSA-lodash-template", "title": "Command injection in lodash template",
                "file": "lodash", "line": None, "remediation": "", "description": "",
                "code_snippet": "", "metadata": {"cve_id": "GHSA-lodash-template", "installed_version": "4.17.15"},
            }
            f_yaml = {
                "agent": "osv_dependencies", "tool": "OSV.dev + pip-audit", "category": "Security", "severity": "High",
                "rule_id": "CVE-2020-14343", "title": "PyYAML FullLoader arbitrary code execution",
                "file": "pyyaml", "line": None, "remediation": "", "description": "",
                "code_snippet": "", "metadata": {"cve_id": "CVE-2020-14343", "installed_version": "5.3.1"},
            }
            triaged = FindingSegregator(str(root), options=TriageOptions()).triage(_report([f_lodash, f_yaml]))
            by_file = {f.file: f for f in triaged.findings}
            self.assertEqual(by_file["lodash"].verdict, NEEDS_REVIEW)
            self.assertEqual(by_file["lodash"].reason_code, "SUBSYSTEM_UNREFERENCED")
            self.assertEqual(by_file["pyyaml"].verdict, TRUE_POSITIVE)
            self.assertEqual(by_file["pyyaml"].reason_code, "DEPENDENCY_CONFIRMED")

    def test_source_file_records_ast_backend_and_method_names(self):
        sf = SourceFile("src/Demo.java", "public class Demo {\n  public synchronized void save() {\n  }\n}\n")
        self.assertTrue(sf.parsed)
        self.assertIn(sf.ast_backend, ("lexical", "tree-sitter"))
        self.assertIn("save", sf.locking_methods)


if __name__ == "__main__":
    unittest.main()
