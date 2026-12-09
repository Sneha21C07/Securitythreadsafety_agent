"""Runs the bundled Semgrep OWASP rule packs against annotated fixtures (``ruleid:`` must fire, ``ok:`` must not)."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "config" / "semgrep"
FIXTURES = ROOT / "tests" / "semgrep_fixtures"
_ANNOTATION = re.compile(r"(?://|#)\s*(ruleid|ok)\s*:\s*([\w\-, ]+)")


def _semgrep() -> Optional[str]:
    explicit = os.environ.get("SEMGREP_BIN")
    if explicit and Path(explicit).is_file():
        return explicit
    found = shutil.which("semgrep")
    if found:
        return found
    candidate = Path(sys.executable).parent / ("Scripts" if os.name == "nt" else "bin") / "semgrep"
    return str(candidate) if candidate.exists() else None


def _expectations(fixture: Path) -> Tuple[Dict[Tuple[int, str], bool], Set[str]]:
    expected: Dict[Tuple[int, str], bool] = {}
    rules: Set[str] = set()
    lines = fixture.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        match = _ANNOTATION.search(line)
        if not match:
            continue
        target = next(number for number in range(index + 2, len(lines) + 1)
                      if lines[number - 1].strip() and not _ANNOTATION.search(lines[number - 1]))
        for rule in (item.strip() for item in match.group(2).split(",") if item.strip()):
            expected[(target, rule)] = match.group(1) == "ruleid"
            rules.add(rule)
    return expected, rules


class RulePackSyntaxTests(unittest.TestCase):
    def test_every_rule_has_owasp_and_cwe_metadata(self) -> None:
        ids: Set[str] = set()
        for path in sorted(RULES_DIR.glob("*.yaml")):
            for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]:
                self.assertNotIn(rule["id"], ids, f"duplicate rule id {rule['id']}")
                ids.add(rule["id"])
                metadata = rule.get("metadata") or {}
                self.assertTrue(metadata.get("cwe"), f"{rule['id']} has no CWE")
                self.assertTrue(metadata.get("owasp"), f"{rule['id']} has no OWASP category")
                self.assertIn(rule["severity"], ("ERROR", "WARNING", "INFO"))
        self.assertGreaterEqual(len(ids), 30)


@unittest.skipUnless(_semgrep(), "semgrep is not installed")
class RulePackBehaviourTests(unittest.TestCase):
    def _scan(self, rules: Path, fixture: Path) -> Dict[int, Set[str]]:
        environment = dict(os.environ, SEMGREP_SEND_METRICS="off")
        scripts = str(Path(_semgrep()).parent)
        environment["PATH"] = scripts + os.pathsep + environment.get("PATH", "")
        completed = subprocess.run(
            [_semgrep(), "scan", "--metrics=off", "--json", "--quiet", "--disable-version-check",
             "--config", str(rules), str(fixture)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=environment, timeout=600,
            stdin=subprocess.DEVNULL,
        )
        data = json.loads(completed.stdout)
        self.assertFalse(data.get("errors"), data.get("errors"))
        hits: Dict[int, Set[str]] = {}
        for result in data["results"]:
            hits.setdefault(result["start"]["line"], set()).add(result["check_id"].rsplit(".", 1)[-1])
        return hits

    def test_fixtures_match_annotations(self) -> None:
        fixtures = sorted(FIXTURES.glob("*-owasp.*"))
        self.assertTrue(fixtures)
        for fixture in fixtures:
            rules = RULES_DIR / f"{fixture.stem}.yaml"
            expected, covered = _expectations(fixture)
            declared = {rule["id"] for rule in yaml.safe_load(rules.read_text(encoding="utf-8"))["rules"]}
            self.assertEqual(declared - covered, set(), f"{rules.name}: rules without a fixture case")
            hits = self._scan(rules, fixture)
            failures: List[str] = []
            for (line, rule), should_fire in sorted(expected.items()):
                fired = rule in hits.get(line, set())
                if fired != should_fire:
                    failures.append(f"{fixture.name}:{line} {rule} expected {'match' if should_fire else 'no match'}")
            self.assertEqual(failures, [], "\n".join(failures))
