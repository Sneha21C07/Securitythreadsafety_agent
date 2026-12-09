from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from triage_layer.cli import EXIT_PASS, _review, build_parser


class TriageReviewTests(unittest.TestCase):
    def test_interactive_review_records_false_positive_to_kb(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.json"
            kb_path = Path(tmp) / "knowledge_base.json"
            report_path.write_text(
                json.dumps({
                    "schema_version": "3.0",
                    "findings": [
                        {
                            "id": "F-0001",
                            "agent": "secure_code_patterns",
                            "tool": "built-in rules",
                            "category": "Security",
                            "severity": "High",
                            "rule_id": "SEC-SQL-INJECTION",
                            "title": "Possible SQLi",
                            "file": "src/Dao.java",
                            "line": 12,
                            "fingerprint": "abcdef1234567890",
                        },
                        {
                            "id": "F-0002",
                            "agent": "access_control",
                            "tool": "built-in access-control rules",
                            "category": "Security",
                            "severity": "Medium",
                            "rule_id": "AC-POSSIBLE-IDOR",
                            "title": "Possible IDOR",
                            "file": "src/Api.java",
                            "line": 25,
                            "fingerprint": "1234567890abcdef",
                        },
                    ],
                }),
                encoding="utf-8",
            )
            args = build_parser().parse_args([
                "--review", "--report", str(report_path), "--kb-path", str(kb_path),
            ])
            answers = iter(["s", "Parameterized internally", "alice", "k"])
            rc = _review(args, input_fn=lambda _prompt: next(answers))
            self.assertEqual(rc, EXIT_PASS)

            kb = json.loads(kb_path.read_text(encoding="utf-8"))
            self.assertEqual(len(kb["suppressions"]), 1)
            self.assertEqual(kb["suppressions"][0]["fingerprint"], "abcdef1234567890")
            self.assertEqual(kb["suppressions"][0]["approver"], "alice")


if __name__ == "__main__":
    unittest.main()
