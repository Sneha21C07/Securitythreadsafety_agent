from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cragent.agents.base import ScanContext
from cragent.agents.security_agents import SourceIpAgent
from cragent.engine.config import Config
from cragent.engine.discovery import FileRef
from cragent.engine.response_model import COMPLETE, HIGH, LOW, MEDIUM, PARTIAL, SKIPPED


class SourceIpTests(unittest.TestCase):
    def _ctx(self, tmp: str, files: list[tuple[str, str, str]], overrides=None) -> ScanContext:
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"), overrides=overrides)
        refs = []
        for rel, lang, content in files:
            p = Path(tmp) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            refs.append(FileRef(path=str(p), rel_path=rel, language=lang, size_bytes=len(content)))
        return ScanContext(root=tmp, config=cfg, files=refs)

    def test_detects_copyleft_spdx_headers_and_third_party_copyright(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [
                ("src/gpl.py", "python", "# SPDX-License-Identifier: GPL-3.0-only\nprint('hi')\n"),
                ("src/lgpl.java", "java", "// GNU Lesser General Public License v2.1\nclass A {}\n"),
                ("src/vendor.js", "javascript", "// Copyright 2024 Acme Corp. All rights reserved.\nconst x = 1;\n"),
                ("LICENSE", "text", "GNU General Public License\n"),
            ])
            outcome = SourceIpAgent().execute(ctx)
            self.assertEqual(outcome.status, COMPLETE)
            by_rule = {f.rule_id: f for f in outcome.findings}
            self.assertIn("IP-STRONG-COPYLEFT-SPDX", by_rule)
            self.assertEqual(by_rule["IP-STRONG-COPYLEFT-SPDX"].severity, HIGH)
            self.assertIn("IP-LGPL-HEADER", by_rule)
            self.assertEqual(by_rule["IP-LGPL-HEADER"].severity, MEDIUM)
            self.assertIn("IP-THIRD-PARTY-COPYRIGHT", by_rule)
            self.assertEqual(by_rule["IP-THIRD-PARTY-COPYRIGHT"].severity, LOW)
            # LICENSE file itself must not be flagged
            self.assertFalse(any(f.file == "LICENSE" for f in outcome.findings))

    def test_respects_allowed_copyright_owners(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(
                tmp,
                [("src/app.py", "python", "# Copyright 2026 MyOrg Inc. All rights reserved.\n")],
                overrides={"source_ip": {"allowed_copyright_owners": ["MyOrg Inc."]}},
            )
            outcome = SourceIpAgent().execute(ctx)
            self.assertEqual(outcome.status, COMPLETE)
            self.assertEqual(outcome.findings, [])

    def test_skips_when_no_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [])
            self.assertEqual(SourceIpAgent().execute(ctx).status, SKIPPED)

    def test_unreadable_source_is_not_reported_as_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [("src/a.py", "python", "print('a')"), ("src/b.py", "python", "print('b')")])
            Path(ctx.files[1].path).unlink()
            outcome = SourceIpAgent().execute(ctx)
            self.assertEqual(outcome.status, PARTIAL)
            self.assertIn("1/2", outcome.detail)


if __name__ == "__main__":
    unittest.main()
