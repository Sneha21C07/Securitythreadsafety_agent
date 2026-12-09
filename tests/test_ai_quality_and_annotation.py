from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cragent.agents.base import ScanContext
from cragent.agents.code_agents import AiQualityAgent
from cragent.engine.config import Config
from cragent.engine.discovery import FileRef
from cragent.engine.report_render import to_html, to_markdown
from cragent.engine.response_model import COMPLETE
from cragent.orchestrator import run_scan
from cragent.scanner import ai_quality


class AiQualityTests(unittest.TestCase):
    def test_detects_python_stubs_empty_except_and_placeholders(self):
        py_code = (
            "from abc import ABC, abstractmethod\n\n"
            "class Base(ABC):\n"
            "    @abstractmethod\n"
            "    def ok_abstract(self):\n"
            "        pass\n\n"
            "def real_stub():\n"
            "    pass\n\n"
            "def not_impl():\n"
            "    raise NotImplementedError('todo')\n\n"
            "def risky():\n"
            "    try:\n"
            "        return 1 / 0\n"
            "    except Exception:\n"
            "        pass\n"
            "    # TODO: implement fallback\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "service.py"
            path.write_text(py_code, encoding="utf-8")
            findings = ai_quality.scan_file(str(path), language="python")
        rules = [f["rule"] for f in findings]
        self.assertEqual(rules.count("AI-STUB-IMPLEMENTATION"), 2)
        self.assertIn("AI-EMPTY-ERROR-HANDLER", rules)
        self.assertIn("AI-PLACEHOLDER-COMMENT", rules)

    def test_detects_java_and_js_empty_catch_and_stubs(self):
        java_code = (
            "public class Demo {\n"
            "    public void run() {\n"
            "        try { work(); } catch (Exception e) { }\n"
            "    }\n"
            "    public void stubbed() {\n"
            "        throw new UnsupportedOperationException(\"not implemented\");\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "Demo.java"
            jpath.write_text(java_code, encoding="utf-8")
            cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"))
            ctx = ScanContext(root=tmp, config=cfg, files=[FileRef(str(jpath), "Demo.java", "java", 8)])
            outcome = AiQualityAgent().execute(ctx)
        self.assertEqual(outcome.status, COMPLETE)
        rules = {f.rule_id for f in outcome.findings}
        self.assertEqual(rules, {"AI-EMPTY-ERROR-HANDLER", "AI-STUB-IMPLEMENTATION"})


class CodeAnnotationTests(unittest.TestCase):
    def test_code_annotation_is_informational_and_non_scoring(self):
        js_code = (
            "import React from 'react';\n"
            "import axios from 'axios';\n"
            "import { helper } from './helper';\n"
            "import './styles.css';\n\n"
            "const STATUS_MAP = { ok: 'OK', err: 'ERR' };\n\n"
            "// This function handles submit\n"
            "export function Form({ handleClick, handleChange, handleSubmit }) {\n"
            "  return (\n"
            "    <div>\n"
            "      <button aria-label='submit' onClick={handleClick}>Go</button>\n"
            "      <input aria-label='name' onChange={handleChange} />\n"
            "      <button aria-label='save' onClick={handleSubmit}>Save</button>\n"
            "    </div>\n"
            "  );\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Form.jsx").write_text(js_code, encoding="utf-8")
            report = run_scan(tmp, only=["ai_quality"])
        ann = report.summary.get("code_annotation")
        self.assertIsNotNone(ann)
        self.assertTrue(ann["informational_only"])
        self.assertEqual(ann["total"], 1)
        self.assertEqual(ann["ai_generated"], 1)
        self.assertEqual(len(report.findings), 0)
        self.assertIn("Code Authorship (Informational)", to_html(report))
        self.assertIn("Code Authorship (Informational, Non-Scoring)", to_markdown(report))


if __name__ == "__main__":
    unittest.main()
