from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cragent.agents.base import ScanContext
from cragent.agents.security_agents import AccessControlAgent
from cragent.engine.config import Config
from cragent.engine.discovery import FileRef
from cragent.engine.response_model import COMPLETE, SKIPPED


class AccessControlTests(unittest.TestCase):
    def _ctx(self, tmp: str, files: list[tuple[str, str, str]]) -> ScanContext:
        cfg = Config.load(str(Path(__file__).resolve().parents[1] / "config" / "scanner.yaml"))
        refs = []
        for rel, lang, content in files:
            p = Path(tmp) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            refs.append(FileRef(path=str(p), rel_path=rel, language=lang, size_bytes=len(content)))
        return ScanContext(root=tmp, config=cfg, files=refs)

    def test_java_detects_missing_auth_idor_permitall_and_disabled_method_security(self):
        java_ctrl = """package demo;
import org.springframework.web.bind.annotation.*;
import jakarta.annotation.security.PermitAll;
import org.springframework.security.access.prepost.PreAuthorize;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    @GetMapping("/{orderId}")
    public Order getOrder(@PathVariable String orderId) {
        return orderRepo.findById(orderId);
    }

    @PermitAll
    @DeleteMapping("/{orderId}")
    public void deleteOrder(@PathVariable String orderId) {
        orderRepo.deleteById(orderId);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/admin/rebuild")
    public void rebuild() {
        service.rebuild();
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [("src/OrderController.java", "java", java_ctrl)])
            outcome = AccessControlAgent().execute(ctx)
            self.assertEqual(outcome.status, COMPLETE)
            rules = {f.rule_id for f in outcome.findings}
            self.assertIn("AC-MISSING-AUTHORIZATION", rules)
            self.assertIn("AC-POSSIBLE-IDOR", rules)
            self.assertIn("AC-PUBLIC-STATE-CHANGING-ENDPOINT", rules)
            self.assertIn("AC-METHOD-SECURITY-NOT-ENABLED", rules)

    def test_java_clean_when_method_security_enabled_and_authorized(self):
        sec_cfg = """package demo;
@Configuration
@EnableMethodSecurity
public class SecurityConfig {}
"""
        ctrl = """package demo;
@RestController
@RequestMapping("/api/orders")
@PreAuthorize("isAuthenticated()")
public class OrderController {
    @GetMapping("/{orderId}")
    public Order getOrder(@PathVariable String orderId, Principal principal) {
        return orderRepo.findByIdAndOwner(orderId, principal.getName());
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [
                ("src/SecurityConfig.java", "java", sec_cfg),
                ("src/OrderController.java", "java", ctrl),
            ])
            outcome = AccessControlAgent().execute(ctx)
            self.assertEqual(outcome.status, COMPLETE)
            self.assertEqual(outcome.findings, [])

    def test_python_and_js_missing_auth_and_idor(self):
        py_code = """from fastapi import APIRouter
router = APIRouter()

@router.delete("/users/{user_id}")
def delete_user(user_id: str):
    return db.get(User, user_id)
"""
        js_code = """const express = require('express');
const router = express.Router();
router.post('/api/invoices/:id', (req, res) => {
    return Invoice.findById(req.params.id);
});
"""
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [
                ("app/routes.py", "python", py_code),
                ("src/routes.js", "javascript", js_code),
            ])
            outcome = AccessControlAgent().execute(ctx)
            self.assertEqual(outcome.status, COMPLETE)
            rules = [f.rule_id for f in outcome.findings]
            self.assertIn("AC-MISSING-AUTHORIZATION", rules)
            self.assertIn("AC-POSSIBLE-IDOR", rules)

    def test_skips_when_no_supported_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [])
            outcome = AccessControlAgent().execute(ctx)
            self.assertEqual(outcome.status, SKIPPED)


if __name__ == "__main__":
    unittest.main()
