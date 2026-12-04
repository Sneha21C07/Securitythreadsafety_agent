"""Agents that wrap security tooling: secure-code rules, Bandit, Semgrep, Gitleaks, OSV and OWASP Dependency-Check."""
from __future__ import annotations

import shutil
from typing import Any, Dict, List, Optional

from cragent.agents.base import Agent, AgentOutcome, ScanContext, find_executable, has_python_module
from cragent.engine.response_model import (
    COMPLETE,
    ERROR,
    PARTIAL,
    SECURITY,
    SKIPPED,
    StandardFinding,
)
from cragent.scanner import config_security, maven_resolver
from cragent.scanner import vulnerability as vuln

_TOOL_STATUS = {"complete": COMPLETE, "partial": PARTIAL, "skipped": SKIPPED, "error": ERROR}


def _to_finding(raw: Dict[str, Any], ctx: Optional[ScanContext] = None) -> StandardFinding:
    location = str(raw.get("package_or_file") or "")
    if ctx and location and raw.get("line_number"):
        location = ctx.relpath(location) if ("/" in location or "\\" in location) else location
    return StandardFinding(
        agent="",
        tool="",
        category=SECURITY,
        severity=raw.get("severity"),
        rule_id=str(raw.get("cve_id") or raw.get("rule_id") or "SECURITY"),
        title=str(raw.get("title") or raw.get("rule_id") or "Security finding"),
        file=location,
        line=raw.get("line_number"),
        remediation=str(raw.get("remediation_advice") or ""),
        metadata={
            key: raw.get(key)
            for key in ("cve_id", "rule_id", "installed_version", "fixed_version")
            if raw.get(key)
        },
    )


def _outcome(status: str, raw: List[Dict[str, Any]], error: Optional[str], ctx: ScanContext, detail: str = "") -> AgentOutcome:
    return AgentOutcome(
        _TOOL_STATUS.get(status, ERROR),
        [_to_finding(item, ctx) for item in raw],
        "; ".join(part for part in (detail, error or "") if part),
    )


class SecureCodePatternAgent(Agent):
    name = "secure_code_patterns"
    category = SECURITY
    tool = "built-in rules"
    description = (
        "Hardcoded credentials, SQL injection, unsafe deserialization/code execution, XXE, disabled TLS validation, "
        "weak crypto, insecure randomness, CSRF/CORS/permitAll misconfiguration, secrets in logs."
    )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        raw = vuln._pattern_findings(ctx.root, ctx.config)
        return _outcome("complete", raw, None, ctx)


class ConfigSecurityAgent(Agent):
    name = "config_security"
    category = SECURITY
    tool = "built-in config rules"
    description = (
        "Spring Boot application.yml/properties and Dockerfile hardening: plaintext secrets, exposed actuators, "
        "H2 console, error details, DB TLS, root containers, unpinned images, plus show-sql/open-in-view."
    )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        raw, examined = config_security.scan_repository(ctx.root, ctx.config.ignore_patterns)
        if not examined:
            return AgentOutcome(SKIPPED, detail="no Spring configuration files or Dockerfiles")
        findings = [
            StandardFinding(
                agent="", tool="", category=item["category"], severity=item["severity"], rule_id=item["rule"],
                title=item["title"], file=item["file"], line=item["line"], remediation=item["remediation"],
            )
            for item in raw
        ]
        return AgentOutcome(COMPLETE, findings, f"{examined} configuration file(s) examined")


class BanditAgent(Agent):
    name = "bandit"
    category = SECURITY
    tool = "Bandit"
    description = "Python static security analysis."

    def _command(self, ctx: ScanContext) -> str:
        return str(ctx.settings.get("bandit_command", "bandit"))

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        return None if find_executable(self._command(ctx)) else "bandit not installed (pip install bandit)"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        python_files = ctx.paths("python")
        if not python_files:
            return AgentOutcome(SKIPPED, detail="no Python sources")
        raw, error = vuln._run_bandit(python_files, self._command(ctx), ctx.timeout)
        status = ("partial" if raw else "error") if error else "complete"
        return _outcome(status, raw, error, ctx, f"{len(python_files)} Python file(s)")


class SemgrepAgent(Agent):
    name = "semgrep"
    category = SECURITY
    tool = "Semgrep"
    description = "Custom Semgrep rules (unsafe HTML, insecure random, dynamic window.open, shell=True)."
    enabled_setting = "semgrep_enabled"

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        command = str(ctx.settings.get("semgrep_command", "semgrep"))
        return None if find_executable(command) else "semgrep not installed (pip install semgrep)"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        status, raw, error = vuln._run_semgrep(ctx.root, ctx.settings, ctx.timeout)
        return _outcome(status, raw, error, ctx)


class GitleaksAgent(Agent):
    name = "gitleaks"
    category = SECURITY
    tool = "Gitleaks"
    description = "Secret detection across repository files (values are redacted)."
    enabled_setting = "gitleaks_enabled"

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        command = str(ctx.settings.get("gitleaks_command", "gitleaks"))
        return None if find_executable(command) else "gitleaks CLI not found on PATH"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        status, raw, error = vuln._run_gitleaks(ctx.root, ctx.settings, ctx.timeout)
        return _outcome(status, raw, error, ctx)


class OsvDependencyAgent(Agent):
    name = "osv_dependencies"
    category = SECURITY
    tool = "OSV.dev + pip-audit"
    description = "Known CVEs in pinned Maven, npm and Python dependencies."

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        manifests = vuln._discover_manifests(ctx.root, ctx.config)
        if not manifests:
            reason = (
                "Siebel repository - no standard package manifest"
                if vuln._has_siebel_marker(ctx.root, ctx.config)
                else "no supported dependency manifests"
            )
            return AgentOutcome(SKIPPED, detail=reason)

        packages, unresolved, requirements_files = vuln._collect_dependency_packages(ctx.root, manifests)
        notes: List[str] = []
        poms = [item for item in manifests if item.lower().endswith("pom.xml")]
        if poms:
            resolved, note = maven_resolver.resolve(ctx.root, poms, ctx.settings)
            notes.append(note)
            if resolved:
                packages = [item for item in packages if item["ecosystem"] != "Maven"] + resolved
                unresolved = [item for item in unresolved if not item.split(":", 1)[0].lower().endswith("pom.xml")]
        groups: List[List[Dict[str, Any]]] = []
        statuses: List[str] = []
        errors: List[str] = []
        if packages:
            endpoint = str(ctx.settings.get("osv_api_url", "https://api.osv.dev/v1/querybatch"))
            status, raw, error = vuln._query_osv_api(packages, endpoint, ctx.timeout)
            statuses.append(status)
            groups.append(raw)
            if error:
                errors.append(error)
        if requirements_files and has_python_module("pip_audit"):
            status, raw, error = vuln._pip_audit_findings(requirements_files, ctx.timeout)
            statuses.append(status)
            groups.append(raw)
            if error:
                errors.append(error)

        merged = vuln._merge_dependency_findings(*groups)
        if errors:
            status = "partial" if merged or "complete" in statuses else "error"
        elif unresolved:
            status = "partial"
        else:
            status = "complete"
        detail = f"{len(manifests)} manifest(s), {len(packages)} pinned package(s) queried"
        if unresolved:
            detail += f", {len(unresolved)} entr(ies) without an exact version"
        detail = "; ".join([detail, *notes])
        outcome = _outcome(status, merged, "; ".join(errors) or None, ctx, detail)
        manifest_by_package = {item["name"].lower(): item.get("manifest", "") for item in packages}
        for finding in outcome.findings:
            finding.metadata["manifest"] = manifest_by_package.get(finding.file.lower(), "").split(",")[0].strip()
        return outcome


class OwaspDependencyCheckAgent(Agent):
    name = "owasp_dependency_check"
    category = SECURITY
    tool = "OWASP Dependency-Check"
    description = "NVD-backed dependency analysis, including transitive and binary dependencies."
    enabled_setting = "dependency_check_enabled"

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        command = str(ctx.settings.get("dependency_check_command", "dependency-check"))
        if not (find_executable(command) or shutil.which("dependency-check.sh") or shutil.which("dependency-check.bat")):
            return "dependency-check CLI not found on PATH"
        if not shutil.which("java"):
            return "Java runtime not found (required by Dependency-Check)"
        return None

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        status, raw, error = vuln._run_dependency_check(ctx.root, ctx.config, ctx.settings)
        if status == "skipped":
            return AgentOutcome(SKIPPED, detail="no supported dependency manifests")
        return _outcome(status, raw, error, ctx)
