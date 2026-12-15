"""Agents that wrap security tooling: secure-code rules, Bandit, Semgrep, Gitleaks, OSV and OWASP Dependency-Check."""
from __future__ import annotations

import math
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cragent.agents.base import (
    Agent,
    AgentOutcome,
    ScanContext,
    ensure_isolated_python_env,
    find_executable,
    has_python_module,
)
from cragent.engine.http_client import CachingHttpClient, HttpSettings
from cragent.engine.response_model import (
    COMPLETE,
    ERROR,
    PARTIAL,
    SECURITY,
    SKIPPED,
    StandardFinding,
)
from cragent.scanner import access_control, cli_scanners, config_security, dependency_inventory, source_ip
from cragent.scanner import vulnerability as vuln
from cragent.scanner.dependency_policy import DependencyPolicy, DependencyPolicyEvaluator
from cragent.scanner.lifecycle import LifecycleChecker, LifecyclePolicy, LifecycleResult
from cragent.scanner.registry_metadata import RegistryEndpoints, RegistryMetadata

_TOOL_STATUS = {"complete": COMPLETE, "partial": PARTIAL, "skipped": SKIPPED, "error": ERROR}


def _isolated_python(ctx: ScanContext) -> Optional[str]:
    """Fallback venv with bandit/pip-audit, created at most once per scan when they are not installed here."""
    venv = ctx.memo("isolated_python", lambda: ensure_isolated_python_env(ctx.root, tools=("bandit", "pip-audit")))
    return str(venv) if venv else None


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
            **(raw.get("metadata") or {}),
            **{key: raw.get(key) for key in ("cve_id", "rule_id", "installed_version", "fixed_version") if raw.get(key)},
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
        if ctx.changed_files is not None:
            changed = set(ctx.changed_files)
            raw = [item for item in raw if ctx.relpath(item.get("package_or_file")) in changed]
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
        if ctx.changed_files is not None:
            changed = set(ctx.changed_files)
            raw = [item for item in raw if ctx.relpath(item.get("file")) in changed]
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

    def _python(self, ctx: ScanContext) -> Optional[str]:
        """Interpreter for ``-m bandit`` when the bandit CLI is not on PATH."""
        return sys.executable if has_python_module("bandit") else _isolated_python(ctx)

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        if not ctx.paths("python") or find_executable(self._command(ctx)) or self._python(ctx):
            return None
        return "bandit not installed (pip install bandit)"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        python_files = ctx.paths("python")
        if not python_files:
            return AgentOutcome(SKIPPED, detail="no Python sources")
        py_exe = None if find_executable(self._command(ctx)) else self._python(ctx)
        raw, error = vuln._run_bandit(python_files, self._command(ctx), ctx.timeout, python_executable=py_exe)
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
        configs, notes = semgrep_configs(ctx)
        if not configs:
            return AgentOutcome(ERROR, detail="; ".join(notes) or "no Semgrep rule packs configured")
        excludes = sorted({str(item).strip("/") for item in ctx.config.ignore_patterns if str(item).strip("/")}
                          | {str(item) for item in ctx.settings.get("semgrep_extra_excludes") or []})
        status, raw, error = vuln._run_semgrep(ctx.root, ctx.settings, ctx.timeout, configs, excludes)
        return _outcome(status, raw, error, ctx, "; ".join([f"{len(configs)} rule pack(s)", *notes]))


def semgrep_configs(ctx: ScanContext) -> Tuple[List[str], List[str]]:
    """Local rule packs (resolved relative to the config file) plus registry packs when the registry is allowed."""
    settings = ctx.settings
    notes: List[str] = []
    configs: List[str] = []
    for entry in settings.get("semgrep_rule_packs") or ["semgrep-security.yaml"]:
        path = ctx.config.resolve_path(str(entry))
        if path and os.path.exists(path):
            configs.append(path)
        else:
            notes.append(f"rule pack not found: {entry}")
    registry = [str(item) for item in settings.get("semgrep_registry_packs") or []]
    if registry and settings.get("semgrep_use_registry"):
        if HttpSettings.from_config(ctx.config.section("registries")).offline:
            notes.append("offline mode: registry packs skipped")
        else:
            configs.extend(registry)
    return configs, notes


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
        status, raw, error = vuln._run_gitleaks(ctx.root, ctx.settings, ctx.timeout, ctx.config.ignore_patterns)
        return _outcome(status, raw, error, ctx)


class OsvDependencyAgent(Agent):
    name = "osv_dependencies"
    category = SECURITY
    tool = "OSV.dev + pip-audit"
    description = "Known CVEs in pinned Maven, npm and Python dependencies."

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        inventory = dependency_inventory.collect(ctx)
        manifests = inventory.manifests
        if not manifests:
            reason = (
                "no changed dependency manifests in diff"
                if ctx.changed_files is not None
                else (
                    "Siebel repository - no standard package manifest"
                    if vuln._has_siebel_marker(ctx.root, ctx.config)
                    else "no supported dependency manifests"
                )
            )
            return AgentOutcome(SKIPPED, detail=reason)

        packages, unresolved, requirements_files = inventory.packages, inventory.unresolved, inventory.requirements_files
        notes: List[str] = list(inventory.notes)
        groups: List[List[Dict[str, Any]]] = []
        statuses: List[str] = []
        errors: List[str] = []
        if packages:
            offline_db = ctx.settings.get("osv_offline_db_path")
            if offline_db:
                status, raw, error = vuln._query_osv_offline(packages, str(offline_db))
            else:
                endpoint = str(ctx.settings.get("osv_api_url", "https://api.osv.dev/v1/querybatch"))
                status, raw, error = vuln._query_osv_api(packages, endpoint, ctx.timeout)
            statuses.append(status)
            groups.append(raw)
            if error:
                errors.append(error)
        if requirements_files:
            py_exe = None if has_python_module("pip_audit") else _isolated_python(ctx)
            if py_exe or has_python_module("pip_audit"):
                status, raw, error = vuln._pip_audit_findings(requirements_files, ctx.timeout, python_executable=py_exe)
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
        if not (find_executable(command) or find_executable("dependency-check.sh") or find_executable("dependency-check.bat")):
            return "dependency-check CLI not found on PATH"
        if not find_executable("java"):
            return "Java runtime not found (required by Dependency-Check)"
        if os.environ.get("CRAGENT_DEPENDENCY_CHECK_CACHE_ONLY") == "1":
            data_dir = os.environ.get("CRAGENT_DEPENDENCY_CHECK_DATA")
            try:
                updated = float((Path(data_dir) / ".cragent-updated").read_text(encoding="utf-8")) if data_dir else 0
            except (OSError, ValueError):
                updated = 0
            if not math.isfinite(updated) or not updated or time.time() - updated > 3 * 24 * 60 * 60 or updated > time.time() + 300:
                return "NVD cache unavailable or outdated; background keyless cache update must complete"
        return None

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        status, raw, error = vuln._run_dependency_check(ctx.root, ctx.config, ctx.settings)
        if status == "skipped":
            return AgentOutcome(SKIPPED, detail="no supported dependency manifests")
        return _outcome(status, raw, error, ctx)


def _registry_metadata(ctx: ScanContext) -> RegistryMetadata:
    def build() -> RegistryMetadata:
        reg_cfg = ctx.config.section("registries")
        http_settings = HttpSettings.from_config(reg_cfg)
        endpoints = RegistryEndpoints.from_config(reg_cfg)
        return RegistryMetadata(CachingHttpClient(http_settings), endpoints)

    return ctx.memo("registry_metadata", build)


class DependencyLifecycleAgent(Agent):
    name = "dependency_lifecycle"
    category = SECURITY
    tool = "Package registries + endoflife.date"
    description = "Deprecated, yanked, inactive, or relocated packages and end-of-life frameworks and runtimes."

    def enabled(self, ctx: ScanContext) -> bool:
        return bool(ctx.config.section("lifecycle").get("enabled", True)) and bool(
            ctx.settings.get("lifecycle_enabled", True)
        )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        section = ctx.config.section("lifecycle")
        policy_path = ctx.config.resolve_path(section.get("policy_file") or "lifecycle-policy.yaml")
        policy = LifecyclePolicy.load(policy_path)
        metadata = _registry_metadata(ctx)
        workers = HttpSettings.from_config(ctx.config.section("registries")).max_workers
        checker = LifecycleChecker(policy, metadata, max_workers=workers)

        inventory = dependency_inventory.collect(ctx)
        pkg_result = checker.check_packages(inventory.packages) if inventory.packages else LifecycleResult()
        rt_result = checker.check_runtimes(ctx.root, ctx.config.ignore_patterns)
        npm_packages = {item["name"].lower() + "@" + item["version"] for item in inventory.packages
                        if item["ecosystem"].lower() == "npm"}
        unique_packages = {(item["ecosystem"].lower(), item["name"].lower(), item["version"])
                           for item in inventory.packages}
        deprecated_available = bool(
            policy.enabled("npm_deprecated") and npm_packages and not inventory.unresolved
            and not pkg_result.errors and pkg_result.checked == len(unique_packages)
            and not HttpSettings.from_config(ctx.config.section("registries")).offline
        )
        deprecated_detail = (f"{len(npm_packages)} resolved npm package(s) checked for deprecation"
                             if deprecated_available else
                             "npm deprecation coverage incomplete: check resolved versions, registry access and policy")
        checks = {"deprecated_packages": {"available": deprecated_available, "detail": deprecated_detail}}

        if not inventory.packages and rt_result.checked == 0 and not rt_result.errors:
            return AgentOutcome(SKIPPED, detail="no supported dependency manifests or runtime declarations", checks=checks)

        findings = pkg_result.findings + rt_result.findings
        errors = pkg_result.errors + rt_result.errors
        notes = pkg_result.notes + rt_result.notes
        checked_total = pkg_result.checked + rt_result.checked

        if errors:
            status = PARTIAL if (findings or checked_total > len(errors)) else ERROR
        else:
            status = COMPLETE

        detail_parts = [f"{pkg_result.checked} package(s) checked", f"{rt_result.checked} runtime(s) checked"]
        detail_parts.extend(notes)
        if errors:
            detail_parts.append("; ".join(errors[:5]))
        return AgentOutcome(status, findings, detail="; ".join(detail_parts), checks=checks)


class AccessControlAgent(Agent):
    name = "access_control"
    category = SECURITY
    tool = "built-in access-control rules"
    description = "Missing endpoint authorization, public state-changing routes, disabled method security and IDOR."

    def enabled(self, ctx: ScanContext) -> bool:
        return bool(ctx.config.section("access_control").get("enabled", True)) and bool(
            ctx.settings.get("access_control_enabled", True)
        )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        supported = [f for f in ctx.files if f.language in ("java", "python", "javascript")]
        if not supported:
            return AgentOutcome(SKIPPED, detail="no Java, Python or JavaScript/TypeScript source files")
        findings, scanned = access_control.scan_files(supported)
        return AgentOutcome(COMPLETE, findings, detail=f"{scanned} source file(s) examined")


class DependencyPolicyAgent(Agent):
    name = "dependency_policy"
    category = SECURITY
    tool = "Dependency policy + registries"
    description = "Banned packages and SPDX license compliance checks against dependency-policy.yaml."

    def enabled(self, ctx: ScanContext) -> bool:
        return bool(ctx.config.section("dependency_policy").get("enabled", True)) and bool(
            ctx.settings.get("dependency_policy_enabled", True)
        )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        policy = DependencyPolicy.from_config(ctx.config)
        if policy is None:
            return AgentOutcome(SKIPPED, detail="dependency policy disabled")
        inventory = dependency_inventory.collect(ctx)
        if not inventory.packages:
            return AgentOutcome(SKIPPED, detail="no pinned dependencies to evaluate")
        metadata = _registry_metadata(ctx)
        workers = HttpSettings.from_config(ctx.config.section("registries")).max_workers
        evaluator = DependencyPolicyEvaluator(policy, metadata, max_workers=workers)
        result = evaluator.evaluate(inventory.packages)

        if result.errors:
            status = PARTIAL if (result.findings or result.checked > len(result.errors)) else ERROR
        else:
            status = COMPLETE

        detail_parts = [f"{result.checked} package(s) evaluated"]
        detail_parts.extend(result.notes)
        if result.errors:
            detail_parts.append("; ".join(result.errors[:5]))
        return AgentOutcome(status, result.findings, detail="; ".join(detail_parts))


class SourceIpAgent(Agent):
    name = "source_ip"
    category = SECURITY
    tool = "built-in IP rules"
    description = "Copyleft SPDX identifiers, GPL/LGPL license headers, and third-party copyright notices in source files."

    def enabled(self, ctx: ScanContext) -> bool:
        return bool(ctx.config.section("source_ip").get("enabled", True)) and bool(
            ctx.settings.get("source_ip_enabled", True)
        )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        if not ctx.files:
            return AgentOutcome(SKIPPED, detail="no source files to inspect")
        owners = ctx.config.section("source_ip").get("allowed_copyright_owners") or []
        findings, scanned = source_ip.scan_files(ctx.files, allowed_copyright_owners=owners)
        if not scanned:
            return AgentOutcome(SKIPPED, detail="no eligible source files for IP check")
        eligible = sum(source_ip._is_eligible(ref) for ref in ctx.files)
        status = COMPLETE if scanned == eligible else PARTIAL
        return AgentOutcome(status, findings, detail=f"{scanned}/{eligible} eligible source file(s) inspected")


class OsvScannerAgent(Agent):
    name = "osv_scanner"
    category = SECURITY
    tool = "osv-scanner"
    description = "Polyglot lockfile vulnerability scan via Google's osv-scanner CLI (Go, Rust, PHP, Ruby, npm, PyPI)."
    enabled_setting = "osv_scanner_enabled"

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        command = str(ctx.settings.get("osv_scanner_command", "osv-scanner"))
        return None if find_executable(command) else "osv-scanner CLI not found on PATH"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        command = str(ctx.settings.get("osv_scanner_command", "osv-scanner"))
        offline = HttpSettings.from_config(ctx.config.section("registries")).offline
        manifests = vuln._discover_manifests(ctx.root, ctx.config)
        if ctx.changed_files is not None:
            changed = set(ctx.changed_files)
            manifests = [item for item in manifests if item in changed]
        status, findings, detail = cli_scanners.run_osv_with_npm_resolution(
            ctx.root, command, ctx.timeout, manifests, offline=offline,
        )
        return AgentOutcome(status, findings, detail)


class OpenSsfScorecardAgent(Agent):
    name = "openssf_scorecard"
    category = SECURITY
    tool = "OpenSSF Scorecard"
    description = "GitHub repository security posture (branch protection, pinned actions, SECURITY.md)."
    enabled_setting = "openssf_scorecard_enabled"

    def unavailable_reason(self, ctx: ScanContext) -> Optional[str]:
        command = str(ctx.settings.get("openssf_scorecard_command", "scorecard"))
        return None if find_executable(command) else "scorecard CLI not found on PATH"

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        command = str(ctx.settings.get("openssf_scorecard_command", "scorecard"))
        min_score = int(ctx.settings.get("openssf_scorecard_min_score", 7))
        status, findings, detail = cli_scanners.run_openssf_scorecard(ctx.root, command, ctx.timeout, min_score=min_score)
        return AgentOutcome(status, findings, detail)
