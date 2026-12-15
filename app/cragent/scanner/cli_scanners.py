"""Wrappers and JSON parsers for optional external CLIs: osv-scanner and OpenSSF Scorecard."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from cragent.engine.response_model import (
    COMPLETE,
    CRITICAL,
    ERROR,
    HIGH,
    LOW,
    MEDIUM,
    PARTIAL,
    SECURITY,
    SKIPPED,
    StandardFinding,
    normalize_severity,
)

_GITHUB_REMOTE_RX = re.compile(
    r"(?:^git@github\.com:|https?://(?:[^/@]+@)?github\.com/)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


def _relpath(path: str, root: str) -> str:
    if not path:
        return ""
    try:
        return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        return path.replace("\\", "/")


def _extract_fixed_version(vuln: Dict[str, Any], pkg_name: str, ecosystem: str) -> str:
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("name") and pkg["name"].lower() != pkg_name.lower():
            continue
        if pkg.get("ecosystem") and ecosystem and pkg["ecosystem"].lower() != ecosystem.lower():
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if event.get("fixed"):
                    return str(event["fixed"])
    return ""


def _osv_severity(vuln: Dict[str, Any]) -> str:
    db_spec = vuln.get("database_specific") or {}
    if db_spec.get("severity"):
        return normalize_severity(db_spec["severity"])
    for sev in vuln.get("severity") or []:
        score_str = str(sev.get("score") or "")
        try:
            score = float(score_str)
            if score >= 9.0:
                return CRITICAL
            if score >= 7.0:
                return HIGH
            if score >= 4.0:
                return MEDIUM
            return LOW
        except ValueError:
            pass
    return HIGH


def parse_osv_scanner_json(payload: Dict[str, Any], root: str) -> List[StandardFinding]:
    findings: List[StandardFinding] = []
    for result in payload.get("results") or []:
        source_path = _relpath(str((result.get("source") or {}).get("path") or ""), root)
        for pkg_entry in result.get("packages") or []:
            pkg = pkg_entry.get("package") or {}
            name = str(pkg.get("name") or "")
            version = str(pkg.get("version") or "")
            ecosystem = str(pkg.get("ecosystem") or "")
            for vuln in pkg_entry.get("vulnerabilities") or []:
                vuln_id = str(vuln.get("id") or "OSV-UNKNOWN")
                summary = str(vuln.get("summary") or vuln.get("details") or vuln_id).splitlines()[0]
                fixed = _extract_fixed_version(vuln, name, ecosystem)
                cwe_ids = list((vuln.get("database_specific") or {}).get("cwe_ids") or [])
                remediation = (
                    f"Upgrade {name} from {version} to {fixed}."
                    if fixed
                    else f"Upgrade or replace {name} ({version}); check {vuln_id} for patched versions."
                )
                findings.append(
                    StandardFinding(
                        agent="osv_scanner",
                        tool="osv-scanner",
                        category=SECURITY,
                        severity=_osv_severity(vuln),
                        rule_id=vuln_id,
                        title=f"{name} ({version}): {summary}"[:300],
                        file=name or source_path,
                        remediation=remediation,
                        metadata={
                            "installed_version": version,
                            "fixed_version": fixed,
                            "ecosystem": ecosystem,
                            "manifest": source_path,
                            "cwe": cwe_ids,
                        },
                    )
                )
    return findings


def run_osv_scanner(
    root: str,
    command: str,
    timeout: int,
    *,
    offline: bool = False,
) -> Tuple[str, List[StandardFinding], str]:
    cmd = [command, "--format", "json", "-r"]
    if offline:
        cmd.append("--offline")
    cmd.append(root)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ERROR, [], f"osv-scanner timed out after {timeout}s"
    except OSError as exc:
        return ERROR, [], f"osv-scanner failed to start: {exc}"

    if proc.returncode == 128:
        return SKIPPED, [], "no supported lockfiles found by osv-scanner"

    raw = (proc.stdout or "").strip()
    if not raw:
        if proc.returncode == 0:
            return COMPLETE, [], "0 vulnerabilities found"
        return ERROR, [], (proc.stderr or f"osv-scanner exited with status {proc.returncode}")[:500]

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return ERROR, [], f"invalid JSON from osv-scanner: {exc}"

    findings = parse_osv_scanner_json(payload, root)
    if proc.returncode not in (0, 1):
        return ERROR, findings, (proc.stderr or f"osv-scanner exited with status {proc.returncode}")[:500]
    return COMPLETE, findings, f"{len(findings)} vulnerability finding(s)"


def run_osv_with_npm_resolution(
    root: str, command: str, timeout: int, manifests: List[str], *, offline: bool = False,
) -> Tuple[str, List[StandardFinding], str]:
    status, findings, detail = run_osv_scanner(root, command, min(timeout, 60), offline=offline)
    root_path = Path(root).resolve()
    known = {Path(item).as_posix().lower() for item in manifests}
    candidates = []
    for relative in manifests:
        path = Path(relative)
        if path.name.lower() != "package.json":
            continue
        if any((path.parent / lock).as_posix().lower() in known for lock in
               ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")):
            continue
        candidates.append(relative)
    if not candidates:
        return status, findings, detail
    if offline:
        return PARTIAL, findings, f"{detail}; unlocked manifests not resolved in offline mode"
    npm = shutil.which("npm")
    if not npm:
        return PARTIAL, findings, f"{detail}; npm unavailable; unlocked manifests not evaluated"

    notes = []
    deadline = time.monotonic() + min(timeout, 150)
    for relative in candidates[:3]:
        remaining = deadline - time.monotonic()
        if remaining <= 1:
            notes.append("temporary npm resolution time budget exhausted")
            break
        try:
            source = (root_path / relative).resolve()
            source.relative_to(root_path)
            if source.stat().st_size > 1048576:
                raise ValueError("manifest exceeds size limit")
            data = json.loads(source.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("invalid npm manifest")
            safe = {"name": "cragent-resolution", "version": "1.0.0", "private": True}
            omitted = 0
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                entries = data.get(section) or {}
                if not isinstance(entries, dict):
                    raise ValueError("invalid dependency section")
                safe[section] = {}
                for name, spec in entries.items():
                    if (isinstance(name, str) and re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name)
                            and isinstance(spec, str) and re.fullmatch(r"[0-9a-zA-Z.*+<>=~^| -]+", spec)
                            and len(spec) <= 200):
                        safe[section][name] = spec
                    else:
                        omitted += 1
            if not any(safe[section] for section in ("dependencies", "devDependencies", "optionalDependencies")):
                notes.append(f"{relative}: no supported npm version ranges")
                continue
            with tempfile.TemporaryDirectory(prefix="cragent-npm-") as temporary:
                directory = Path(temporary)
                env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP")
                       if key in os.environ}
                env.update({"HOME": temporary, "USERPROFILE": temporary,
                            "NPM_CONFIG_USERCONFIG": str(directory / "user.npmrc"),
                            "NPM_CONFIG_GLOBALCONFIG": str(directory / "global.npmrc"),
                            "NPM_CONFIG_REGISTRY": "https://registry.npmjs.org/",
                            "NPM_CONFIG_CACHE": str(directory / "cache")})
                completed = None
                for _ in range(6):
                    remaining = deadline - time.monotonic()
                    if remaining <= 1:
                        break
                    (directory / "package.json").write_text(json.dumps(safe), encoding="utf-8")
                    completed = subprocess.run(
                        [npm, "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund",
                         "--legacy-peer-deps", "--fetch-retries=1", "--fetch-timeout=20000"],
                        cwd=temporary, env=env, capture_output=True, text=True,
                        timeout=min(remaining, 60), check=False,
                    )
                    if completed.returncode == 0:
                        break
                    output = (completed.stderr or "") + "\n" + (completed.stdout or "")
                    missing = re.search(r"No matching version found for\s+((?:@[^/\s]+/)?[^@\s]+)@", output)
                    registry = re.search(r"https://registry\.npmjs\.org/([^\s?]+)", output)
                    name = missing.group(1) if missing else unquote(registry.group(1)).rstrip("/") if registry else ""
                    if not re.search(r"\b(?:E404|ETARGET)\b", output):
                        break
                    sections = [section for section in ("dependencies", "devDependencies", "optionalDependencies")
                                if name in safe[section]]
                    if not sections:
                        break
                    for section in sections:
                        del safe[section][name]
                    omitted += 1
                if completed is None:
                    notes.append(f"{relative}: npm resolution time budget exhausted")
                    continue
                if completed.returncode != 0 or not (directory / "package-lock.json").is_file():
                    code = re.search(r"\b(E404|ETARGET|E401|E403|ERESOLVE|ENOTFOUND|ECONNRESET|ETIMEDOUT)\b",
                                     (completed.stderr or "") + "\n" + (completed.stdout or ""))
                    notes.append(f"{relative}: npm resolution failed" + (f" ({code.group(1)})" if code else ""))
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 1:
                    notes.append(f"{relative}: temporary lockfile scan timed out")
                    continue
                resolved_status, resolved_findings, _ = run_osv_scanner(
                    temporary, command, min(remaining, 30), offline=False,
                )
                if resolved_status not in (COMPLETE,):
                    notes.append(f"{relative}: temporary lockfile scan {resolved_status}")
                    continue
                for finding in resolved_findings:
                    finding.metadata["manifest"] = relative
                    finding.metadata["version_provenance"] = "temporary_resolution"
                    finding.title = f"Potential (version resolved at scan time): {finding.title}"[:300]
                findings.extend(resolved_findings)
                notes.append(f"{relative}: temporary resolution; deployed versions unconfirmed"
                             + (f"; {omitted} unsupported dependencies omitted" if omitted else ""))
        except subprocess.TimeoutExpired:
            notes.append(f"{relative}: temporary npm resolution timed out")
        except (OSError, ValueError, TypeError):
            notes.append(f"{relative}: temporary npm resolution unavailable")
    if len(candidates) > 3:
        notes.append(f"{len(candidates) - 3} unlocked manifests not evaluated (limit 3)")
    return PARTIAL, findings, "; ".join([detail, *notes])


def extract_github_repo(root: str) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", root, "config", "--get", "remote.origin.url"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    url = (proc.stdout or "").strip()
    match = _GITHUB_REMOTE_RX.match(url)
    return match.group(1) if match else None


def parse_scorecard_json(payload: Dict[str, Any], min_score: int = 7) -> List[StandardFinding]:
    findings: List[StandardFinding] = []
    for check in payload.get("checks") or []:
        score = check.get("score")
        if not isinstance(score, (int, float)) or score < 0 or score >= min_score:
            continue
        name = str(check.get("name") or "Unknown")
        reason = str(check.get("reason") or "").strip()
        doc = check.get("documentation") or {}
        doc_short = str(doc.get("short") or "").strip()
        doc_url = str(doc.get("url") or "").strip()
        severity = HIGH if score <= 2 else (MEDIUM if score <= 5 else LOW)
        rule_id = f"SCORECARD-{re.sub(r'[^A-Za-z0-9]+', '_', name).strip('_').upper()}"
        remediation = doc_short or f"Improve OpenSSF Scorecard check '{name}' (score {score}/10)."
        if doc_url:
            remediation = f"{remediation} ({doc_url})"
        findings.append(
            StandardFinding(
                agent="openssf_scorecard",
                tool="OpenSSF Scorecard",
                category=SECURITY,
                severity=severity,
                rule_id=rule_id,
                title=f"OpenSSF Scorecard {name} ({score}/10): {reason}"[:300],
                file=".github",
                remediation=remediation,
                metadata={"score": score, "check": name, "doc_url": doc_url},
            )
        )
    return findings


def run_openssf_scorecard(
    root: str,
    command: str,
    timeout: int,
    *,
    min_score: int = 7,
) -> Tuple[str, List[StandardFinding], str]:
    repo = extract_github_repo(root)
    if not repo:
        return SKIPPED, [], "target is not a GitHub repository with remote.origin.url"
    if not (os.environ.get("GITHUB_AUTH_TOKEN") or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")):
        return SKIPPED, [], "GITHUB_AUTH_TOKEN / GITHUB_TOKEN not set for OpenSSF Scorecard"

    env = os.environ.copy()
    if not env.get("GITHUB_AUTH_TOKEN"):
        env["GITHUB_AUTH_TOKEN"] = env.get("GITHUB_TOKEN") or env.get("GH_TOKEN") or ""

    try:
        proc = subprocess.run(
            [command, "--repo", f"github.com/{repo}", "--format", "json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ERROR, [], f"scorecard timed out after {timeout}s"
    except OSError as exc:
        return ERROR, [], f"scorecard failed to start: {exc}"

    if proc.returncode != 0:
        return ERROR, [], (proc.stderr or proc.stdout or f"scorecard exited with status {proc.returncode}")[:500]

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return ERROR, [], f"invalid JSON from scorecard: {exc}"

    findings = parse_scorecard_json(payload, min_score=min_score)
    overall = payload.get("score")
    detail = f"repo {repo} overall {overall}/10" if overall is not None else f"repo {repo}"
    return COMPLETE, findings, detail
