"""Configuration hardening rules: Spring Boot application properties/YAML and Dockerfiles."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from cragent.scanner.vulnerability import _is_ignored, _is_test_file

SECURITY, PERFORMANCE = "Security", "Performance"

_SPRING_CONFIG = re.compile(r"^(?:application|bootstrap)(?:[-.][\w.-]+)?\.(?:properties|ya?ml)$", re.IGNORECASE)
_SECRET_KEY = re.compile(r"(?:password|passwd|pwd|secret|secretkey|apikey|token|credentials?|privatekey|clientsecret|accesskey)$")
_PLACEHOLDER = re.compile(r"^(?:\$\{[^}]*\}|\{cipher\}.*|ENC\(.*\)|<[^>]*>|\*+|changeme|none|null|)$", re.IGNORECASE)
_SENSITIVE_ACTUATORS = re.compile(r"\*|\b(?:env|heapdump|threaddump|configprops|beans|mappings|shutdown|loggers|jolokia)\b")
_INSECURE_DB_URL = re.compile(r"useSSL=false|sslmode=disable|encrypt=false|trustServerCertificate=true", re.IGNORECASE)

Finding = Dict[str, Any]


def _normalize(key: str) -> str:
    return re.sub(r"[-_]", "", key.lower())


def _finding(file: str, line: int, category: str, severity: str, rule: str, title: str, remediation: str) -> Finding:
    return {"file": file, "line": line, "category": category, "severity": severity,
            "rule": rule, "title": title, "remediation": remediation}


def _properties(text: str) -> Iterator[Tuple[int, str, str]]:
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        match = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)$", line)
        if match:
            yield number, match.group(1), match.group(2).strip()


def _yaml(text: str) -> Iterator[Tuple[int, str, str]]:
    """Line-aware YAML flattening to dotted keys; list items are reported under their parent key."""
    stack: List[Tuple[int, str]] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if raw.strip() in ("---", "..."):
            stack = []
            continue
        content = raw.split(" #", 1)[0].rstrip()
        if not content.strip() or content.strip().startswith("#"):
            continue
        indent = len(content) - len(content.lstrip())
        stripped = content.strip()
        if stripped.startswith("- "):
            if stack:
                yield number, ".".join(key for _, key in stack), stripped[2:].strip().strip("'\"")
            continue
        match = re.match(r"([^:]+?)\s*:(?:\s+(.*))?$", stripped)
        if not match:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        key, value = match.group(1).strip().strip("'\""), (match.group(2) or "").strip()
        if value and value not in ("|", ">"):
            yield number, ".".join([*(item for _, item in stack), key]), value.strip("'\"")
        else:
            stack.append((indent, key))


def _spring_rules(relative: str, entries: Iterator[Tuple[int, str, str]]) -> List[Finding]:
    results: List[Finding] = []
    for line, key, value in entries:
        normalized = _normalize(key)
        lowered = value.lower()
        last = normalized.rsplit(".", 1)[-1]
        if _SECRET_KEY.search(last) and not _PLACEHOLDER.match(value.strip()) and len(value) >= 4:
            results.append(_finding(
                relative, line, SECURITY, "High", "CFG-PLAINTEXT-SECRET",
                f"Plaintext secret in configuration ({key})",
                "Reference an environment variable or secret manager (${DB_PASSWORD}) and rotate the exposed value."))
        elif normalized.endswith("management.endpoints.web.exposure.include") and _SENSITIVE_ACTUATORS.search(lowered):
            results.append(_finding(
                relative, line, SECURITY, "High", "CFG-ACTUATOR-EXPOSED",
                f"Sensitive actuator endpoints exposed over HTTP ({value})",
                "Expose only health/info publicly; put other endpoints behind authentication on a management port."))
        elif normalized.endswith("management.endpoint.shutdown.enabled") and lowered == "true":
            results.append(_finding(
                relative, line, SECURITY, "High", "CFG-ACTUATOR-SHUTDOWN",
                "Actuator shutdown endpoint enabled", "Disable the shutdown endpoint in deployed environments."))
        elif normalized.endswith("h2.console.enabled") and lowered == "true":
            results.append(_finding(
                relative, line, SECURITY, "High", "CFG-H2-CONSOLE",
                "H2 web console enabled (remote code execution risk)", "Enable the H2 console only in a local dev profile."))
        elif normalized.endswith(("showvalues", "showdetails")) and lowered == "always":
            results.append(_finding(
                relative, line, SECURITY, "Low", "CFG-ACTUATOR-DETAILS",
                f"Actuator reveals internal values/details to every caller ({key})",
                "Use 'when-authorized' (or 'never') instead of 'always'."))
        elif normalized.endswith(("server.error.includestacktrace", "server.error.includeexception")) \
                and lowered in ("always", "true"):
            results.append(_finding(
                relative, line, SECURITY, "Medium", "CFG-ERROR-DETAILS",
                "Stack traces/exception details returned in HTTP error responses",
                "Set server.error.include-stacktrace=never and include-exception=false."))
        elif normalized.endswith("url") and _INSECURE_DB_URL.search(value):
            results.append(_finding(
                relative, line, SECURITY, "Medium", "CFG-INSECURE-DB-TRANSPORT",
                "Database connection explicitly disables TLS/certificate validation",
                "Enable TLS to the database and validate the server certificate."))
        elif normalized.endswith("allowedorigins") and value.strip() in ("*", "['*']", '["*"]'):
            results.append(_finding(
                relative, line, SECURITY, "Medium", "CFG-CORS-ANY-ORIGIN",
                "CORS allows any origin", "List the known front-end origins explicitly."))
        elif normalized == "debug" and lowered == "true":
            results.append(_finding(
                relative, line, SECURITY, "Low", "CFG-DEBUG-ENABLED",
                "Spring debug mode enabled", "Disable debug outside local development profiles."))
        elif normalized.endswith("logging.level.root") and lowered in ("debug", "trace"):
            results.append(_finding(
                relative, line, PERFORMANCE, "Medium", "CFG-VERBOSE-ROOT-LOGGING",
                f"Root logger at {value.upper()} floods log I/O in production",
                "Use INFO/WARN for root and raise specific packages only when diagnosing."))
        elif normalized.endswith(("jpa.showsql", "hibernate.showsql", "hibernate.formatsql")) and lowered == "true":
            results.append(_finding(
                relative, line, PERFORMANCE, "Low", "CFG-SHOW-SQL",
                "Every SQL statement is written to stdout",
                "Disable show-sql outside development; use a DEBUG logger for org.hibernate.SQL when needed."))
        elif normalized.endswith("jpa.openinview") and lowered == "true":
            results.append(_finding(
                relative, line, PERFORMANCE, "Medium", "CFG-OPEN-IN-VIEW",
                "Open-Session-in-View keeps a DB connection for the whole web request and hides N+1 lazy loads",
                "Set spring.jpa.open-in-view=false and fetch what each endpoint needs explicitly."))
    return results


def _dockerfile_rules(relative: str, text: str) -> List[Finding]:
    results: List[Finding] = []
    stages: List[str] = []
    last_user: Optional[str] = None
    last_from_line = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        upper = line.upper()
        if upper.startswith("FROM "):
            parts = line.split()
            image = parts[1] if len(parts) > 1 else ""
            if len(parts) >= 4 and parts[2].upper() == "AS":
                stages.append(parts[3].lower())
            last_user, last_from_line = None, number
            unpinned = ":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")
            if unpinned and "@sha256:" not in image and image.lower() not in stages and image.lower() != "scratch" \
                    and "$" not in image:
                results.append(_finding(
                    relative, number, SECURITY, "Low", "DOCKER-UNPINNED-BASE-IMAGE",
                    f"Base image '{image}' is not pinned to a version",
                    "Pin the base image to a specific version tag or digest."))
        elif upper.startswith("USER "):
            last_user = line.split(None, 1)[1].strip()
        elif upper.startswith("ADD ") and re.search(r"\bhttps?://", line):
            results.append(_finding(
                relative, number, SECURITY, "Medium", "DOCKER-ADD-REMOTE-URL",
                "ADD downloads a remote file without integrity verification",
                "Download with curl/wget and verify a checksum, or COPY a vetted artifact."))
        elif re.match(r"(?i)^(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)\w*(?:\s*=\s*|\s+)(?!\$)\S+", line):
            results.append(_finding(
                relative, number, SECURITY, "High", "DOCKER-SECRET-IN-IMAGE",
                "Secret value baked into an image layer (ENV/ARG)",
                "Inject secrets at runtime (orchestrator secrets) or use BuildKit --mount=type=secret."))
        if re.search(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash)\b", line):
            results.append(_finding(
                relative, number, SECURITY, "Medium", "DOCKER-CURL-PIPE-SHELL",
                "Remote script piped directly into a shell", "Download, verify the checksum, then execute."))
    if last_from_line:
        if last_user is None or last_user.split(":")[0] in ("root", "0"):
            results.append(_finding(
                relative, last_from_line, SECURITY, "Medium", "DOCKER-RUNS-AS-ROOT",
                "Final image runs as root", "Add a non-root USER in the final stage."))
    return results


def _is_dockerfile(name: str) -> bool:
    lowered = name.lower()
    return lowered.startswith(("dockerfile", "containerfile")) or lowered.endswith(".dockerfile")


def scan_repository(root: str, ignore_patterns: List[str]) -> Tuple[List[Finding], int]:
    """Return (findings, number of configuration files examined)."""
    root_path = Path(root).resolve()
    findings: List[Finding] = []
    examined = 0
    for current, directories, filenames in os.walk(root_path):
        relative_dir = Path(current).relative_to(root_path).as_posix()
        directories[:] = [
            name for name in sorted(directories)
            if not _is_ignored(f"{relative_dir}/{name}".strip("/").lstrip("./"), ignore_patterns)
        ]
        for name in sorted(filenames):
            spring, docker = _SPRING_CONFIG.match(name), _is_dockerfile(name)
            if not (spring or docker):
                continue
            relative = (Path(current) / name).relative_to(root_path).as_posix()
            if _is_ignored(relative, ignore_patterns) or _is_test_file(relative):
                continue
            try:
                text = (Path(current) / name).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            examined += 1
            if docker:
                findings.extend(_dockerfile_rules(relative, text))
            else:
                entries = _properties(text) if name.lower().endswith(".properties") else _yaml(text)
                findings.extend(_spring_rules(relative, entries))
    return findings, examined
