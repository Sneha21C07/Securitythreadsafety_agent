"""Fix advisor: makes every finding say where it is (file, line, link) and what to do about it."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Pattern, Tuple
from urllib.parse import quote

from cragent.engine.response_model import PERFORMANCE, SECURITY, THREAD_SAFETY, StandardFinding

# First match wins, so specific patterns come before broad ones. Matched against "RULE_ID TITLE" (upper-cased,
# punctuation folded to spaces) so Bandit/Semgrep ids without keywords still match on their title.
_HINTS: Tuple[Tuple[Pattern[str], str], ...] = tuple((re.compile(pattern), advice) for pattern, advice in (
    (r"\bCSRF\b", "Keep CSRF protection enabled for state-changing endpoints that rely on cookie or session auth."),
    (r"\bCORS\b", "Restrict allowed origins to an explicit list and never combine a wildcard origin with credentials."),
    (r"\bSQL", "Use parameterized queries / prepared statements (or ORM bind parameters); never concatenate "
               "untrusted input into SQL."),
    (r"\b(SECRETS?|CREDENTIALS?|PASSWORD|PASSWD|API ?KEY|PRIVATE KEY|TOKEN|GITLEAKS|HARDCODED)\b",
     "Remove the value from source control, rotate it, and load it at runtime from a secret manager or "
     "environment variable."),
    (r"\b(XSS|INNERHTML|OUTERHTML|UNSAFE HTML|DANGEROUSLYSETINNERHTML|DOCUMENT WRITE)\b",
     "Encode output for its HTML context or sanitize with a vetted library (e.g. DOMPurify); avoid raw HTML sinks."),
    (r"\b(DESERIALI[SZ]\w*|PICKLE|MARSHAL|UNSAFE YAML|YAML LOAD)\b",
     "Do not deserialize untrusted data; use safe loaders (yaml.safe_load, JSON) or an allow-list of types."),
    (r"\b(XXE|EXTERNAL ENTIT\w*|DTD)\b", "Disable DTDs and external entity resolution on the XML parser "
                                          "(or use defusedxml)."),
    (r"\bSSRF\b", "Validate outbound URLs against an allow-list of hosts and block internal address ranges."),
    (r"\b(PATH TRAVERSAL|TRAVERSAL|ZIP SLIP)\b", "Canonicalize the path and verify it stays inside the allowed base "
                                                 "directory before using it."),
    (r"\bREDIRECT\b", "Validate redirect targets against an allow-list of relative paths or trusted hosts."),
    (r"\b(SSL|TLS|CERT\w*|HOSTNAME VERIF\w*|VERIFY FALSE|TRUST ?ALL)\b",
     "Keep certificate and hostname validation enabled; configure a trust store instead of disabling checks."),
    (r"\b(INSECURE RANDOM|RANDOM|PRNG)\b", "Use a cryptographically secure generator (SecureRandom, secrets, "
                                           "crypto.getRandomValues) for security-sensitive values."),
    (r"\b(MD5|SHA1|WEAK CRYPTO|WEAK HASH|WEAK CIPHER|ECB)\b",
     "Use a modern algorithm (AES-GCM, SHA-256+, bcrypt/argon2 for passwords) from a maintained crypto library."),
    (r"\b(EXECUTOR\w*|THREAD ?POOL)\b", "Bound the pool and its queue, and shut it down on application stop "
                                         "(try-with-resources, @PreDestroy or shutdown()/awaitTermination())."),
    (r"\b(SHELL|COMMAND INJECTION|OS SYSTEM|SUBPROCESS|EVAL|EXEC|CODE INJECTION|CODE EXECUTION)\b",
     "Avoid shells and dynamic evaluation; pass arguments as a list and validate them against an allow-list."),
    (r"\b(IDOR|AUTHZ|AUTHORI[SZ]ATION|PERMITALL|ACCESS CONTROL)\b",
     "Enforce authorization on the endpoint and verify the caller owns the requested resource."),
    (r"\b(IN LOGS?|SENSITIVE LOG\w*|LOGGING SECRETS?)\b", "Do not log secrets or personal data; mask sensitive "
                                                           "fields before logging."),
    (r"N\+1|\bN PLUS ONE\b", "Batch the DB/API call outside the loop (bulk fetch, IN clause or cache)."),
    (r"\b(DEADLOCK|LOCK ORDER\w*)\b", "Acquire locks in one consistent global order and keep critical sections short."),
    (r"\b(LAZY\w*|DOUBLE CHECKED|DCL)\b", "Use the holder-class idiom, a volatile field with double-checked locking, "
                                           "or eager initialization."),
    (r"\b(BLOCKING|EVENT LOOP)\b", "Move blocking I/O off the event loop / reactive thread (async client, "
                                   "boundedElastic scheduler or run_in_executor)."),
    (r"\b(BANNED|DISALLOWED PACKAGE)\b", "Replace the package with the approved alternative listed in "
                                         "dependency-policy.yaml."),
    (r"\b(LICEN[CS]E|GPL|LGPL|AGPL|COPYLEFT|SPDX|COPYRIGHT)\b",
     "Confirm the license with legal, or replace the component/code with a permissively licensed alternative."),
    (r"\b(DEPRECATED|END OF LIFE|EOL|YANKED|UNMAINTAINED|INACTIVE|RELOCATED)\b",
     "Migrate to a supported version or a maintained replacement before it stops receiving security fixes."),
    (r"\b(SHARED|MUTABLE|RACE|NON ATOMIC|UNSYNCHRONI[SZ]ED|WITHOUT SYNCHRONI[SZ]ATION)\b",
     "Guard the shared state (synchronized/Lock), switch to thread-safe types (ConcurrentHashMap, Atomic*) "
     "or make it immutable / request-scoped."),
))

_CATEGORY_DEFAULTS = {
    SECURITY: "Validate and encode untrusted input at this location and apply the OWASP guidance for the rule.",
    THREAD_SAFETY: "Make the shared state immutable, confine it to one thread, or guard every access with the "
                   "same lock.",
    PERFORMANCE: "Move expensive work out of the hot path/loop, batch I/O, and reuse heavyweight objects.",
}
_GENERIC_ADVICE = {"", "review and remediate", "review and remediate this security finding", "fix", "n/a"}


def _normalize(text: str) -> str:
    return re.sub(r"[^A-Z0-9+]+", " ", str(text or "").upper()).strip()


def _is_weak(finding: StandardFinding) -> bool:
    advice = re.sub(r"[\s.]+$", "", (finding.remediation or "").strip().lower())
    return advice in _GENERIC_ADVICE or _normalize(advice) == _normalize(finding.title)


def suggest(finding: StandardFinding) -> str:
    """Return the scanner's remediation, or a rule/category based suggestion when the scanner gave none."""
    if not _is_weak(finding):
        return finding.remediation.strip()
    if finding.is_package:
        fixed = finding.metadata.get("fixed_version")
        installed = finding.metadata.get("installed_version")
        if fixed:
            return f"Upgrade {finding.file} from {installed or 'the current version'} to {fixed} or later."
        return f"Review the advisory for {finding.file} and upgrade to a non-affected version or replace the package."
    haystack = _normalize(f"{finding.rule_id} {finding.title}")
    for pattern, advice in _HINTS:
        if pattern.search(haystack):
            return advice
    return _CATEGORY_DEFAULTS.get(finding.category, "Review the code at this location and remediate.")


def _blob_url(target: Dict[str, Any], path: str, line: Optional[int]) -> Optional[str]:
    repository, commit = target.get("repository"), target.get("commit")
    clean = (path or "").replace("\\", "/").lstrip("/")
    if not (repository and commit and clean) or ".." in clean.split("/"):
        return None
    anchor = f"#L{line}" if line else ""
    return f"https://github.com/{repository}/blob/{commit}/{quote(clean, safe='/')}{anchor}"


def where(finding: StandardFinding, target: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve a finding to a reviewable location; dependency findings point at their manifest."""
    if finding.is_package:
        manifest = str(finding.metadata.get("manifest") or "")
        return {
            "file": manifest or None,
            "line": None,
            "package": finding.file,
            "location": f"{manifest} ({finding.file})" if manifest else finding.file,
            "url": _blob_url(target, manifest, None) if manifest else None,
        }
    return {
        "file": finding.file or None,
        "line": finding.line,
        "location": finding.location,
        "url": _blob_url(target, finding.file, finding.line),
    }


def enrich(findings: List[StandardFinding], target: Dict[str, Any]) -> None:
    """Fill weak remediation in place and attach ``metadata['where']`` to every finding."""
    for finding in findings:
        finding.remediation = suggest(finding)
        finding.metadata["where"] = where(finding, target)
