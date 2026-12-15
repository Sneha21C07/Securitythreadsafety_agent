"""Fix advisor: makes every finding say where it is (file, line, link) and what to do about it.

Advice is ordered: a direct code-level fix or configuration workaround first; a package/version update last.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Pattern, Tuple
from urllib.parse import quote

from cragent.engine.response_model import (
    PERFORMANCE,
    SECURITY,
    THREAD_SAFETY,
    TYPE_DEPENDENCY_CVE,
    TYPE_LIFECYCLE,
    StandardFinding,
)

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

# Workarounds for vulnerable dependencies, matched against the advisory id/title/CWE. They come before any upgrade.
_CWE_WORDS = {
    "CWE-22": "TRAVERSAL", "CWE-78": "COMMAND INJECTION", "CWE-79": "XSS", "CWE-89": "SQL", "CWE-94": "CODE INJECTION",
    "CWE-200": "INFORMATION EXPOSURE", "CWE-400": "DENIAL OF SERVICE", "CWE-502": "DESERIALIZATION",
    "CWE-601": "REDIRECT", "CWE-611": "XXE", "CWE-770": "DENIAL OF SERVICE", "CWE-917": "JNDI",
    "CWE-918": "SSRF", "CWE-1321": "PROTOTYPE POLLUTION", "CWE-1333": "REDOS", "CWE-444": "REQUEST SMUGGLING",
}
_DEPENDENCY_MITIGATIONS: Tuple[Tuple[Pattern[str], str], ...] = tuple(
    (re.compile(pattern), advice) for pattern, advice in (
        (r"\b(JNDI|LOG4SHELL|LOOKUPS?)\b", "Disable message lookups (log4j2.formatMsgNoLookups=true or remove the "
                                           "JndiLookup class) and block outbound LDAP/RMI egress."),
        (r"\b(POLYMORPHIC|DEFAULT TYPING|GADGET)\b",
         "Disable polymorphic/default typing (no enableDefaultTyping, no @JsonTypeInfo(use = CLASS)) or register an "
         "allow-list PolymorphicTypeValidator."),
        (r"\bPROTOTYPE POLLUTION\b", "Reject __proto__, constructor and prototype keys in untrusted objects before "
                                     "merging/cloning them, or use Object.create(null)/Map for untrusted data."),
        (r"\b(REDOS|REGULAR EXPRESSION|REGEX)\b", "Cap the length of untrusted strings passed to the library and "
                                                  "enforce request timeouts."),
        (r"\bREQUEST SMUGGLING\b", "Reject requests with both Content-Length and Transfer-Encoding at the reverse "
                                   "proxy and normalize headers before they reach the server."),
        (r"\b(DESERIALI[SZ]\w*|PICKLE|UNSAFE YAML|YAML LOAD|SNAKEYAML)\b",
         "Do not feed untrusted data to the library's deserializer; use safe loaders (SafeConstructor, "
         "yaml.safe_load, JSON) or an allow-list of types."),
        (r"\b(XXE|EXTERNAL ENTIT\w*|DTD)\b", "Disable DTDs and external entity resolution on every XML parser "
                                             "factory that the library uses."),
        (r"\b(SSRF|SERVER SIDE REQUEST FORGERY)\b", "Validate outbound URLs against an allow-list of hosts and block "
                                                    "internal address ranges before calling the library."),
        (r"\b(TRAVERSAL|ZIP SLIP)\b", "Canonicalize file names/archive entries and reject paths that leave the "
                                      "target directory before passing them to the library."),
        (r"\b(XSS|CROSS SITE SCRIPTING)\b", "Encode or sanitize untrusted content before it is rendered through the "
                                            "library."),
        (r"\b(SQL\w*|INJECTION)\b", "Pass untrusted values only as bound parameters to the library, never inside "
                                    "query or expression strings."),
        (r"\b(REMOTE CODE|CODE EXECUTION|RCE|COMMAND)\b",
         "Make sure untrusted input cannot reach the affected API (disable the feature, validate input against an "
         "allow-list) and restrict process/network permissions."),
        (r"\bREDIRECT\b", "Validate redirect targets against an allow-list of relative paths or trusted hosts."),
        (r"\b(INFORMATION (EXPOSURE|DISCLOSURE)|SENSITIVE)\b",
         "Disable verbose error/debug output and strip sensitive headers/fields from responses produced via the "
         "library."),
        (r"\b(DENIAL OF SERVICE|DOS|RESOURCE|EXHAUSTION|ALLOCATION|RECURSION|STACK OVERFLOW)\b",
         "Enforce size, depth and rate limits plus timeouts on untrusted input before it reaches the library."),
    )
)
_UPGRADE_SENTENCE = re.compile(
    r"\b(upgrade|update to|bump|patched version|newer version|non-affected version|supported version|"
    r"latest version|or later|move to a supported)\b",
    re.IGNORECASE,
)
_LIFECYCLE_MITIGATION = ("Stop adding new usages and keep calls behind a thin adapter so the migration stays "
                         "local; watch the project's advisories until it is replaced.")


def _normalize(text: str) -> str:
    return re.sub(r"[^A-Z0-9+]+", " ", str(text or "").upper()).strip()


def _is_weak(finding: StandardFinding) -> bool:
    advice = re.sub(r"[\s.]+$", "", (finding.remediation or "").strip().lower())
    return advice in _GENERIC_ADVICE or _normalize(advice) == _normalize(finding.title)


def hint_key(finding: StandardFinding) -> Optional[int]:
    """Index of the remediation hint the finding maps to; findings sharing it describe the same kind of defect."""
    haystack = _normalize(f"{finding.rule_id} {finding.title}")
    return next((index for index, (pattern, _) in enumerate(_HINTS) if pattern.search(haystack)), None)


def _hint(finding: StandardFinding) -> str:
    key = hint_key(finding)
    if key is not None:
        return _HINTS[key][1]
    return _CATEGORY_DEFAULTS.get(finding.category, "Review the code at this location and remediate.")


def _split_upgrade(text: str) -> Tuple[str, str]:
    """(fix sentences, upgrade sentences) so version bumps can be moved to the end of the advice."""
    fix: List[str] = []
    upgrade: List[str] = []
    for sentence in re.split(r"(?<=[.!?])\s+", text.strip()):
        if sentence:
            (upgrade if _UPGRADE_SENTENCE.search(sentence) else fix).append(sentence)
    return " ".join(fix), " ".join(upgrade)


def _dependency_mitigation(finding: StandardFinding) -> str:
    cwe = " ".join(_CWE_WORDS.get(str(item).upper(), "") for item in finding.metadata.get("cwe") or [])
    haystack = _normalize(f"{finding.rule_id} {finding.title} {finding.description} {cwe}")
    for pattern, advice in _DEPENDENCY_MITIGATIONS:
        if pattern.search(haystack):
            return advice
    return (f"Check whether the code calls the affected {finding.file} API (see the triage reachability verdict); "
            "if it does, validate and size-limit untrusted input before it reaches the library or disable the "
            "affected feature.")


def _package_upgrade(finding: StandardFinding, scanner_upgrade: str) -> str:
    fixed = finding.metadata.get("fixed_version")
    installed = finding.metadata.get("installed_version")
    if fixed:
        return f"Upgrade {finding.file} from {installed or 'the current version'} to {fixed} or later."
    return scanner_upgrade or f"Upgrade {finding.file} to a non-affected version once one is published, or replace it."


def fix_plan(finding: StandardFinding) -> Dict[str, str]:
    """Ordered fix: a code-level fix first, then a configuration workaround, and any version update last."""
    scanner = "" if _is_weak(finding) else finding.remediation.strip()
    fix_text, upgrade_text = _split_upgrade(scanner)
    finding_type = finding.finding_type
    if finding_type == TYPE_DEPENDENCY_CVE:
        # Scanner text for advisories is "upgrade + advisory summary"; the summary is not a fix.
        return {"code_fix": "", "mitigation": _dependency_mitigation(finding),
                "upgrade": _package_upgrade(finding, upgrade_text)}
    if finding.is_package:
        mitigation = _LIFECYCLE_MITIGATION if finding_type == TYPE_LIFECYCLE and not fix_text else ""
        code_fix = fix_text or ("" if mitigation or upgrade_text else _hint(finding))
        return {"code_fix": code_fix, "mitigation": mitigation, "upgrade": upgrade_text}
    return {"code_fix": fix_text or _hint(finding), "mitigation": "", "upgrade": upgrade_text}


def render_plan(plan: Dict[str, str]) -> str:
    parts = [plan.get("code_fix", ""), plan.get("mitigation", "")]
    upgrade = plan.get("upgrade", "")
    if upgrade:
        parts.append(f"Version update (last step): {upgrade}" if any(parts) else upgrade)
    return " ".join(part.strip() for part in parts if part and part.strip())


def suggest(finding: StandardFinding) -> str:
    """Actionable advice: code-level fix or mitigation first; a package/version update is only mentioned last."""
    return render_plan(fix_plan(finding))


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
    """Rewrite remediation as an ordered fix and attach ``metadata['fix']`` and ``metadata['where']``."""
    for finding in findings:
        plan = fix_plan(finding)
        finding.metadata["fix"] = plan
        finding.remediation = render_plan(plan)
        finding.metadata["where"] = where(finding, target)
