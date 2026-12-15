"""Finding verification and noise filtering for cragent ``schema_version: "3.0"`` reports.

Every finding is routed in one linear pass into TRUE_POSITIVE / NEEDS_REVIEW / FALSE_POSITIVE:

* Track A (source findings): governance registry -> structural context (comments, docstrings, dead branches,
  non-production paths) -> local guard / sanitizer / static-input proofs -> calibrated confidence scoring.
* Track B (dependency findings): governance registry -> CVE subsystem reachability against a single-pass
  repository index -> direct/transitive tagging -> package-level consolidation.

Raw findings are never dropped: the original payload is preserved and filtered items carry SARIF suppressions.
"""
from __future__ import annotations

import ast
import copy
import datetime as dt
import fnmatch
import hashlib
import json
import logging
import os
import re
import tempfile
import time
import uuid
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from itertools import accumulate
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Pattern, Sequence, Set, Tuple

import yaml

from triage_layer import __version__
from triage_layer.models import (
    DIRECT_DEPENDENCY,
    FALSE_POSITIVE,
    NEEDS_REVIEW,
    SEVERITY_RANK,
    SUPPRESSION_EXTERNAL,
    SUPPRESSION_IN_SOURCE,
    TRACK_DEPENDENCY,
    TRACK_SOURCE,
    TRANSITIVE_DEPENDENCY,
    TRIAGED_SCHEMA_VERSION,
    TRUE_POSITIVE,
    UNKNOWN_DEPENDENCY_SCOPE,
    VERDICTS,
    PackageUpgradeGroup,
    Suppression,
    TriagedFinding,
    TriagedReport,
    TriageMetrics,
)

LOGGER = logging.getLogger("triage_layer")


class TriageInputError(ValueError):
    """Invalid report, rules, knowledge base or configuration (CLI exit code 2)."""


# -- policy ---------------------------------------------------------------------------------------------------------

DEFAULT_RULES_PATH = Path(__file__).with_name("cve_reachability_rules.yaml")
REPO_SUPPRESSIONS_FILE = ".cragent-suppressions.yml"
KB_SCHEMA_VERSION = "1.0"
MAX_SUPPRESSION_DAYS = 365

DEFAULT_IGNORE_PATTERNS: Tuple[str, ...] = (
    ".git/", "node_modules/", "__pycache__/", ".venv/", "venv/", "target/", "build/", "dist/",
    "*.min.js", "*.bundle.js", "generated/",
)

# Per-scanner baseline precision (probability that a raw finding is exploitable / real).
SCANNER_BASELINES: Dict[str, float] = {
    "gitleaks": 0.92,
    "semgrep": 0.74,
    "thread_safety": 0.55,
    "bandit": 0.52,
    "java_performance": 0.45,
    "hot_path_performance": 0.45,
    "ai_quality": 0.65,
    "secure_code_patterns": 0.60,
    "config_security": 0.65,
    "access_control": 0.72,
    "source_ip": 0.80,
    "osv_dependencies": 0.80,
    "osv_scanner": 0.80,
    "pip_audit": 0.80,
    "owasp_dependency_check": 0.75,
    "dependency_check": 0.75,
    "dependency_lifecycle": 0.85,
    "dependency_policy": 0.88,
    "openssf_scorecard": 0.78,
}
DEFAULT_BASELINE = 0.50
_TOOL_ALIASES = {
    "gitleaks": "gitleaks", "semgrep": "semgrep", "bandit": "bandit",
    "osv.dev + pip-audit": "osv_dependencies", "pip-audit": "pip_audit",
    "osv-scanner": "osv_scanner",
    "owasp dependency-check": "owasp_dependency_check", "cragent engine": "thread_safety",
    "cragent performance rules": "java_performance", "cragent ai-quality rules": "ai_quality",
    "built-in rules": "secure_code_patterns",
    "built-in config rules": "config_security",
    "built-in access-control rules": "access_control",
    "built-in ip rules": "source_ip",
    "package registries + endoflife.date": "dependency_lifecycle",
    "dependency policy + registries": "dependency_policy",
    "openssf scorecard": "openssf_scorecard",
}
DEPENDENCY_SCANNERS = frozenset({
    "osv_dependencies", "osv_scanner", "pip_audit",
    "owasp_dependency_check", "dependency_check",
    "dependency_lifecycle", "dependency_policy",
})

TP_THRESHOLD = 0.75
FP_THRESHOLD = 0.40
ATTACK_SURFACE_BONUS = 0.18
CORE_PACKAGE_BONUS = 0.10
INTERNAL_UTILITY_PENALTY = 0.12
STRUCTURAL_FP_CONFIDENCE = 0.05
SUBSYSTEM_UNREFERENCED_CONFIDENCE = 0.42
EXPIRED_SUPPRESSION_CONFIDENCE = 0.50

SECURITY, THREAD_SAFETY, PERFORMANCE = "Security", "Thread-Safety", "Performance"

SCORECARD_DEFAULTS: Dict[str, Any] = {
    "category_weights": {THREAD_SAFETY: 40, SECURITY: 40, PERFORMANCE: 20},
    "density_categories": [THREAD_SAFETY, PERFORMANCE],
    "severity_penalties": {
        "code": {"Critical": 15, "High": 7, "Medium": 3, "Low": 1},
        "security": {"Critical": 40, "High": 15, "Medium": 5, "Low": 1},
    },
    "penalty_budget_per_kloc": 30,
    "min_kloc": 1.0,
    # Findings outside these never cost points (they stay in the report).
    "scored_severities": ["Critical", "High", "Medium"],
    "non_scoring_types": ["Code quality", "Supply-chain posture", "License & IP compliance", "Dependency lifecycle"],
    "gate": {
        "min_overall_score": 80,
        "min_category_score": 60,
        "blocking_severities": ["Critical"],
        "fail_on_incomplete": False,
    },
}

# -- classification patterns (compiled once) ------------------------------------------------------------------------

_NONPROD_DIRS = frozenset({"test", "tests", "__tests__", "mock", "mocks", "fixture", "fixtures", "sample", "examples"})
_NONPROD_FILE_GLOBS = (
    "conftest.py", "*Test.java", "*Tests.java", "*IT.java", "*Spec.ts", "*.spec.ts", "*.spec.js",
    "*.test.ts", "*.test.js", "test_*.py", "*_test.py",
)
_SECRET_MARKERS = ("CREDENTIAL", "GITLEAKS", "SECRET", "PASSWORD", "API-KEY", "APIKEY", "TOKEN", "PRIVATE-KEY")
_PLACEHOLDER_RX = re.compile(
    r"EXAMPLE|DUMMY|CHANGEME|CHANGE_ME|localhost|127\.0\.0\.1|00000000|test_secret|placeholder"
    r"|\$\{[A-Za-z_][\w.]*(?::[^}]*)?\}|<your[-_ ][^>]*>",
    re.IGNORECASE,
)
_TEMPLATE_FILE_RX = re.compile(
    r"(?:^|/)\.env\.(?:example|sample|template|dist)$|\.(?:example|sample|template|tmpl|dist)$", re.IGNORECASE
)
_INJECTION_RULE_RX = re.compile(
    r"inject|sqli|\bsql\b|sql[-_ ]|command|cmd|\bexec|eval|code[-_ ]?execution|xss|cross[-_ ]site|dangerously"
    r"|inner[-_ ]?html|ldap|xpath|ssrf|travers|template|redirect|subprocess|shell|os[-_.]system"
    r"|\bB(?:102|307|60[2-9])\b",
    re.IGNORECASE,
)
_SINK_RX = re.compile(
    r"(?<![\w$])(executeQuery|executeUpdate|executeLargeUpdate|executemany|executescript|execute|addBatch"
    r"|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|queryForObject|queryForList"
    r"|queryForMap|queryForRowSet|queryForStream|query|batchUpdate|update|raw|execSync|execFile|exec|spawnSync"
    r"|spawn|system|popen|Popen|run|call|check_call|check_output|getoutput|eval|Function|setTimeout|setInterval"
    r"|render_template_string|lookup|search|evaluate|writeln|write|sendRedirect|redirect|getRequestDispatcher"
    r"|open|File|Paths\.get|Path\.of|FileInputStream|FileOutputStream|FileReader|FileWriter)\s*\("
)
_SANITIZER_RX = re.compile(
    r"\b(?:HtmlUtils\.htmlEscape\w*|htmlEscape\w*|escapeHtml\w*|escapeXml\w*|escapeEcmaScript|[sS]anitiz\w*"
    r"|bleach\.clean|shlex\.quote|DOMPurify(?:\.sanitize)?|Encode\.for\w+|ESAPI\.encoder|markupsafe\.escape"
    r"|html\.escape|StringEscapeUtils\.\w+|encodeURIComponent|FilenameUtils\.getName)\b"
)
_PARAMETERIZATION_RX = re.compile(
    r"\b(?:PreparedStatement|prepareStatement|NamedParameterJdbcTemplate|MapSqlParameterSource|setParameter"
    r"|setString|setInt|setLong|bindValue|bindparam)\b"
)
_STRING_TOKEN_IN_CODE_RX = re.compile(r"""(?:\b[rRbBuU]{1,2})?(?:\"\"\"[^"]*\"\"\"|'''[^']*'''|"[^"\n]*"|'[^'\n]*'|`[^`]*`)""")
_LITERAL_ONLY_RX = re.compile(r"S(?:\+?S)*")
_IDENTIFIER_REF_RX = re.compile(r"(?:(?:this|self|[A-Z][\w$]*)\.)?[A-Za-z_$][\w$]*")
# f-string prefixes are checked on the code view (string bodies blanked); ``${`` only interpolates in backticks.
_FSTRING_PREFIX_RX = re.compile(r"(?<![\w$])(?:[fF][rR]?|[rR][fF])[\"']")
_TEMPLATE_INTERPOLATION_RX = re.compile(r"`[^`]*\$\{")
_IDENT_RX = re.compile(r"[A-Za-z_$][\w$]*")
_LITERAL_KEYWORDS = frozenset({"S", "true", "false", "null", "None", "True", "False", "undefined"})

_THREAD_GUARD_EXEMPT_RX = re.compile(
    r"lock|wait|notify|blocking|async|await|event[_ ]?loop|executor|thread[_ ]?local|unjoined|check[_ ]then[_ ]act"
    r"|parallel[_ ]stream|deadlock|volatile|double[_ ]?check",
    re.IGNORECASE,
)
_THREADSAFE_TYPES = (
    r"Atomic(?:Integer|Long|Boolean|Reference)\w*|LongAdder|DoubleAdder|LongAccumulator|ConcurrentHashMap"
    r"|ConcurrentSkipList(?:Map|Set)|ConcurrentLinked(?:Queue|Deque)|ConcurrentMap|CopyOnWrite(?:ArrayList|ArraySet)"
    r"|ThreadLocal|InheritableThreadLocal|ReentrantLock|ReentrantReadWriteLock|ReadWriteLock|StampedLock"
    r"|(?:Linked|Array|Priority)BlockingQueue|BlockingQueue|Semaphore|CountDownLatch"
)
_TS_DECL_TYPE_RX = re.compile(rf"\b(?:{_THREADSAFE_TYPES})\s*(?:<[^;=(){{}}]*>)?\s+([A-Za-z_$][\w$]*)\b")
_TS_NEW_RX = re.compile(
    rf"\b([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+(?:java\.util\.concurrent\.(?:atomic\.|locks\.)?)?(?:{_THREADSAFE_TYPES})\b"
    r"|Collections\.synchronized\w+\s*\(|(?:threading\.)?(?:Lock|RLock|Semaphore|BoundedSemaphore|Condition|local)\s*\("
    r"|queue\.(?:Queue|LifoQueue|PriorityQueue)\s*\()"
)
_RECEIVER_RX = re.compile(r"(?<![\w$.])(?:this\.|self\.)?([A-Za-z_$][\w$]*)\s*\.\s*[A-Za-z_$][\w$]*\s*\(")
# Cheap substring prefilters that let most files skip the expensive whole-file regex scans.
_THREADSAFE_HINTS = ("Atomic", "Adder", "Accumulator", "Concurrent", "CopyOnWrite", "ThreadLocal", "Lock",
                     "BlockingQueue", "Semaphore", "CountDownLatch", "synchronized", "threading", "queue.",
                     "local(", "Condition(")
_INLINE_MARKER_HINTS = ("cragent:ignore", "nosec", "nosemgrep", "gitleaks:allow", "nosonar")
_GUARDED_BY_RX = re.compile(r"@GuardedBy\b")
_LOCK_ACQUIRE_RX = re.compile(r"\.\s*(?:lock|lockInterruptibly|tryLock|acquire)\s*\(")
_LOCK_RELEASE_RX = re.compile(r"\.\s*(?:unlock|release)\s*\(")
_PY_LOCK_NAME_RX = re.compile(r"(?:lock|mutex|rlock|semaphore)", re.IGNORECASE)
_IMMUTABLE_DECL_RX = re.compile(
    r"\bprivate\s+static\s+final\s+([\w$.]+)\s*(<[^;=]*>)?\s+[A-Za-z_$][\w$]*\s*(?:=\s*([^;]*))?"
)
_IMMUTABLE_TYPES = frozenset({
    "String", "int", "long", "short", "byte", "char", "boolean", "double", "float", "Integer", "Long", "Short",
    "Byte", "Character", "Boolean", "Double", "Float", "BigDecimal", "BigInteger", "Pattern", "DateTimeFormatter",
    "Duration", "Instant", "LocalDate", "LocalDateTime", "LocalTime", "ZoneId", "ZoneOffset", "UUID", "Logger",
    "Charset", "Class", "URI", "Period",
})
_IMMUTABLE_INIT_RX = re.compile(
    r"\b(?:List|Set|Map)\.(?:of|copyOf|ofEntries)\s*\(|Collections\.(?:unmodifiable|empty)\w*|Immutable\w+\.|Optional\.empty"
)

_LOOP_SENSITIVE_RULE_RX = re.compile(r"loop|n[_ ]?plus[_ ]?one|n\+1|hot[_ ]?path|iteration|polling", re.IGNORECASE)
_STREAM_RX = re.compile(
    r"\.(?:stream|parallelStream)\s*\(\s*\)|\.(?:forEach|forEachOrdered|map|flatMap|filter|peek|reduce|mapToObj"
    r"|mapToInt|mapToLong|anyMatch|allMatch|noneMatch)\s*\("
)
_LOOP_LINE_RX = re.compile(r"^\s*(?:\}\s*)?(?:for|while|do)\b")
_INIT_ANNOTATIONS = frozenset({"PostConstruct", "Bean"})

_ATTACK_SURFACE_RX = re.compile(
    r"@(?:RestController|Controller|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping"
    r"|KafkaListener|RabbitListener|JmsListener|SqsListener|WebServlet|MessageMapping|Path)\b"
    r"|@(?:app|bp|blueprint|api)\.(?:route|get|post|put|delete|patch)\b|@router\.|\bexpress\s*\(\s*\)"
)
_CORE_PACKAGE_RX = re.compile(r"/(?:auth|security|controller|controllers|api|payment|payments)/", re.IGNORECASE)
_UTILITY_PATH_RX = re.compile(r"(?:^|/)(?:util|utils|utilities|tools|scripts|cli|bin)/", re.IGNORECASE)
_UTILITY_NAME_RX = re.compile(
    r"(?:Utils?|Helpers?|Cli|CLI)\.(?:java|kt|scala|groovy)$|(?:^|/)(?:utils?|helpers?|cli|manage)\.py$"
    r"|(?:utils?|helpers?|cli)\.(?:js|ts|mjs|cjs)$"
)
_MAIN_ENTRY_RX = re.compile(
    r"\bpublic\s+static\s+void\s+main\s*\(|^if\s+__name__\s*==\s*['\"]__main__['\"]", re.MULTILINE
)
_BOOT_APP_RX = re.compile(r"@(?:SpringBootApplication|EnableAutoConfiguration)\b")

_INLINE_MARKER_RX = re.compile(
    r"cragent:ignore(?:\[([^\]]*)\])?|\bnosec\b|\bnosemgrep\b|gitleaks:allow|\bNOSONAR\b", re.IGNORECASE
)
_SNIPPET_COMMENT_RX = re.compile(r"^\s*(?://|#|/\*|\*\s|\*$)")
_FINGERPRINT_RX = re.compile(r"^[0-9a-f]{8,64}$")

# -- source lexing --------------------------------------------------------------------------------------------------

_LANGUAGE_FAMILY = {
    **{ext: "python" for ext in (".py", ".pyi")},
    **{ext: "clike" for ext in (
        ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
        ".cs", ".go", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift", ".rs", ".php", ".dart",
    )},
    **{ext: "hash" for ext in (
        ".properties", ".yml", ".yaml", ".sh", ".bash", ".rb", ".toml", ".cfg", ".ini", ".conf", ".env",
    )},
    **{ext: "xml" for ext in (".xml", ".html", ".htm", ".xhtml")},
}
_LEXERS: Dict[str, Pattern[str]] = {
    "clike": re.compile(
        r"(?P<c>/\*.*?(?:\*/|\Z)|//[^\n]*)"
        r"|(?P<s>\"\"\"(?:\\.|[^\\])*?(?:\"\"\"|\Z)|\"(?:\\.|[^\"\\\n])*\"?|'(?:\\.|[^'\\\n])*'?|`(?:\\.|[^`\\])*(?:`|\Z))",
        re.DOTALL,
    ),
    "python": re.compile(
        r"(?P<c>\#[^\n]*)"
        r"|(?P<s>(?:[rRbBuUfF]{1,2})?(?:\"\"\"(?:\\.|[^\\])*?(?:\"\"\"|\Z)|'''(?:\\.|[^\\])*?(?:'''|\Z)"
        r"|\"(?:\\.|[^\"\\\n])*\"?|'(?:\\.|[^'\\\n])*'?))",
        re.DOTALL,
    ),
    "hash": re.compile(r"(?P<c>(?:^|(?<=\s))\#[^\n]*)", re.MULTILINE),
    "xml": re.compile(r"(?P<c><!--.*?(?:-->|\Z))", re.DOTALL),
}
_NON_NEWLINE_RX = re.compile(r"[^\n]")
_BRACE_RX = re.compile(r"[{}]")
_NON_SPACE_RX = re.compile(r"\S")
_BRACELESS_DEAD_RX = re.compile(
    r"^[ \t]*(?:\}[ \t]*)?(?:else[ \t]+)?(?:if|while)[ \t]*\([ \t]*(?:false|0)[ \t]*\)[ \t]*([^\n]*)$", re.MULTILINE
)

_LEADING_ANNOTATIONS_RX = re.compile(r"^(?:@[\w$.]+(?:\s*\((?:[^()]|\([^()]*\))*\))?\s*)+")
_ANNOTATION_RX = re.compile(r"@([\w$]+)")
_DEAD_HEADER_RX = re.compile(r"^(?:else\s+)?(?:if|while)\s*\(\s*(?:false|0)\s*\)$")
_CLASS_HEADER_RX = re.compile(r"(?<![\w$.])(?:class|interface|enum|record)\s+[A-Za-z_$]")
_ANON_CLASS_HEADER_RX = re.compile(r"\bnew\s+[\w$.<>, ?]+\((?:[^()]|\([^()]*\))*\)\s*$")
_SYNC_HEADER_RX = re.compile(r"^synchronized\s*\(")
_LOOP_HEADER_RX = re.compile(r"^(?:[A-Za-z_$][\w$]*\s*:\s*)?(?:for|while|do)\b")
_METHOD_HEADER_RX = re.compile(
    r"[A-Za-z_$][\w$]*\s*\((?:[^()]|\([^()]*\))*\)\s*(?::\s*[\w$.<>?\[\], ]+)?(?:throws\s+[\w$.,\s<>]+)?$"
)

_JAVA_CONSTANT_RX = re.compile(
    r"\b(?:static\s+final|final\s+static|const\s+val|const)\s+(?:String\s+|[\w$<>]+\s+)?([A-Za-z_$][\w$]*)"
    r"\s*(?::\s*String\s*)?=\s*([^;\n]+(?:\n[^;\n]+){0,4})"
)
_PY_CONSTANT_RX = re.compile(r"^([A-Z][A-Z0-9_]*)\s*(?::[^=\n]+)?=\s*([^\n]+)$", re.MULTILINE)


def _blank_string_token(token: str) -> str:
    quote_at = next((i for i, ch in enumerate(token) if ch in "\"'`"), None)
    if quote_at is None:
        return _NON_NEWLINE_RX.sub(" ", token)
    quote = token[quote_at]
    width = 3 if token[quote_at:quote_at + 3] == quote * 3 else 1
    head = token[:quote_at + width]
    body = token[len(head):]
    tail = ""
    if len(body) >= width and body.endswith(quote * width):
        body, tail = body[:-width], quote * width
    return head + _NON_NEWLINE_RX.sub(" ", body) + tail


def lex_source(text: str, family: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Return (code view, comment spans). The code view keeps offsets: comments and string bodies become spaces."""
    lexer = _LEXERS.get(family)
    if lexer is None:
        return text, []
    pieces: List[str] = []
    comments: List[Tuple[int, int]] = []
    position = 0
    for match in lexer.finditer(text):
        start, end = match.span()
        if start == end:
            continue
        pieces.append(text[position:start])
        token = match.group()
        if match.lastgroup == "c":
            pieces.append(_NON_NEWLINE_RX.sub(" ", token))
            comments.append((start, end))
        else:
            pieces.append(_blank_string_token(token))
        position = end
    pieces.append(text[position:])
    return "".join(pieces), comments


class Block:
    """A lexical scope (method, loop, synchronized block, class, ...) with 1-based inclusive line bounds."""

    __slots__ = ("start", "end", "kind", "parent", "annotations", "synchronized", "open_line", "name")

    def __init__(self, start: int, kind: str, parent: int, annotations: Tuple[str, ...] = (),
                 synchronized: bool = False, open_line: int = 0, end: int = -1, name: str = "") -> None:
        self.start = start
        self.end = end
        self.kind = kind
        self.parent = parent
        self.annotations = annotations
        self.synchronized = synchronized
        self.open_line = open_line
        self.name = name


_CONTROL_WORDS = frozenset({"if", "else", "switch", "try", "catch", "finally", "case", "default"})
_LOOP_WORDS = frozenset({"for", "while", "do"})
_TYPE_WORDS = ("class ", "interface ", "enum ", "record ")


def _classify_header(header: str) -> Tuple[str, Tuple[str, ...], bool]:
    text = " ".join(header.split())
    annotations: Tuple[str, ...] = ()
    bare = text
    if "@" in text:
        annotations = tuple(_ANNOTATION_RX.findall(text))
        bare = _LEADING_ANNOTATIONS_RX.sub("", text).strip()
    if bare == "static":
        return "static_init", annotations, False
    words = bare.split("(", 1)[0].split(None, 1)
    first = words[0] if words else ""
    if first in _LOOP_WORDS or first in _CONTROL_WORDS:
        if first in ("if", "else", "while") and _DEAD_HEADER_RX.match(bare):
            return "dead", annotations, False
        return ("loop" if first in _LOOP_WORDS else "control"), annotations, False
    if any(word in bare for word in _TYPE_WORDS) and _CLASS_HEADER_RX.search(bare) \
            or "new " in bare and _ANON_CLASS_HEADER_RX.search(bare):
        return "class", annotations, False
    if first == "synchronized" and _SYNC_HEADER_RX.match(bare):
        return "sync", annotations, False
    if ":" in bare and _LOOP_HEADER_RX.match(bare):
        return "loop", annotations, False
    if bare.endswith(("->", "=>")):
        return ("loop" if _STREAM_RX.search(bare) else "lambda"), annotations, False
    if "(" in bare and _METHOD_HEADER_RX.search(bare):
        return "method", annotations, bool(re.search(r"\bsynchronized\b", bare.split("(", 1)[0]))
    return "block", annotations, False


def _extract_method_name(header: str) -> str:
    bare = _LEADING_ANNOTATIONS_RX.sub("", " ".join(header.split())).strip()
    head = bare.split("(", 1)[0].strip()
    if not head:
        return ""
    tokens = re.findall(r"[A-Za-z_$][\w$]*", head)
    return tokens[-1] if tokens else ""


def _header_start(code: str, brace: int) -> int:
    """Start offset of the statement owning the brace at ``brace`` (parenthesis-aware, bounded look-back)."""
    limit = max(0, brace - 1200)
    end, depth = brace, 0
    while True:
        boundary = max(code.rfind(";", limit, end), code.rfind("{", limit, end), code.rfind("}", limit, end))
        segment = code[boundary + 1 if boundary >= 0 else limit:end]
        depth += segment.count(")") - segment.count("(")
        if boundary < 0:
            return limit
        if depth <= 0:  # the boundary is outside any parenthesis (e.g. not the ';' inside a for header)
            return boundary + 1
        end = boundary


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""
_CALL_NAME_RX = re.compile(r"\b([A-Za-z_$][\w$]{2,})\s*\(")
_RETURN_LINE_RX = re.compile(r"\breturn\b")


def _try_treesitter_parser(rel_path: str):
    """Return a configured tree_sitter.Parser for Java/JS/TS if optional tree-sitter packages are installed."""
    try:
        import tree_sitter  # type: ignore[import-not-found]
    except ImportError:
        return None
    ext = os.path.splitext(rel_path)[1].lower()
    lang_obj = None
    try:
        if ext == ".java":
            import tree_sitter_java as ts_java  # type: ignore[import-not-found]
            lang_obj = tree_sitter.Language(ts_java.language())
        elif ext in (".js", ".jsx", ".mjs", ".cjs"):
            import tree_sitter_javascript as ts_js  # type: ignore[import-not-found]
            lang_obj = tree_sitter.Language(ts_js.language())
        elif ext in (".ts", ".tsx"):
            import tree_sitter_typescript as ts_ts  # type: ignore[import-not-found]
            fn = ts_ts.language_tsx if ext == ".tsx" else ts_ts.language_typescript
            lang_obj = tree_sitter.Language(fn())
    except Exception:  # noqa: BLE001
        return None
    if lang_obj is None:
        return None
    try:
        return tree_sitter.Parser(lang_obj)
    except Exception:  # noqa: BLE001
        return None


class SourceFile:
    """One source file with cached structure; built once per file and kept in the LRU cache."""

    __slots__ = (
        "rel_path", "family", "lines", "code_lines", "n", "comment_cols", "comment_only", "docstring_lines",
        "dead_lines", "blocks", "innermost", "constants", "threadsafe_names", "threadsafe_lines",
        "immutable_lines", "guarded_by_lines", "lock_acquire_lines", "lock_release_lines", "inline_markers",
        "attack_surface", "cli_entry", "parsed", "nbytes", "ast_backend",
        "sanitizer_methods", "locking_methods", "guarded_callees", "unguarded_callees",
    )

    def __init__(self, rel_path: str, text: str) -> None:
        self.rel_path = rel_path
        self.family = _LANGUAGE_FAMILY.get(os.path.splitext(rel_path)[1].lower(), "plain")
        code, comment_spans = lex_source(text, self.family)
        self.lines = text.split("\n")
        self.code_lines = code.split("\n")
        self.n = len(self.lines)
        self.nbytes = len(text) * 2
        starts = [0, *accumulate(len(line) + 1 for line in self.lines)][: self.n]

        self.comment_cols: Dict[int, List[Tuple[int, int]]] = {}
        for start, end in comment_spans:
            first, last = bisect_right(starts, start), bisect_right(starts, max(start, end - 1))
            for line in range(first, last + 1):
                line_start = starts[line - 1]
                self.comment_cols.setdefault(line, []).append(
                    (max(start, line_start) - line_start, min(end, line_start + len(self.lines[line - 1])) - line_start))
        self.comment_only = frozenset(
            line for line in self.comment_cols if 0 < line <= self.n and not self.code_lines[line - 1].strip())
        # Suppression markers only count inside comments, never inside string literals or code.
        self.inline_markers: Dict[int, Tuple[str, Optional[str]]] = {}
        lowered = text.lower()
        if any(hint in lowered for hint in _INLINE_MARKER_HINTS):
            for match in _INLINE_MARKER_RX.finditer(text):
                line = bisect_right(starts, match.start())
                if self.in_comment(line, match.start() - starts[line - 1]):
                    self.inline_markers.setdefault(line, (match.group(), match.group(1)))
        self.docstring_lines: Set[int] = set()
        self.dead_lines: Set[int] = set()
        self.blocks: List[Block] = []
        self.parsed = False
        self.ast_backend = "none"
        if self.family == "python":
            self._python_structure(text)
        elif self.family == "clike":
            if not self._treesitter_structure(text):
                self._clike_structure(code, starts)
        self.innermost = [-1] * (self.n + 2)
        for index, block in enumerate(self.blocks):  # creation order is pre-order, so inner scopes overwrite outer
            for line in range(max(1, block.start), min(self.n, block.end) + 1):
                self.innermost[line] = index

        self.constants = self._constants(text, code)
        # Per-file guard marks are computed once so per-finding checks are dictionary/bisect lookups.
        names: List[str] = []
        self.threadsafe_lines: Dict[int, str] = {}
        has_threading = any(hint in code for hint in _THREADSAFE_HINTS)
        for match in (_TS_DECL_TYPE_RX.finditer(code) if has_threading else ()):
            names.append(match.group(1))
            self.threadsafe_lines.setdefault(bisect_right(starts, match.start()),
                                             code[match.start():match.start(1)].strip())
        for match in (_TS_NEW_RX.finditer(code) if has_threading else ()):
            names.append(match.group(1))
            self.threadsafe_lines.setdefault(bisect_right(starts, match.start()),
                                             match.group().split("=", 1)[-1].strip().rstrip("(").strip())
        self.threadsafe_names = frozenset(names)
        self.immutable_lines = frozenset(
            bisect_right(starts, match.start())
            for match in (_IMMUTABLE_DECL_RX.finditer(code) if "static" in code else ())
            if (match.group(1).rsplit(".", 1)[-1] in _IMMUTABLE_TYPES and not match.group(2))
            or _IMMUTABLE_INIT_RX.search(match.group(3) or ""))
        self.guarded_by_lines = frozenset(bisect_right(starts, m.start()) for m in _GUARDED_BY_RX.finditer(code)) \
            if "@GuardedBy" in code else frozenset()
        self.lock_acquire_lines = sorted({bisect_right(starts, m.start()) for m in _LOCK_ACQUIRE_RX.finditer(code)})
        self.lock_release_lines = sorted({bisect_right(starts, m.start()) for m in _LOCK_RELEASE_RX.finditer(code)})
        surface = _ATTACK_SURFACE_RX.search(code)
        self.attack_surface = surface.group().strip() if surface else None
        self.cli_entry = bool(_MAIN_ENTRY_RX.search(text)) and not _BOOT_APP_RX.search(code)
        (self.sanitizer_methods, self.locking_methods,
         self.guarded_callees, self.unguarded_callees) = self._summarize_methods()

    def _summarize_methods(self) -> Tuple[frozenset, frozenset, frozenset, frozenset]:
        sanitizers: Set[str] = set()
        locking: Set[str] = set()
        guarded: Set[str] = set()
        unguarded: Set[str] = set()
        for block in self.blocks:
            if block.kind != "method" or not block.name:
                continue
            body_text = self.code_range(block.start, block.end)
            if _SANITIZER_RX.search(body_text) and _RETURN_LINE_RX.search(body_text):
                sanitizers.add(block.name)
            has_lock_in_body = (
                block.synchronized
                or any(b.kind == "sync" and block.start <= b.start <= block.end for b in self.blocks)
                or (_any_between(self.lock_acquire_lines, block.start, block.end)
                    and _any_between(self.lock_release_lines, block.start, block.end))
            )
            if has_lock_in_body:
                locking.add(block.name)
            for ln in range(max(1, block.start), min(self.n, block.end) + 1):
                line_code = self.code(ln)
                if not line_code:
                    continue
                is_guarded_line = any(b.kind == "sync" or (b.kind == "method" and b.synchronized) for b in self.chain(ln))
                if not is_guarded_line and _any_between(self.lock_acquire_lines, block.start, ln) \
                        and _any_between(self.lock_release_lines, ln, block.end):
                    is_guarded_line = True
                for match in _CALL_NAME_RX.finditer(line_code):
                    callee = match.group(1)
                    if callee == block.name:
                        continue
                    (guarded if is_guarded_line else unguarded).add(callee)
        return frozenset(sanitizers), frozenset(locking), frozenset(guarded), frozenset(unguarded)

    def _treesitter_structure(self, text: str) -> bool:
        parser = _try_treesitter_parser(self.rel_path)
        if parser is None:
            return False
        try:
            tree = parser.parse(text.encode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            return False
        root = tree.root_node
        pending: List[Tuple[Any, int]] = [(root, -1)]
        _TS_METHOD = {"method_declaration", "constructor_declaration", "function_declaration", "method_definition"}
        _TS_CLASS = {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"}
        _TS_LOOP = {"for_statement", "enhanced_for_statement", "for_in_statement", "while_statement", "do_statement"}
        while pending:
            node, parent = pending.pop()
            current = parent
            ntype = node.type
            kind: Optional[str] = None
            name = ""
            synchronized = False
            start = node.start_point[0] + 1
            end = node.end_point[0] + 1
            if ntype in _TS_METHOD:
                kind = "method"
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    name = text.encode("utf-8")[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="replace")
                head = text.encode("utf-8")[node.start_byte:min(node.end_byte, node.start_byte + 200)].decode("utf-8", errors="replace")
                synchronized = bool(re.search(r"\bsynchronized\b", head.split("(", 1)[0]))
            elif ntype in _TS_CLASS:
                kind = "class"
            elif ntype in _TS_LOOP:
                kind = "loop"
            elif ntype == "synchronized_statement":
                kind = "sync"
            elif ntype == "static_initializer":
                kind = "static_init"
            elif ntype == "arrow_function":
                kind = "lambda"
            if kind:
                self.blocks.append(Block(start, kind, parent, (), synchronized, open_line=start, end=end, name=name))
                current = len(self.blocks) - 1
            pending.extend((child, current) for child in reversed(node.children))
        self.parsed = True
        self.ast_backend = "tree-sitter"
        return True

    # structure builders
    def _clike_structure(self, code: str, starts: List[int]) -> None:
        stack: List[int] = []
        for match in _BRACE_RX.finditer(code):
            position = match.start()
            if match.group() == "{":
                header_start = _header_start(code, position)
                first = _NON_SPACE_RX.search(code, header_start, position)
                start_offset = first.start() if first else position
                header = code[start_offset:position]
                kind, annotations, synchronized = _classify_header(header)
                method_name = _extract_method_name(header) if kind == "method" else ""
                self.blocks.append(Block(
                    bisect_right(starts, start_offset), kind, stack[-1] if stack else -1,
                    annotations, synchronized, open_line=bisect_right(starts, position), name=method_name,
                ))
                stack.append(len(self.blocks) - 1)
            elif stack:
                block = self.blocks[stack.pop()]
                block.end = bisect_right(starts, position)
                if block.kind == "dead":
                    self._mark_dead_block(block)
        for index in stack:
            self.blocks[index].end = self.n
        for match in _BRACELESS_DEAD_RX.finditer(code):
            line = bisect_right(starts, match.start())
            remainder = match.group(1).strip()
            if remainder and not remainder.startswith("{"):
                self.dead_lines.add(line)
            elif not remainder:
                following = next((ln for ln in range(line + 1, min(self.n, line + 3) + 1)
                                  if self.code_lines[ln - 1].strip()), None)
                if following and not self.code_lines[following - 1].strip().startswith("{"):
                    self.dead_lines.add(following)
        self.parsed = True
        self.ast_backend = "lexical"

    def _mark_dead_block(self, block: Block) -> None:
        if block.open_line == block.end:
            self.dead_lines.add(block.open_line)
        else:
            self.dead_lines.update(range(block.open_line + 1, block.end))

    def _python_structure(self, text: str) -> None:
        try:
            tree = ast.parse(text)
        except Exception:  # noqa: BLE001 - unparsable files fall back to lexical checks only
            return
        pending: List[Tuple[ast.AST, int]] = [(tree, -1)]
        while pending:
            node, parent = pending.pop()
            current = parent
            kind: Optional[str] = None
            name = ""
            start = getattr(node, "lineno", 0)
            annotations: Tuple[str, ...] = ()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                kind = "method"
                name = node.name
                annotations = tuple(_dotted_name(item).split(".")[-1] for item in node.decorator_list)
                start = min([node.lineno] + [item.lineno for item in node.decorator_list])
            elif isinstance(node, ast.ClassDef):
                kind = "class"
                name = node.name
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                kind = "loop"
                if isinstance(node, ast.While) and _is_falsy_constant(node.test):
                    self._mark_dead_body(node.body)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                if any(_PY_LOCK_NAME_RX.search(_dotted_name(item.context_expr)) for item in node.items):
                    kind = "sync"
            elif isinstance(node, ast.If) and _is_falsy_constant(node.test):
                self._mark_dead_body(node.body)
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str):
                self.docstring_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
            if kind:
                self.blocks.append(Block(start, kind, parent, annotations, kind == "sync",
                                         end=getattr(node, "end_lineno", start) or start, name=name))
                current = len(self.blocks) - 1
            pending.extend((child, current) for child in reversed(list(ast.iter_child_nodes(node))))
        self.parsed = True
        self.ast_backend = "python-ast"

    def _mark_dead_body(self, body: List[ast.stmt]) -> None:
        if body:
            self.dead_lines.update(range(body[0].lineno, (body[-1].end_lineno or body[-1].lineno) + 1))

    def _constants(self, text: str, code: str) -> frozenset:
        if self.family not in ("python", "clike"):
            return frozenset()
        names = []
        pattern = _PY_CONSTANT_RX if self.family == "python" else _JAVA_CONSTANT_RX
        for match in pattern.finditer(code):
            rhs_code = match.group(2).rstrip().rstrip(";")
            if is_literal_expression(rhs_code, text[match.start(2):match.start(2) + len(rhs_code)]):
                names.append(match.group(1))
        return frozenset(names)

    # queries
    def code(self, line: int) -> str:
        return self.code_lines[line - 1] if 0 < line <= len(self.code_lines) else ""

    def in_comment(self, line: int, column: int) -> bool:
        return any(start <= column < end for start, end in self.comment_cols.get(line, ()))

    def chain(self, line: int) -> Iterator[Block]:
        index = self.innermost[line] if 0 < line < len(self.innermost) else -1
        while index >= 0:
            block = self.blocks[index]
            yield block
            index = block.parent

    def window(self, line: int) -> Tuple[int, int]:
        """Scope window ``line-15 .. line+5`` clamped to the enclosing function/method when detectable."""
        low, high = max(1, line - 15), min(self.n, line + 5)
        for block in self.chain(line):
            if block.kind == "method":
                low, high = max(low, block.start), min(high, block.end)
                break
        return low, high

    def code_range(self, low: int, high: int) -> str:
        return "\n".join(self.code_lines[max(0, low - 1):max(0, high)])


def _any_between(sorted_lines: List[int], low: int, high: int) -> bool:
    index = bisect_left(sorted_lines, low)
    return index < len(sorted_lines) and sorted_lines[index] <= high


def _is_falsy_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and not node.value


def is_literal_expression(code_expr: str, original_expr: Optional[str] = None) -> bool:
    """True when an expression is only string literals (optionally literal-to-literal concatenation).

    ``code_expr`` is the code view (string bodies blanked); ``original_expr`` is the same span of real source,
    needed to see ``${...}`` interpolation inside template literals.
    """
    if _FSTRING_PREFIX_RX.search(code_expr) or (original_expr and _TEMPLATE_INTERPOLATION_RX.search(original_expr)):
        return False
    reduced = re.sub(r"\s+", "", _STRING_TOKEN_IN_CODE_RX.sub("S", code_expr))
    return bool(reduced) and bool(_LITERAL_ONLY_RX.fullmatch(reduced))


# -- bounded LRU source cache ---------------------------------------------------------------------------------------

class SourceCache:
    """LRU cache of analysed source files bounded by file count and total bytes; never raises."""

    def __init__(self, root: Optional[Path], max_files: int = 2000, max_file_bytes: int = 1_048_576,
                 max_total_bytes: int = 512 * 1_048_576) -> None:
        self.root = root
        self.max_files = max(1, int(max_files))
        self.max_file_bytes = int(max_file_bytes)
        self.max_total_bytes = int(max_total_bytes)
        self._entries: "OrderedDict[str, Optional[SourceFile]]" = OrderedDict()
        self._bytes = 0
        self.hits = self.misses = self.evictions = self.skipped = 0

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, rel_path: str) -> Optional[SourceFile]:
        if self.root is None or not rel_path:
            return None
        key = rel_path.replace("\\", "/")
        if key in self._entries:
            self.hits += 1
            self._entries.move_to_end(key)
            return self._entries[key]
        self.misses += 1
        source = self._load(key)
        self._entries[key] = source
        self._bytes += source.nbytes if source else 0
        while len(self._entries) > self.max_files or self._bytes > self.max_total_bytes:
            _, evicted = self._entries.popitem(last=False)
            self._bytes -= evicted.nbytes if evicted else 0
            self.evictions += 1
        return source

    def _load(self, rel_path: str) -> Optional[SourceFile]:
        try:
            candidate = Path(rel_path)
            path = (candidate if candidate.is_absolute() else self.root / candidate).resolve()
            path.relative_to(self.root)  # refuse paths escaping the checkout
            if not path.is_file():
                return None
            if path.stat().st_size > self.max_file_bytes or path.name.lower().endswith((".min.js", ".min.css")):
                self.skipped += 1
                return None
            data = path.read_bytes()
            if b"\0" in data[:8192] or _looks_minified(data):
                self.skipped += 1
                return None
            return SourceFile(rel_path, data.decode("utf-8", errors="replace"))
        except (OSError, ValueError, RecursionError, MemoryError) as exc:
            LOGGER.debug("source %s unavailable: %s", rel_path, exc)
            return None
        except Exception as exc:  # heuristic parser over arbitrary code; one bad file must not abort triage
            LOGGER.warning("source %s could not be parsed: %s: %s", rel_path, type(exc).__name__, exc)
            return None


def _looks_minified(data: bytes) -> bool:
    return len(data) > 20_000 and data.count(b"\n") * 1000 < len(data)


# -- ignore rules -----------------------------------------------------------------------------------------------------

def _glob_to_regex(pattern: str) -> str:
    out: List[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if pattern.startswith("**/", index):
                out.append("(?:.*/)?")
                index += 3
                continue
            if pattern.startswith("**", index):
                out.append(".*")
                index += 2
                continue
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        elif char == "[":
            close = pattern.find("]", index + 1)
            if close == -1:
                out.append(re.escape(char))
            else:
                body = pattern[index + 1:close].replace("\\", "\\\\")
                out.append(f"[{'^' + body[1:] if body.startswith('!') else body}]")
                index = close + 1
                continue
        else:
            out.append(re.escape(char))
        index += 1
    return "".join(out)


class GitIgnore:
    """Minimal .gitignore semantics: anchoring, ``**``, directory-only rules and negation."""

    def __init__(self, base: str, lines: Sequence[str]) -> None:
        self.base = base
        self.rules: List[Tuple[Pattern[str], bool, bool, bool]] = []
        for raw in lines:
            line = raw.rstrip("\r\n")
            if not line.strip() or line.startswith("#"):
                continue
            negated = line.startswith("!")
            pattern = line[1:] if negated else line
            pattern = pattern.strip()
            directory_only = pattern.endswith("/")
            pattern = pattern.rstrip("/")
            anchored = "/" in pattern
            pattern = pattern.lstrip("/")
            if not pattern:
                continue
            try:
                self.rules.append((re.compile(_glob_to_regex(pattern) + r"\Z"), negated, directory_only, anchored))
            except re.error:
                continue

    def decide(self, rel_path: str, name: str, is_dir: bool) -> Optional[bool]:
        if self.base:
            if not rel_path.startswith(self.base + "/"):
                return None
            rel_path = rel_path[len(self.base) + 1:]
        decision: Optional[bool] = None
        for regex, negated, directory_only, anchored in self.rules:
            if directory_only and not is_dir:
                continue
            if regex.match(rel_path if anchored else name):
                decision = not negated
        return decision


class ScannerIgnore:
    """cragent ``scanner.yaml`` ignore semantics (directory names, globs, negations)."""

    def __init__(self, patterns: Sequence[str]) -> None:
        self.rules: List[Tuple[str, bool, bool]] = []
        for raw in patterns:
            pattern = str(raw or "").strip()
            if not pattern or pattern.startswith("#"):
                continue
            negated = pattern.startswith("!")
            pattern = pattern[1:].strip() if negated else pattern
            directory_only = pattern.endswith("/")
            pattern = pattern.strip("/")
            if pattern:
                self.rules.append((pattern, negated, directory_only))

    def matches(self, rel_path: str, is_dir: bool) -> bool:
        segments = rel_path.split("/")
        ignored = False
        for pattern, negated, directory_only in self.rules:
            if directory_only and not is_dir and pattern not in segments[:-1]:
                continue
            if fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(rel_path, f"*/{pattern}") \
                    or any(fnmatch.fnmatch(segment, pattern) for segment in segments):
                ignored = not negated
        return ignored


# -- CVE reachability rules -----------------------------------------------------------------------------------------

@dataclass
class SubsystemRule:
    id: str
    signature: Pattern[str]
    packages: Optional[Pattern[str]]
    extensions: Tuple[str, ...]
    filenames: Tuple[str, ...]
    token_ids: Tuple[str, ...]
    exclude_files: frozenset
    note: str


class ReachabilityRules:
    def __init__(self, subsystems: List[SubsystemRule], tokens: Dict[str, str], labels: Dict[str, str],
                 version: str, digest: str) -> None:
        self.subsystems = subsystems
        self.tokens = tokens
        self.labels = labels
        self.version = version
        self.digest = digest
        alternatives = [f"(?P<{token_id}>{pattern})" for token_id, pattern in tokens.items()]
        self.token_regex: Optional[Pattern[str]] = re.compile("|".join(alternatives)) if alternatives else None
        self.extensions = frozenset(ext for rule in subsystems for ext in rule.extensions)
        self.filenames = frozenset(name for rule in subsystems for name in rule.filenames)

    @classmethod
    def load(cls, path: Optional[os.PathLike] = None) -> "ReachabilityRules":
        rules_path = Path(path or DEFAULT_RULES_PATH)
        try:
            raw = rules_path.read_bytes()
            data = yaml.safe_load(raw.decode("utf-8")) or {}
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise TriageInputError(f"cannot read reachability rules {rules_path}: {exc}") from exc
        items = data.get("subsystems") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise TriageInputError(f"{rules_path}: expected a top-level 'subsystems' list")
        subsystems: List[SubsystemRule] = []
        tokens: Dict[str, str] = {}
        labels: Dict[str, str] = {}
        seen: Set[str] = set()
        for position, item in enumerate(items):
            where = f"{rules_path}: subsystems[{position}]"
            if not isinstance(item, dict) or not str(item.get("id") or "").strip():
                raise TriageInputError(f"{where} needs an 'id'")
            rule_id = str(item["id"]).strip()
            if rule_id in seen:
                raise TriageInputError(f"{where}: duplicate id {rule_id!r}")
            seen.add(rule_id)
            signatures = [str(sig) for sig in item.get("signatures") or [] if str(sig).strip()]
            indicators = item.get("indicators") or {}
            if not signatures or not isinstance(indicators, dict):
                raise TriageInputError(f"{where} ({rule_id}) needs 'signatures' and 'indicators'")
            extensions = tuple(str(ext).lower() if str(ext).startswith(".") else f".{str(ext).lower()}"
                               for ext in indicators.get("extensions") or [])
            filenames = tuple(str(name).lower() for name in indicators.get("filenames") or [])
            token_ids: List[str] = []
            for token in indicators.get("tokens") or []:
                token_id = f"t{len(tokens)}"
                tokens[token_id] = _token_pattern(str(token), where)
                labels[token_id] = str(token)
                token_ids.append(token_id)
            if not (extensions or filenames or token_ids):
                raise TriageInputError(f"{where} ({rule_id}) needs at least one indicator")
            packages = [str(pkg) for pkg in item.get("packages") or []]
            subsystems.append(SubsystemRule(
                id=rule_id,
                signature=_compile("|".join(f"(?:{sig})" for sig in signatures), re.IGNORECASE, where),
                packages=_compile("|".join(f"(?:{pkg})" for pkg in packages), re.IGNORECASE, where) if packages else None,
                extensions=extensions,
                filenames=filenames,
                token_ids=tuple(token_ids),
                exclude_files=frozenset(str(name).lower() for name in item.get("exclude_files") or []),
                note=str(item.get("note") or ""),
            ))
        return cls(subsystems, tokens, labels, str(data.get("schema_version") or "1.0"),
                   hashlib.sha256(raw).hexdigest()[:16])

    def match(self, text: str, package: str) -> List[SubsystemRule]:
        return [
            rule for rule in self.subsystems
            if rule.signature.search(text) and (rule.packages is None or rule.packages.search(package))
        ]


def _compile(pattern: str, flags: int, where: str) -> Pattern[str]:
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise TriageInputError(f"{where}: invalid regex {pattern!r}: {exc}") from exc


def _token_pattern(token: str, where: str) -> str:
    if token.startswith("ire:"):
        pattern = f"(?i:{token[4:]})"
    elif token.startswith("re:"):
        pattern = token[3:]
    else:
        pattern = re.escape(token)
    _compile(pattern, 0, where)
    return pattern


# -- single-pass repository index -----------------------------------------------------------------------------------

# Docs and generic JSON (e.g. scan reports committed to the repo) are not scanned: they would fake indicators.
_INDEX_TEXT_EXTENSIONS = frozenset({
    ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts",
    ".tsx", ".xml", ".yml", ".yaml", ".properties", ".toml", ".cfg", ".ini", ".conf", ".jsp", ".jspx",
    ".tag", ".tagx", ".sh", ".bat", ".cmd", ".ps1", ".env",
})
_INDEX_TEXT_NAMES = frozenset({"dockerfile", "procfile", "jenkinsfile", "package.json"})
_MANIFEST_NAMES = frozenset({"pom.xml", "build.gradle", "build.gradle.kts", "pyproject.toml", "package.json"})
_IDENTIFIER_CAP = 100_000

_IMPORT_RX = {
    "java": re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+(?:\.\*)?)\s*;?", re.MULTILINE),
    "python": re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", re.MULTILINE),
    "js": re.compile(r"(?:\bfrom\s+|\brequire\(\s*|\bimport\s+)['\"]([^'\"]+)['\"]"),
}
_DECL_RX = {
    "java": re.compile(
        r"\b(?:class|interface|enum|record)\s+([A-Z][\w$]*)|"
        r"\b(?:public|protected|private|static|final|synchronized|abstract)\s[\w\s<>\[\],?]*?\s([a-z_$][\w$]*)\s*\("
    ),
    "python": re.compile(r"^\s*(?:class\s+(\w+)|(?:async\s+)?def\s+(\w+))", re.MULTILINE),
    "js": re.compile(r"\bclass\s+([A-Z][\w$]*)|\bfunction\s+([A-Za-z_$][\w$]*)"),
}
_INDEX_ANNOTATION_RX = re.compile(r"@([A-Z][\w$]*)")
_PROPERTIES_KEY_RX = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*[=:]", re.MULTILINE)
_YAML_KEY_RX = re.compile(r"^(\s*)(?:-\s+)?([A-Za-z0-9_.\-]+)\s*:", re.MULTILINE)
_WEB_XML_RX = re.compile(r"<(?:servlet-class|filter-class|listener-class|servlet-name)>\s*([\w.$-]+)\s*<")
_SETTINGS_KEY_RX = re.compile(r"^([A-Z][A-Z0-9_]+)\s*=", re.MULTILINE)
_POM_STRIP_RX = re.compile(
    r"<!--.*?-->|<dependencyManagement>.*?</dependencyManagement>|<build>.*?</build>|<parent>.*?</parent>"
    r"|<profiles>.*?</profiles>|<reporting>.*?</reporting>",
    re.DOTALL,
)
_POM_DEPENDENCY_RX = re.compile(r"<dependency>(.*?)</dependency>", re.DOTALL)
_POM_FIELD_RX = {key: re.compile(rf"<{key}>\s*([^<\s]+)\s*</{key}>") for key in ("groupId", "artifactId")}
_GRADLE_DEP_RX = re.compile(
    r"\b(?:implementation|api|compile|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor"
    r"|kapt|developmentOnly)\s*\(?\s*['\"]([\w.\-]+):([\w.\-]+)(?::[^'\"]*)?['\"]"
)
_REQUIREMENT_NAME_RX = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)")
_PEP508_NAME_RX = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)")


def _normalize_python_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


class RepositoryIndex:
    """One ``os.scandir`` pass over the checkout: extensions, identifiers, config keys, manifests, rule indicators."""

    def __init__(self, root: Path, rules: ReachabilityRules, ignore_patterns: Sequence[str],
                 max_files: int = 500_000, max_file_bytes: int = 1_048_576) -> None:
        self.root = root
        self.rules = rules
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes
        self._scanner_ignore = ScannerIgnore(ignore_patterns)
        self.files_indexed = 0
        self.truncated = False
        self.extensions: Counter = Counter()
        self.loc_by_extension: Counter = Counter()
        self.imports: Set[str] = set()
        self.identifiers: Set[str] = set()
        self.annotations: Set[str] = set()
        self.config_keys: Set[str] = set()
        self.direct_dependencies: Set[str] = set()
        self.manifests: List[str] = []
        self.dependency_manifest: Dict[str, str] = {}
        self.token_hits: Dict[str, List[str]] = {}
        self.extension_files: Dict[str, List[str]] = {}
        self.filename_hits: Dict[str, str] = {}
        self.sanitizer_functions: Set[str] = set()
        self.locking_functions: Set[str] = set()
        self.guarded_callees: Set[str] = set()
        self.unguarded_callees: Set[str] = set()
        self.warnings: List[str] = []
        started = time.perf_counter()
        self._walk()
        self.duration_ms = round((time.perf_counter() - started) * 1000, 2)

    # traversal
    def _walk(self) -> None:
        pending: List[Tuple[str, str, Tuple[GitIgnore, ...]]] = [(str(self.root), "", ())]
        while pending:
            directory, rel_dir, gitignores = pending.pop()
            try:
                with os.scandir(directory) as iterator:
                    entries = sorted(iterator, key=lambda entry: entry.name)
            except OSError as exc:
                self.warnings.append(f"index: cannot list {rel_dir or '.'}: {exc.strerror or exc}")
                continue
            gitignore = next((entry for entry in entries if entry.name == ".gitignore"), None)
            if gitignore is not None:
                try:
                    with open(gitignore.path, "r", encoding="utf-8", errors="replace") as handle:
                        gitignores = gitignores + (GitIgnore(rel_dir, handle.read().splitlines()),)
                except OSError:
                    pass
            for entry in entries:
                if entry.name == ".git" or entry.is_symlink():
                    continue
                rel_path = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    continue
                if self._ignored(rel_path, entry.name, is_dir, gitignores):
                    continue
                if is_dir:
                    pending.append((entry.path, rel_path, gitignores))
                elif entry.is_file(follow_symlinks=False):
                    if self.files_indexed >= self.max_files:
                        self.truncated = True
                        self.warnings.append(f"index truncated at {self.max_files} files")
                        return
                    self._index_file(entry, rel_path)

    def _ignored(self, rel_path: str, name: str, is_dir: bool, gitignores: Tuple[GitIgnore, ...]) -> bool:
        if self._scanner_ignore.matches(rel_path, is_dir):
            return True
        decision = False
        for spec in gitignores:
            verdict = spec.decide(rel_path, name, is_dir)
            if verdict is not None:
                decision = verdict
        return decision

    def _index_file(self, entry: os.DirEntry, rel_path: str) -> None:
        self.files_indexed += 1
        name = entry.name.lower()
        extension = os.path.splitext(name)[1]
        self.extensions[extension] += 1
        if extension in self.rules.extensions:
            self.extension_files.setdefault(extension, []).append(rel_path)
        if name in self.rules.filenames:
            self.filename_hits.setdefault(name, rel_path)
        is_requirements = name.startswith("requirements") and name.endswith(".txt")
        if not (extension in _INDEX_TEXT_EXTENSIONS or name in _INDEX_TEXT_NAMES or is_requirements):
            return
        try:
            if entry.stat().st_size > self.max_file_bytes:
                return
            with open(entry.path, "rb") as handle:
                data = handle.read()
        except OSError:
            return
        if b"\0" in data[:8192] or _looks_minified(data):
            return
        text = data.decode("utf-8", errors="replace")
        self.loc_by_extension[extension] += text.count("\n") + 1
        if self.rules.token_regex is not None:
            for match in self.rules.token_regex.finditer(text):
                hits = self.token_hits.setdefault(match.lastgroup or "", [])
                if len(hits) < 5 and (not hits or hits[-1] != rel_path):
                    hits.append(rel_path)
        self._extract_symbols(name, extension, text, rel_path)
        if name in _MANIFEST_NAMES or is_requirements:
            self._parse_manifest(name, rel_path, text)

    def _extract_symbols(self, name: str, extension: str, text: str, rel_path: str = "") -> None:
        family = {".java": "java", ".kt": "java", ".scala": "java", ".groovy": "java", ".py": "python",
                  ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js"}.get(extension)
        if family:
            self._add(self.imports, (item for match in _IMPORT_RX[family].finditer(text) for item in match.groups() if item))
            self._add(self.identifiers, (item for match in _DECL_RX[family].finditer(text) for item in match.groups() if item))
            if family == "java" or family == "python":
                self._add(self.annotations, _INDEX_ANNOTATION_RX.findall(text))
            if _SANITIZER_RX.search(text) or "synchronized" in text or ".lock(" in text or "with " in text:
                try:
                    sf = SourceFile(name, text)
                except Exception as exc:  # heuristic parser over arbitrary code; one bad file must not abort triage
                    self.warnings.append(f"could not parse {rel_path or name}: {type(exc).__name__}")
                else:
                    self.sanitizer_functions.update(sf.sanitizer_methods)
                    self.locking_functions.update(sf.locking_methods)
                    self.guarded_callees.update(sf.guarded_callees)
                    self.unguarded_callees.update(sf.unguarded_callees)
        if extension == ".properties":
            self._add(self.config_keys, _PROPERTIES_KEY_RX.findall(text))
        elif extension in (".yml", ".yaml"):
            self._add(self.config_keys, _flatten_yaml_keys(text))
        elif name == "web.xml":
            self._add(self.config_keys, _WEB_XML_RX.findall(text))
        elif name == "settings.py":
            self._add(self.config_keys, _SETTINGS_KEY_RX.findall(text))
        elif name == "package.json":
            try:
                data = json.loads(text)
                if isinstance(data, dict):
                    self._add(self.config_keys, (f"package.{key}" for key in data))
            except ValueError:
                pass

    @staticmethod
    def _add(target: Set[str], values) -> None:
        for value in values:
            if len(target) >= _IDENTIFIER_CAP:
                return
            target.add(value)

    def _parse_manifest(self, name: str, rel_path: str, text: str) -> None:
        direct: Set[str] = set()
        if name == "pom.xml":
            for block in _POM_DEPENDENCY_RX.findall(_POM_STRIP_RX.sub("", text)):
                group = _POM_FIELD_RX["groupId"].search(block)
                artifact = _POM_FIELD_RX["artifactId"].search(block)
                if artifact:
                    direct.add(artifact.group(1).lower())
                    if group:
                        direct.add(f"{group.group(1)}:{artifact.group(1)}".lower())
        elif name.startswith("build.gradle"):
            for group, artifact in _GRADLE_DEP_RX.findall(text):
                direct.update({artifact.lower(), f"{group}:{artifact}".lower()})
        elif name.startswith("requirements"):
            for line in text.splitlines():
                stripped = line.split("#", 1)[0].strip()
                match = _REQUIREMENT_NAME_RX.match(stripped) if stripped and not stripped.startswith("-") else None
                if match:
                    direct.add(_normalize_python_name(match.group(1)))
        elif name == "pyproject.toml":
            direct.update(_pyproject_dependencies(text))
        elif name == "package.json":
            try:
                data = json.loads(text)
            except ValueError:
                data = {}
            if isinstance(data, dict):
                for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    if isinstance(data.get(section), dict):
                        direct.update(str(key).lower() for key in data[section])
        self.manifests.append(rel_path)
        for key in direct:
            self.dependency_manifest.setdefault(key, rel_path)
        self.direct_dependencies.update(direct)

    # queries
    def dependency_scope(self, package: str) -> Tuple[str, Optional[str]]:
        if not self.manifests:
            return UNKNOWN_DEPENDENCY_SCOPE, None
        key = package.lower()
        candidates = [key, key.split(":", 1)[1]] if ":" in key else [key, _normalize_python_name(key)]
        for candidate in candidates:
            if candidate in self.direct_dependencies:
                return DIRECT_DEPENDENCY, self.dependency_manifest.get(candidate)
        return TRANSITIVE_DEPENDENCY, None

    def indicator_hits(self, rule: SubsystemRule) -> List[str]:
        hits: List[str] = []
        for extension in rule.extensions:
            hits.extend(f"{path} (extension {extension})" for path in self.extension_files.get(extension, [])
                        if path.rsplit("/", 1)[-1].lower() not in rule.exclude_files)
        for name in rule.filenames:
            if name in self.filename_hits and name not in rule.exclude_files:
                hits.append(f"{self.filename_hits[name]} (file name)")
        for token_id in rule.token_ids:
            hits.extend(f"{path} (token {self.rules.labels[token_id]})" for path in self.token_hits.get(token_id, [])
                        if path.rsplit("/", 1)[-1].lower() not in rule.exclude_files)
        return hits

    def is_caller_guarded(self, method_name: str) -> bool:
        return bool(method_name) and method_name in self.guarded_callees and method_name not in self.unguarded_callees

    def summary(self) -> Dict[str, Any]:
        return {
            "files_indexed": self.files_indexed, "truncated": self.truncated, "manifests": self.manifests[:50],
            "imports": len(self.imports), "identifiers": len(self.identifiers), "annotations": len(self.annotations),
            "config_keys": len(self.config_keys), "direct_dependencies": len(self.direct_dependencies),
            "sanitizer_functions": len(self.sanitizer_functions), "locking_functions": len(self.locking_functions),
            "duration_ms": self.duration_ms,
        }


def _flatten_yaml_keys(text: str) -> Iterator[str]:
    stack: List[Tuple[int, str]] = []
    for match in _YAML_KEY_RX.finditer(text):
        indent, key = len(match.group(1)), match.group(2)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
        yield ".".join(item[1] for item in stack)


def _pyproject_dependencies(text: str) -> Set[str]:
    names: Set[str] = set()
    try:
        import tomllib  # Python 3.11+
        data = tomllib.loads(text)
    except Exception:  # noqa: BLE001 - malformed or pre-3.11: fall back to a regex scan
        for match in re.finditer(r"^\s*['\"]([A-Za-z0-9][A-Za-z0-9._\-]*)", text, re.MULTILINE):
            names.add(_normalize_python_name(match.group(1)))
        return names
    project = data.get("project") or {}
    specs = list(project.get("dependencies") or [])
    for group in (project.get("optional-dependencies") or {}).values():
        specs.extend(group or [])
    for spec in specs:
        match = _PEP508_NAME_RX.match(str(spec))
        if match:
            names.add(_normalize_python_name(match.group(1)))
    poetry = (data.get("tool") or {}).get("poetry") or {}
    sections = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
    sections += [(group or {}).get("dependencies") or {} for group in (poetry.get("group") or {}).values()]
    for section in sections:
        names.update(_normalize_python_name(str(key)) for key in section if str(key).lower() != "python")
    return names


# -- governance registry --------------------------------------------------------------------------------------------

_KB_ACTIVE_STATUSES = frozenset({"suppressed", "false_positive", "ignored", "accepted", "wontfix"})


@dataclass
class GovernanceEntry:
    fingerprint: str
    rule: str
    path: str
    reason: str
    approver: Optional[str]
    expires_at: Optional[dt.date]
    origin: str
    invalid_expiry: bool = False

    def expired(self, today: dt.date) -> bool:
        return self.invalid_expiry or (self.expires_at is not None and self.expires_at < today)


def _parse_date(value: Any) -> Tuple[Optional[dt.date], bool]:
    if value in (None, ""):
        return None, False
    if isinstance(value, dt.datetime):
        return value.date(), False
    if isinstance(value, dt.date):
        return value, False
    text = str(value).strip()
    try:
        return dt.date.fromisoformat(text[:10]), False
    except ValueError:
        return None, True


class GovernanceRegistry:
    """Fingerprint suppressions from ``knowledge_base.json`` and the repository's ``.cragent-suppressions.yml``."""

    def __init__(self) -> None:
        self.by_fingerprint: Dict[str, List[GovernanceEntry]] = {}
        self.patterns: List[GovernanceEntry] = []
        self.warnings: List[str] = []

    @classmethod
    def load(cls, kb_path: Optional[str], repo_root: Optional[Path]) -> "GovernanceRegistry":
        registry = cls()
        if kb_path:
            path = Path(kb_path)
            if path.is_file():
                try:
                    data = json.loads(path.read_text(encoding="utf-8-sig"))
                except (OSError, ValueError) as exc:
                    raise TriageInputError(f"knowledge base {kb_path} is not valid JSON: {exc}") from exc
                registry._load_kb(data, path.name)
            else:
                registry.warnings.append(f"knowledge base not found: {kb_path} (no governance suppressions applied)")
        if repo_root is not None:
            repo_file = repo_root / REPO_SUPPRESSIONS_FILE
            if repo_file.is_file():
                try:
                    data = yaml.safe_load(repo_file.read_text(encoding="utf-8")) or []
                    if isinstance(data, dict):
                        data = data.get("suppressions") or []
                    registry._load_items(data if isinstance(data, list) else [], REPO_SUPPRESSIONS_FILE)
                except (OSError, yaml.YAMLError) as exc:
                    registry.warnings.append(f"{REPO_SUPPRESSIONS_FILE} ignored: {exc}")
        return registry

    def _load_kb(self, data: Any, origin: str) -> None:
        items: List[Any] = []
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            for key in ("suppressed_fingerprints", "suppressions"):
                if isinstance(data.get(key), list):
                    items.extend(data[key])
            for key in ("findings", "entries"):
                for entry in data.get(key) or []:
                    if isinstance(entry, dict) and (entry.get("suppressed") is True or str(
                            entry.get("status") or "").strip().lower() in _KB_ACTIVE_STATUSES):
                        items.append(entry)
        else:
            raise TriageInputError(f"knowledge base {origin}: expected a JSON object or array")
        self._load_items(items, origin)

    def _load_items(self, items: List[Any], origin: str) -> None:
        for item in items:
            if isinstance(item, str) and item.strip():
                self._add(GovernanceEntry(item.strip().lower(), "*", "*", f"suppressed in {origin}", None, None, origin))
                continue
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "suppressed").strip().lower()
            if status not in _KB_ACTIVE_STATUSES:
                continue
            fingerprint = str(item.get("fingerprint") or "").strip().lower()
            rule, path = str(item.get("rule") or "").strip(), str(item.get("path") or "").strip()
            reason = str(item.get("reason") or item.get("justification") or "").strip()
            if not (fingerprint or rule or path):
                self.warnings.append(f"{origin}: suppression without fingerprint/rule/path ignored")
                continue
            if not reason:
                self.warnings.append(f"{origin}: suppression {fingerprint or rule or path} has no reason; ignored")
                continue
            raw_expiry = item.get("expires_at", item.get("expires"))
            expires_at, invalid = _parse_date(raw_expiry)
            if invalid:
                self.warnings.append(f"{origin}: invalid expiry {raw_expiry!r} for {fingerprint or rule or path}; "
                                     "treated as expired")
            self._add(GovernanceEntry(
                fingerprint, rule or "*", path or "*", reason, str(item.get("approver") or "") or None,
                expires_at, origin, invalid,
            ))

    def _add(self, entry: GovernanceEntry) -> None:
        if entry.fingerprint:
            self.by_fingerprint.setdefault(entry.fingerprint, []).append(entry)
        else:
            self.patterns.append(entry)

    def lookup(self, fingerprint: str, rule_id: str, file: str, today: dt.date
               ) -> Tuple[Optional[GovernanceEntry], Optional[GovernanceEntry]]:
        """Return (active entry, expired entry); at most one of them is set."""
        candidates = list(self.by_fingerprint.get(fingerprint.lower(), ())) if fingerprint else []
        for entry in self.patterns:
            if fnmatch.fnmatch(rule_id.lower(), entry.rule.lower()) and fnmatch.fnmatch(file.lower(), entry.path.lower()):
                candidates.append(entry)
        if not candidates:
            return None, None
        active = [entry for entry in candidates if not entry.expired(today)]
        if active:
            return max(active, key=lambda entry: entry.expires_at or dt.date.max), None
        return None, max(candidates, key=lambda entry: entry.expires_at or dt.date.min)


# -- report I/O -----------------------------------------------------------------------------------------------------

def validate_report(data: Any) -> None:
    if not isinstance(data, dict):
        raise TriageInputError("report must be a JSON object")
    version = str(data.get("schema_version") or "")
    if not version.startswith("3.") or "triaged" in version:
        raise TriageInputError(f"unsupported schema_version {version!r}; expected a cragent 3.x scan report")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise TriageInputError("report has no 'findings' list")
    for position, item in enumerate(findings):
        if not isinstance(item, dict) or not str(item.get("rule_id") or "").strip():
            raise TriageInputError(f"findings[{position}] is not a valid cragent finding (missing rule_id)")


def load_report(path: str) -> Tuple[Dict[str, Any], str]:
    report_path = Path(path)
    if not report_path.is_file():
        raise TriageInputError(f"report not found: {path}")
    try:
        raw = report_path.read_bytes()
        data = json.loads(raw.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise TriageInputError(f"report {path} is not valid JSON: {exc}") from exc
    validate_report(data)
    return data, hashlib.sha256(raw).hexdigest()


def _merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def load_scanner_config(path: str) -> Dict[str, Any]:
    """Read ``scanner.yaml``; returns ``{"ignore_patterns": [...], "scorecard": {...}}``."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise TriageInputError(f"cannot read scanner config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise TriageInputError(f"scanner config {path} must be a mapping")
    ignore = (data.get("ignore") or {}).get("patterns") if isinstance(data.get("ignore"), dict) else None
    return {
        "ignore_patterns": list(ignore) if isinstance(ignore, list) else list(DEFAULT_IGNORE_PATTERNS),
        "scorecard": _merge(SCORECARD_DEFAULTS, data.get("scorecard") or {}),
    }


def write_json_atomic(path: str, data: Any) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2, default=str)
            stream.write("\n")
        os.replace(temp, target)
    except BaseException:
        if os.path.exists(temp):
            os.unlink(temp)
        raise
    return target


def compute_fingerprint(rule_id: str, file: str, code_line: str) -> str:
    """Same line-shift-immune fingerprint as cragent: sha256(rule_id|file|stripped code line)[:16]."""
    return hashlib.sha256(f"{rule_id}|{file}|{code_line.strip()}".encode("utf-8")).hexdigest()[:16]


# -- path helpers ---------------------------------------------------------------------------------------------------

@lru_cache(maxsize=65536)
def non_production_marker(path: str) -> Optional[str]:
    parts = path.replace("\\", "/").split("/")
    for segment in parts[:-1]:
        if segment.lower() in _NONPROD_DIRS:
            return f"/{segment}/"
    name = parts[-1]
    return next((glob for glob in _NONPROD_FILE_GLOBS if fnmatch.fnmatchcase(name, glob)), None)


@lru_cache(maxsize=65536)
def _path_traits(path: str) -> Tuple[Optional[str], bool]:
    """(core package marker, internal utility path/name) for scoring."""
    core = _CORE_PACKAGE_RX.search("/" + path)
    return (core.group() if core else None), bool(_UTILITY_PATH_RX.search(path) or _UTILITY_NAME_RX.search(path))


@lru_cache(maxsize=8192)
def _rule_traits(rule_id: str, title: str) -> Tuple[bool, bool, bool]:
    """(injection-class rule, thread guard exempt, loop-sensitive performance rule)."""
    text = f"{rule_id} {title}"
    return (bool(_INJECTION_RULE_RX.search(text)), bool(_THREAD_GUARD_EXEMPT_RX.search(rule_id)),
            bool(_LOOP_SENSITIVE_RULE_RX.search(text)))


def _route(confidence: float) -> str:
    value = round(confidence, 2)
    if value >= TP_THRESHOLD:
        return TRUE_POSITIVE
    if value <= FP_THRESHOLD:
        return FALSE_POSITIVE
    return NEEDS_REVIEW


def _version_key(version: str) -> Tuple[Tuple[int, ...], int, str]:
    match = re.match(r"^\s*v?(\d+(?:\.\d+)*)(.*)$", str(version))
    if not match:
        return (), 0, str(version)
    numbers = tuple(int(part) for part in match.group(1).split("."))
    numbers += (0,) * max(0, 6 - len(numbers))
    qualifier = match.group(2).lstrip(".-+_")
    release = qualifier.lower() in ("", "release", "final", "ga") or qualifier.upper().startswith("RELEASE")
    return numbers, 1 if release else 0, qualifier


def recommend_fixed_version(installed: str, fixed_versions: Sequence[str]) -> Optional[str]:
    """Highest fix on the installed major line (one upgrade clears every CVE there); else the highest fix overall."""
    candidates = sorted({str(item) for item in fixed_versions if item}, key=_version_key)
    if not candidates:
        return None
    current = _version_key(installed) if installed else None
    if current and current[0]:
        newer = [item for item in candidates if _version_key(item) > current]
        same_major = [item for item in newer if _version_key(item)[0][:1] == current[0][:1]]
        pool = same_major or newer or candidates
    else:
        pool = candidates
    return pool[-1]


# -- per-finding view -----------------------------------------------------------------------------------------------

class _View:
    """Normalised read-only accessors over one raw cragent finding."""

    __slots__ = ("raw", "id", "fingerprint", "rule_id", "file", "line", "category", "severity", "scanner",
                 "title", "snippet", "metadata", "is_dependency", "is_secret")

    def __init__(self, raw: Dict[str, Any], position: int) -> None:
        self.raw = raw
        self.metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
        self.id = str(raw.get("id") or f"F-{position + 1:04d}")
        self.rule_id = str(raw.get("rule_id") or "")
        self.file = str(raw.get("file") or "").replace("\\", "/")
        try:
            line = int(raw["line"]) if raw.get("line") is not None else None
        except (TypeError, ValueError):
            line = None
        self.line = line if line and line > 0 else None
        self.category = str(raw.get("category") or "")
        self.severity = str(raw.get("severity") or "Medium")
        self.title = str(raw.get("title") or self.rule_id)
        self.snippet = str(raw.get("code_snippet") or "")
        self.scanner = _scanner_key(raw)
        self.fingerprint = str(raw.get("fingerprint") or "").lower()
        if not self.fingerprint:
            stripped = self.snippet.strip()
            self.fingerprint = compute_fingerprint(
                self.rule_id, self.file, stripped.splitlines()[0].strip() if stripped else "")
        self.is_dependency = self.line is None and (
            self.scanner in DEPENDENCY_SCANNERS or bool(self.metadata.get("installed_version"))
            or (":" in self.file and "/" not in self.file)
        )
        self.is_secret = self.scanner == "gitleaks" or _is_secret_rule(self.rule_id)

    @property
    def text(self) -> str:
        return " ".join(str(self.raw.get(key) or "") for key in ("title", "description", "remediation"))[:4000]


@lru_cache(maxsize=8192)
def _is_secret_rule(rule_id: str) -> bool:
    upper = rule_id.upper()
    return any(marker in upper for marker in _SECRET_MARKERS)


def _scanner_key(raw: Dict[str, Any]) -> str:
    agent = str(raw.get("agent") or "").strip().lower()
    if agent:
        return agent
    tool = str(raw.get("tool") or "").strip().lower()
    return _TOOL_ALIASES.get(tool, tool or "unknown")


# -- engine ---------------------------------------------------------------------------------------------------------

@dataclass
class TriageOptions:
    max_cached_files: int = 2000
    max_file_bytes: int = 1_048_576
    max_cached_bytes: int = 512 * 1_048_576
    max_index_files: int = 500_000
    rules_path: Optional[str] = None
    ignore_patterns: Optional[Sequence[str]] = None
    scorecard: Optional[Dict[str, Any]] = None
    today: Optional[dt.date] = None


_Proof = Tuple[str, float, str, Dict[str, Any]]


class FindingSegregator:
    """Routes every finding of a cragent report into TRUE_POSITIVE / NEEDS_REVIEW / FALSE_POSITIVE."""

    def __init__(self, target: Optional[str] = None, kb_path: Optional[str] = None,
                 options: Optional[TriageOptions] = None) -> None:
        self.options = options or TriageOptions()
        self.today = self.options.today or dt.datetime.now(dt.timezone.utc).date()
        self.rules = ReachabilityRules.load(self.options.rules_path)
        self.settings = self.options.scorecard or copy.deepcopy(SCORECARD_DEFAULTS)
        self.root: Optional[Path] = None
        self.degraded_reason = ""
        if not target:
            self.degraded_reason = "target repository not provided (report-only mode)"
        elif not Path(target).is_dir():
            self.degraded_reason = f"target repository not available: {target}"
        else:
            self.root = Path(target).resolve()
        self.cache = SourceCache(self.root, self.options.max_cached_files, self.options.max_file_bytes,
                                 self.options.max_cached_bytes)
        self.registry = GovernanceRegistry.load(kb_path, self.root)
        self.index: Optional[RepositoryIndex] = None

    # public API
    def triage(self, report: Dict[str, Any], source_sha256: str = "") -> TriagedReport:
        validate_report(report)
        views = [_View(item, position) for position, item in enumerate(report["findings"])]
        warnings = list(self.registry.warnings)
        if self.root is not None and self.index is None and views:
            self.index = RepositoryIndex(self.root, self.rules, self.options.ignore_patterns or DEFAULT_IGNORE_PATTERNS,
                                         self.options.max_index_files, self.options.max_file_bytes)
            warnings.extend(self.index.warnings)

        started = time.perf_counter()
        triaged = [self._triage_one(view) for view in views]
        groups = self._package_groups(triaged)
        elapsed_ms = (time.perf_counter() - started) * 1000

        metrics = TriageMetrics(
            total_findings=len(triaged),
            source_findings=sum(item.track == TRACK_SOURCE for item in triaged),
            dependency_findings=sum(item.track == TRACK_DEPENDENCY for item in triaged),
            package_upgrade_groups=len(groups),
            triage_duration_ms=round(elapsed_ms, 2),
            ms_per_1000_findings=round(elapsed_ms * 1000 / len(triaged), 2) if triaged else 0.0,
            index_duration_ms=self.index.duration_ms if self.index else 0.0,
            repo_files_indexed=self.index.files_indexed if self.index else 0,
            files_cached=len(self.cache), cache_hits=self.cache.hits, cache_misses=self.cache.misses,
            cache_evictions=self.cache.evictions, files_skipped=self.cache.skipped,
            degraded_mode=self.root is None, degraded_reason=self.degraded_reason,
        )
        for item in triaged:
            metrics.by_verdict[item.verdict] += 1
            metrics.by_reason[item.reason_code] = metrics.by_reason.get(item.reason_code, 0) + 1

        scorecard = rescore(report, triaged, self._kloc(report), self.settings)
        engine = {
            "name": "cragent-triage",
            "version": __version__,
            "rules_schema_version": self.rules.version,
            "rules_sha256": self.rules.digest,
            "thresholds": {"true_positive": TP_THRESHOLD, "false_positive": FP_THRESHOLD},
            "scanner_baselines": dict(SCANNER_BASELINES),
            "evaluated_on": self.today.isoformat(),
            "repository_index": self.index.summary() if self.index else None,
        }
        return TriagedReport(
            source=report, source_sha256=source_sha256,
            generated_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            engine=engine, findings=triaged, package_groups=groups, metrics=metrics, scorecard=scorecard,
            warnings=warnings,
        )

    # routing
    def _triage_one(self, view: _View) -> TriagedFinding:
        if view.is_dependency:
            context = self._dependency_context(view)
            return self._governance(view, TRACK_DEPENDENCY, None, context) or self._track_b(view, context)
        source = self.cache.get(view.file)
        return self._governance(view, TRACK_SOURCE, source, {}) or self._track_a(view, source)

    def _dependency_context(self, view: _View) -> Dict[str, Any]:
        package = view.file
        version = str(view.metadata.get("installed_version") or "")
        scope, declared_in = self.index.dependency_scope(package) if self.index else (UNKNOWN_DEPENDENCY_SCOPE, None)
        manifest = view.metadata.get("manifest") or declared_in or (
            self.index.manifests[0] if self.index and self.index.manifests else None)
        return {"dependency_scope": scope, "package_group": f"{package.lower()}@{version}", "manifest": manifest}

    def _result(self, view: _View, track: str, verdict: str, confidence: float, reason: str, code: str,
                evidence: Dict[str, Any], suppression: Optional[Suppression] = None,
                context: Optional[Dict[str, Any]] = None) -> TriagedFinding:
        context = context or {}
        if context.get("manifest"):
            evidence.setdefault("manifest", context["manifest"])
        if verdict == FALSE_POSITIVE and suppression is None:
            suppression = Suppression(kind=SUPPRESSION_EXTERNAL, justification=reason)
        return TriagedFinding(
            id=view.id, fingerprint=view.fingerprint, track=track, scanner=view.scanner, category=view.category,
            severity=view.severity, rule_id=view.rule_id, file=view.file, line=view.line, verdict=verdict,
            confidence=confidence, segregation_reason=reason, reason_code=code, evidence=evidence,
            suppression=suppression, dependency_scope=context.get("dependency_scope"),
            package_group=context.get("package_group"), original=view.raw,
        )

    def _governance(self, view: _View, track: str, source: Optional[SourceFile],
                    context: Dict[str, Any]) -> Optional[TriagedFinding]:
        active, expired = self.registry.lookup(view.fingerprint, view.rule_id, view.file, self.today)
        if active is not None:
            expiry = active.expires_at.isoformat() if active.expires_at else None
            approval = f"approved by {active.approver}" if active.approver else "no approver recorded"
            reason = f"Suppressed by governance registry ({active.origin}): {active.reason} [{approval}" \
                     f"{', expires ' + expiry if expiry else ''}]"
            return self._result(
                view, track, FALSE_POSITIVE, 0.0, reason, "GOVERNANCE_SUPPRESSED",
                {"origin": active.origin, "expires_at": expiry, "approver": active.approver},
                Suppression(SUPPRESSION_EXTERNAL, reason, source=active.origin, approver=active.approver,
                            expires_at=expiry),
                context,
            )
        if expired is not None:
            expiry = expired.expires_at.isoformat() if expired.expires_at else "unknown"
            return self._result(
                view, track, NEEDS_REVIEW, EXPIRED_SUPPRESSION_CONFIDENCE,
                f"Suppression expired on {expiry} ({expired.origin}); finding re-opened for review",
                "GOVERNANCE_EXPIRED", {"origin": expired.origin, "expired_on": expiry, "previous_reason": expired.reason},
                None, context,
            )
        if source is not None and view.line and view.line <= source.n:
            for line in (view.line, view.line - 1):
                marker = source.inline_markers.get(line)
                if marker is None:
                    continue
                text, rule_ids = marker
                if line != view.line and not text.lower().startswith("cragent:ignore"):
                    continue
                ids = {item.strip().lower() for item in (rule_ids or "").split(",") if item.strip()}
                if ids and view.rule_id.lower() not in ids:
                    continue
                reason = f"Inline suppression comment '{text}' at line {line}"
                return self._result(
                    view, track, FALSE_POSITIVE, STRUCTURAL_FP_CONFIDENCE, reason, "INLINE_SUPPRESSION",
                    {"marker": text, "line": line}, Suppression(SUPPRESSION_IN_SOURCE, reason),
                )
        return None

    # Track A ---------------------------------------------------------------------------------------------------
    def _track_a(self, view: _View, source: Optional[SourceFile]) -> TriagedFinding:
        evidence: Dict[str, Any] = {"scanner": view.scanner, "source_available": source is not None}
        line = view.line
        if source is not None and line:
            line = self._verify_line(view, source, evidence)

        if not view.is_secret:  # a leaked secret is exposed even in comments, tests or dead code
            structural = self._structural(view, source, line, evidence)
            if structural is not None:
                return structural

        proof: Optional[_Proof] = None
        if view.is_secret:
            proof = self._secret_proof(view, source, line)
        elif source is not None and line:
            if view.category == SECURITY:
                proof = self._security_proof(view, source, line)
            elif view.category == THREAD_SAFETY:
                proof = self._thread_proof(view, source, line)
            elif view.category == PERFORMANCE and source.parsed:
                proof = self._performance_proof(view, source, line)
        if proof is not None:
            code, confidence, reason, details = proof
            evidence.update(details)
            if line:
                evidence["window"] = list(source.window(line)) if source is not None else None
            return self._result(view, TRACK_SOURCE, FALSE_POSITIVE, min(confidence, 0.20), reason, code, evidence)

        confidence, adjustments = self._score(view, source)
        evidence["baseline"] = SCANNER_BASELINES.get(view.scanner, DEFAULT_BASELINE)
        evidence["adjustments"] = adjustments
        verdict = _route(confidence)
        signals = ", ".join(f"{item['signal']} {item['delta']:+.2f}" for item in adjustments) or "no context signals"
        if verdict == TRUE_POSITIVE:
            reason = f"Calibrated confidence {confidence:.2f} >= {TP_THRESHOLD} ({signals})"
        elif verdict == FALSE_POSITIVE:
            reason = f"Calibrated confidence {confidence:.2f} <= {FP_THRESHOLD} ({signals})"
        else:
            reason = f"Calibrated confidence {confidence:.2f} between thresholds ({signals})"
        return self._result(view, TRACK_SOURCE, verdict, confidence, reason, "CALIBRATED_SCORE", evidence)

    def _verify_line(self, view: _View, source: SourceFile, evidence: Dict[str, Any]) -> Optional[int]:
        """Guard against a checkout that differs from the scanned commit; relocate within +-10 lines if needed."""
        line = view.line or 0
        if line > source.n:
            evidence["line_check"] = "line beyond end of file; line-level checks skipped"
            return None
        snippet_lines = [item.strip() for item in view.snippet.splitlines() if item.strip()]
        if not snippet_lines or len(snippet_lines[0]) < 6 or "REDACTED" in snippet_lines[0].upper():
            return line
        current = source.lines[line - 1].strip()
        if current in snippet_lines or (current and snippet_lines[0] in current):
            return line
        for candidate in sorted(range(max(1, line - 10), min(source.n, line + 10) + 1), key=lambda ln: abs(ln - line)):
            if snippet_lines[0] in source.lines[candidate - 1]:
                evidence["line_check"] = f"relocated from line {line} to {candidate}"
                return candidate
        evidence["line_check"] = "snippet not found near reported line; line-level checks skipped"
        return None

    def _structural(self, view: _View, source: Optional[SourceFile], line: Optional[int],
                    evidence: Dict[str, Any]) -> Optional[TriagedFinding]:
        marker = non_production_marker(view.file)
        checks: List[Tuple[str, str, Dict[str, Any]]] = []
        if marker:
            checks.append(("NON_PRODUCTION_PATH", f"Located in non-production path ({marker})", {"path_marker": marker}))
        elif line and source is not None:
            if line in source.docstring_lines:
                checks.append(("DOCSTRING", f"Line {line} is inside a docstring / bare string literal", {}))
            elif line in source.comment_only:
                checks.append(("COMMENT", f"Line {line} is inside a comment block", {}))
            elif line in source.dead_lines:
                checks.append(("DEAD_BRANCH", f"Line {line} is inside an unreachable constant-false branch", {}))
        elif line and source is None and view.snippet.strip() and _SNIPPET_COMMENT_RX.match(view.snippet.strip()):
            checks.append(("COMMENT", "Reported code snippet is a comment", {"evidence_source": "code_snippet"}))
        if not checks:
            return None
        code, reason, details = checks[0]
        evidence.update(details)
        return self._result(view, TRACK_SOURCE, FALSE_POSITIVE, STRUCTURAL_FP_CONFIDENCE, reason, code, evidence)

    def _secret_proof(self, view: _View, source: Optional[SourceFile], line: Optional[int]) -> Optional[_Proof]:
        if _TEMPLATE_FILE_RX.search(view.file):
            return ("PLACEHOLDER_SECRET", 0.05, f"Secret reported in template/example file "
                    f"{view.file.rsplit('/', 1)[-1]}", {"template_file": True})
        candidates = []
        if source is not None and line and line <= source.n:
            candidates.append(source.lines[line - 1])
        if view.snippet.strip():
            candidates.append(view.snippet.strip().splitlines()[0])
        for text in candidates:
            match = _PLACEHOLDER_RX.search(text)
            if match:
                # Only the matched placeholder token is recorded; the secret line itself never leaves the engine.
                return ("PLACEHOLDER_SECRET", 0.08, f"Secret value matches placeholder/test pattern "
                        f"'{match.group()}'", {"placeholder": match.group()})
        return None

    def _security_proof(self, view: _View, source: SourceFile, line: int) -> Optional[_Proof]:
        if not _rule_traits(view.rule_id, view.title)[0]:
            return None
        low, high = source.window(line)
        sink = _sink_call(source, line)
        target = sink["args_code"] if sink else source.code(line)
        sanitizer = _SANITIZER_RX.search(target)
        if sanitizer:
            return ("SANITIZER", 0.10, f"Sanitizer {sanitizer.group()} wraps the sink input",
                    {"sanitizer": sanitizer.group(), "sink": sink["name"] if sink else None})
        if sink is None:
            return None
        first_code = sink["first_code"].strip()
        static = _static_argument(source, line, low, first_code, sink["first_orig"].strip())
        if static:
            return ("STATIC_INPUT", 0.10, f"Sink {sink['name']}() receives only compile-time static input ({static})",
                    {"sink": sink["name"], "static_input": static})
        identifiers = [name for name in _IDENT_RX.findall(_STRING_TOKEN_IN_CODE_RX.sub(" ", first_code))
                       if name not in _LITERAL_KEYWORDS]
        # Cross-method / cross-file sanitizer propagation
        local_san = source.sanitizer_methods
        repo_san = self.index.sanitizer_functions if self.index is not None else frozenset()
        all_san = local_san | repo_san
        if all_san:
            san_rx = re.compile(r"\b(?:" + "|".join(re.escape(fn) for fn in sorted(all_san)) + r")\s*\(")
            direct_hit = san_rx.search(target)
            if direct_hit:
                fn = direct_hit.group(0).rstrip("(").strip()
                scope_kind = "same-file helper" if fn in local_san else "cross-file helper"
                code_id = "CROSS_METHOD_SANITIZER" if fn in local_san else "CROSS_FILE_SANITIZER"
                return (code_id, 0.18, f"Sink input is wrapped by {scope_kind} sanitizer '{fn}()'",
                        {"sanitizer_fn": fn, "sink": sink["name"], "scope": scope_kind})
            if identifiers:
                cross_san = {name for name in identifiers if _assigned_from(source, low, line, name, san_rx)}
                if cross_san and cross_san == set(identifiers):
                    local_rx = (re.compile(r"\b(?:" + "|".join(re.escape(fn) for fn in sorted(local_san)) + r")\s*\(")
                                if local_san else None)
                    is_local = local_rx is not None and all(
                        _assigned_from(source, low, line, n, local_rx) for n in cross_san
                    )
                    code_id = "CROSS_METHOD_SANITIZER" if is_local else "CROSS_FILE_SANITIZER"
                    return (code_id, 0.18,
                            f"Sink input {', '.join(sorted(cross_san))} is sanitized by helper function",
                            {"sanitized": sorted(cross_san), "sink": sink["name"]})
        if identifiers:
            sanitized = {name for name in identifiers if _assigned_from(source, low, line, name, _SANITIZER_RX)}
            if sanitized and sanitized == set(identifiers):
                return ("SANITIZER", 0.15, f"Sink input {', '.join(sorted(sanitized))} is assigned from a sanitizer "
                        "within the enclosing scope", {"sink": sink["name"], "sanitized": sorted(sanitized)})
        parameterized = None if first_code else _PARAMETERIZATION_RX.search(source.code_range(low, high))
        if parameterized:
            return ("PARAMETERIZED", 0.15, f"Parameterized execution via {parameterized.group()} with no dynamic "
                    "SQL at the sink", {"sink": sink["name"], "parameterization": parameterized.group()})
        return None

    def _thread_proof(self, view: _View, source: SourceFile, line: int) -> Optional[_Proof]:
        if _rule_traits(view.rule_id, view.title)[1]:
            return None
        primitive = source.threadsafe_lines.get(line)
        if primitive:
            return ("THREAD_SAFE_PRIMITIVE", 0.15, f"Declared with thread-safe primitive {primitive}",
                    {"primitive": primitive})
        receiver = _RECEIVER_RX.search(source.code(line))
        if receiver and receiver.group(1) in source.threadsafe_names:
            return ("THREAD_SAFE_PRIMITIVE", 0.15, f"Operates on '{receiver.group(1)}', declared with a thread-safe "
                    "type", {"receiver": receiver.group(1)})
        if any(number in source.guarded_by_lines for number in range(line - 2, line + 1)):
            return ("GUARDED_BY", 0.15, "Field is annotated @GuardedBy", {})
        for block in source.chain(line):
            if block.kind == "sync" or (block.kind == "method" and block.synchronized):
                what = "synchronized method" if block.kind == "method" else "synchronized/lock-guarded block"
                return ("SYNCHRONIZED", 0.15, f"Enclosed by a {what} (lines {block.start}-{block.end})",
                        {"guard_lines": [block.start, block.end]})
        low, high = source.window(line)
        if _any_between(source.lock_acquire_lines, low, line) and _any_between(source.lock_release_lines, line, high):
            return ("EXPLICIT_LOCK", 0.15, "Guarded by explicit lock()/unlock() within the enclosing scope", {})
        if line in source.immutable_lines:
            return ("IMMUTABLE_CONSTANT", 0.12, "private static final immutable constant", {})
        # Cross-method / cross-file lock propagation
        enclosing_method = next((b.name for b in source.chain(line) if b.kind == "method" and b.name), "")
        if enclosing_method:
            same_file_guarded = (
                enclosing_method in source.guarded_callees
                and enclosing_method not in source.unguarded_callees
            )
            repo_guarded = self.index.is_caller_guarded(enclosing_method) if self.index is not None else False
            if same_file_guarded or (repo_guarded and enclosing_method not in source.unguarded_callees):
                return ("CALLER_GUARDED", 0.18,
                        f"Enclosing method '{enclosing_method}()' is only invoked under synchronization/lock",
                        {"method": enclosing_method})
        all_locking = source.locking_methods | (self.index.locking_functions if self.index is not None else frozenset())
        if all_locking:
            code_line = source.code(line)
            line_calls = {m.group(1) for m in _CALL_NAME_RX.finditer(code_line)}
            _generic_methods = frozenset({"add", "put", "get", "set", "remove", "clear", "contains",
                                          "append", "extend", "pop", "insert"})
            matched_lock = sorted(
                fn for fn in (line_calls & all_locking)
                if fn not in _generic_methods or not re.search(rf"(?<!\bthis)(?<!\bself)\.\s*{re.escape(fn)}\s*\(", code_line)
            )
            if matched_lock:
                return ("CALLEE_SYNCHRONIZED", 0.18,
                        f"Delegates to synchronized/locking helper '{matched_lock[0]}()'",
                        {"locking_callee": matched_lock[0]})
        return None

    def _performance_proof(self, view: _View, source: SourceFile, line: int) -> Optional[_Proof]:
        chain = list(source.chain(line))
        for block in chain:
            if block.kind == "static_init":
                return ("PERF_INIT_CONTEXT", 0.15, "Runs once in a static initializer block", {"context": "static {}"})
            if block.kind == "method":
                setup = sorted(_INIT_ANNOTATIONS.intersection(block.annotations))
                if setup:
                    return ("PERF_INIT_CONTEXT", 0.15, f"Runs once in a @{setup[0]} initialization method",
                            {"context": f"@{setup[0]}"})
                break
        if not _rule_traits(view.rule_id, view.title)[2]:
            return None
        code = source.code(line)
        in_loop = any(block.kind == "loop" for block in chain) or bool(_STREAM_RX.search(code)) \
            or bool(_LOOP_LINE_RX.match(code))
        if not in_loop:
            previous = next((source.code(ln) for ln in range(line - 1, max(0, line - 3), -1) if source.code(ln).strip()), "")
            in_loop = bool(_LOOP_LINE_RX.match(previous)) and not previous.rstrip().endswith((";", "}"))
        if not in_loop:
            return ("PERF_OUTSIDE_LOOP", 0.20, "Flagged call is not inside any loop or stream construct", {})
        return None

    def _score(self, view: _View, source: Optional[SourceFile]) -> Tuple[float, List[Dict[str, Any]]]:
        confidence = SCANNER_BASELINES.get(view.scanner, DEFAULT_BASELINE)
        adjustments: List[Dict[str, Any]] = []
        surface = source.attack_surface if source is not None else None
        if surface:
            adjustments.append({"signal": "external_attack_surface", "delta": ATTACK_SURFACE_BONUS, "match": surface})
        core, utility = _path_traits(view.file)
        if core:
            adjustments.append({"signal": "core_package", "delta": CORE_PACKAGE_BONUS, "match": core})
        if source is not None and not surface and (utility or source.cli_entry):
            adjustments.append({"signal": "internal_utility", "delta": -INTERNAL_UTILITY_PENALTY})
        confidence += sum(item["delta"] for item in adjustments)
        return round(min(1.0, max(0.0, confidence)), 2), adjustments

    # Track B ---------------------------------------------------------------------------------------------------
    def _track_b(self, view: _View, context: Dict[str, Any]) -> TriagedFinding:
        package = view.file
        scope = context["dependency_scope"]
        evidence: Dict[str, Any] = {
            "scanner": view.scanner, "package": package,
            "installed_version": str(view.metadata.get("installed_version") or ""),
            "fixed_version": view.metadata.get("fixed_version"), "ecosystem": _ecosystem(package, view.metadata),
        }
        if view.metadata.get("version_provenance") == "temporary_resolution":
            return self._result(view, TRACK_DEPENDENCY, NEEDS_REVIEW, 0.5,
                                "Version resolved at scan time; deployed version is unconfirmed",
                                "TEMPORARY_VERSION", evidence, None, context)
        baseline = SCANNER_BASELINES.get(view.scanner, DEFAULT_BASELINE)
        matched = self.rules.match(view.text, package)
        if matched:
            evidence["subsystems"] = [rule.id for rule in matched]
            if self.index is None:
                evidence["reachability"] = "not evaluated: repository unavailable (degraded mode)"
            else:
                hits = {rule.id: self.index.indicator_hits(rule) for rule in matched}
                evidence["indicator_hits"] = {key: value[:5] for key, value in hits.items()}
                if not any(hits.values()):
                    evidence["reachability"] = "unreferenced"
                    evidence["notes"] = [rule.note for rule in matched if rule.note]
                    return self._result(
                        view, TRACK_DEPENDENCY, NEEDS_REVIEW, SUBSYSTEM_UNREFERENCED_CONFIDENCE,
                        "Vulnerable component subsystem not referenced in repository code or configuration",
                        "SUBSYSTEM_UNREFERENCED", evidence, None, context,
                    )
                evidence["reachability"] = "referenced"
        verdict = _route(baseline)
        reason = f"Vulnerable dependency version confirmed by {view.scanner} ({scope.replace('_', ' ')})"
        if verdict != TRUE_POSITIVE:
            reason = f"Dependency finding from {view.scanner} below confirmation threshold ({baseline:.2f})"
        return self._result(view, TRACK_DEPENDENCY, verdict, baseline, reason, "DEPENDENCY_CONFIRMED"
                            if verdict == TRUE_POSITIVE else "CALIBRATED_SCORE", evidence, None, context)

    def _package_groups(self, triaged: List[TriagedFinding]) -> List[PackageUpgradeGroup]:
        groups: Dict[str, PackageUpgradeGroup] = {}
        for item in triaged:
            if item.track != TRACK_DEPENDENCY or not item.package_group:
                continue
            metadata = item.original.get("metadata") or {}
            group = groups.get(item.package_group)
            if group is None:
                group = groups[item.package_group] = PackageUpgradeGroup(
                    key=item.package_group, package=item.file,
                    installed_version=str(metadata.get("installed_version") or ""),
                    ecosystem=_ecosystem(item.file, metadata),
                    dependency_scope=item.dependency_scope or UNKNOWN_DEPENDENCY_SCOPE,
                    highest_severity=item.severity,
                )
            cve = str(metadata.get("cve_id") or item.rule_id)
            if cve not in group.cve_ids:
                group.cve_ids.append(cve)
            group.finding_ids.append(item.id)
            group.verdicts[item.verdict] += 1
            if SEVERITY_RANK.get(item.severity, 9) < SEVERITY_RANK.get(group.highest_severity, 9):
                group.highest_severity = item.severity
            if item.verdict == TRUE_POSITIVE:
                group.confirmed_cve_count += 1
                if group.highest_confirmed_severity is None or \
                        SEVERITY_RANK.get(item.severity, 9) < SEVERITY_RANK.get(group.highest_confirmed_severity, 9):
                    group.highest_confirmed_severity = item.severity
            fixed = metadata.get("fixed_version")
            if fixed and str(fixed) not in group.fixed_versions:
                group.fixed_versions.append(str(fixed))
            manifest = item.evidence.get("manifest")
            if manifest and manifest not in group.manifests:
                group.manifests.append(manifest)
        for group in groups.values():
            group.cve_count = len(group.cve_ids)
            group.recommended_fixed_version = recommend_fixed_version(group.installed_version, group.fixed_versions)
        return sorted(groups.values(), key=lambda g: (SEVERITY_RANK.get(g.highest_confirmed_severity or "", 9),
                                                      -g.confirmed_cve_count, g.package))

    def _kloc(self, report: Dict[str, Any]) -> Dict[str, float]:
        total = float((report.get("inventory") or {}).get("kloc") or 0.0)
        java = total
        if self.index is not None and self.index.loc_by_extension.get(".java"):
            java = round(self.index.loc_by_extension[".java"] / 1000.0, 3)
        return {THREAD_SAFETY: total, PERFORMANCE: java}


def _ecosystem(package: str, metadata: Dict[str, Any]) -> str:
    manifest = str(metadata.get("manifest") or "").lower()
    if ":" in package or manifest.endswith(("pom.xml", ".gradle", ".kts")):
        return "Maven"
    if manifest.endswith(("package.json", "package-lock.json")):
        return "npm"
    if manifest.endswith((".txt", ".toml")):
        return "PyPI"
    return "unknown"


def _sink_call(source: SourceFile, line: int) -> Optional[Dict[str, str]]:
    match = _SINK_RX.search(source.code(line))
    if not match:
        return None
    code = "\n".join(source.code_lines[line - 1:min(source.n, line + 5)])
    original = "\n".join(source.lines[line - 1:min(source.n, line + 5)])
    open_paren = match.end() - 1
    depth, first_end, close = 0, None, len(code)
    for index in range(open_paren, len(code)):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                close = index
                break
        elif char == "," and depth == 1 and first_end is None:
            first_end = index
    first_end = first_end if first_end is not None else close
    return {
        "name": match.group(1),
        "args_code": code[open_paren + 1:close],
        "first_code": code[open_paren + 1:first_end],
        "first_orig": original[open_paren + 1:first_end],
    }


def _static_argument(source: SourceFile, line: int, low: int, first_code: str, first_orig: str) -> Optional[str]:
    if not first_code:
        return None
    if is_literal_expression(first_code, first_orig):
        return "string literal"
    if not _IDENTIFIER_REF_RX.fullmatch(first_code):
        return None
    name = first_code.rsplit(".", 1)[-1]
    if name in source.constants:
        return f"constant {name}"
    assignments = _assignments(source, low, line, name)
    if assignments and all(op == "=" and is_literal_expression(code, orig) for op, code, orig in assignments):
        return f"local {name} assigned only from string literals"
    return None


def _assignments(source: SourceFile, low: int, line: int, name: str) -> List[Tuple[str, str, str]]:
    """(operator, rhs code view, rhs original) for each assignment to ``name`` in ``low .. line-1``."""
    pattern = re.compile(rf"(?<![\w$.]){re.escape(name)}\s*(\+?=)(?!=)\s*(.*)")
    found: List[Tuple[str, str, str]] = []
    for number in range(low, line):
        match = pattern.search(source.code(number))
        if not match:
            continue
        rhs_code, rhs_orig = match.group(2), source.lines[number - 1][match.start(2):]
        if source.family == "clike":
            extra = number
            while not rhs_code.rstrip().endswith(";") and extra < min(line - 1, number + 5):
                extra += 1
                rhs_code += "\n" + source.code(extra)
                rhs_orig += "\n" + source.lines[extra - 1]
        found.append((match.group(1), rhs_code.rstrip().rstrip(";"), rhs_orig))
    return found


def _assigned_from(source: SourceFile, low: int, line: int, name: str, regex: Pattern[str]) -> bool:
    assignments = _assignments(source, low, line, name)
    return bool(assignments) and all(op == "=" and regex.search(code) for op, code, _ in assignments)


# -- scorecard ------------------------------------------------------------------------------------------------------

def grade(score: Optional[float]) -> str:
    if score is None:
        return "N/A"
    for threshold, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= threshold:
            return letter
    return "F"


def rescore(source: Dict[str, Any], findings: List[TriagedFinding], kloc: Dict[str, float],
            settings: Dict[str, Any]) -> Dict[str, Any]:
    """KLOC-scaled scorecard over TRUE_POSITIVE findings; each vulnerable package counts once at its worst severity.

    Informational severities and non-scoring finding types (``metadata.type``) are reported but never penalised.
    """
    original = {str(item.get("name")): item for item in source.get("categories") or [] if isinstance(item, dict)}
    names = list(original) or list(settings["category_weights"])
    density = set(settings["density_categories"])
    scored_severities = {str(sev).title() for sev in settings.get("scored_severities")
                         or SCORECARD_DEFAULTS["scored_severities"]}
    non_scoring = set(settings.get("non_scoring_types") or [])

    def scored(item: TriagedFinding) -> bool:
        metadata = ((item.original or {}).get("metadata") or {})
        if metadata.get("version_provenance") == "temporary_resolution":
            return False
        finding_type = str(metadata.get("type") or "")
        return item.severity in scored_severities and finding_type not in non_scoring

    confirmed = [item for item in findings if item.verdict == TRUE_POSITIVE and scored(item)]
    categories: List[Dict[str, Any]] = []
    blocking_hits: Counter = Counter()
    blocking = {str(sev).title() for sev in settings["gate"]["blocking_severities"]}

    for name in names:
        previous = original.get(name, {})
        members = [item for item in confirmed if item.category == name]
        worst: Dict[str, str] = {}
        code_findings = []
        for item in members:
            if item.track == TRACK_DEPENDENCY and item.package_group:
                current = worst.get(item.package_group)
                if current is None or SEVERITY_RANK.get(item.severity, 9) < SEVERITY_RANK.get(current, 9):
                    worst[item.package_group] = item.severity
            else:
                code_findings.append(item)
        counted = [item.severity for item in code_findings] + list(worst.values())
        for severity in counted:
            if severity in blocking:
                blocking_hits[severity] += 1
        score: Optional[float] = None
        note = ""
        if previous and previous.get("score") is None:
            note = str(previous.get("note") or "not evaluated in source report")
        else:
            table = settings["severity_penalties"]["code" if name in density else "security"]
            penalty = sum(float(table.get(severity, 0)) for severity in counted)
            budget = max(float(settings["min_kloc"]), kloc.get(name, 0.0)) * float(settings["penalty_budget_per_kloc"]) \
                if name in density else 100.0
            fraction = max(0.0, penalty) / budget
            score = max(0.1, round(100.0 * (1.0 - fraction) if fraction <= 0.5 else 50.0 / (2.0 * fraction), 1))
        categories.append({
            "name": name,
            "weight": float(previous.get("weight", settings["category_weights"].get(name, 0))),
            "score": score,
            "grade": grade(score),
            "original_score": previous.get("score"),
            "confirmed_findings": len(members),
            "packages_counted_once": len(worst),
            "by_severity": dict(Counter(counted)),
            "note": note,
        })

    scored = [item for item in categories if item["score"] is not None and item["weight"] > 0]
    total_weight = sum(item["weight"] for item in scored)
    overall = round(sum(item["score"] * item["weight"] for item in scored) / total_weight, 1) if total_weight else None

    gate_settings = settings["gate"]
    reasons: List[str] = []
    if overall is None:
        reasons.append("no category could be evaluated")
    elif overall < float(gate_settings["min_overall_score"]):
        reasons.append(f"overall score {overall} is below {gate_settings['min_overall_score']}")
    for item in categories:
        if item["score"] is not None and item["score"] < float(gate_settings["min_category_score"]):
            reasons.append(f"{item['name']} score {item['score']} is below {gate_settings['min_category_score']}")
    for severity, count in sorted(blocking_hits.items(), key=lambda pair: SEVERITY_RANK.get(pair[0], 9)):
        reasons.append(f"{count} confirmed {severity} finding(s)/package(s) present")
    if gate_settings.get("fail_on_incomplete"):
        incomplete = [str(run.get("name")) for run in source.get("agents") or []
                      if isinstance(run, dict) and run.get("status") in ("error", "unavailable")]
        if incomplete:
            reasons.append(f"agents did not complete: {', '.join(incomplete)}")

    return {
        "basis": "TRUE_POSITIVE Critical/High/Medium findings of scoring types only; each vulnerable package "
                 "counted once at its highest confirmed severity",
        "categories": categories,
        "overall_score": overall,
        "grade": grade(overall),
        "gate": "FAIL" if reasons else "PASS",
        "gate_reasons": reasons,
        "needs_review": sum(item.verdict == NEEDS_REVIEW for item in findings),
        "original": {"gate": source.get("gate"), "overall_score": source.get("overall_score"),
                     "grade": source.get("grade")},
        "kloc": kloc,
    }


# -- SARIF v2.1.0 ---------------------------------------------------------------------------------------------------

_SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
_SECURITY_SEVERITY = {"Critical": "9.5", "High": "8.0", "Medium": "5.5", "Low": "3.0"}


def _precision(scanner: str) -> str:
    baseline = SCANNER_BASELINES.get(scanner, DEFAULT_BASELINE)
    return "very-high" if baseline >= 0.85 else "high" if baseline >= 0.7 else "medium" if baseline >= 0.5 else "low"


def to_sarif(report: TriagedReport) -> Dict[str, Any]:
    """SARIF 2.1.0 with every finding; FALSE_POSITIVE results carry ``suppressions`` for auditable PR checks."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for item in report.findings:
        original = item.original
        metadata = original.get("metadata") or {}
        severity = item.severity if item.severity in _SARIF_LEVEL else "Medium"
        rule = rules.setdefault(item.rule_id, {
            "id": item.rule_id,
            "name": re.sub(r"[^A-Za-z0-9]+", "", item.rule_id.title()) or item.rule_id,
            "shortDescription": {"text": str(original.get("title") or item.rule_id)[:200]},
            "help": {"text": str(original.get("remediation") or original.get("title") or item.rule_id)},
            "defaultConfiguration": {"level": _SARIF_LEVEL[severity]},
            "properties": {"tags": [item.category.lower()] + (["security"] if item.category == SECURITY else []),
                           "precision": _precision(item.scanner)},
        })
        if item.category == SECURITY:
            current = float(rule["properties"].get("security-severity", "0"))
            rule["properties"]["security-severity"] = str(max(current, float(_SECURITY_SEVERITY[severity])))
        uri = (metadata.get("manifest") or item.evidence.get("manifest")) if item.track == TRACK_DEPENDENCY else item.file
        title = str(original.get("title") or item.rule_id)
        message = title if item.track == TRACK_SOURCE else f"{item.file} {metadata.get('installed_version') or ''}: {title}"
        result: Dict[str, Any] = {
            "ruleId": item.rule_id,
            "level": _SARIF_LEVEL[severity],
            "message": {"text": f"{message.strip()}. {original.get('remediation') or ''}".strip()},
            "partialFingerprints": {"cragentFinding/v1": item.fingerprint, "primaryLocationLineHash": item.fingerprint},
            "rank": round(item.confidence * 100, 1),
            "properties": {
                "findingId": item.id, "verdict": item.verdict, "confidence": item.confidence,
                "segregationReason": item.segregation_reason, "reasonCode": item.reason_code, "track": item.track,
                "severity": item.severity, "category": item.category, "scanner": item.scanner,
                **({"dependencyScope": item.dependency_scope, "packageGroup": item.package_group}
                   if item.track == TRACK_DEPENDENCY else {}),
            },
        }
        if uri:
            result["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": str(uri), "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": item.line or 1},
            }}]
        if item.suppression is not None and item.verdict == FALSE_POSITIVE:
            result["suppressions"] = [{
                "kind": item.suppression.kind,
                "status": item.suppression.status,
                "justification": item.suppression.justification,
            }]
        results.append(result)

    source = report.source
    target = source.get("target") or {}
    run: Dict[str, Any] = {
        "tool": {
            "driver": {"name": "cragent", "version": str(source.get("schema_version") or ""),
                       "rules": list(rules.values())},
            "extensions": [{"name": "cragent-triage", "version": report.engine.get("version", __version__)}],
        },
        "automationDetails": {"id": f"cragent-triage/{source.get('scan_id') or 'scan'}"},
        "invocations": [{
            "executionSuccessful": True,
            "properties": {
                "degradedMode": report.metrics.degraded_mode,
                "degradedReason": report.metrics.degraded_reason,
                "gate": report.gate,
                "verdicts": report.metrics.by_verdict,
            },
        }],
        "results": results,
    }
    if target.get("url") and target.get("commit"):
        run["versionControlProvenance"] = [{
            "repositoryUri": target["url"], "revisionId": target["commit"],
            **({"branch": target["branch"]} if target.get("branch") else {}),
        }]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


# -- knowledge base recording ---------------------------------------------------------------------------------------

def record_false_positive(kb_path: str, fingerprint: str, reason: str, approver: str, expires_days: int = 90,
                          rule_id: Optional[str] = None, file: Optional[str] = None,
                          today: Optional[dt.date] = None) -> Dict[str, Any]:
    """Append an auditable, expiring suppression to ``knowledge_base.json`` (atomic write)."""
    fingerprint = str(fingerprint or "").strip().lower()
    reason = " ".join(str(reason or "").split())
    approver = " ".join(str(approver or "").split())
    if not _FINGERPRINT_RX.match(fingerprint):
        raise TriageInputError("--record-fp must be a hex fingerprint (8-64 characters)")
    if len(reason) < 10 or len(reason) > 1000:
        raise TriageInputError("--reason must be 10-1000 characters and explain why the finding is not exploitable")
    if not approver or len(approver) > 200:
        raise TriageInputError("--approver is required (max 200 characters)")
    if not 1 <= int(expires_days) <= MAX_SUPPRESSION_DAYS:
        raise TriageInputError(f"--expires-days must be between 1 and {MAX_SUPPRESSION_DAYS}")

    path = Path(kb_path)
    data: Dict[str, Any] = {"schema_version": KB_SCHEMA_VERSION, "suppressions": []}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise TriageInputError(f"knowledge base {kb_path} is not valid JSON: {exc}") from exc
        if isinstance(loaded, list):
            data["suppressions"] = loaded
        elif isinstance(loaded, dict):
            data = loaded
            if not isinstance(data.get("suppressions"), list):
                data["suppressions"] = []
        else:
            raise TriageInputError(f"knowledge base {kb_path}: expected a JSON object or array")
    now = dt.datetime.now(dt.timezone.utc)
    start = today or now.date()
    entry = {
        "id": uuid.uuid4().hex,
        "fingerprint": fingerprint,
        "status": "suppressed",
        "reason": reason,
        "approver": approver,
        "created_at": now.isoformat(timespec="seconds"),
        "expires_at": (start + dt.timedelta(days=int(expires_days))).isoformat(),
    }
    if rule_id:
        entry["rule_id"] = str(rule_id)
    if file:
        entry["file"] = str(file)
    data["suppressions"].append(entry)
    data["updated_at"] = entry["created_at"]
    write_json_atomic(str(path), data)
    return entry


__all__ = [
    "FindingSegregator", "TriageOptions", "TriageInputError", "SourceCache", "SourceFile", "RepositoryIndex",
    "ReachabilityRules", "GovernanceRegistry", "load_report", "validate_report", "load_scanner_config",
    "write_json_atomic", "to_sarif", "rescore", "record_false_positive", "recommend_fixed_version",
    "non_production_marker", "compute_fingerprint", "lex_source", "VERDICTS", "TRIAGED_SCHEMA_VERSION",
]
