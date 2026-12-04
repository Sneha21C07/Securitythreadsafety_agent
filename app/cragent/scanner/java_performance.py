"""Java performance rule pack: per-call heavyweight clients, work inside loops, unbounded pools, bulk loads."""
from __future__ import annotations

import re
from typing import List, Set, Tuple

from cragent.scanner._java import JavaSource, finding, is_test_path

CATEGORY = "Performance"

_POOLED_CLIENTS = re.compile(
    r"\bnew\s+(?:RestTemplate|OkHttpClient)\s*\(|\bHttpClient\.newHttpClient\s*\(|\bHttpClients\.create\w*\s*\(|"
    r"\bHttpClientBuilder\.create\s*\(|\bWebClient\.(?:create|builder)\s*\("
)
_HEAVY_OBJECTS = re.compile(
    r"\bnew\s+(?:ObjectMapper|XmlMapper|Gson|DocumentBuilderFactory)\s*\(|\bJAXBContext\.newInstance\s*\(|"
    r"\bValidation\.buildDefaultValidatorFactory\s*\(|\bDocumentBuilderFactory\.newInstance\s*\("
)
_SETUP_ANNOTATIONS = {"Bean", "PostConstruct", "BeforeAll", "BeforeEach"}

# (rule, severity, pattern, message, remedy) evaluated on loop bodies; each hit is reported once, at its innermost loop.
_LOOP_RULES: Tuple[Tuple[str, str, re.Pattern, str, str], ...] = (
    ("remote_call_in_loop", "High",
     re.compile(r"\b\w*(?:Repository|Repo|Dao|Client|Template)\s*\.\s*(?!executeQuery|executeUpdate|findAll\b|queryFor|select|insert|update|delete)\w+\s*\("),
     "Repository/remote call inside a loop issues one round trip per element (N+1)",
     "Fetch in bulk before the loop (findAllById, IN query, batch endpoint) or cache the lookups."),
    ("regex_compiled_in_loop", "Medium",
     re.compile(r"\.(?:matches|replaceAll|replaceFirst)\s*\(|\bPattern\.compile\s*\("),
     "Regular expression is compiled on every iteration",
     "Precompile a static final Pattern once and reuse it inside the loop."),
    ("sleep_polling_loop", "Medium",
     re.compile(r"\bThread\.sleep\s*\("),
     "Loop polls with Thread.sleep, wasting a thread and adding latency",
     "Use a ScheduledExecutorService, CompletableFuture, or a blocking queue/condition instead of polling."),
)


def scan_file(path: str) -> List[dict]:
    if is_test_path(path):
        return []
    source = JavaSource(path)
    return (_per_call_clients(source) + _loop_rules(source) + _string_concat_in_loop(source)
            + _unbounded_executors(source) + _load_all_then_filter(source) + _eager_fetch(source)
            + _eager_log_formatting(source))


def _per_call_clients(source: JavaSource) -> List[dict]:
    results = []
    for pattern, severity, rule, reason, remedy in (
        (_POOLED_CLIENTS, "High", "http_client_per_call",
         "HTTP client is built inside a method, creating a new connection pool per call (latency, socket exhaustion)",
         "Create the client once (Spring @Bean or a static/final field) and reuse it; it is thread-safe."),
        (_HEAVY_OBJECTS, "Medium", "heavy_object_per_call",
         "Expensive, thread-safe object (ObjectMapper/JAXBContext/Validator/...) is rebuilt on every call",
         "Build it once and reuse it (inject the Spring-managed instance or keep a static final field)."),
    ):
        for match in pattern.finditer(source.clean):
            line = source.line_of(match.start())
            method = source.method_at(line)
            if method is None or method.is_constructor or _SETUP_ANNOTATIONS & set(method.annotations):
                continue
            results.append(finding(source, line, CATEGORY, rule, severity, reason, remedy))
    return results


def _loop_rules(source: JavaSource) -> List[dict]:
    results = []
    reported: Set[Tuple[str, int]] = set()
    for open_index, body in sorted(source.loops, key=lambda item: -item[0]):
        for rule, severity, pattern, reason, remedy in _LOOP_RULES:
            for match in pattern.finditer(body):
                position = open_index + match.start()
                if (rule, position) in reported:
                    continue
                reported.add((rule, position))
                results.append(finding(source, source.line_of(position), CATEGORY, rule, severity, reason, remedy))
    return results


def _string_concat_in_loop(source: JavaSource) -> List[dict]:
    strings = set(re.findall(r"\bString\s+(\w+)\s*[=;]", source.clean))
    results = []
    reported: Set[int] = set()
    for open_index, body in sorted(source.loops, key=lambda item: -item[0]):
        for match in re.finditer(r"\b(\w+)\s*\+=", body):
            position = open_index + match.start()
            if match.group(1) in strings and position not in reported:
                reported.add(position)
                results.append(finding(
                    source, source.line_of(position), CATEGORY, "string_concat_in_loop", "Medium",
                    f"String '{match.group(1)}' is concatenated in a loop, copying the whole string each iteration",
                    "Use a StringBuilder (or String.join / Collectors.joining).",
                ))
    return results


def _unbounded_executors(source: JavaSource) -> List[dict]:
    results = []
    for match in re.finditer(r"\bExecutors\.newCachedThreadPool\s*\(", source.clean):
        results.append(finding(
            source, source.line_of(match.start()), CATEGORY, "unbounded_thread_pool", "High",
            "newCachedThreadPool creates unlimited threads under load, exhausting memory and CPU",
            "Use a bounded ThreadPoolExecutor (fixed max threads and bounded queue with a rejection policy).",
        ))
    for match in re.finditer(r"\bnew\s+ThreadPoolExecutor\s*\([^;]*?new\s+LinkedBlockingQueue\s*(?:<[^>]*>)?\s*\(\s*\)", source.clean):
        results.append(finding(
            source, source.line_of(match.start()), CATEGORY, "unbounded_work_queue", "Medium",
            "ThreadPoolExecutor uses an unbounded LinkedBlockingQueue; queued work grows without limit and max pool size never applies",
            "Give the queue a capacity and configure a RejectedExecutionHandler.",
        ))
    return results


def _load_all_then_filter(source: JavaSource) -> List[dict]:
    results = []
    pattern = r"\bfindAll\s*\(\s*\)\s*(?:\.\s*stream\s*\(\s*\)\s*)?\.\s*(?:filter|count|size|forEach|anyMatch|noneMatch|map|isEmpty)\b"
    for match in re.finditer(pattern, source.clean):
        results.append(finding(
            source, source.line_of(match.start()), CATEGORY, "load_all_then_filter", "High",
            "findAll() loads the entire table into memory and filters/counts in Java",
            "Push the filter into the query (derived query, @Query, Specification) or use count/exists queries and paging.",
        ))
    return results


def _eager_fetch(source: JavaSource) -> List[dict]:
    return [
        finding(
            source, source.line_of(match.start()), CATEGORY, "eager_fetch", "Medium",
            "FetchType.EAGER loads the association on every query, often pulling large object graphs",
            "Use LAZY fetching and fetch joins / entity graphs where the association is actually needed.",
        )
        for match in re.finditer(r"\bfetch\s*=\s*FetchType\.EAGER\b", source.clean)
    ]


def _eager_log_formatting(source: JavaSource) -> List[dict]:
    pattern = r"\b(?:log|logger|LOG|LOGGER)\.(?:trace|debug)\s*\(\s*(?:\"[^\"\n]*\"\s*\+|String\.format\s*\()"
    return [
        finding(
            source, source.line_of(match.start()), CATEGORY, "eager_log_formatting", "Low",
            "Debug/trace message is built eagerly even when the level is disabled",
            "Use parameterized logging: log.debug(\"value {}\", value).",
        )
        for match in re.finditer(pattern, source.clean)
    ]
