"""Java concurrency rule pack: Spring singleton state, ThreadLocal leaks, atomicity, lock misuse, wait/notify, @Async."""
from __future__ import annotations

import re
from typing import Dict, List

from cragent.scanner._java import JavaField, JavaSource, block_end, finding, is_test_path

CATEGORY = "Thread-Safety"

SINGLETON_ANNOTATIONS = {"Service", "Component", "Controller", "RestController", "Repository", "Configuration"}
INJECTION_ANNOTATIONS = {"Autowired", "Inject", "Resource", "Value"}
NON_SINGLETON_SCOPE = re.compile(
    r'@Scope\s*\(\s*(?:value\s*=\s*|scopeName\s*=\s*)?(?:"(?:prototype|request|session)"'
    r"|\w+\.SCOPE_(?:PROTOTYPE|REQUEST|SESSION))"
)
UNSAFE_TYPES = re.compile(
    r"^(?:java\.util\.)?(?:HashMap|ArrayList|HashSet|LinkedList|TreeMap|TreeSet|LinkedHashMap|LinkedHashSet|"
    r"Map|List|Set|Collection|Deque|StringBuilder|SimpleDateFormat|DateFormat)\b"
)
UNSAFE_CONSTRUCTOR = re.compile(
    r"new\s+(?:HashMap|ArrayList|HashSet|LinkedList|TreeMap|TreeSet|LinkedHashMap|LinkedHashSet|ArrayDeque|"
    r"StringBuilder|SimpleDateFormat)\b"
)
MUTATORS = (r"\.(?:put|putAll|putIfAbsent|add|addAll|remove|removeIf|clear|set|compute|computeIfAbsent|merge|"
            r"append|insert|replace|replaceAll|sort|push|pop|poll|offer|format|parse)\s*\(")
NUMERIC_TYPES = {"int", "long", "short", "byte", "double", "float", "Integer", "Long", "Short", "Double", "Float"}


def scan_file(path: str) -> List[dict]:
    if is_test_path(path):
        return []
    source = JavaSource(path)
    findings: List[dict] = []
    for rule in (_singleton_mutable_state, _threadlocal_not_removed, _bad_lock_objects, _check_then_act,
                 _volatile_compound_update, _wait_notify, _async_self_invocation, _parallel_stream_side_effects,
                 _blocking_while_locked):
        findings.extend(rule(source))
    return findings


def _singleton_mutable_state(source: JavaSource) -> List[dict]:
    if not SINGLETON_ANNOTATIONS & set(source.class_annotations) or NON_SINGLETON_SCOPE.search(source.text):
        return []
    results = []
    for item in source.fields:
        if item.is_static or INJECTION_ANNOTATIONS & set(item.annotations) or not UNSAFE_TYPES.match(item.type):
            continue
        name = re.escape(item.name)
        created_unsafe = UNSAFE_CONSTRUCTOR.search(item.initializer) or re.search(
            rf"\b(?:this\.)?{name}\s*=\s*{UNSAFE_CONSTRUCTOR.pattern}", source.clean)
        if not created_unsafe or not re.search(rf"\b(?:this\.)?{name}{MUTATORS}", source.clean):
            continue
        results.append(finding(
            source, item.line, CATEGORY, "singleton_mutable_state", "Critical",
            f"Spring singleton '{source.class_name}' mutates non-thread-safe field '{item.name}' ({item.type}); "
            "every concurrent request shares and can corrupt it",
            "Keep per-request data in local variables; if state must be shared use ConcurrentHashMap, "
            "CopyOnWriteArrayList, AtomicReference or DateTimeFormatter.",
        ))
    return results


def _threadlocal_not_removed(source: JavaSource) -> List[dict]:
    results = []
    for item in source.fields:
        if "ThreadLocal" not in item.type and "ThreadLocal" not in item.initializer:
            continue
        if re.search(rf"\b{re.escape(item.name)}\.remove\s*\(", source.clean):
            continue
        results.append(finding(
            source, item.line, CATEGORY, "threadlocal_not_removed", "Major",
            f"ThreadLocal '{item.name}' is never removed; pooled threads leak values into later requests",
            "Call remove() in a finally block (or a request filter/interceptor afterCompletion).",
        ))
    return results


def _bad_lock_objects(source: JavaSource) -> List[dict]:
    fields: Dict[str, JavaField] = {item.name: item for item in source.fields}
    results = []
    for match in re.finditer(r"\bsynchronized\s*\(\s*([^)]*?)\s*\)\s*\{", source.clean):
        target = match.group(1)
        line = source.line_of(match.start())
        if target.startswith('"'):
            results.append(finding(
                source, line, CATEGORY, "lock_on_string_literal", "Major",
                "Synchronizing on a string literal: interned strings are shared JVM-wide, so unrelated code contends or deadlocks",
                "Lock on a dedicated 'private final Object lock = new Object()'.",
            ))
        elif re.match(r"(?:Integer|Long|Short|Byte|Boolean|Character)\.valueOf", target):
            results.append(finding(
                source, line, CATEGORY, "lock_on_boxed_value", "Major",
                "Synchronizing on a boxed primitive: cached instances are shared across the JVM",
                "Lock on a dedicated 'private final Object lock = new Object()'.",
            ))
        elif target == "getClass()":
            results.append(finding(
                source, line, CATEGORY, "lock_on_getclass", "Minor",
                "synchronized(getClass()) locks a different monitor in each subclass",
                "Use ClassName.class or a dedicated final lock object.",
            ))
        else:
            name = target[5:] if target.startswith("this.") else target
            item = fields.get(name)
            if item is not None and not item.is_final:
                results.append(finding(
                    source, line, CATEGORY, "lock_on_non_final_field", "Major",
                    f"Lock object '{name}' is not final; if it is reassigned, threads synchronize on different monitors",
                    "Declare the lock field final, or use a dedicated 'private final Object lock'.",
                ))
    return results


def _check_then_act(source: JavaSource) -> List[dict]:
    concurrent = [item.name for item in source.fields if "Concurrent" in item.type or "Concurrent" in item.initializer]
    results = []
    for name in concurrent:
        escaped = re.escape(name)
        for match in re.finditer(
            rf"\bif\s*\(\s*!?\s*(?:this\.)?{escaped}\.(?:containsKey|get)\s*\([^)]*\)[^{{;]*\)\s*\{{?", source.clean
        ):
            window = source.clean[match.end():match.end() + 400]
            if re.search(rf"\b(?:this\.)?{escaped}\.put\s*\(", window):
                results.append(finding(
                    source, source.line_of(match.start()), CATEGORY, "non_atomic_check_then_act", "Major",
                    f"Check-then-act on concurrent map '{name}' is not atomic; two threads can both pass the check",
                    "Use putIfAbsent, computeIfAbsent or compute instead of containsKey/get followed by put.",
                ))
    return results


def _volatile_compound_update(source: JavaSource) -> List[dict]:
    results = []
    for item in source.fields:
        if "volatile" not in item.modifiers or item.type not in NUMERIC_TYPES:
            continue
        name = re.escape(item.name)
        match = re.search(rf"(?:\b(?:this\.)?{name}\s*(?:\+\+|--|[+\-*/]=)|(?:\+\+|--)\s*(?:this\.)?{name}\b)", source.clean)
        if match:
            results.append(finding(
                source, source.line_of(match.start()), CATEGORY, "volatile_compound_update", "Major",
                f"'{item.name}' is volatile but updated with a read-modify-write; volatile does not make it atomic",
                "Use AtomicInteger/AtomicLong/LongAdder, or guard the update with a lock.",
            ))
    return results


def _wait_notify(source: JavaSource) -> List[dict]:
    results = []
    for match in re.finditer(r"(?:\.|(?<![\w.]))wait\s*\(\s*\w*\s*\)", source.clean):
        method = source.method_at(source.line_of(match.start()))
        preceding = source.clean[max(0, match.start() - 300):match.start()]
        if method and not re.search(r"\bwhile\s*\(", preceding):
            results.append(finding(
                source, source.line_of(match.start()), CATEGORY, "wait_outside_loop", "Major",
                "wait() is not inside a loop that re-checks its condition; spurious wake-ups and missed signals break it",
                "Wrap wait() in 'while (!condition) { lock.wait(); }', or use java.util.concurrent primitives.",
            ))
    for match in re.finditer(r"(?:\.|(?<![\w.]))notify\s*\(\s*\)", source.clean):
        results.append(finding(
            source, source.line_of(match.start()), CATEGORY, "notify_single_waiter", "Minor",
            "notify() wakes one arbitrary waiter; with several conditions the wrong thread can be woken and hang",
            "Prefer notifyAll(), or java.util.concurrent Condition/CountDownLatch/BlockingQueue.",
        ))
    return results


def _async_self_invocation(source: JavaSource) -> List[dict]:
    results = []
    for method in source.methods:
        if "Async" not in method.annotations:
            continue
        for match in re.finditer(rf"(?:\bthis\.|(?<![\w.]))\b{re.escape(method.name)}\s*\(", source.clean):
            line = source.line_of(match.start())
            caller = source.method_at(line)
            if line == method.start_line or caller is None or caller.name == method.name:
                continue
            results.append(finding(
                source, line, CATEGORY, "async_self_invocation", "Major",
                f"@Async method '{method.name}' is called from the same class, which bypasses the Spring proxy; "
                "it runs synchronously on the caller's thread",
                "Move the @Async method to a separate bean, or call it through the injected proxy.",
            ))
    return results


def _parallel_stream_side_effects(source: JavaSource) -> List[dict]:
    results = []
    for match in re.finditer(r"\.(?:parallelStream\s*\(\s*\)|parallel\s*\(\s*\))", source.clean):
        statement_end = source.clean.find(";", match.end())
        statement = source.clean[match.end():statement_end if statement_end > 0 else len(source.clean)]
        if re.search(r"\.forEach(?:Ordered)?\s*\(", statement) and re.search(r"\.(?:add|put|addAll|putAll|remove)\s*\(", statement):
            results.append(finding(
                source, source.line_of(match.start()), CATEGORY, "parallel_stream_side_effects", "Major",
                "Parallel stream mutates a shared collection from forEach; non-thread-safe collections get corrupted",
                "Use collect(Collectors.toList()/toMap()) or a concurrent collector instead of side effects.",
            ))
    return results


def _blocking_while_locked(source: JavaSource) -> List[dict]:
    results = []
    blocking = re.compile(r"\bThread\.sleep\s*\(|\.(?:join|get|block)\s*\(\s*\)|\b(?:executeQuery|executeUpdate|exchange|getForObject|postForObject)\s*\(")
    for match in re.finditer(r"\bsynchronized\s*\([^)]*\)\s*\{", source.clean):
        open_index = source.clean.index("{", match.start())
        body = source.clean[open_index:block_end(source.clean, open_index)]
        hit = blocking.search(body)
        if hit:
            results.append(finding(
                source, source.line_of(open_index + hit.start()), CATEGORY, "blocking_while_locked", "Major",
                "Blocking call (sleep / wait for result / I/O) while holding a lock stalls every thread waiting on it",
                "Do the slow work outside the synchronized block, holding the lock only to read/update state.",
            ))
    return results
