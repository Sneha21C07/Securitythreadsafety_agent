import re
from pathlib import Path

CATEGORY = "Thread-Safety"

EXECUTOR_NEW = re.compile(
    r"\b(?:new\s+(?:ThreadPoolExecutor|ScheduledThreadPoolExecutor|ForkJoinPool|ExecutorService)|Executors\.(?:newFixedThreadPool|newCachedThreadPool|newSingleThreadExecutor|newScheduledThreadPool|newWorkStealingPool))\b"
)
EXECUTOR_SUBMIT = re.compile(r"\b(?:submit|execute|schedule|submitAsync)\s*\(")
SHUTDOWN_RE = re.compile(r"\b(?:shutdown|shutdownNow|awaitTermination|close)\s*\(")
TRY_WITH_RESOURCES = re.compile(r"\btry\s*\([^\)]*(?:ExecutorService|ThreadPoolExecutor|ScheduledExecutorService)[^\)]*\)")
METHOD_START = re.compile(r"^(?:public|protected|private|static|final|synchronized|\s)+[\w<>,\[\]\s]+\s+\w+\s*\([^\)]*\)\s*\{")
CLASS_START = re.compile(r"^\s*(?:public|protected|private)?\s*class\s+\w+")
FRAMEWORK_ANNOTATIONS = {"Bean", "Configuration", "Provides", "Component"}


def _strip_comments_and_strings(line, in_block_comment=False):
    result = []
    in_string = False
    string_delimiter = ""
    escaped = False
    index = 0
    while index < len(line):
        char = line[index]
        next_char = line[index + 1] if index + 1 < len(line) else ""
        if in_block_comment:
            if char == "*" and next_char == "/":
                in_block_comment = False
                index += 2
                continue
            index += 1
            continue
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == string_delimiter:
                in_string = False
            result.append(" ")
            index += 1
            continue
        if char == "/" and next_char == "/":
            break
        if char == "/" and next_char == "*":
            in_block_comment = True
            index += 2
            continue
        if char in {'"', "'"}:
            in_string = True
            string_delimiter = char
            result.append(" ")
            index += 1
            continue
        result.append(char)
        index += 1
    return "".join(result), in_block_comment


def _annotation_name(line):
    stripped = line.strip()
    if not stripped.startswith("@"):
        return ""
    return stripped[1:].split("(", 1)[0].split(".")[-1]


def scan_file(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    findings = []
    in_method = False
    brace_count = 0
    method_start = 0
    method_buffer = []
    method_annotations = []
    class_annotations = []
    pending_annotations = []
    saw_class = False
    in_block_comment = False

    def flush_method():
        nonlocal in_method, brace_count, method_buffer, method_start, method_annotations
        if not in_method:
            return
        body = '\n'.join(method_buffer)
        if any(name in FRAMEWORK_ANNOTATIONS for name in method_annotations + class_annotations):
            in_method = False
            brace_count = 0
            method_buffer = []
            method_start = 0
            method_annotations = []
            return
        if not TRY_WITH_RESOURCES.search(body):
            creation_lines = [idx for idx, line in enumerate(method_buffer, start=method_start) if EXECUTOR_NEW.search(line)]
            if creation_lines and not SHUTDOWN_RE.search(body):
                idx = creation_lines[0]
                findings.append({
                    'file': str(path),
                    'line': idx,
                    'category': CATEGORY,
                    'severity': 'Medium',
                    'reason': 'ExecutorService created without matching shutdown/termination in the same method',
                    'code_snippet': '\n'.join(_extract_snippet(lines, idx)),
                })
        for idx, line in enumerate(method_buffer, start=method_start):
            if EXECUTOR_SUBMIT.search(line) and ('Runnable' in line or '() ->' in line or '->' in line):
                body_segment = _collect_block(lines, idx)
                if body_segment and 'catch' not in body_segment:
                    findings.append({
                        'file': str(path),
                        'line': idx,
                        'category': CATEGORY,
                        'severity': 'Medium',
                        'reason': 'Potential fire-and-forget task may swallow exceptions',
                        'code_snippet': '\n'.join(_extract_snippet(lines, idx)),
                    })
        in_method = False
        brace_count = 0
        method_buffer = []
        method_start = 0
        method_annotations = []

    for idx, line in enumerate(lines, start=1):
        cleaned, in_block_comment = _strip_comments_and_strings(line, in_block_comment)
        stripped = cleaned.strip()

        if not saw_class:
            if stripped.startswith("@"):
                pending_annotations.append(_annotation_name(stripped))
            elif CLASS_START.search(stripped):
                class_annotations = list(pending_annotations)
                pending_annotations = []
                saw_class = True

        if not in_method and METHOD_START.search(stripped):
            in_method = True
            brace_count = stripped.count('{') - stripped.count('}')
            method_start = idx
            method_buffer = [line]
            method_annotations = list(pending_annotations)
            pending_annotations = []
            if brace_count <= 0:
                flush_method()
                continue
            continue

        if in_method:
            method_buffer.append(line)
            brace_count += stripped.count('{') - stripped.count('}')
            if brace_count <= 0:
                flush_method()

    if in_method:
        flush_method()

    return findings


def _collect_block(lines, start_idx):
    brace_count = 0
    body_lines = []
    for line in lines[start_idx-1:]:
        brace_count += line.count('{') - line.count('}')
        body_lines.append(line)
        if brace_count <= 0 and '{' in line:
            break
    return '\n'.join(body_lines)


def _extract_snippet(lines, line_no):
    start = max(1, line_no - 2)
    end = min(len(lines), line_no + 2)
    return [f"{i}: {lines[i-1]}" for i in range(start, end+1)]

