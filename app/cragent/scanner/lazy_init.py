import re
from pathlib import Path

CATEGORY = "Thread-Safety"

LAZY_PATTERNS = [
    re.compile(r"\bif\s*\(\s*(\w+)\s*==\s*null\s*\)")
]

DOUBLE_CHECK_RE = re.compile(
    r"\bif\s*\(\s*(\w+)\s*==\s*null\s*\)[\s\S]*?synchronized\s*\([^)]*\)[\s\S]*?"
    r"\bif\s*\(\s*\1\s*==\s*null\s*\)",
)

FIELD_RE = re.compile(
    r"^(?:public|protected|private)?\s*(static\s+)?(volatile\s+)?(final\s+)?[\w<>\[\]\.]+(?:\s*<[^>]+>)?\s+(\w+)\s*(?:=[^;]*)?;"
)
METHOD_RE = re.compile(
    r"^\s*(?:public|protected|private|static|final|synchronized|abstract|native|strictfp|\s)*"
    r"(?:[\w<>\[\],\s]+?\s+)?([A-Za-z_]\w*)\s*\([^\)]*\)\s*\{"
)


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


def _collect_methods(lines):
    methods = []
    in_block_comment = False
    pending_signature = []
    signature_start = None
    in_method = False
    method_start = None
    method_buffer = []
    brace_count = 0

    def flush(end_line):
        nonlocal in_method, method_start, method_buffer, brace_count
        if in_method and method_start is not None:
            methods.append((method_start, end_line, "\n".join(method_buffer)))
        in_method = False
        method_start = None
        method_buffer = []
        brace_count = 0

    for lineno, line in enumerate(lines, start=1):
        cleaned, in_block_comment = _strip_comments_and_strings(line, in_block_comment)
        stripped = cleaned.strip()

        if in_method:
            method_buffer.append(line)
            brace_count += stripped.count("{") - stripped.count("}")
            if brace_count <= 0:
                flush(lineno)
            continue

        if pending_signature:
            pending_signature.append(stripped)
            if "{" in stripped:
                full = " ".join(pending_signature)
                if METHOD_RE.match(full):
                    in_method = True
                    method_start = signature_start or lineno
                    method_buffer = ["\n".join(pending_signature)]
                    brace_count = full.count("{") - full.count("}")
                    if brace_count <= 0:
                        flush(lineno)
                pending_signature = []
                signature_start = None
            continue

        if "(" in stripped and not stripped.endswith(";"):
            pending_signature = [stripped]
            signature_start = lineno
            if "{" in stripped:
                full = " ".join(pending_signature)
                if METHOD_RE.match(full):
                    in_method = True
                    method_start = lineno
                    method_buffer = [line]
                    brace_count = stripped.count("{") - stripped.count("}")
                    if brace_count <= 0:
                        flush(lineno)
                pending_signature = []
                signature_start = None

    if in_method and method_start is not None:
        methods.append((method_start, len(lines), "\n".join(method_buffer)))
    return methods


def _collect_class_fields(text):
    fields = {}
    depth = 0
    in_block_comment = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped, in_block_comment = _strip_comments_and_strings(line, in_block_comment)
        stripped = stripped.strip()
        if depth == 1:
            m = FIELD_RE.match(stripped)
            if m:
                name = m.group(4)
                fields[name] = {
                    'is_static': bool(m.group(1)),
                    'is_volatile': bool(m.group(2)),
                    'is_final': bool(m.group(3)),
                    'line': lineno,
                }
        depth += stripped.count('{') - stripped.count('}')
    return fields


def scan_file(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    findings = []

    fields = _collect_class_fields(text)
    methods = _collect_methods(lines)

    for pattern in LAZY_PATTERNS:
        for start_line, end_line, body in methods:
            for m in pattern.finditer(body):
                field_name = m.group(1)
                field_info = fields.get(field_name)
                if not field_info or field_info['is_volatile']:
                    continue

                line_no = start_line + body.count('\n', 0, m.start())
                if DOUBLE_CHECK_RE.search(body):
                    findings.append({
                        'file': str(path),
                        'line': line_no,
                        'category': CATEGORY,
                        'severity': 'High',
                        'reason': 'Unsafe double-checked locking or lazy initialization without volatile',
                        'code_snippet': '\n'.join(_extract_snippet(text, line_no)),
                    })
                    continue

                findings.append({
                    'file': str(path),
                    'line': line_no,
                    'category': CATEGORY,
                    'severity': 'Medium',
                    'reason': 'Potential unsafe lazy initialization/singleton pattern without volatile or synchronization',
                    'code_snippet': '\n'.join(_extract_snippet(text, line_no)),
                })

    return findings


def _extract_snippet(text, line_no):
    lines = text.splitlines()
    start = max(0, line_no - 3)
    end = min(len(lines), line_no + 2)
    return [f"{i+1}: {lines[i]}" for i in range(start, end)]

