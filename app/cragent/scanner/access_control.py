"""Access-control (Broken Access Control / AuthZ / IDOR) static analyzer for Java, Python and JS/TS."""
from __future__ import annotations

import re
from typing import List, Optional, Sequence, Tuple

from cragent.engine.discovery import FileRef
from cragent.engine.response_model import HIGH, MEDIUM, SECURITY, StandardFinding

_AUTH_ANNOTATIONS = ("@PreAuthorize", "@PostAuthorize", "@Secured", "@RolesAllowed")
_PUBLIC_ANNOTATIONS = ("@PermitAll", "@AnonymousAllowed")
_ENABLE_METHOD_SEC_RX = re.compile(r"@Enable(?:Global)?MethodSecurity\b")
_METHOD_SEC_USAGE_RX = re.compile(r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed)\b")

_JAVA_CLASS_RX = re.compile(r"\b(?:class|interface)\s+([A-Za-z_]\w*)")
_JAVA_CONTROLLER_RX = re.compile(r"@(?:RestController|Controller|Path)\b")
_JAVA_MAPPING_RX = re.compile(
    r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping|GET|POST|PUT|DELETE|PATCH)\b"
    r"(?:\s*\(([^)]*)\))?"
)
_JAVA_METHOD_SIG_RX = re.compile(
    r"(?:public|protected|private)?\s*[\w<>\[\],\s.?]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:throws\s+[^{]+)?\{"
)
_JAVA_PATH_VAR_RX = re.compile(
    r"@(?:PathVariable|RequestParam|PathParam|QueryParam)(?:\([^)]*\))?\s+[\w<>]+\s+([A-Za-z_]\w*)"
)
_JAVA_ID_PARAM_RX = re.compile(r"^(?:id|.*Id|.*_id)$")
_JAVA_DB_LOOKUP_RX = re.compile(
    r"\b(?:findById|getOne|getById|getReferenceById|deleteById|removeById|findOne|selectById)\s*\("
)
_JAVA_OWNERSHIP_RX = re.compile(
    r"\b(?:Principal|Authentication|AuthenticationPrincipal|SecurityContextHolder|currentUser|"
    r"getUserId|getOwner|ownerId|tenantId|createdBy|belongsTo|checkAccess|authorize|hasRole|hasAuthority)\b"
)
_JAVA_PERMIT_ALL_STATE_RX = re.compile(
    r"HttpMethod\.(?:POST|PUT|DELETE|PATCH)[^;\n]*\.permitAll\s*\(\s*\)|"
    r"\.anyRequest\s*\(\s*\)\s*\.permitAll\s*\(\s*\)"
)

_PUBLIC_PATH_RX = re.compile(
    r"/(?:health|healthz|ready|live|metrics|actuator|swagger|api-docs|v3/api-docs|login|signin|logout|"
    r"register|signup|auth|oauth|token|refresh|public|webhook|ping|favicon)\b",
    re.IGNORECASE,
)

_PY_ROUTE_RX = re.compile(
    r"@(?:app|router|bp|blueprint)\.(post|put|delete|patch|get|route)\s*\(([^)]*)\)",
    re.IGNORECASE,
)
_PY_AUTH_RX = re.compile(
    r"(?:login_required|permission_required|jwt_required|auth_required|requires_auth|"
    r"Depends\s*\([^)]*(?:auth|user|token|perm|role|session|admin|security)|"
    r"Security\s*\(|current_user|request\.user)",
    re.IGNORECASE,
)
_PY_ID_PATH_RX = re.compile(r"(?:\{|<\w*:?)(\w*id)\b(?:\}|>)", re.IGNORECASE)
_PY_DB_RX = re.compile(r"\b(?:get_object_or_404|filter_by|find_one|get|delete|update|select)\s*\(")
_PY_OWNERSHIP_RX = re.compile(r"\b(?:current_user|request\.user|user_id|owner_id|tenant_id|created_by)\b")

_JS_EXPRESS_ROUTE_RX = re.compile(
    r"\b(?:app|router)\.(post|put|delete|patch)\s*\(\s*(['\"][^'\"]+['\"])\s*,\s*([^)]+)\)",
    re.IGNORECASE,
)
_JS_AUTH_MW_RX = re.compile(
    r"\b(?:auth\w*|requireAuth|authenticate|isAuthenticated|verifyToken|jwt\w*|guard|protect|authorize\w*|ensureLoggedIn)\b",
    re.IGNORECASE,
)
_JS_NEST_METHOD_RX = re.compile(r"@(Post|Put|Delete|Patch)\s*\(([^)]*)\)")
_JS_NEST_GUARD_RX = re.compile(r"@UseGuards\s*\(|@Public\s*\(")
_JS_IDOR_RX = re.compile(
    r"(?:req\.params\.(\w*id)\b|@Param\s*\(\s*['\"](\w*id)['\"]\s*\))",
    re.IGNORECASE,
)
_JS_DB_RX = re.compile(r"\b(?:findById|findByPk|findUnique|findOne|deleteOne|updateOne|findByIdAndUpdate|findByIdAndDelete)\s*\(")
_JS_OWNERSHIP_RX = re.compile(r"\b(?:req\.user|currentUser|userId|ownerId|tenantId|createdBy)\b")


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _finding(
    rule_id: str,
    severity: str,
    title: str,
    file: str,
    line: int,
    remediation: str,
    snippet: str = "",
) -> StandardFinding:
    return StandardFinding(
        agent="access_control",
        tool="built-in access-control rules",
        category=SECURITY,
        severity=severity,
        rule_id=rule_id,
        title=title,
        file=file,
        line=line,
        remediation=remediation,
        code_snippet=snippet,
    )


def _brace_block(text: str, open_brace_idx: int) -> str:
    depth = 0
    end = min(len(text), open_brace_idx + 8000)
    for idx in range(open_brace_idx, end):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx : idx + 1]
    return text[open_brace_idx:end]


def _scan_java(java_files: Sequence[FileRef]) -> List[StandardFinding]:
    findings: List[StandardFinding] = []
    contents: List[Tuple[FileRef, str]] = [(ref, _read_text(ref.path)) for ref in java_files]

    has_enable_method_sec = any(_ENABLE_METHOD_SEC_RX.search(text) for _, text in contents)
    first_method_sec_site: Optional[Tuple[FileRef, int, str]] = None

    for ref, text in contents:
        if not text:
            continue
        lines = text.splitlines()

        if not has_enable_method_sec and first_method_sec_site is None:
            match = _METHOD_SEC_USAGE_RX.search(text)
            if match:
                line_no = text.count("\n", 0, match.start()) + 1
                snippet = lines[line_no - 1].strip() if line_no <= len(lines) else ""
                first_method_sec_site = (ref, line_no, snippet)

        for match in _JAVA_PERMIT_ALL_STATE_RX.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            snippet = lines[line_no - 1].strip() if line_no <= len(lines) else ""
            findings.append(_finding(
                "AC-PUBLIC-STATE-CHANGING-ENDPOINT",
                HIGH,
                "Security filter permits unauthenticated state-changing or all requests",
                ref.rel_path,
                line_no,
                "Require authentication for state-changing HTTP methods and avoid .anyRequest().permitAll().",
                snippet,
            ))

        if not _JAVA_CONTROLLER_RX.search(text):
            continue

        # Check class-level annotations
        class_match = _JAVA_CLASS_RX.search(text)
        class_prefix = text[: class_match.start()] if class_match else ""
        class_has_auth = any(ann in class_prefix for ann in _AUTH_ANNOTATIONS)
        class_mapping = _JAVA_MAPPING_RX.search(class_prefix)
        class_path = class_mapping.group(2) if class_mapping and class_mapping.group(2) else ""
        if _PUBLIC_PATH_RX.search(class_path):
            continue

        for sig_match in _JAVA_METHOD_SIG_RX.finditer(text):
            if class_match and sig_match.start() < class_match.start():
                continue
            method_name = sig_match.group(1)
            params = sig_match.group(2)
            # Look at up to 12 lines above method signature for annotations
            sig_line = text.count("\n", 0, sig_match.start()) + 1
            ann_start_line = max(0, sig_line - 13)
            ann_block = "\n".join(lines[ann_start_line : sig_line - 1])
            mapping_match = None
            for m in _JAVA_MAPPING_RX.finditer(ann_block):
                mapping_match = m
            if mapping_match is None:
                continue

            mapping_kind = mapping_match.group(1)
            mapping_args = mapping_match.group(2) or ""
            if _PUBLIC_PATH_RX.search(mapping_args):
                continue

            is_state_changing = mapping_kind in (
                "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "POST", "PUT", "DELETE", "PATCH",
            ) or (
                mapping_kind == "RequestMapping"
                and any(m in mapping_args for m in ("POST", "PUT", "DELETE", "PATCH"))
            )

            body = _brace_block(text, sig_match.end() - 1)
            method_has_permit_all = any(ann in ann_block for ann in _PUBLIC_ANNOTATIONS)
            method_has_auth = any(ann in ann_block for ann in _AUTH_ANNOTATIONS) or bool(
                _JAVA_OWNERSHIP_RX.search(params)
            )
            body_has_auth = bool(_JAVA_OWNERSHIP_RX.search(body))

            if is_state_changing and method_has_permit_all:
                findings.append(_finding(
                    "AC-PUBLIC-STATE-CHANGING-ENDPOINT",
                    HIGH,
                    f"State-changing endpoint '{method_name}' is explicitly marked public (@PermitAll)",
                    ref.rel_path,
                    sig_line,
                    "Remove @PermitAll/@AnonymousAllowed and enforce @PreAuthorize or role-based access control.",
                    lines[sig_line - 1].strip() if sig_line <= len(lines) else "",
                ))
            elif not class_has_auth and not method_has_auth and not body_has_auth:
                findings.append(_finding(
                    "AC-MISSING-AUTHORIZATION",
                    HIGH if is_state_changing else MEDIUM,
                    f"Controller endpoint '{method_name}' lacks explicit authorization annotation or check",
                    ref.rel_path,
                    sig_line,
                    "Add @PreAuthorize, @Secured, or @RolesAllowed on the endpoint or controller class.",
                    lines[sig_line - 1].strip() if sig_line <= len(lines) else "",
                ))

            # IDOR check
            id_params = [m.group(1) for m in _JAVA_PATH_VAR_RX.finditer(params) if _JAVA_ID_PARAM_RX.match(m.group(1))]
            if id_params and _JAVA_DB_LOOKUP_RX.search(body) and not _JAVA_OWNERSHIP_RX.search(body + params):
                findings.append(_finding(
                    "AC-POSSIBLE-IDOR",
                    MEDIUM,
                    f"Endpoint '{method_name}' fetches/modifies record by '{id_params[0]}' without visible ownership check",
                    ref.rel_path,
                    sig_line,
                    "Verify the authenticated principal owns or is authorized to access the target resource.",
                    lines[sig_line - 1].strip() if sig_line <= len(lines) else "",
                ))

    if not has_enable_method_sec and first_method_sec_site is not None:
        ref, line_no, snippet = first_method_sec_site
        findings.append(_finding(
            "AC-METHOD-SECURITY-NOT-ENABLED",
            HIGH,
            "Method security annotations are used without @EnableMethodSecurity / @EnableGlobalMethodSecurity",
            ref.rel_path,
            line_no,
            "Add @EnableMethodSecurity (Spring Security 6+) or @EnableGlobalMethodSecurity(prePostEnabled = true) to a @Configuration class.",
            snippet,
        ))

    return findings


def _scan_python(py_files: Sequence[FileRef]) -> List[StandardFinding]:
    findings: List[StandardFinding] = []
    for ref in py_files:
        text = _read_text(ref.path)
        if not text:
            continue
        lines = text.splitlines()
        for match in _PY_ROUTE_RX.finditer(text):
            method = match.group(1).lower()
            args = match.group(2)
            if _PUBLIC_PATH_RX.search(args):
                continue
            is_state_changing = method in ("post", "put", "delete", "patch") or (
                method == "route" and any(m in args.upper() for m in ("POST", "PUT", "DELETE", "PATCH"))
            )
            line_no = text.count("\n", 0, match.start()) + 1
            # Inspect decorators + function header + next 25 lines
            window_start = max(0, line_no - 4)
            window_end = min(len(lines), line_no + 25)
            window = "\n".join(lines[window_start:window_end])

            if is_state_changing and not _PY_AUTH_RX.search(window):
                findings.append(_finding(
                    "AC-MISSING-AUTHORIZATION",
                    HIGH,
                    f"Python {method.upper()} route lacks authentication/authorization dependency or decorator",
                    ref.rel_path,
                    line_no,
                    "Require authentication (e.g., Depends(get_current_user), @login_required, or @permission_required).",
                    lines[line_no - 1].strip() if line_no <= len(lines) else "",
                ))

            id_match = _PY_ID_PATH_RX.search(args)
            if id_match and _PY_DB_RX.search(window) and not _PY_OWNERSHIP_RX.search(window):
                findings.append(_finding(
                    "AC-POSSIBLE-IDOR",
                    MEDIUM,
                    f"Route parameter '{id_match.group(1)}' used in data access without visible ownership check",
                    ref.rel_path,
                    line_no,
                    "Scope the query to the authenticated user/tenant or verify resource ownership.",
                    lines[line_no - 1].strip() if line_no <= len(lines) else "",
                ))
    return findings


def _scan_javascript(js_files: Sequence[FileRef]) -> List[StandardFinding]:
    findings: List[StandardFinding] = []
    for ref in js_files:
        text = _read_text(ref.path)
        if not text:
            continue
        lines = text.splitlines()

        for match in _JS_EXPRESS_ROUTE_RX.finditer(text):
            method = match.group(1).upper()
            path_lit = match.group(2)
            rest = match.group(3)
            if _PUBLIC_PATH_RX.search(path_lit):
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            if not _JS_AUTH_MW_RX.search(rest):
                findings.append(_finding(
                    "AC-MISSING-AUTHORIZATION",
                    HIGH,
                    f"Express {method} route {path_lit} has no visible authentication middleware",
                    ref.rel_path,
                    line_no,
                    "Attach an authentication/authorization middleware before the route handler.",
                    lines[line_no - 1].strip() if line_no <= len(lines) else "",
                ))

        class_has_guard = bool(_JS_NEST_GUARD_RX.search(text))
        for match in _JS_NEST_METHOD_RX.finditer(text):
            method = match.group(1).upper()
            args = match.group(2)
            if _PUBLIC_PATH_RX.search(args):
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            window = "\n".join(lines[max(0, line_no - 4) : min(len(lines), line_no + 6)])
            if not class_has_guard and not _JS_NEST_GUARD_RX.search(window):
                findings.append(_finding(
                    "AC-MISSING-AUTHORIZATION",
                    HIGH,
                    f"NestJS @{method} handler has no @UseGuards(...) authorization guard",
                    ref.rel_path,
                    line_no,
                    "Apply @UseGuards(AuthGuard, RolesGuard) at the controller or handler level.",
                    lines[line_no - 1].strip() if line_no <= len(lines) else "",
                ))

        for match in _JS_IDOR_RX.finditer(text):
            param_name = match.group(1) or match.group(2)
            line_no = text.count("\n", 0, match.start()) + 1
            window = "\n".join(lines[max(0, line_no - 3) : min(len(lines), line_no + 15)])
            if _JS_DB_RX.search(window) and not _JS_OWNERSHIP_RX.search(window):
                findings.append(_finding(
                    "AC-POSSIBLE-IDOR",
                    MEDIUM,
                    f"Handler accesses record by '{param_name}' without visible user/owner check",
                    ref.rel_path,
                    line_no,
                    "Verify the authenticated user owns or is permitted to access the requested record.",
                    lines[line_no - 1].strip() if line_no <= len(lines) else "",
                ))
    return findings


def scan_files(files: Sequence[FileRef]) -> Tuple[List[StandardFinding], int]:
    java_files = [f for f in files if f.language == "java"]
    py_files = [f for f in files if f.language == "python"]
    js_files = [f for f in files if f.language == "javascript"]
    scanned = len(java_files) + len(py_files) + len(js_files)
    if not scanned:
        return [], 0
    findings: List[StandardFinding] = []
    if java_files:
        findings.extend(_scan_java(java_files))
    if py_files:
        findings.extend(_scan_python(py_files))
    if js_files:
        findings.extend(_scan_javascript(js_files))
    return findings, scanned
