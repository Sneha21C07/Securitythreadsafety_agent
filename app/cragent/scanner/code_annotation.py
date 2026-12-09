"""Informational AI vs. Human code authorship heuristics for JS/TS files (non-scoring)."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

_JS_EXTENSIONS = (".js", ".jsx", ".ts", ".tsx")


def score_file_content(content: str) -> Tuple[int, List[str], List[str], float]:
    """Return (ai_score 0..100, ai_signals, human_signals, comment_density)."""
    lines = content.count("\n") + 1
    ai_score = 0
    signals: List[str] = []
    human_signals: List[str] = []

    # 1. Perfect import grouping
    import_block = re.findall(r"^import\s.+$", content, re.MULTILINE)
    if len(import_block) >= 3:
        def _kind(line: str) -> int:
            if "react" in line.lower() and "from" in line:
                src = re.search(r"from\s+['\"]([^'\"]+)['\"]", line)
                if src and src.group(1) in ("react", "react-dom"):
                    return 0
            if re.search(r"from\s+['\"][^./]", line):
                return 1
            if re.search(r"\.(css|scss|sass|less)['\"]", line):
                return 3
            return 2

        kinds = [_kind(item) for item in import_block]
        if all(kinds[i] <= kinds[i + 1] for i in range(len(kinds) - 1)):
            pts = 20 if len(import_block) >= 4 else 10
            ai_score += pts
            signals.append("Perfect import grouping (React -> 3rd-party -> local -> styles)")

    # 2. Consistent handler naming
    on_props = re.findall(r"\bon\w+\s*=\s*\{([^}]{1,60})\}", content)
    if len(on_props) >= 3:
        handle_count = sum(1 for val in on_props if re.match(r"\s*handle[A-Z]", val))
        inline_arrow = sum(1 for val in on_props if "=>" in val)
        ratio = handle_count / len(on_props)
        pts = 18 if ratio >= 0.75 else (8 if ratio >= 0.5 else (-5 if inline_arrow / len(on_props) >= 0.6 else 0))
        ai_score += pts
        if pts >= 10:
            signals.append("Consistent handle* naming for event handlers")
        elif pts < 0:
            human_signals.append("Inline arrow handlers")

    # 3. Aria-label coverage
    interactive = len(re.findall(r"<(button|input|select|textarea|a\s)", content, re.I))
    if interactive >= 2:
        aria_labels = len(re.findall(r"aria-label\s*=", content))
        ratio = aria_labels / interactive
        pts = 20 if ratio >= 0.85 else (8 if ratio >= 0.5 else 0)
        ai_score += pts
        if pts >= 15:
            signals.append("Full aria-label coverage on interactive elements")

    # 4. Lookup/config table
    tables = re.findall(r"^const\s+[A-Z][A-Z_]{2,}\s*=\s*\{", content, re.MULTILINE)
    if tables:
        ai_score += min(len(tables) * 15, 20)
        signals.append("Module-level lookup/config table (CONST_NAME = { ... })")

    # 5. Zero dead code
    commented_code = len(re.findall(r"//\s*(const|let|var|function|return|if|import)\s", content))
    todos = len(re.findall(r"//\s*(TODO|FIXME|HACK|XXX|NOTE:)", content, re.I))
    debug_logs = len(re.findall(r"console\.(log|warn|error|debug)\s*\(", content))
    human_traces = commented_code + todos + debug_logs
    if human_traces == 0 and lines >= 30:
        ai_score += 15
        signals.append("Zero dead code, no TODOs, no debug logs")
    elif human_traces >= 3:
        ai_score -= 10
        human_signals.append("TODOs / commented-out code / debug logs present")

    # 6. Symmetric export pattern
    export_block = re.findall(r"^export\s+const\s+\w+", content, re.MULTILINE)
    destructured = re.findall(r"^export\s+\{[^}]+\}", content, re.MULTILINE)
    default_export = len(re.findall(r"^export\s+default\s+", content, re.MULTILINE))
    if len(destructured) == 1 and default_export == 1 and len(export_block) == 0:
        ai_score += 12
        signals.append("Symmetric export pattern (grouped block + export default)")
    elif len(export_block) >= 3 and len(destructured) == 0:
        ai_score -= 5
        human_signals.append("Multiple inline export const declarations")

    # 7. Uniform reducer pattern
    find_patterns = len(re.findall(r"\.find\(\s*\(", content))
    action_payloads = len(re.findall(r"action\.payload", content))
    if find_patterns >= 2 and action_payloads >= 2 and 0.5 <= (find_patterns / action_payloads) <= 1.5:
        ai_score += 15
        signals.append("Uniform Redux reducer pattern")

    # 8. Comment density
    comment_lines = len(re.findall(r"^\s*(//|/\*|\*)", content, re.MULTILINE))
    cd = comment_lines / max(lines, 1)
    if cd > 0.30:
        ai_score += int((cd - 0.30) * 100)
        signals.append(f"High comment density ({cd:.0%})")

    # 9. Boilerplate comments
    boilerplate_patterns = (
        r"//\s*This (function|method|component|hook)",
        r"//\s*(Returns?|Accepts?|Takes?|Handles?)\s+[a-z]",
        r"//\s*Initialize[sd]?\s",
        r"//\s*Check if\s",
        r"//\s*Update (the|state|value)",
        r"//\s*Add (your|the|logic)",
        r"//\s*TODO[:\s]+(implement|add|complete)",
        r"@param\s+\{",
        r"@returns?\s+\{",
        r"/\*\*[\s\S]{0,200}@param",
    )
    bp_score = min(sum(len(re.findall(p, content, re.I)) * 5 for p in boilerplate_patterns), 30)
    if bp_score > 0:
        ai_score += bp_score
        signals.append("Boilerplate/filler comments detected")

    # 10. Silent error handlers
    silent_patterns = (
        r"catch\s*\(\w+\)\s*\{\s*\}",
        r"catch\s*\(\w+\)\s*\{\s*console\.(log|warn)",
        r"catch\s*\(\w+\)\s*\{\s*//.*\}",
    )
    se_score = min(sum(len(re.findall(p, content)) * 8 for p in silent_patterns), 20)
    if se_score > 0:
        ai_score += se_score
        signals.append("Silent or log-only error handler")

    ai_score = max(0, min(100, ai_score))
    return ai_score, signals, human_signals, cd


def annotate_files(files: Sequence[Any]) -> Optional[Dict[str, Any]]:
    """Compute an informational AI-authorship summary over discovered JS/TS FileRef objects."""
    results: List[Dict[str, Any]] = []
    for ref in files:
        rel_path = getattr(ref, "rel_path", "")
        abs_path = getattr(ref, "path", "")
        if not abs_path.lower().endswith(_JS_EXTENSIONS):
            continue
        try:
            with open(abs_path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
        except OSError:
            continue
        lines = content.count("\n") + 1
        if lines < 5:
            continue
        ai_score, signals, human_signals, cd = score_file_content(content)
        label = "AI-GENERATED" if ai_score >= 55 else ("HUMAN" if ai_score <= 25 else "MIXED")
        results.append({
            "file": rel_path,
            "lines": lines,
            "ai_score": ai_score,
            "label": label,
            "signals": signals,
            "human_signals": human_signals,
            "comment_density_pct": round(cd * 100, 1),
        })

    if not results:
        return None
    return {
        "informational_only": True,
        "total": len(results),
        "human": sum(1 for r in results if r["label"] == "HUMAN"),
        "mixed": sum(1 for r in results if r["label"] == "MIXED"),
        "ai_generated": sum(1 for r in results if r["label"] == "AI-GENERATED"),
        "files": sorted(results, key=lambda r: r["ai_score"], reverse=True)[:50],
    }
