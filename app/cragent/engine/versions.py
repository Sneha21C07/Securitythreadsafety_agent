"""Version ordering and constraint matching shared by the dependency policy and lifecycle checks."""
from __future__ import annotations

import re
from typing import Iterable, List, Optional, Sequence, Tuple, Union

_NUMERIC = re.compile(r"^\s*v?(\d+(?:\.\d+)*)(.*)$")
_PRE_RELEASE = re.compile(
    r"(?:^|[.\-_])(?:alpha|a|beta|b|rc|cr|m|milestone|pre|preview|snapshot|dev|ea)\d*(?=$|[.\-_])", re.IGNORECASE)
_CONSTRAINT = re.compile(r"^\s*(<=|>=|==|!=|<|>|=)?\s*([^\s,]+)\s*$")

VersionKey = Tuple[Tuple[int, ...], int, str]


def version_key(version: str) -> VersionKey:
    """Sortable key: numeric parts first, releases after pre-releases of the same number."""
    match = _NUMERIC.match(str(version or ""))
    if not match:
        return (), 0, str(version or "")
    numbers = tuple(int(part) for part in match.group(1).split("."))
    numbers += (0,) * max(0, 6 - len(numbers))
    qualifier = match.group(2).lstrip(".-+_")
    is_release = not qualifier or not _PRE_RELEASE.search(qualifier) or qualifier.upper().startswith(("RELEASE", "FINAL", "GA"))
    return numbers, 1 if is_release else 0, qualifier.lower()


def _satisfies(version: VersionKey, constraint: str) -> bool:
    match = _CONSTRAINT.match(constraint)
    if not match:
        raise ValueError(f"invalid version constraint: {constraint!r}")
    operator, bound = match.group(1) or "==", version_key(match.group(2))
    if operator in ("==", "="):
        return version[:2] == bound[:2] if not bound[2] else version == bound
    if operator == "!=":
        return version != bound
    if operator == "<":
        return version < bound
    if operator == "<=":
        return version <= bound
    if operator == ">":
        return version > bound
    return version >= bound


def matches(version: str, specifiers: Union[str, Sequence[str], None]) -> bool:
    """True when ``version`` satisfies any specifier; each specifier is a comma-separated AND (``>=1.0,<2.0``)."""
    if specifiers in (None, "", "*"):
        return True
    items: Iterable[str] = [specifiers] if isinstance(specifiers, str) else specifiers
    key = version_key(version)
    for specifier in items:
        parts = [part for part in str(specifier).split(",") if part.strip()]
        if parts and all(_satisfies(key, part) for part in parts):
            return True
    return False


def validate_specifiers(specifiers: Union[str, Sequence[str], None]) -> None:
    if specifiers in (None, "", "*"):
        return
    for specifier in [specifiers] if isinstance(specifiers, str) else specifiers:
        for part in str(specifier).split(","):
            if part.strip() and not _CONSTRAINT.match(part):
                raise ValueError(f"invalid version constraint: {part!r}")


def release_cycle(version: str, cycles: Iterable[str]) -> Optional[str]:
    """Most specific release cycle (``3.1`` over ``3``) that ``version`` belongs to."""
    normalized = str(version or "").strip().lstrip("v")
    best: Optional[str] = None
    for cycle in cycles:
        text = str(cycle).strip()
        if text and (normalized == text or normalized.startswith(text + ".") or normalized.startswith(text + "-")):
            if best is None or len(text) > len(best):
                best = text
    return best


def highest(versions: Iterable[str]) -> Optional[str]:
    ordered: List[str] = sorted({str(item) for item in versions if item}, key=version_key)
    return ordered[-1] if ordered else None
