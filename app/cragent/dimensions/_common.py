"""Shared helpers for dimension rule sets."""
from __future__ import annotations

from typing import Iterator, Tuple

from cragent.engine.languages import JAVA, JAVASCRIPT, PYTHON
from cragent.engine.models import FileContext

LINE_COMMENT_PREFIX = {
    JAVA: ("//", "*", "/*"),
    JAVASCRIPT: ("//", "*", "/*"),
    PYTHON: ("#",),
}


def code_lines(ctx: FileContext) -> Iterator[Tuple[int, str]]:
    """Yield (1-based line number, text) skipping obvious comment lines."""
    prefixes = LINE_COMMENT_PREFIX.get(ctx.language, ("#",))
    for index, text in enumerate(ctx.lines, start=1):
        stripped = text.strip()
        if not stripped or stripped.startswith(prefixes):
            continue
        yield index, text


def clean_source(ctx: FileContext) -> str:
    """Source with comments and string literals blanked, cached per file."""
    from cragent.engine.parsers import strip_comments_and_strings

    return ctx.cached("clean_source", lambda: strip_comments_and_strings(ctx.source, ctx.language))


