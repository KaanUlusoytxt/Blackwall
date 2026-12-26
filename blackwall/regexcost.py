"""How expensive a typed-in pattern is to compile, told without compiling it.

``re`` compiles while it holds the GIL and cannot be stopped: a 30 000 character pattern from a project file kept the
proxy busy for 12 seconds. Two things cost time. The length, and character ranges that reach beyond Latin-1: ``re``
walks through every character of ``[!-\\uffff]`` (up to 3 ms for 9 characters of pattern). Nested groups and
repeats cost no more than their length; ``re`` refuses the ones it cannot take."""
from __future__ import annotations

import re

MAX_COST = 10_000        # about 0.1 s at worst; a character counts 1, a range beyond Latin-1 1 per 128 characters in it

_ESCAPED = r"\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|\\N"
_WIDE = re.compile(rf"-({_ESCAPED}|[^\x00-\xff])")      # only such an upper end makes a range long
_LOW = re.compile(rf"(?<!\\)({_ESCAPED}|[^\x00-\xff])\Z")


class TooCostly(re.error):
    """A ``re.error``, so that every caller that expects a bad pattern takes it as one; ``tr`` is the text in Turkish."""

    def __init__(self) -> None:
        super().__init__(f"the pattern is too long or has too many wide character ranges (limit {MAX_COST} characters; "
                         f"a range over all of Unicode counts as {0x10000 // 128})")
        self.tr = (f"desen çok uzun ya da çok fazla geniş karakter aralığı içeriyor (sınır {MAX_COST} karakter; bütün "
                   f"Unicode'u kapsayan bir aralık {0x10000 // 128} sayılır)")


def _code(end: str, unknown: int) -> int:
    if end[0] != "\\":
        return ord(end)
    return int(end[2:], 16) if end[1] in "uU" else unknown


def cost(pattern: str) -> int:
    total = len(pattern)
    for m in _WIDE.finditer(pattern):
        low = _LOW.search(pattern, max(0, m.start() - 11), m.start())       # not found: counted from 0
        # (re stops walking at U+FFFF)
        total += max(0, min(_code(m[1], 0xFFFF), 0xFFFF) - (_code(low[1], 0) if low else 0)) // 128
    return total


def check(pattern: str) -> None:
    """Raises TooCostly."""
    if len(pattern) > MAX_COST or cost(pattern) > MAX_COST:
        raise TooCostly()


def compile(pattern: str, flags: int = 0) -> re.Pattern:  # noqa: A001 - used as regexcost.compile, like re.compile
    """``re.compile`` for a pattern a user, an agent or a project file supplied. Every refusal is a ``re.error``."""
    check(pattern)
    try:
        return re.compile(pattern, flags)
    except (OverflowError, RecursionError) as exc:      # a{99999999999}, thousands of nested groups
        raise re.error(str(exc)) from None
