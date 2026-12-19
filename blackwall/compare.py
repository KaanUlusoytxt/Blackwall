"""Comparer (Burp "Comparer"): word / character / line diff of two texts."""
from __future__ import annotations

import difflib
import re

MODES = ("words", "bytes", "lines")
# difflib's matcher grows about quadratically with the token count when tokens repeat (spaces,
# punctuation, the same few characters): 92 KB in words mode took 85 s, 30 KB in bytes mode 22 s.
# Above these sizes words / bytes fall back to a line diff (a few seconds at most) and say so.
LIMITS = {"words": 15_000, "bytes": 10_000, "lines": 2_000_000}
_WORDS = re.compile(r"\s+|\w+|[^\w\s]", re.UNICODE)


def _tokens(text: str, mode: str) -> list[str]:
    if mode == "bytes":
        return list(text)
    if mode == "lines":
        return text.splitlines(keepends=True)
    return _WORDS.findall(text)


def diff(a: str, b: str, mode: str = "words") -> dict:
    """Return both sides as [tag, text] segments plus counts.

    Tags: ``eq`` (same), ``del`` (only in A), ``ins`` (only in B), ``chg`` (changed).
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    limit = LIMITS[mode]
    if (len(a) > limit or len(b) > limit) and mode != "lines":
        out = diff(a, b, "lines")
        return out | {"mode": "lines", "fallback_from": mode, "fallback_limit": limit}
    if len(a) > limit or len(b) > limit:
        raise ValueError(f"text too large for '{mode}' mode (limit {limit} characters)")
    ta, tb = _tokens(a, mode), _tokens(b, mode)
    sm = difflib.SequenceMatcher(None, ta, tb, autojunk=False)
    left, right = [], []
    changes = 0

    def push(side, tag, toks):
        if not toks:
            return
        text = "".join(toks)
        if side and side[-1][0] == tag:
            side[-1][1] += text
        else:
            side.append([tag, text])

    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            push(left, "eq", ta[i1:i2])
            push(right, "eq", tb[j1:j2])
            continue
        changes += 1
        if op == "delete":
            push(left, "del", ta[i1:i2])
        elif op == "insert":
            push(right, "ins", tb[j1:j2])
        else:
            push(left, "chg", ta[i1:i2])
            push(right, "chg", tb[j1:j2])
    return {
        "a": left, "b": right, "changes": changes, "mode": mode,
        "len_a": len(a), "len_b": len(b),
        "identical": a == b, "ratio": round(sm.ratio(), 4),
    }
