"""Comparer (Burp "Comparer"): word / character / line diff of two texts."""
from __future__ import annotations

import difflib
import re
from array import array
from collections import Counter

MODES = ("words", "bytes", "lines")
# Above these sizes words / bytes fall back to a line diff and say so.
LIMITS = {"words": 15_000, "bytes": 10_000, "lines": 2_000_000}
_WORDS = re.compile(r"\s+|\w+|[^\w\s]", re.UNICODE)


# difflib's matcher grows about quadratically when tokens repeat (spaces, punctuation, the "}," lines of a JSON list):
# 55 KB of pretty-printed JSON took 90 s in lines mode. It is used only while it is cheap: up to so many tokens, and so
# many pairs of equal tokens. Above that a Myers diff takes over: its cost depends on the number of differences.
_DIFFLIB_TOKENS = 4_000
_DIFFLIB_PAIRS = 20_000
_STEP = 2_000              # differences one Myers search looks for (time and memory grow with the square)
_MAX_DIFFERENCES = 30_000  # in all, tokens found on one side only not counted; then the texts are refused


class TooDifferent(ValueError):
    pass


def _tokens(text: str, mode: str) -> list[str]:
    if mode == "bytes":
        return list(text)
    if mode == "lines":
        return text.splitlines(keepends=True)
    return _WORDS.findall(text)


def _search(a: list, b: list, i0: int, j0: int) -> tuple[list[tuple[int, int]], int, int, int]:
    """Myers' greedy search from (i0, j0): (matched index pairs, i, j, differences) up to the end of both lists, or up to
    the furthest point ``_STEP`` differences reach."""
    n, m = len(a) - i0, len(b) - j0
    off = _STEP + 2
    v = array("i", [-1]) * (2 * off + 1)
    v[off + 1] = 0
    trace = []
    x = y = d = 0
    for d in range(_STEP + 1):
        trace.append(v[off - d - 1:off + d + 2])
        for k in range(-d + 2 * max(0, d - m), d - 2 * max(0, d - n) + 1, 2):
            x = v[off + k + 1] if k == -d or (k != d and v[off + k - 1] < v[off + k + 1]) else v[off + k - 1] + 1
            y = x - k
            while x < n and y < m and a[i0 + x] == b[j0 + y]:
                x += 1
                y += 1
            v[off + k] = x
            if x >= n and y >= m:
                break
        else:
            continue
        break
    else:
        k = max((k for k in range(-d, d + 1, 2) if 0 <= v[off + k] <= n and 0 <= v[off + k] - k <= m),
                key=lambda k: 2 * v[off + k] - k)
        x = v[off + k]
        y = x - k
    end, used, pairs = (i0 + x, j0 + y), d, []
    for d in range(used, -1, -1):
        prev, mid, k = trace[d], d + 1, x - y          # prev[mid + k]: how far diagonal k was before step d
        down = k == -d or (k != d and prev[mid + k - 1] < prev[mid + k + 1])
        px = prev[mid + k + 1] if down else prev[mid + k - 1]
        start = px if down else px + 1
        while x > start:
            x -= 1
            y -= 1
            pairs.append((i0 + x, j0 + y))
        x, y = px, px - (k + 1 if down else k - 1)
    pairs.reverse()
    return pairs, *end, used


def _matched(a: list, b: list) -> list[tuple[int, int]]:
    """Index pairs of equal tokens, in order, of a (near) minimal diff of ``a`` and ``b``."""
    # a token that is on one side only is a difference whatever the rest looks like: taken out first
    in_a, in_b = set(a), set(b)
    ia = [i for i, t in enumerate(a) if t in in_b]
    ib = [j for j, t in enumerate(b) if t in in_a]
    a, b = [a[i] for i in ia], [b[j] for j in ib]
    pairs, i, j, used = [], 0, 0, 0
    while i < len(a) and j < len(b):
        if used >= _MAX_DIFFERENCES:
            raise TooDifferent("the texts are too large and too different to compare")
        got, i, j, d = _search(a, b, i, j)
        pairs += got
        used += d
    return [(ia[x], ib[y]) for x, y in pairs]


def _opcodes(a: list, b: list) -> tuple[list[tuple], float]:
    """difflib's opcodes and similarity ratio."""
    ca, cb = Counter(a), Counter(b)
    if len(a) + len(b) <= _DIFFLIB_TOKENS and sum(n * cb[t] for t, n in ca.items()) <= _DIFFLIB_PAIRS:
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        return sm.get_opcodes(), sm.ratio()
    pairs = _matched(a, b)
    ops: list[tuple] = []
    i = j = si = sj = 0                  # (si, sj): start of the run of equal tokens that ends at (i, j)
    for x, y in [*pairs, (len(a), len(b))]:
        if x > i or y > j or x == len(a):
            if i > si:
                ops.append(("equal", si, i, sj, j))
            if x > i or y > j:
                ops.append(("delete" if y == j else "insert" if x == i else "replace", i, x, j, y))
            si, sj = x, y
        i, j = x + 1, y + 1
    return ops, 2 * len(pairs) / (len(a) + len(b))


def _printable(text: str) -> str:
    """A half of a cut emoji (a lone surrogate) as its \\udXXX escape: the answer could not be written otherwise."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def diff(a: str, b: str, mode: str = "words") -> dict:
    """Return both sides as [tag, text] segments plus counts.

    Tags: ``eq`` (same), ``del`` (only in A), ``ins`` (only in B), ``chg`` (changed).
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    a, b = _printable(a), _printable(b)
    limit = LIMITS[mode]
    if (len(a) > limit or len(b) > limit) and mode != "lines":
        out = diff(a, b, "lines")
        return out | {"mode": "lines", "fallback_from": mode, "fallback_limit": limit}
    if len(a) > limit or len(b) > limit:
        raise ValueError(f"text too large for '{mode}' mode (limit {limit} characters)")
    ta, tb = _tokens(a, mode), _tokens(b, mode)
    ops, ratio = _opcodes(ta, tb)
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

    for op, i1, i2, j1, j2 in ops:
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
        "identical": a == b, "ratio": round(ratio, 4),
    }
