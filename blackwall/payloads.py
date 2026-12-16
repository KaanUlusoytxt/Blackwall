"""Intruder payload generation and processing (Burp "Payloads" tab).

A payload *spec* describes one payload set::

    {"type": "list",    "items": ["admin", "carlos"]}
    {"type": "numbers", "from": 0, "to": 9999, "step": 1, "pad": 4, "base": "dec"}   # base: dec | hex
    {"type": "brute",   "charset": "abc123", "min_len": 1, "max_len": 3}
    {"type": "null",    "count": 50}                         # the same request N times
    {"type": "recursive", "regex": "token=(\\w+)", "initial": "", "count": 20}
        # payload i = extraction from response i-1 (runs sequentially; sniper, one position)

plus optional ``"processing": [rule, ...]`` applied to every payload in order::

    {"op": "prefix", "value": "x"}     {"op": "suffix", "value": "x"}
    {"op": "replace", "match": "a", "replace": "b", "regex": false}
    {"op": "transform", "name": "url-encode"}   # any Decoder op (base64-encode, md5, ...)
    {"op": "url-encode-all"}           # every byte as %XX
    {"op": "upper"} {"op": "lower"} {"op": "reverse"}
    {"op": "skip-if", "regex": "^0"}   # drop payloads matching the regex
"""
from __future__ import annotations

import itertools
import re
from pathlib import Path
from typing import Optional

from blackwall import tools

TYPES = ("list", "numbers", "brute", "null", "recursive")

# Built-in payload lists (Intruder "Add from list"): blackwall/wordlists/payloads/*.txt.
# The first line, when it starts with "# ", describes the list; every other line is
# a payload exactly as written ("#" alone is a payload — a delimiter candidate).
LIST_DIR = Path(__file__).resolve().parent / "wordlists" / "payloads"


def _read_list(name: str) -> tuple[str, list[str]]:
    if not re.fullmatch(r"[a-z0-9-]+", name or "") or not (LIST_DIR / f"{name}.txt").is_file():
        raise ValueError(f"unknown payload list: {name}")
    lines = (LIST_DIR / f"{name}.txt").read_text("utf-8").split("\n")
    desc = lines.pop(0)[2:].strip() if lines and lines[0].startswith("# ") else ""
    return desc, [ln.rstrip("\r") for ln in lines if ln.rstrip("\r") != ""]


def builtin_lists() -> list[dict]:
    out = []
    for p in sorted(LIST_DIR.glob("*.txt")):
        desc, items = _read_list(p.stem)
        out.append({"name": p.stem, "description": desc, "count": len(items)})
    return out


def builtin_list(name: str) -> list[str]:
    return _read_list(name)[1]
OPS = ("prefix", "suffix", "replace", "transform", "url-encode-all", "upper", "lower",
       "reverse", "skip-if")


def _int(spec: dict, key: str, default: int) -> int:
    try:
        return int(spec.get(key, default))
    except (TypeError, ValueError):
        raise ValueError(f"{key} must be an integer")


def _charset(spec: dict) -> str:
    """The brute-force alphabet: unique characters, order kept. ONE normalisation for ``count`` and
    ``generate`` (a charset given as a list is the concatenation of its string items; anything that
    is not a string is refused), so what is counted is exactly what is generated."""
    cs = spec.get("charset") or ""
    if isinstance(cs, (list, tuple)):
        if not all(isinstance(c, str) for c in cs):
            raise ValueError("charset must be a string (or a list of strings)")
        cs = "".join(cs)
    if not isinstance(cs, str):
        raise ValueError("charset must be a string (or a list of strings)")
    return "".join(dict.fromkeys(cs))


def _items(spec: dict) -> list:
    items = spec.get("items") or []
    if not isinstance(items, (list, tuple)):
        raise ValueError("items must be a list")
    return list(items)


def count(spec: dict) -> int:
    """Number of payloads the spec produces (before skip-if), without generating them."""
    t = spec.get("type", "list")
    if t == "list":
        return len(_items(spec))
    if t == "numbers":
        a, b, step = _int(spec, "from", 0), _int(spec, "to", 0), _int(spec, "step", 1)
        if step == 0:
            raise ValueError("step cannot be 0")
        if (b - a) * step < 0:
            return 0
        return abs(b - a) // abs(step) + 1
    if t == "brute":
        cs = len(_charset(spec))
        lo, hi = _int(spec, "min_len", 1), _int(spec, "max_len", 1)
        if cs == 0 or lo < 0 or hi < lo:
            raise ValueError("brute forcer needs a charset and 0 <= min_len <= max_len")
        return sum(cs ** n for n in range(lo, hi + 1))
    if t == "null":
        return max(0, _int(spec, "count", 1))
    if t == "recursive":
        return max(0, _int(spec, "count", 1))
    raise ValueError(f"unknown payload type: {t}")


def generate(spec: dict, limit: int) -> list[str]:
    """Materialise a (non-recursive) spec. Raises if it exceeds ``limit``."""
    n = count(spec)
    if n > limit:
        raise ValueError(f"payload set produces {n} payloads, limit {limit}")
    t = spec.get("type", "list")
    if t == "list":
        out = [str(x) for x in _items(spec)]
    elif t == "numbers":
        a, b, step = _int(spec, "from", 0), _int(spec, "to", 0), _int(spec, "step", 1)
        pad = max(0, _int(spec, "pad", 0))
        hexa = spec.get("base") == "hex"
        stop = b + (1 if step > 0 else -1)
        out = [(format(i, "x") if hexa else str(i)).zfill(pad) if i >= 0
               else "-" + (format(-i, "x") if hexa else str(-i)).zfill(pad)
               for i in range(a, stop, step)]
    elif t == "brute":
        cs = _charset(spec)
        lo, hi = _int(spec, "min_len", 1), _int(spec, "max_len", 1)
        out = ["".join(p) for n in range(lo, hi + 1) for p in itertools.product(cs, repeat=n)]
    elif t == "null":
        out = [""] * n
    else:
        raise ValueError("recursive payloads are generated while the attack runs")
    return process(out, spec.get("processing") or [])


def validate_rules(rules: list) -> list[dict]:
    clean = []
    for r in rules or []:
        if not isinstance(r, dict) or r.get("op") not in OPS:
            raise ValueError(f"unknown processing rule: {r!r}")
        if r["op"] == "transform" and r.get("name") not in tools.DECODER_OPS:
            raise ValueError(f"unknown transform: {r.get('name')!r}")
        if (r["op"] == "replace" and r.get("regex")) or r["op"] == "skip-if":
            try:
                re.compile(r.get("match") if r["op"] == "replace" else r.get("regex") or "")
            except re.error as exc:
                raise ValueError(f"invalid regex in processing rule: {exc}")
        clean.append(r)
    return clean


def process_one(p: str, rules: list[dict]) -> Optional[str]:
    """Apply the rules; None means the payload is skipped."""
    for r in rules:
        op = r["op"]
        if op == "prefix":
            p = str(r.get("value", "")) + p
        elif op == "suffix":
            p = p + str(r.get("value", ""))
        elif op == "replace":
            m, rep = str(r.get("match", "")), str(r.get("replace", ""))
            if r.get("regex"):
                p = re.sub(m, re.sub(r"\$(\d+)", r"\\g<\1>", rep), p)
            elif m:
                p = p.replace(m, rep)
        elif op == "transform":
            p = tools.apply_op(r["name"], p)
        elif op == "url-encode-all":
            p = "".join(f"%{b:02X}" for b in p.encode("utf-8"))
        elif op == "upper":
            p = p.upper()
        elif op == "lower":
            p = p.lower()
        elif op == "reverse":
            p = p[::-1]
        elif op == "skip-if":
            if re.search(r.get("regex") or "", p):
                return None
    return p


def process(items: list[str], rules: list[dict]) -> list[str]:
    if not rules:
        return list(items)
    out = []
    for p in items:
        q = process_one(p, rules)
        if q is not None:
            out.append(q)
    return out


def extract(regex: str, text: str) -> Optional[str]:
    m = re.search(regex, text)
    if not m:
        return None
    return m.group(1) if m.groups() else m.group(0)
