"""Sequencer (Burp "Sequencer"): how unpredictable are session tokens / CSRF tokens?

Tokens are collected live (the same request sent N times, token extracted from a
cookie, header or regex) or pasted. The analysis reports:

* character level — per-position Shannon entropy over the observed alphabet; the
  sum is the estimated effective entropy (capped by log2(sample size), since a
  sample of N tokens cannot show more than log2(N) bits per position).
* bit level — tokens decoded (hex / base64 / raw bytes) and concatenated, then
  the FIPS 140-2 tests on 20,000-bit blocks: monobit, poker, runs, long run.
* duplicates, length spread, alphabet, and a verdict from the effective entropy.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from typing import Optional


def _decode(token: str) -> bytes:
    t = token.strip()
    if re.fullmatch(r"[0-9a-fA-F]+", t) and len(t) % 2 == 0:
        return bytes.fromhex(t)
    if re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", t) and len(t) >= 8:
        try:
            s = t.replace("-", "+").replace("_", "/")
            return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
        except (binascii.Error, ValueError):
            pass
    return t.encode("utf-8")


def _entropy(counter: Counter, n: int) -> float:
    return -sum((c / n) * math.log2(c / n) for c in counter.values() if c)


def _fips(bits: str) -> dict:
    """FIPS 140-2 tests on one 20,000-bit block."""
    ones = bits.count("1")
    monobit = 9725 < ones < 10275
    nibbles = Counter(bits[i:i + 4] for i in range(0, 20000, 4))
    x = (16 / 5000) * sum(v * v for v in nibbles.values()) - 5000
    poker = 2.16 < x < 46.17
    runs = {b: Counter() for b in "01"}
    longest = 0
    i = 0
    while i < len(bits):
        j = i
        while j < len(bits) and bits[j] == bits[i]:
            j += 1
        length = j - i
        longest = max(longest, length)
        runs[bits[i]][min(length, 6)] += 1
        i = j
    bounds = {1: (2315, 2685), 2: (1114, 1386), 3: (527, 723), 4: (240, 384), 5: (103, 209), 6: (103, 209)}
    runs_ok = all(lo <= runs[b][k] <= hi for b in "01" for k, (lo, hi) in bounds.items())
    return {"monobit": monobit, "poker": poker, "runs": runs_ok, "long_run": longest < 26,
            "ones": ones, "poker_x": round(x, 2), "longest_run": longest}


def analyze(tokens: list[str]) -> dict:
    toks = [t for t in (x.strip() for x in tokens) if t]
    n = len(toks)
    if n < 2:
        raise ValueError("at least 2 tokens are needed")
    lengths = Counter(len(t) for t in toks)
    alphabet = sorted(set("".join(toks)))
    maxlen = max(lengths)
    cap = math.log2(n)
    positions = []
    eff = 0.0
    for p in range(maxlen):
        col = [t[p] for t in toks if len(t) > p]
        c = Counter(col)
        h = _entropy(c, len(col))
        positions.append({"pos": p, "entropy": round(h, 3), "distinct": len(c),
                          "top": c.most_common(1)[0][0]})
        eff += min(h, cap)
    dup = n - len(set(toks))

    raw = b"".join(_decode(t) for t in toks)
    bits = "".join(f"{b:08b}" for b in raw)
    blocks = [bits[i:i + 20000] for i in range(0, len(bits) - 19999, 20000)][:20]
    fips = [_fips(b) for b in blocks]
    passed = {k: sum(1 for f in fips if f[k]) for k in ("monobit", "poker", "runs", "long_run")}

    if eff >= 64 and dup == 0:
        verdict = "excellent"
    elif eff >= 40 and dup == 0:
        verdict = "reasonable"
    elif eff >= 20:
        verdict = "poor"
    else:
        verdict = "extremely poor"
    notes = []
    if dup:
        notes.append(f"{dup} duplicate token(s)")
    if len(lengths) > 1:
        notes.append("token length varies")
    if cap * maxlen > eff and n < 1000:
        notes.append(f"sample of {n} limits measurable entropy to {cap:.1f} bits/position; collect more")
    low = [p["pos"] for p in positions if p["entropy"] < 0.5]
    if low:
        notes.append(f"{len(low)} near-constant position(s): {low[:12]}")
    if blocks and min(passed.values()) < len(blocks):
        notes.append("some FIPS 140-2 bit tests failed")
    if not blocks:
        notes.append(f"bit-level tests need ≥20,000 bits (have {len(bits)}); collect more tokens")
    return {
        "count": n, "unique": n - dup, "duplicates": dup,
        "lengths": dict(sorted(lengths.items())), "alphabet": "".join(alphabet), "alphabet_size": len(alphabet),
        "effective_entropy_bits": round(eff, 1), "max_possible_bits": round(maxlen * math.log2(max(len(alphabet), 2)), 1),
        "positions": positions, "bits_analyzed": len(blocks) * 20000,
        "fips_blocks": len(blocks), "fips_passed": passed, "fips": fips[:5],
        "verdict": verdict, "notes": notes,
    }


def extract(resp_headers: list, body: str, mode: str, spec: str) -> Optional[str]:
    """Pull one token from a response: cookie name, header name, or regex (group 1)."""
    if mode == "cookie":
        for k, v in resp_headers:
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                if name.strip() == spec:
                    return rest.split(";", 1)[0]
        return None
    if mode == "header":
        return next((v for k, v in resp_headers if k.lower() == spec.lower()), None)
    m = re.search(spec, body)
    if not m:
        return None
    return m.group(1) if m.groups() else m.group(0)
