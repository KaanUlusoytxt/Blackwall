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
import json
import queue
import re
import subprocess
import sys
import threading
from pathlib import Path
from typing import Optional

from blackwall import regexcost, tools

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


def generate(spec: dict, limit: int, keep_skipped: bool = False, binary: bool = False) -> list[Optional[str]]:
    """Materialise a (non-recursive) spec. Raises if it exceeds ``limit``. ``keep_skipped``, ``binary``: ``process``."""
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
    return process(out, spec.get("processing") or [], keep_skipped, binary)


def validate_rules(rules: list) -> list[dict]:
    clean = []
    for r in rules or []:
        if not isinstance(r, dict) or r.get("op") not in OPS:
            raise ValueError(f"unknown processing rule: {r!r}")
        if r["op"] == "transform" and r.get("name") not in tools.DECODER_OPS:
            raise ValueError(f"unknown transform: {r.get('name')!r}")
        if (r["op"] == "replace" and r.get("regex")) or r["op"] == "skip-if":
            try:
                regexcost.compile(r.get("match") if r["op"] == "replace" else r.get("regex") or "")
            except re.error as exc:
                raise ValueError(f"invalid regex in processing rule: {exc}")
        clean.append(r)
    return clean


# Decoder ops that take bytes as they are; the others read text.
_BYTE_OPS = frozenset({"base64-encode", "base64-decode", "base64url-encode", "base64url-decode", "url-encode",
                       "url-decode", "url-encode-all", "hex-encode", "hex-decode", "md5", "sha1", "sha256", "sha512"})


def _as_text(data: bytes, payload: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        shown = data[:16].hex(" ") + (" ..." if len(data) > 16 else "")
        raise ValueError(
            f"payload {payload[:80]!r}: processing gives bytes that are no UTF-8 text ({shown}). Such bytes can only be "
            "sent at a position in the request body, and no text rule can follow them; elsewhere end the rules with a "
            "URL-encode, hex-encode or base64-encode step") from None


def process_one(p: str, rules: list[dict], binary: bool = False) -> Optional[str]:
    """Apply the rules; None means the payload is skipped. Bytes travel between the transforms, as in the Decoder. A
    result that is no UTF-8 text is a ValueError or, with ``binary``, the marker the send path turns into those bytes
    (``{{hex:c0ae}}``, ``httpsend.expand_bytes``: in the request body only)."""
    first, data = p, None            # data: the payload as bytes, after a transform; None: ``p`` holds it
    for r in rules:
        op = r["op"]
        if op == "url-encode-all" or (op == "transform" and r["name"] in _BYTE_OPS):
            data = p.encode("utf-8", "surrogatepass") if data is None else data
            data = tools._apply_bytes(r["name"] if op == "transform" else op, data)
            continue
        if data is not None and op in ("prefix", "suffix"):
            extra = str(r.get("value", "")).encode("utf-8", "surrogatepass")
            data = extra + data if op == "prefix" else data + extra
            continue
        if data is not None:
            p, data = _as_text(data, first), None
        if op == "prefix":
            p = str(r.get("value", "")) + p
        elif op == "suffix":
            p = p + str(r.get("value", ""))
        elif op == "replace":
            m, rep = str(r.get("match", "")), str(r.get("replace", ""))
            if r.get("regex"):
                out, _ = regex_sub(m, re.sub(r"\$(\d+)", r"\\g<\1>", rep), p)
                p = p if out is None else out          # timed out: payload left as it was
            elif m:
                p = p.replace(m, rep)
        elif op == "transform":
            p = _as_text(tools._apply_bytes(r["name"], p.encode("utf-8", "surrogatepass")), first)
        elif op == "upper":
            p = p.upper()
        elif op == "lower":
            p = p.lower()
        elif op == "reverse":
            p = p[::-1]
        elif op == "skip-if":
            match, _ = regex_search(r.get("regex") or "", p)
            if match is not None:                       # timed out counts as "no match": payload kept
                return None
    if data is None:
        return p
    try:
        return _as_text(data, first)
    except ValueError:
        if not binary:
            raise
        return "{{hex:" + data.hex() + "}}"


def process(items: list[str], rules: list[dict], keep_skipped: bool = False, binary: bool = False) -> list[Optional[str]]:
    """The payloads after the rules, without the skipped ones. ``keep_skipped``: those stay as None, so that lists
    paired by position (pitchfork) stay paired. ``binary``: see ``process_one``."""
    if not rules:
        return list(items)
    out = []
    for p in items:
        q = process_one(p, rules, binary)
        if q is not None or keep_skipped:
            out.append(q)
    return out


# ---------------------------------------------------------------------------
# Time-limited matching of user / agent supplied patterns
# ---------------------------------------------------------------------------
# Python's re holds the GIL while it matches and a thread cannot be stopped, so a
# pattern like (a*)*b would freeze the whole engine. Patterns run instead in one
# small, persistent worker process that is killed (and restarted on the next call)
# when a match takes longer than REGEX_TIMEOUT.
REGEX_TIMEOUT = 0.5          # seconds one match may run
REGEX_MAX_TEXT = 1_000_000   # characters of the subject a pattern is run against
_SLOW_AFTER = 3              # timeouts after which a pattern is refused without running it
_START_GRACE = 5.0           # extra seconds for the first call to a fresh worker (interpreter start)

_WORKER_SRC = r"""
import json, re, sys
for line in sys.stdin:
    try:
        q = json.loads(line)
        if q["op"] == "sub":
            out = {"v": re.sub(q["r"], q["s"], q["t"])}
        elif q["op"] == "span":
            m = re.search(q["r"], q["t"])
            out = {"v": None if m is None else m.span()}
        elif q["op"] == "over":
            m = next((m for m in re.finditer(q["r"], q["t"]) if any(m.start() < e and m.end() > s for s, e in q["s"])), None)
            out = {"v": None if m is None else m.span()}
        else:
            m = re.search(q["r"], q["t"])
            out = {"v": None if m is None else [m.group(0), list(m.groups())]}
    except (re.error, OverflowError, RecursionError) as exc:
        out = {"re": str(exc)}
    except Exception as exc:
        out = {"err": f"{type(exc).__name__}: {exc}"}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"""


class _RegexWorker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._lines: Optional[queue.Queue] = None
        self._slow: dict[str, int] = {}

    def _start(self) -> None:
        self._proc = subprocess.Popen([sys.executable, "-I", "-S", "-c", _WORKER_SRC],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL)
        lines: queue.Queue = queue.Queue()

        def pump(stream, q) -> None:          # a reader thread makes the timed wait portable
            with stream:
                for line in stream:
                    q.put(line)
            q.put(None)
        threading.Thread(target=pump, args=(self._proc.stdout, lines), daemon=True).start()
        self._lines = lines

    def _stop(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None:
            proc.kill()
            proc.wait()
            try:
                proc.stdin.close()
            except OSError:
                pass

    def run(self, req: dict) -> Optional[dict]:
        """Send one request; the worker's answer, or None when it timed out (or no worker could start)."""
        key = req["op"] + "\0" + req["r"]
        data = (json.dumps(req) + "\n").encode("ascii")
        with self._lock:
            if self._slow.get(key, 0) >= _SLOW_AFTER:
                return None
            for _attempt in range(2):          # a worker that died on its own is restarted once
                if (self._proc is None or self._proc.poll() is not None) and not self._fresh():
                    break
                try:
                    self._proc.stdin.write(data)
                    self._proc.stdin.flush()
                    line = self._lines.get(timeout=REGEX_TIMEOUT)
                except (OSError, ValueError):
                    self._stop()
                    continue
                except queue.Empty:
                    self._stop()
                    if len(self._slow) > 256:
                        self._slow.clear()
                    self._slow[key] = self._slow.get(key, 0) + 1
                    return None
                if line is None:
                    self._stop()
                    continue
                return json.loads(line)
        return None                            # the worker cannot run: treated as a timeout

    def _fresh(self) -> bool:
        """(Re)start the worker and wait for it outside any match's time limit."""
        self._stop()
        try:
            self._start()
            self._proc.stdin.write(_PING)
            self._proc.stdin.flush()
            if self._lines.get(timeout=_START_GRACE) is not None:
                return True
        except (OSError, ValueError, queue.Empty):
            pass
        self._stop()
        return False


_PING = (json.dumps({"op": "search", "r": "", "t": ""}) + "\n").encode("ascii")
_worker = _RegexWorker()


def _run(req: dict, max_text: int = REGEX_MAX_TEXT) -> Optional[dict]:
    regexcost.check(req["r"])                  # the worker compiles it, inside the time limit
    req["t"] = req["t"][:max_text]
    out = _worker.run(req)
    if out is not None and "re" in out:
        raise re.error(out["re"])
    if out is not None and "err" in out:
        raise RuntimeError(out["err"])
    return out


def regex_search(regex: str, text: str) -> tuple[Optional[tuple[str, list]], bool]:
    """re.search(regex, text) with a time limit, for patterns a user or agent supplied.

    Returns (match, timed_out). ``match`` is (group 0, [groups...]) or None. When the match
    ran longer than REGEX_TIMEOUT (or the pattern already did so repeatedly) the result is
    (None, True). Only the first REGEX_MAX_TEXT characters of ``text`` are searched.
    Raises re.error for an invalid pattern."""
    out = _run({"op": "search", "r": regex, "t": text})
    if out is None:
        return None, True
    return (tuple(out["v"]) if out["v"] is not None else None), False


def regex_span(regex: str, text: str, max_text: int = REGEX_MAX_TEXT) -> tuple[Optional[tuple[int, int]], bool]:
    """regex_search() for a caller that needs the place of the match: ((start, end) or None, timed_out)."""
    out = _run({"op": "span", "r": regex, "t": text}, max_text)
    if out is None:
        return None, True
    return (tuple(out["v"]) if out["v"] is not None else None), False


def regex_over(regex: str, text: str, spans: list[tuple[int, int]]) -> tuple[Optional[tuple[int, int]], bool]:
    """The first match of ``regex`` in ``text`` that overlaps one of ``spans``: ((start, end) or None, timed_out)."""
    out = _run({"op": "over", "r": regex, "t": text, "s": spans})
    if out is None:
        return None, True
    return (tuple(out["v"]) if out["v"] is not None else None), False


def regex_sub(regex: str, repl: str, text: str) -> tuple[Optional[str], bool]:
    """re.sub(regex, repl, text) with the same limits; (None, True) on a timeout."""
    out = _run({"op": "sub", "r": regex, "s": repl, "t": text})
    if out is None:
        return None, True
    return out["v"], False


def extract_ex(regex: str, text: str) -> tuple[Optional[str], bool]:
    """extract() plus ``timed_out``: (None, True) means the pattern hit the time limit
    rather than not matching."""
    match, timed_out = regex_search(regex, text)
    if match is None:
        return None, timed_out
    group0, groups = match
    return (groups[0] if groups else group0), False


def extract(regex: str, text: str) -> Optional[str]:
    """Group 1 (or the whole match) of the first match; None when nothing matched or the
    match hit REGEX_TIMEOUT (extract_ex tells the two apart)."""
    return extract_ex(regex, text)[0]
