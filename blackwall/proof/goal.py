"""The goal of a hunt (``blackwall hunt --goal``): does a stored answer of the target show it, and did the target, not
the agent, write that text? Reads History only; nothing is sent.

``check`` (the agent says it read the text in an answer) passes only when the flow is this run's own, came from the hunt's
host and port, holds the text, the pattern matches, and no request of the run carried the text or most of it, in any
encoding of ``proof.markers`` (also a stored value that shows up later, or one sent in pieces). ``check_inferred`` (the
agent worked the text out from differences between answers) can only say that the claim is well-formed: never a proof.

Not detectable here: text the target COMPUTED on the agent's order (an injected expression that builds it).
"""
from __future__ import annotations

import base64
import binascii
import html
import json
import re
import threading
import time
import unicodedata
from typing import Any, Optional

from blackwall import db, payloads
from blackwall.proof.base import MIN_MARKER, ProofError
from blackwall.proof.checks import _PROOF_SOURCES, _resp_headers
from blackwall.proof.flows import _headers_of, _origin_of, load_flows, same_host
from blackwall.proof.markers import _MarkerText, _decodings, _plain_variants, _sent_rows, _written_values

MAX_TEXT = 4000                     # characters of the text an agent may offer
MAX_SENT_BYTES = 64 * 1024 * 1024   # request text of the run that is looked at ...
MAX_ONE_REQUEST = 2 * 1024 * 1024   # ... of one request ...
MAX_SECONDS = 20.0                  # ... and the time for it; past any of them the answer is "not confirmed"
MIN_INFERRED_FLOWS, MAX_INFERRED_FLOWS = 2, 200
DELAY_S = 0.5                       # answers that differ in time only: by this much
HALF, NEARLY_ALL = 0.5, 0.9         # how much of the text must have been sent to call it the agent's own
_slot = threading.Lock()            # one check at a time: it may read the whole History of a run


class _TooMuch(Exception):
    pass


_B64 = re.compile(r"[A-Za-z0-9+/_-]{8,}")
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2}){4,}")
_PERCENT_U = re.compile(r"%u([0-9A-Fa-f]{4})")
MAX_FORMS = 400


def _unpacked(text: str) -> set[str]:
    """The readable text of the base64 (at any offset of a run) and hex runs in ``text``."""
    out: set[str] = set()
    for run in set(_B64.findall(text)):
        plain = run.replace("-", "+").replace("_", "/")
        for start in range(4):
            part = plain[start:]
            part = part[:len(part) - (1 if len(part) % 4 == 1 else 0)]
            _readable(out, lambda p=part: base64.b64decode(p + "=" * (-len(p) % 4)))
    for run in set(_HEX.findall(text)):
        _readable(out, lambda r=run: binascii.unhexlify(r))
    return out


def _readable(out: set[str], decode) -> None:
    try:
        t = decode().decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return
    if len(t) >= 4 and sum(c.isprintable() or c in "\r\n\t" for c in t) >= 0.9 * len(t):
        out.add(t)


def _forms(text: str) -> set[str]:
    """``text`` as the target could have read it: ``markers._decodings`` plus HTML entities, %uXXXX, compatibility
    characters, base64 and hex, one inside the other up to three deep."""
    seen, new = {text}, {text}
    for _ in range(3):
        nxt: set[str] = set()
        for t in new:
            nxt |= _decodings(t) | _unpacked(t)
            nxt |= {html.unescape(t), unicodedata.normalize("NFKC", t),
                    _PERCENT_U.sub(lambda m: chr(int(m[1], 16)), t)}
        new = nxt - seen
        seen |= new
        if len(seen) > MAX_FORMS:
            raise _TooMuch
        if not new:
            break
    return {t.lower() for t in seen}


def _squash(text: str) -> str:
    return "".join(c for c in text.lower() if c.isalnum())


class _Sent:
    """What the run's requests carried of ``text``. ``add`` takes one request after the other; a header or value seen
    before is not looked at again."""

    def __init__(self, text: str, strict: bool, deadline: float) -> None:
        self.text = text.lower()
        self.marker = _MarkerText(text)
        self.strict, self.deadline = strict, deadline
        self.squashed = _squash(text)
        self.grams = {n: self._index(n) for n in (4, 8)}
        self.over_all: set[int] = set()          # characters of the text sent in runs of 8+
        self.values: set[int] = set()            # ... or as a whole value of 4+
        self.parts: dict[str, tuple[bool, frozenset, frozenset]] = {}
        self.seen_values: dict[tuple[str, bool], tuple[Optional[str], frozenset]] = {}

    def _index(self, n: int) -> dict[str, list[int]]:
        out: dict[str, list[int]] = {}
        for i in range(len(self.text) - n + 1):
            out.setdefault(self.text[i:i + n], []).append(i)
        return out

    def _runs(self, form: str, n: int) -> set[int]:
        index, hit = self.grams[n], set()
        for i in range(len(form) - n + 1):
            if at := index.get(form[i:i + n]):
                for p in at:
                    hit.update(range(p, p + n))
        return hit

    def _part(self, part: str) -> tuple[bool, frozenset, frozenset]:
        got = self.parts.get(part)
        if got is None:
            if time.monotonic() > self.deadline:
                raise _TooMuch
            whole, four, eight = False, set(), set()
            for f in _forms(part):
                whole = whole or any(m in f for m in self.marker.forms if m)
                if len(self.squashed) >= MIN_MARKER:
                    s = _squash(f)
                    whole = whole or self.squashed in s or self.squashed[::-1] in s
                if whole:
                    break
                if hit := self._runs(f, 4):
                    four |= hit
                    eight |= self._runs(f, 8)
            got = self.parts[part] = (whole, frozenset(four), frozenset(eight))
        return got

    def _value(self, value: str, short: bool) -> tuple[Optional[str], frozenset]:
        got = self.seen_values.get((value, short))
        if got is None:
            echo = self.marker.echo_of(value, False) if self.strict else None
            at: set[int] = set()
            for v in _plain_variants(value):
                v = v.strip().lower()
                if len(v) >= 4 and (p := self.text.find(v)) >= 0:
                    at.update(range(p, p + len(v)))
            got = self.seen_values[(value, short)] = (echo, frozenset(at))
        return got

    def add(self, r) -> Optional[str]:
        """Why the text is the agent's own after this request, or None."""
        if time.monotonic() > self.deadline:
            raise _TooMuch
        values = _written_values(r)
        plain = []
        for v, _short in values:
            try:
                j = json.loads(v)
                plain.append(j if isinstance(j, str) else v)
            except ValueError:
                plain.append(v)
        body = (r["req_body"] or b"").decode("utf-8", "replace")
        parts = [str(r["method"]), str(r["url"]), str(r["path"]), body, "".join(plain),
                 *(f"{k}: {v}" for k, v in _headers_of(r))]
        here: set[int] = set()
        for p in parts:
            whole, four, eight = self._part(p)
            if whole:
                return "carried this text"
            here |= four
            self.over_all |= eight
        if len(here) >= HALF * len(self.text):
            return "carried most of this text"
        for v, short in values:
            echo, at = self._value(v, short)
            if echo is not None:
                return "wrote a value that this text contains"
            self.values |= at
        if len(self.over_all) >= HALF * len(self.text) or len(self.over_all | self.values) >= NEARLY_ALL * len(self.text):
            return "completed this text, sent in pieces"
        return None


def _sent_by_agent(text: str, a, owner: str, strict: bool) -> Optional[tuple[int, str]]:
    sent = _Sent(text, strict, time.monotonic() + MAX_SECONDS)
    total = 0
    for r in _sent_rows(a, owner, [], "id, method, url, path, req_headers, req_body", everywhere=True):
        size = len(r["req_body"] or b"") + len(str(r["url"])) + len(str(r["req_headers"] or ""))
        total += size
        if size > MAX_ONE_REQUEST or total > MAX_SENT_BYTES:
            raise _TooMuch
        if why := sent.add(r):
            return int(r["id"]), why
    return None


def _own_flows(ids: list[int], target: str, owner: str) -> dict[int, Any]:
    """The flows, each an answered request this run sent to the target with its own tools. Raises ProofError."""
    _scheme, host, port, _path = _origin_of(target)
    if not host:
        raise ProofError("the target is not an http(s) URL")
    rows = load_flows([i for i in ids if 0 < i < 2 ** 63])
    for i in ids:
        r = rows.get(i)
        if r is None or r["owner"] != owner or str(r["source"]) not in _PROOF_SOURCES:
            raise ProofError(f"flow {i} is not a request this run sent with its own request tools")
        if not same_host(str(r["host"]), host) or int(r["port"]) != port:
            raise ProofError(f"flow {i} was not answered by the target {host}:{port}")
        if r["status_code"] is None:
            raise ProofError(f"flow {i} has no answer")
    return rows


def _pattern_part(text: str, pattern: Optional[str]) -> str:
    """What of ``text`` the pattern matches (all of it without one). Raises ProofError."""
    if len(text.strip()) < MIN_MARKER or len(text) > MAX_TEXT:
        raise ProofError(f"the text must have {MIN_MARKER} to {MAX_TEXT} characters")
    if not pattern:
        return text
    try:
        m, late = payloads.regex_search(pattern, text)
    except (re.error, RuntimeError):
        raise ProofError("the goal pattern could not be used") from None
    if late:
        raise ProofError("the goal pattern took too long on this text")
    if m is None or not m[0].strip():
        raise ProofError("the text does not match the goal pattern")
    return m[0]


def _answer(r) -> str:
    headers = _resp_headers(r)
    body, _enc, too_large = db.decode_body(r["resp_body"], headers)
    if too_large:
        raise ProofError("the answer is too large to be read")
    return "\n".join(f"{k}: {v}" for k, v in headers) + "\n\n" + (body or b"").decode("utf-8", "replace")


def check(target: str, flow_id: int, text: str, pattern: Optional[str], owner: str) -> str:
    """Confirms that the target gave this run ``text``; the note for the report. Raises ProofError with the reason."""
    core = _pattern_part(text, pattern)
    r = _own_flows([flow_id], target, owner)[flow_id]
    if text not in _answer(r):
        raise ProofError(f"the answer of flow {flow_id} does not contain this exact text")
    if not _slot.acquire(timeout=5):
        raise ProofError("another goal check is running; try again")
    try:
        hit = _sent_by_agent(core, r, owner, strict=not pattern)
    except _TooMuch:
        raise ProofError("the requests of this run are too many or too large to rule out that you sent this text "
                         "yourself") from None
    finally:
        _slot.release()
    if hit:
        raise ProofError(f"your own request, flow {hit[0]}, {hit[1]}: the target may only repeat what you sent. Give "
                         "text that you never sent in any form")
    return (f"flow {flow_id} holds this text and no request of the run carried it"
            + ("" if pattern else "; without a goal pattern it is not checked that the text meets the goal"))


def check_inferred(target: str, flow_ids: list[int], text: str, pattern: Optional[str], owner: str) -> str:
    """Whether a text worked out from differences between answers may be reported as the agent's CLAIM. Raises
    ProofError."""
    _pattern_part(text, pattern)
    ids = list(dict.fromkeys(flow_ids))
    if not MIN_INFERRED_FLOWS <= len(ids) <= MAX_INFERRED_FLOWS:
        raise ProofError(f"give {MIN_INFERRED_FLOWS} to {MAX_INFERRED_FLOWS} different flows whose answers show the "
                         "difference you read the text from")
    rows = list(_own_flows(ids, target, owner).values())
    if len({(r["method"], r["url"], r["req_headers"], r["req_body"]) for r in rows}) < 2:
        raise ProofError("those flows are one and the same request")
    times = [float(r["duration_ms"] or 0) / 1000 for r in rows]
    if len({(r["status_code"], r["resp_body"]) for r in rows}) < 2 and max(times) - min(times) < DELAY_S:
        raise ProofError("the answers of those flows do not differ in status, content or time")
    return f"claim of the agent, worked out from {len(ids)} flows; the engine did not confirm the text"
