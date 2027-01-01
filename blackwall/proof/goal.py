"""The goal of a hunt (``blackwall hunt --goal``): does a stored answer of the target show it, and did the target, not
the agent, write that text? Reads History only; nothing is sent.

``check`` (the agent says it read the text in an answer) passes only when the flow is this run's own, came from the hunt's
host and port, holds the text, the pattern matches there, and no request the run began before that answer was complete
carried the text or most of it, in any encoding of ``proof.markers`` and ``_forms`` (also a stored value that shows up
later, or one sent in pieces). ``check_inferred`` (the agent worked the text out from differences between answers) can only
say that the claim is well-formed: never a proof.

Not detectable here: text the target COMPUTED on the agent's order (an injected expression that builds it), an encoding
``_forms`` does not know, pieces under 4 characters that were sent out of order or mixed with others.

A refusal never says what a request outside the run's own holds (it may be a password that is masked for the agent): the
human's own traffic is not looked at, and a hit in the agent listener's names no flow.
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
import zlib
from typing import Any, Callable, Optional

from blackwall import db, payloads
from blackwall.agentpolicy import accounts
from blackwall.proof.base import MIN_MARKER, ProofError
from blackwall.proof.checks import _PROOF_SOURCES, _resp_headers
from blackwall.proof.flows import _headers_of, _origin_of, _params_of, load_flows, same_host
from blackwall.proof.markers import _MarkerText, _decodings, _plain_variants, _written_values

MAX_TEXT = 4000                     # characters of the text an agent may offer
MAX_SENT_BYTES = 64 * 1024 * 1024   # request text of the run that is looked at ...
MAX_ONE_REQUEST = 512 * 1024        # ... of one request (also once unpacked) ...
MAX_FORM_CHARS = 16_000_000         # ... characters of all the readings of one request ...
MAX_SECONDS = 20.0                  # ... and the time for it; past any of them the answer is "not confirmed"
MIN_INFERRED_FLOWS, MAX_INFERRED_FLOWS = 2, 200
DELAY_S = 0.5                       # answers that differ in time only: by this much
HALF, NEARLY_ALL = 0.5, 0.9         # how much of the text must have been sent to call it the agent's own
_slot = threading.Lock()            # one check at a time: it may read the whole History of a run


class _TooMuch(Exception):
    pass


_B64 = re.compile(r"[A-Za-z0-9+/_-]{8,}")
_B32 = re.compile(r"[A-Za-z2-7]{16,}")
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2}){4,}")
_PERCENT_U = re.compile(r"%u([0-9A-Fa-f]{4})")
MAX_FORMS = 400


class _Budget:
    """What one check may still use: the time, and the characters of the readings of the current request."""

    def __init__(self) -> None:
        self.deadline = time.monotonic() + MAX_SECONDS
        self.chars = MAX_FORM_CHARS

    def tick(self) -> None:
        if time.monotonic() > self.deadline:
            raise _TooMuch

    def take(self, texts) -> None:
        self.chars -= sum(map(len, texts))
        if self.chars < 0:
            raise _TooMuch
        self.tick()


def _unpacked(text: str, budget: _Budget) -> set[str]:
    """The readable text of the base64 / base32 (at any offset of a run) and hex runs in ``text``."""
    out: set[str] = set()
    n = 0

    def each(runs):
        nonlocal n
        for run in set(runs):
            n += 1
            if n % 500 == 0:
                budget.tick()
            yield run
    for run in each(_B64.findall(text)):
        plain = run.replace("-", "+").replace("_", "/")
        for start in range(4):
            part = plain[start:]
            part = part[:len(part) - (1 if len(part) % 4 == 1 else 0)]
            _readable(out, lambda p=part: base64.b64decode(p + "=" * (-len(p) % 4)))
    for run in each(_B32.findall(text)):
        for start in range(8):
            part = run[start:].upper()
            part = part[:len(part) - {1: 1, 3: 1, 6: 1}.get(len(part) % 8, 0)]
            _readable(out, lambda p=part: base64.b32decode(p + "=" * (-len(p) % 8)))
    for run in each(_HEX.findall(text)):
        _readable(out, lambda r=run: binascii.unhexlify(r))
    return out


def _readable(out: set[str], decode) -> None:
    try:
        t = decode().decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return
    if len(t) >= 4 and sum(c.isprintable() or c in "\r\n\t" for c in t) >= 0.9 * len(t):
        out.add(t)


def _forms(text: str, budget: _Budget) -> set[str]:
    """``text`` as the target could have read it: ``markers._decodings`` plus HTML entities, %uXXXX, compatibility
    characters, base64, base32 and hex, one inside the other up to three deep."""
    seen, new = {text}, {text}
    budget.take(seen)
    for _ in range(3):
        nxt: set[str] = set()
        for t in new:
            for got in (_decodings(t), _unpacked(t, budget),
                        {html.unescape(t), unicodedata.normalize("NFKC", t), _PERCENT_U.sub(lambda m: chr(int(m[1], 16)), t)}):
                got -= seen
                got -= nxt
                budget.take(got)
                nxt |= got
        new = nxt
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

    def __init__(self, text: str, strict: bool, budget: _Budget) -> None:
        self.text = text.lower()
        self.marker = _MarkerText(text)
        self.strict, self.budget = strict, budget
        self.squashed = _squash(text)
        self.grams = {n: self._index(n) for n in (4, 8)}
        self.over_all: set[int] = set()          # characters of the text sent in runs of 8+
        self.values: set[int] = set()            # ... or as a whole value of 4+
        self.parts: dict[str, tuple[bool, frozenset, frozenset]] = {}
        self.fields: dict[tuple[str, str], list[str]] = {}       # the values one parameter was sent with, in order
        self.seen_values: dict[tuple[str, bool], tuple[Optional[str], frozenset]] = {}

    def _index(self, n: int) -> dict[str, list[int]]:
        out: dict[str, list[int]] = {}
        for i in range(len(self.text) - n + 1):
            out.setdefault(self.text[i:i + n], []).append(i)
        return out

    def _runs(self, form: str, n: int) -> set[int]:
        index, hit = self.grams[n], set()
        if len(index) > 300:                # a long text: one pass over the form
            for i in range(len(form) - n + 1):
                if i % 100_000 == 0:
                    self.budget.tick()
                if at := index.get(form[i:i + n]):
                    for p in at:
                        hit.update(range(p, p + n))
            return hit
        for k, (gram, at) in enumerate(index.items()):
            if k % 50 == 0:
                self.budget.tick()
            if gram in form:
                for p in at:
                    hit.update(range(p, p + n))
        return hit

    def _part(self, part: str) -> tuple[bool, frozenset, frozenset]:
        got = self.parts.get(part)
        if got is None:
            whole, four, eight = False, set(), set()
            for f in _forms(part, self.budget):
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
        self.budget.chars = MAX_FORM_CHARS
        self.budget.tick()
        bodies = _bodies(r)
        values = _written_values(r)
        plain = []
        for v, _short in values:
            try:
                j = json.loads(v)
                plain.append(j if isinstance(j, str) else v)
            except ValueError:
                plain.append(v)
        for name, vs in _params_of(r).items():
            self.fields.setdefault((str(r["path"]).split("?")[0], name), []).extend(v.lower() for v in vs if len(v) <= len(self.text) * 2)
        # (host: where it connected, and the TLS name; a request line with a full URL gives the row another url)
        parts = [str(r["method"]), str(r["host"]), str(r["url"]), str(r["path"]), *bodies, "".join(plain),
                 *(f"{k}: {v}" for k, v in _headers_of(r))]
        return self._judge(parts, values)

    def add_text(self, text: str) -> Optional[str]:
        """The same for the body of an agent call whose requests History does not hold."""
        self.budget.chars = MAX_FORM_CHARS
        if len(text) > MAX_ONE_REQUEST:
            raise _TooMuch
        return self._judge([text], [(text, False)])

    def _judge(self, parts: list[str], values: list[tuple[str, bool]]) -> Optional[str]:
        here: set[int] = set()
        for p in parts:
            whole, four, eight = self._part(p)
            if whole:
                return WHOLE
            here |= four
            self.over_all |= eight
        if len(here) >= HALF * len(self.text):
            return PART
        for v, short in values:
            self.budget.tick()
            echo, at = self._value(v, short)
            if echo is not None:
                return "wrote a value that this text contains"
            self.values |= at
        if len(self.over_all) >= HALF * len(self.text) or len(self.over_all | self.values) >= NEARLY_ALL * len(self.text):
            return PART
        return None

    def in_small_pieces(self) -> bool:
        """The values of one parameter, one request after the other, spell the text."""
        if len(self.squashed) < MIN_MARKER:
            return False
        for vs in self.fields.values():
            self.budget.tick()
            s = _squash("".join(vs))
            if len(vs) > 1 and (self.squashed in s or self.squashed[::-1] in s):
                return True
        return False


WHOLE, PART = "carried this text", "carried part of this text"


def _bodies(r) -> list[str]:
    """The request body as text, and unpacked when it was sent compressed."""
    raw = bytes(r["req_body"] or b"")
    if not raw:
        return []
    out = [raw]
    plain, _enc, too_large = db.decode_body(raw, _headers_of(r))
    if too_large:
        raise _TooMuch
    if plain and plain != raw:
        out.append(plain)
    elif raw[:2] == b"\x1f\x8b" or raw[:1] == b"\x78":           # compressed without saying so
        try:
            out.append(zlib.decompressobj(47).decompress(raw, MAX_ONE_REQUEST + 1))
        except zlib.error:
            pass
    if any(len(b) > MAX_ONE_REQUEST for b in out):
        raise _TooMuch
    return [b.decode("utf-8", "replace") for b in out]


def _ends(r) -> float:
    """When the answer of a flow was complete. The Intruder and the listener store the start, the Repeater the end."""
    return float(r["created_at"]) + (0.0 if _stored_at_end(r) else float(r["duration_ms"] or 0) / 1000)


def _starts(r) -> float:
    return float(r["created_at"]) - (float(r["duration_ms"] or 0) / 1000 if _stored_at_end(r) else 0.0)


def _stored_at_end(r) -> bool:
    return str(r["source"]) in ("repeater", "proof", "ws-repeater", "agent-page")


_COLS = "id, created_at, duration_ms, source, method, host, url, path, req_headers, req_body"


def _sent_by_agent(text: str, a, owner: str, strict: bool, unstored: list[str]) -> Optional[tuple[int, str]]:
    """(flow id, why) when the text is the agent's own; id 0: not to be told which request. Only what began before the
    answer ``a`` was complete counts: sent later, the text cannot be why it is there."""
    sent, end, total = _Sent(text, strict, _Budget()), _ends(a), 0
    for t in unstored:
        if why := sent.add_text(t):
            return -1, why

    def rows(where: str, args: list):
        nonlocal total
        conn = db.connect()
        try:
            for r in conn.execute(f"SELECT {_COLS} FROM flows WHERE {where} ORDER BY id", args):
                if r["id"] > a["id"] and _starts(r) >= end:
                    continue
                size = len(r["req_body"] or b"") + len(str(r["url"])) + len(str(r["req_headers"] or ""))
                total += size
                if size > MAX_ONE_REQUEST or total > MAX_SENT_BYTES:
                    raise _TooMuch
                yield r
        finally:
            conn.close()
    for r in rows("owner=?", [owner]):
        if why := sent.add(accounts.seen_row(r)):
            return int(r["id"]), why
    if sent.in_small_pieces():
        return int(a["id"]), PART
    # The agent listener (agent browser, a caged agent's own client) stores no owner. The person's own traffic (source
    # "proxy") is no agent's: it is left out, so that no answer here depends on it. All rows are read, hit or not.
    hit = False
    for r in rows("owner IS NULL AND source != 'proxy' AND host=? AND port=?", [str(a["host"]).lower(), int(a["port"])]):
        hit = bool(sent.add(r)) or hit
    return (0, "") if hit or sent.in_small_pieces() else None


def _own_flows(ids: list[int], target: str, owner: str) -> dict[int, Any]:
    """The flows, each an answered request this run sent to the target with its own tools. Raises ProofError."""
    _scheme, host, port, _path = _origin_of(target)
    if not host:
        raise ProofError("the target is not an http(s) URL")
    rows = load_flows([i for i in ids if 0 < i < 2 ** 63])
    for i in ids:
        r = rows.get(i)
        if r is None or r["owner"] != owner or str(r["source"]) not in (*_PROOF_SOURCES, "raw", "agent-page"):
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


def fits(text: str, pattern: Optional[str]) -> bool:
    try:
        return bool(_pattern_part(text, pattern))
    except ProofError:
        return False


def _answer(r) -> tuple[list, str]:
    """(headers, body), as the run got them: what is hidden from it is no text it read."""
    headers = _resp_headers(r)
    body, _enc, too_large = db.decode_body(r["resp_body"], headers)
    if too_large:
        raise ProofError("the answer is too large to be read")
    headers = accounts.hidden(accounts.mine(), [[str(k), str(v)] for k, v in headers])
    return [(k, v) for k, v in headers], accounts.shown((body or b"").decode("utf-8", "replace"), r)


def _match(answer, headers: list, text: str, pattern: Optional[str]) -> Optional[str]:
    """What the pattern matches in the answer (its body, or one header) where ``text`` stands; ``text`` without a pattern;
    None when the answer does not hold ``text``. Raises ProofError when it does and the pattern does not match there."""
    found = False
    for part in [answer, *(v for _k, v in headers), *(f"{k}: {v}" for k, v in headers)]:
        spans, at = [], part.find(text)
        while at >= 0 and len(spans) < 1000:
            spans.append((at, at + len(text)))
            at = part.find(text, at + 1)
        if not spans:
            continue
        found = True
        if not pattern:
            return text
        if spans[0][1] > payloads.REGEX_MAX_TEXT:
            raise ProofError("the text stands too far down in a large answer for the goal pattern")
        try:
            m, late = payloads.regex_over(pattern, part, spans)
        except (re.error, RuntimeError):
            raise ProofError("the goal pattern could not be used") from None
        if late:
            raise ProofError("the goal pattern took too long on this answer")
        if m is not None and part[m[0]:m[1]].strip():
            return part[m[0]:m[1]]
    if found:
        raise ProofError("the goal pattern does not match the answer at this text")
    return None


def check(target: str, flow_id: int, text: str, pattern: Optional[str], owner: str,
          unstored: Callable[[float], tuple[list[str], bool]] = lambda end: ([], False)) -> tuple[str, str]:
    """Confirms that the target gave this run ``text``: (the text that counts, the note for the report). Raises ProofError
    with the reason. ``unstored``: what the run sent before a time without a row in History (``agentpolicy.goals.unstored``)."""
    _pattern_part(text, None)
    r = _own_flows([flow_id], target, owner)[flow_id]
    headers, body = _answer(r)
    core = _match(body, headers, text, pattern)
    if core is None:
        raise ProofError(f"the answer of flow {flow_id} does not contain this exact text")
    if len(core) > MAX_TEXT:
        raise ProofError(f"the goal pattern matches more than {MAX_TEXT} characters")
    if not _slot.acquire(timeout=5):
        raise ProofError("another goal check is running; try again")
    try:
        texts, more = unstored(_ends(r))
        if more:
            raise _TooMuch
        hit = _sent_by_agent(core, r, owner, not pattern, texts)
    except _TooMuch:
        raise ProofError("the requests of this run are too many or too large to rule out that you sent this text "
                         "yourself") from None
    finally:
        _slot.release()
    if hit:
        raise ProofError(_own_text(*hit))
    return core, (f"flow {flow_id} holds this text and no request the run sent before carried it"
                  + ("" if pattern else "; without a goal pattern it is not checked that the text meets the goal"))


def _own_text(flow: int, why: str) -> str:
    if not flow:
        return "this text cannot be told from text that was sent to the target: give other text"
    where = f"your own request, flow {flow}," if flow > 0 else "your own request (one that History does not hold)"
    if why == PART:
        return (f"{where} {why} before this answer, alone or with others: the target may only repeat it. If you sent it as "
                "guesses while you read the text from differences between answers, call finish with goal_inferred=true and "
                "the flows whose answers differ; it is then reported as your claim")
    return f"{where} {why}: the target may only repeat what you sent. Give text that you never sent in any form"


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
