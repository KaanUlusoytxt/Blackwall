"""The names an AGENT request addresses: Host header, absolute-form request line, HTTP/2 ``:authority``, TLS SNI.

The engine's scope checks judge the host a request is DIALLED to. A shared front end (CDN, reverse proxy with
virtual hosts) picks the site by the name the request addresses, so an in-scope address with ``Host: other``
reaches ``other`` (domain fronting). For agent traffic (``netguard.agent_ctx``) every such name passes ``judge``:

(a) a name that is excluded (``excluded_hosts``), loopback, one of Blackwall's own UI names / listener ports, or an
    internal IP literal (private, link-local, metadata ...; unless that IP is listed in the scope, the same rule as
    the dialled address, ``netguard.blocked_reason``) is ALWAYS refused; no parameter opens it;
(b) a name outside the strict scope (not excluded, not local) is refused unless the call allows foreign names
    (``allow_foreign_host=True`` on send_request / run_intruder / race; for a replay of a stored flow: only the
    names that flow was sent with under that permission by the same agent, see ``replay_allow``). Allowed ones are
    written to the agent audit log and reported in the result (``foreign_host``);
    A person can grant one exact name to one ``ip:port`` (``host_name_grants``, see ``_granted``): then a single
    well-formed ``Host`` header may carry it there, although (a) or (b) would refuse it;
(c) a different name that IS in the strict scope goes (virtual-host testing) and is reported (``virtual_host``).

A value is well-formed only when it is strictly ``host[:port]`` (``formed``): ASCII, ``[IPv6]`` or a name of
dot-separated ``[a-z0-9_-]`` labels (none empty), then optionally ``:`` and 1-5 digits. A Unicode name is malformed
on the wire (a front end that does not IDNA-map ``a。b`` reads another name); its IDNA form is one of its readings. Anything else
(``a, b``, ``a@b``, ``a:1:b``, ``a;b``, ``%61``, whitespace ...) is malformed. Malformed and repeated values are not
refused as such: they are request smuggling / Host header test techniques. But a front end may read a host out of
them in many ways (up to the first or last ``:``, the first or last comma piece, percent-decoded, NFKC-mapped,
leading dots dropped ...), so EVERY such reading (``_candidates``) must pass (a), and a malformed value counts as
foreign for (b), since which reading the server routes by is unknown. A digit-only piece of 1-5 digits (not 0) is a
port, not an IP literal. An empty value is malformed too; a missing one is fine (the dialled host is used). The
agent listener (``addon``) uses the same ``formed`` / ``hard_reason`` and refuses a malformed value outright.

Every name is judged in its one canonical spelling (``config.bare_host`` / ``canon_host``: IDNA, full-width forms);
a name with two IDNA spellings is judged in both.

Enforcement: ``enforce`` is called right before bytes go out on every engine path an agent can use (httpcore's
connection pool for all httpx clients, the verbatim socket path, the race paths); the endpoints call ``check_*``
first so a refusal is a clean 403 with nothing sent and nothing written. Human traffic is never touched.
"""
from __future__ import annotations

import asyncio
import bisect
import contextlib
import contextvars
import functools
import itertools
import logging
import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Iterator, NamedTuple, Optional, Union
from urllib.parse import unquote

from blackwall import config, netguard

_ABSOLUTE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")

FOREIGN_NOTE = ("Host header injection test: the request was sent to the in-scope address with a name outside the "
                "scope; a shared front end may have answered for another site (audited)")
VHOST_NOTE = "virtual-host test: the request addressed another in-scope name than the host it was sent to"

Allow = Union[bool, frozenset]
# What the current agent call may address outside the scope: False, True (allow_foreign_host) or the names a replayed
# flow was sent with. Like ``netguard.agent_ctx`` it follows tasks and ``to_thread``.
_allow: contextvars.ContextVar[Allow] = contextvars.ContextVar("blackwall_foreign_allow", default=False)
# The verdict of the last request this context sent (for the tool's per-request result).
_last: contextvars.ContextVar[Optional["Verdict"]] = contextvars.ContextVar("blackwall_host_last", default=None)
# (decision, connect, name) already written to the audit log in this agent call: one row each.
_audited: contextvars.ContextVar[Optional[set]] = contextvars.ContextVar("blackwall_host_audited", default=None)


class HostRefused(netguard.AgentBlocked):
    """An agent request addressed a name it may not (an OSError: every send path reports a failed connection)."""


@dataclass
class Verdict:
    refused: Optional[str] = None
    foreign: list[str] = field(default_factory=list)      # names that went under (b)
    vhost: list[str] = field(default_factory=list)        # other in-scope names (c)
    pieces: dict = field(default_factory=dict)             # foreign malformed value's key -> the names in it
    connect: str = ""

    def info(self) -> dict:
        """Fields for a tool's result."""
        out: dict = {}
        if self.foreign:
            out["foreign_host"] = list(self.foreign)
            out["host_note"] = FOREIGN_NOTE
        if self.vhost:
            out["virtual_host"] = list(self.vhost)
            out.setdefault("host_note", VHOST_NOTE)
        return out


# -- the call's permission -----------------------------------------------------------------------
def permit(allow: Allow) -> contextvars.Token:
    return _allow.set(allow if isinstance(allow, frozenset) else bool(allow))


def reset(token: contextvars.Token) -> None:
    _allow.reset(token)


class permitted:
    """``with hostguard.permitted(x):`` the sends inside may address what ``x`` allows."""

    def __init__(self, allow: Allow) -> None:
        self.allow = allow

    def __enter__(self):
        self._tok = permit(self.allow)
        return self

    def __exit__(self, *exc):
        reset(self._tok)


def current_allow() -> Allow:
    return _allow.get()


def begin_call() -> None:
    """A new agent call (``agentpolicy.handle``): fresh audit de-duplication, no permission inherited."""
    _audited.set(set())
    _allow.set(False)
    _last.set(None)


def clear_last() -> None:
    _last.set(None)


def last() -> Optional[Verdict]:
    return _last.get()


def policy_mode(data: Optional[dict] = None) -> str:
    data = data if data is not None else config.load()
    from blackwall import agentpolicy
    return agentpolicy.normalize(data.get("agent_policy"))["approval"]["foreign_host"]


# -- names of a request ----------------------------------------------------------------------------
def _target_name(method: str, target: str) -> Optional[str]:
    """The authority an absolute-form (``http://h/``) or, for CONNECT, authority-form target names; else None."""
    t = (target or "").strip()
    if _ABSOLUTE.match(t):
        rest = t.split("://", 1)[1]
        auth = re.split(r"[/?#]", rest, maxsplit=1)[0]
        return auth
    if (method or "").upper() == "CONNECT":
        return t
    return None


def request_names(method: str, target: str, host_values: Iterable[str],
                  authority: Optional[str] = None, sni: Optional[str] = None) -> list[tuple[str, str]]:
    names = [("Host header", v) for v in host_values]
    t = _target_name(method, target)
    t = _loose_target((target or "").strip()) if t is None else t
    if t is not None:
        names.append(("request line", t))
    if authority is not None:
        names.append((":authority", authority))
    if sni:
        names.append(("TLS SNI", sni))
    return names


def _split_head(head: Union[str, bytes]) -> tuple[str, str, list[str]]:
    """(method, target, Host values) of a request head (text or wire bytes; CRLF, LF or a lone CR ends a line:
    some servers split header lines on a bare CR)."""
    text = head.decode("latin-1") if isinstance(head, (bytes, bytearray)) else head
    text = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\n")
    head_text = text.split("\n\n", 1)[0]
    lines = head_text.split("\n")
    parts = lines[0].split() if lines else []
    method, target = (parts[0], parts[1]) if len(parts) >= 2 else ("", "")
    hosts: list[str] = []
    last_host = False
    for ln in lines[1:]:
        if ln[:1] in (" ", "\t") and last_host:      # obs-fold: a continuation line belongs to the Host value
            hosts[-1] += " " + ln.strip()
            continue
        k, c, v = ln.partition(":")
        last_host = bool(c) and k.strip().lower() == "host"
        if last_host:
            hosts.append(v)
    return method, target, hosts


# The bytes after the first request head (its body, or more requests): a server may read every Host line and
# request line in them as a pipelined / smuggled request (TE.CL, CL.0, H2 downgrade ...).
BODY_LABEL = "in the bytes after the first request head (a pipelined / smuggled request, or body text)"
BODY_NOTE = ("every Host line and absolute-form / CONNECT request line in the bytes an agent sends is judged, the body "
             "included (also chunk-decoded and gzip/deflate-decoded): a server may read it as a pipelined or "
             "smuggled request")
_LINE_END = re.compile(r"\r\n|\n|\r")
_HOST_LINE = re.compile(r"[ \t]*host[ \t]*:(.*)", re.IGNORECASE | re.DOTALL)
# ``METHOD target HTTP/x`` (any case), or ``METHOD target`` with an upper-case method (HTTP/0.9 style)
_REQUEST_LINE = re.compile(r"[ \t]*(?:([A-Za-z][A-Za-z0-9_-]*)[ \t]+(\S+)[ \t]+HTTP/\S*|([A-Z][A-Z0-9_-]*)[ \t]+(\S+))"
                           r"[ \t]*", re.DOTALL)
_EOL_BYTES = re.compile(rb"\r\n|\n|\r")
_MAX_DECODED = 4 << 20          # bytes of one decoded body that are searched (decompression bombs)
_MAX_SEGMENTS = 64
_MAX_CHUNKS = 50_000            # chunks that are put together for one request
_HOST_HINT = re.compile(r"(?:\A|(?<=[\r\n]))[ \t]*+host[ \t]*+:", re.IGNORECASE)
# ``_REQUEST_LINE`` as a whole line of a text, where its target can name a host
_NAMING_LINE = re.compile(r"(?:\A|(?<=[\r\n]))[ \t]*+(?=[A-Za-z][A-Za-z0-9_-]*+[ \t]++\S*?://|(?i:connect)[ \t])"
                          + _REQUEST_LINE.pattern + r"(?=[\r\n]|\Z)")
_EMPTY_LINE = re.compile(rb"(?>\r\n|\n|\r)(?=[ \t]*+((?>\r\n|\n|\r)))")


def _scan_lines(text: str, where: str) -> list[tuple[str, str]]:
    """Host lines (with obs-fold continuations) and absolute-form / CONNECT request lines anywhere in ``text``."""
    out: dict[tuple[str, str], None] = {}
    after = 0                                               # (a folded line belongs to the Host line above it)
    for hint in _HOST_HINT.finditer(text):
        if hint.start() < after:
            continue
        end = _LINE_END.search(text, hint.end())
        value = [text[hint.end():end.start() if end else len(text)]]
        while end and text[end.end():end.end() + 1] in (" ", "\t"):
            at = end.end()
            end = _LINE_END.search(text, at)
            value.append(text[at:end.start() if end else len(text)].strip())
        after = end.start() if end else len(text)
        out[f"Host header {where}", " ".join(value)] = None
    for m in _NAMING_LINE.finditer(text):
        t = _target_name(m.group(1) or m.group(3), m.group(2) or m.group(4))
        if t is not None:
            out[f"request line {where}", t] = None
    return list(out)


def _blank_line_ends(raw, limit: int) -> list[int]:
    """Offsets just after each empty line (a line end is CRLF, LF or a lone CR - the same reading as ``_split_head``; a line
    of blanks is one too), at most ``limit``."""
    return [m.end(1) for m in itertools.islice(_EMPTY_LINE.finditer(raw), limit)]


_CHUNK_SIZE = re.compile(rb"[ \t]*([0-9A-Fa-f]+)([ \t\r]*(?:;.*)?\Z)?", re.DOTALL)
_CHUNK_FIRST = re.compile(rb"[ \t]*+([+_-]?)[0-9A-Fa-f]")


def _dechunk_by(data: bytes, at: int, line_end, room: list[int]) -> tuple[Optional[bytes], bool]:
    """``data`` from ``at`` on as a chunked body whose size lines end at ``line_end``: (what is in it or None, could it be read
    to its end without a guess?). The end is the last chunk, or the end of ``data``. ``room``: [chunks that may still be read]."""
    first = _CHUNK_FIRST.match(data, at)
    if not first or first[1]:                               # no chunks at all; int() takes +5
        return None, not first
    out, i, n, clean = bytearray(), at, 0, True
    while m := line_end.search(data, i):
        size_line = _CHUNK_SIZE.match(data, i, m.start())
        if not size_line:
            return bytes(out) if n else None, clean and not n
        clean = clean and size_line[2] is not None          # (0x10, 1_0, 5foo: read in more than one way)
        digits = size_line[1].lstrip(b"0")
        i = m.end()
        if not digits:
            return bytes(out) if n else None, clean
        size = int(digits, 16) if len(digits) < 16 else len(data)
        out += data[i:i + size]
        i += size
        n += 1
        room[0] -= 1
        if room[0] < 0:
            return bytes(out), False
        if end := _EOL_BYTES.match(data, i):
            i = end.end()
        else:
            clean = clean and i >= len(data)
    return bytes(out) if n else None, clean


_CHUNK_LINE_ENDS = (_EOL_BYTES, re.compile(rb"\n"), re.compile(rb"\r\n"))
_BARE_BYTES = re.compile(rb"\r(?!\n)|(?<!\r)\n")


def dechunked(data: bytes, at: int = 0, room: Optional[list[int]] = None, bare: Optional[bool] = None) -> tuple[list[bytes], bool]:
    """(the different contents of ``data`` from ``at`` on as a chunked body, is there a reading without a guess?): an extension
    may hold a bare CR or LF (``bare``: does ``data``?), which ends the line for one server and not for another."""
    room = room or [_MAX_CHUNKS]
    bare = bool(_BARE_BYTES.search(data)) if bare is None else bare
    ends = _CHUNK_LINE_ENDS if bare else _CHUNK_LINE_ENDS[:1]
    read = [_dechunk_by(data, at, e, room) for e in ends]
    return list(dict.fromkeys(out for out, _clean in read if out)), any(clean for _out, clean in read)


def _inflate(data, most: int = _MAX_DECODED, spent: Optional[list[int]] = None) -> Optional[bytes]:
    """gzip / zlib / raw-deflate data decompressed (at most ``most`` bytes), else None. ``spent``: what was unpacked in vain is
    added there."""
    import zlib
    view = memoryview(data)
    for wbits in (47, -15):
        d, out = zlib.decompressobj(wbits), bytearray()
        try:
            for i in range(0, len(view), 1 << 16):          # (in steps: what an error at the end cost is known)
                out += d.decompress(view[i:i + (1 << 16)], most - len(out))
                if d.eof or len(out) >= most:
                    break
            if out:
                return bytes(out)
        except zlib.error:
            if spent is not None:
                spent[0] += len(out)
    return None


class TooMuchPacked(ValueError):
    """Reading stopped at its limit: a part of the bytes was not looked at."""


# What the reading of one agent call has cost so far (``agentpolicy.gate``): called with the bytes that decoding made
spend: contextvars.ContextVar = contextvars.ContextVar("blackwall_reading", default=None)


def decoded_parts(raw: bytes, most: int = _MAX_DECODED) -> Iterator[bytes]:
    """Every part of ``raw`` that starts after an empty line (each pipelined request's body), chunk / gzip / deflate
    decoded; what is no such data is left out. Raises TooMuchPacked after ``most`` bytes in all, or too many parts."""
    seen: set[bytes] = set()
    room, chunks, wasted, view, cost = most, [_MAX_CHUNKS], [0], memoryview(raw), spend.get()

    def new(part: Optional[bytes]) -> Iterator[bytes]:
        nonlocal room
        used, wasted[0] = wasted[0], 0
        room -= used
        if part and part not in seen:
            seen.add(part)
            room -= len(part)
            used += len(part)
            if cost:
                cost(used)
            yield part
        if room < 0:
            raise TooMuchPacked(f"more than {most} bytes once unpacked")
    starts, bare = _blank_line_ends(raw, _MAX_SEGMENTS + 1), bool(_BARE_BYTES.search(raw))
    for st in [0, *starts[:_MAX_SEGMENTS]]:
        for plain in dechunked(raw, st, chunks, bare)[0]:
            yield from new(plain)
            yield from new(_inflate(plain, room + 1, wasted))           # chunked + gzip
        if chunks[0] < 0:
            raise TooMuchPacked(f"more than {_MAX_CHUNKS} chunks")
        packed = _inflate(view[st:], room + 1, wasted)
        yield from new(packed)
        if packed:
            yield from new(_inflate(packed, room + 1, wasted))
    if len(starts) > _MAX_SEGMENTS:
        raise TooMuchPacked(f"more than {_MAX_SEGMENTS} empty lines")


LARGE = 1 << 16             # bytes; judging more than this takes the interpreter from everybody for a moment ...
_one_large = threading.Lock()       # ... so the sends of a process do it one after the other


def body_names(body: Union[str, bytes], where: str = BODY_LABEL) -> list[tuple[str, str]]:
    """The names a body (or the bytes after the first request head) addresses: as sent (also where a whole line is a request
    line in one of the ways of ``_readings``: a server that does not read the body answers it) and decoded
    (``decoded_parts``)."""
    raw = body.encode("latin-1", "replace") if isinstance(body, str) else bytes(body or b"")
    if not raw:
        return []
    if len(raw) <= LARGE:
        return _body_names(raw, where)
    with _one_large:
        return list(_large_names(raw, where))


@functools.lru_cache(maxsize=4)     # read when the call is judged and again when it is sent
def _large_names(raw: bytes, where: str) -> tuple[tuple[str, str], ...]:
    return tuple(_body_names(raw, where))


def _body_names(raw: bytes, where: str) -> list[tuple[str, str]]:
    text = raw.decode("latin-1")
    out = _scan_lines(text, where)
    known = {v.strip(" \t") for _label, v in out}
    out += [(label, v) for label, v in _whole_line_names(text, where) if v.strip(" \t") not in known]
    with contextlib.suppress(TooMuchPacked):
        for part in decoded_parts(raw):
            out += _scan_lines(part.decode("latin-1"), where)
    return _few(out)


def _few(names: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """Without repeats. No request needs very many names: the rest is one that no scope holds."""
    out = list(dict.fromkeys(names))
    return out if len(out) <= MAX_NAMES else [*out[:MAX_NAMES], (f"a part {BODY_LABEL} that was not read", f"(more than {MAX_NAMES} names)")]


def _head_names(wire: bytes) -> tuple[list[tuple[str, str]], bytes]:
    """(the names in the first head's Host lines and request line, the bytes behind it)."""
    raw = wire.lstrip(b"\r\n")
    end = _blank_line_ends(raw, 1)
    return request_names(*_split_head(raw[:end[0]] if end else raw)), raw[end[0]:] if end else b""


# -- bytes an agent sends as they are (Raw) --------------------------------------------------------
# Where one request ends and the next begins is up to the server that reads them (Content-Length against
# Transfer-Encoding, a length that is ignored ...). So a request can begin at ANY byte, also in the middle of a line:
# after ``x=1`` in ``x=1GET /admin HTTP/1.1``.
#
# How the bytes fall into lines and words is up to it too: a bare CR (or LF) ends a line for one server and is a blank for
# another (``GET\\r/admin\\rHTTP/1.1`` is a request for Python's http.server), and some also split at VT, FF, NEL ...
# So the text is read in every one of these ways (``_readings``), and what any of them shows counts.
_BLANKS = " \t\r\n\x0b\x0c\x00\x1c\x1d\x1e\x1f\x85\xa0"         # what some parser takes for a space
_ODD_ENDS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85"
_ODD_LINE_END = re.compile(f"\r\n|[{_ODD_ENDS}]")      # str.splitlines
_BARE = re.compile(r"\r(?!\n)|(?<!\r)\n")


_CRLF, _LF = re.compile(r"\r\n"), re.compile(r"\r?\n")
_ENDS = {_LINE_END: "\r\n", _LF: "\n", _ODD_LINE_END: _ODD_ENDS}        # the last character of each


def _readings(text: str) -> list["re.Pattern[str]"]:
    """What may end a line in ``text``, the usual reading first; only those that differ for it."""
    out = [_LINE_END]
    if _BARE.search(text):
        out += [_LF, _CRLF]
    if re.search("[\x0b\x0c\x1c\x1d\x1e\x85]", text):
        out.append(_ODD_LINE_END)
    return out


_WORD = re.compile(f"[^{_BLANKS}]+")
_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_TOKEN_CHARS = "!#$%&'*+-.^_`|~0123456789" + _UPPER + _UPPER.lower()
_METHODS = ("OPTIONS", "CONNECT", "DELETE", "PATCH", "TRACE", "POST", "HEAD", "PUT", "GET")
MAX_REQUESTS = 200              # that one send of an agent may be read as; more is not judged but refused
MAX_NAMES = 200                 # different ones
_MAX_LOOKS = 5000               # places that are looked at for a request, and Host lines
_MAX_HEAD_LINES = 1000
MAX_UNCLEAR = 2 << 20           # bytes that are read at every place, as sent and again decoded
HTTP2_PREFACE = b"PRI * HTTP/2"
MAX_BLANK_LINES = _MAX_SEGMENTS


class PossibleRequest(NamedTuple):
    start: int          # of the method, in the text
    end: int            # of the line
    method: str
    target: str
    glued: bool         # something stands in front of it on its line


_AUTHORITY = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)")
# ``http:/h/``, ``http:\\h``, ``http:h``; and what a proxy that puts "http://backend" in front makes a host of: ``@h/``, ``h:80``
_LOOSE_AUTHORITY = re.compile(rf"https?:[/\\]*([^/\\?#{_BLANKS}]*)|([^/\\?#*{_BLANKS}]*@[^/\\?#{_BLANKS}]*|[^/\\?#*:{_BLANKS}]+:[0-9]+(?![^/\\?#{_BLANKS}]))",
                              re.IGNORECASE)


def _loose_target(text: str, frm: int = 0, to: Optional[int] = None) -> Optional[str]:
    to = len(text) if to is None else to
    if m := _AUTHORITY.match(text, frm, to) or _LOOSE_AUTHORITY.match(text, frm, to):
        return next(g for g in m.groups() if g is not None).strip(_BLANKS)
    return None


_B, _T = f"[{_BLANKS}]", "[" + re.escape(_TOKEN_CHARS) + "]"
_NOT_B = f"[^{_BLANKS}]"
_BLANK, _BLANK_RUN = re.compile(_B), re.compile(f"{_B}*+")
_HTTP_WORD = re.compile(rf"(?<!{_NOT_B})HTTP/", re.IGNORECASE)
_KNOWN = "(?i:" + "|".join(_METHODS) + ")"
# the end of a word that can be a method, in front of what can be a target; ``HTTP/`` stands behind it on the line ...
_VERSIONED = re.compile(rf"(?<!{_T})(?:{_T}++(?={_B}++(?:[/*]|{_NOT_B}*?://))|{_T}*?(?i:CONNECT)(?={_B}++{_NOT_B}))")
_ANY_KNOWN = re.compile(rf"(?<!{_T}){_T}*?{_KNOWN}(?={_B}++{_NOT_B})")
_ANY_WORD = re.compile(rf"(?<!{_T}){_T}++(?={_B}++{_NOT_B})")
# ... or does not: HTTP/0.9, where "GET /path" is a whole request
_BARE_REQUEST = re.compile(rf"(?<![A-Z])(?:[A-Z]{{3,}}+(?={_B}++(?:/|{_NOT_B}*?://))|[A-Z]*?CONNECT(?={_B}++{_NOT_B})"
                           rf"|[A-Z]*?GET(?={_B}++(?i:{_LOOSE_AUTHORITY.pattern})))")


class _Looks:
    """How many places were looked at. Raises TooMuchPacked when there are too many."""

    def __init__(self) -> None:
        self.n = 0

    def one(self) -> None:
        self.n += 1
        if self.n > _MAX_LOOKS:
            raise TooMuchPacked(f"more than {_MAX_LOOKS} places to look at for a request")


def _starts_by(text: str, line_end, http: list[int], bare: list[int], looks: _Looks) -> Iterator[tuple[int, int, str, int, int, bool]]:
    """One reading of ``_request_starts``. ``http``: where a word begins with HTTP/, ``bare``: where ``_BARE_REQUEST`` ends."""
    def line_start(lo: int, at: int) -> int:
        if line_end is _CRLF:
            return max(lo, text.rfind("\r\n", lo, at) + 2)
        return max(lo, *(text.rfind(c, lo, at) + 1 for c in _ENDS[line_end]))

    def found(word_from: int, word_to: int, text_from: int, end: int, to: int) -> tuple[int, int, str, int, int, bool]:
        method = text[max(word_from, word_to - 7):word_to].upper()
        method = next((m for m in _METHODS if method.endswith(m)), None) or text[word_from:word_to]
        start = word_to - len(method)
        return start, end, method, _BLANK_RUN.match(text, word_to).end(), to, start > text_from
    lo = n = 0
    while n < len(http):
        looks.one()
        lo = line_start(lo, http[n])
        eol = line_end.search(text, http[n])
        end = eol.start() if eol else len(text)
        n = bisect.bisect_left(http, end)
        to, ends = http[n - 1], set()                       # (the last one on the line)
        text_from = _BLANK_RUN.match(text, lo).end()
        for m in _VERSIONED.finditer(text, lo, to):
            ends.add(m.end())
            looks.one()
            yield found(*m.span(), text_from, end, to)
        for m in _ANY_KNOWN.finditer(text, lo, to):         # a target without a slash, behind another one too
            if m.end() not in ends:
                ends.add(m.end())
                looks.one()
                yield found(*m.span(), text_from, end, to)
        if not ends and (m := _ANY_WORD.search(text, lo, to)):
            yield found(*m.span(), text_from, end, to)
        lo = eol.end() if eol else end
    lo = end = after = text_from = 0
    for at in bare:
        looks.one()
        if at < after or line_end.search(text, at, _BLANK_RUN.match(text, at).end()):
            continue
        if at >= end:
            lo = line_start(max(lo, end), at)
            eol = line_end.search(text, at)
            end = eol.start() if eol else len(text)
            n = bisect.bisect_left(http, end)
            text_from = _BLANK_RUN.match(text, lo).end()
        if n and http[n - 1] > at:                          # it has a version: seen above
            after = http[n - 1]
            continue
        word = at
        while word > lo and text[word - 1] in _UPPER:
            word -= 1
        yield found(word, at, text_from, end, end)


def _request_starts(text: str) -> Iterator[tuple[int, int, str, int, int, bool]]:
    """``possible_requests`` as offsets (method, end of the line, its name, target from / to, glued): a long line can hold
    very many, and each one's target reaches to the end of it. Each start once, whichever reading shows it. Raises
    TooMuchPacked."""
    seen: set[int] = set()
    looks = _Looks()
    http = [m.start() for m in _HTTP_WORD.finditer(text)]
    bare = [m.end() for m in itertools.islice(_BARE_REQUEST.finditer(text), _MAX_LOOKS + 1)]
    for line_end in _readings(text):
        for r in _starts_by(text, line_end, http, bare, looks):
            if r[0] not in seen:
                seen.add(r[0])
                yield r


def possible_requests(text: str) -> Iterator[PossibleRequest]:
    """Every place in ``text`` where a server could begin to read a request: a word that can be (or end in) a method, a
    target behind it and ``HTTP/`` later on the line, or without a version an upper-case method in front of a path or a
    full URL. One after the other: take no more than are needed. Raises TooMuchPacked."""
    for start, end, method, frm, to, glued in _request_starts(text):
        yield PossibleRequest(start, end, method, text[frm:to].strip(_BLANKS), glued)


def raw_head(text: str, at: int = 0) -> tuple[list[tuple[str, str]], str]:
    """(header lines, everything after them) from the end of a request line on, read leniently: a line ends at CRLF, LF or
    CR (and in the other ways of ``_readings``: what any of them shows is in it), a folded line is both part of the value
    above it and a line of its own, and a line of blanks may already end the head. "Everything": where the body ends is the
    server's decision. Raises TooMuchPacked."""
    read = [_head_by(text, at, line_end) for line_end in _readings(text)]
    return list(dict.fromkeys(p for pairs, _body in read for p in pairs)), text[min(body for _pairs, body in read):]


def _head_by(text: str, at: int, line_end) -> tuple[list[tuple[str, str]], int]:
    pairs: list[tuple[str, str]] = []
    first, body_at = True, None
    for n, eol in enumerate(line_end.finditer(text, at)):
        if n > _MAX_HEAD_LINES:
            raise TooMuchPacked(f"more than {_MAX_HEAD_LINES} header lines")
        line, at = text[at:eol.start()], eol.end()
        if not first and not line.strip():
            body_at = at if body_at is None else body_at
            if not line:
                return pairs, body_at
        first = False
        if line[:1] in (" ", "\t") and pairs and len(pairs[-1][1]) < 1 << 16:
            pairs[-1] = (pairs[-1][0], f"{pairs[-1][1]} {line.strip()}")
        name, colon, value = line.partition(":")
        if colon:
            pairs.append((name.strip(), value.strip()))
    name, colon, value = text[at:].partition(":")
    return pairs + ([(name.strip(), value.strip())] if colon and not first else []), len(text) if body_at is None else body_at


class Reading(NamedTuple):
    """Bytes read at every place where a request could begin, as sent and decoded."""
    requests: list[tuple[str, tuple, bool]]                 # (text, ``_request_starts`` offsets, only after decoding?)
    names: list[tuple[str, str]]
    too_much: Optional[str]                                 # why a part was not read


@functools.lru_cache(maxsize=4)                             # (a call asks more than once: its plan, its endpoint, the send)
def _read(wire: bytes, most: int) -> Reading:
    requests: list = []
    names: dict[tuple[str, str], None] = {}
    known: Counter = Counter()
    try:
        if len(wire) > most:
            raise TooMuchPacked(f"more than {most} bytes")
        for n, part in enumerate(itertools.chain((wire,), decoded_parts(wire, most))):
            text, here = part.decode("latin-1"), Counter()
            for r in _request_starts(text):
                line = (r[1] - r[0], text[r[0]:min(r[1], r[0] + 2000)])
                here[line] += 1
                if n and here[line] <= known[line]:         # (the same line twice is two requests)
                    continue
                known[line] = max(known[line], here[line])
                if len(requests) >= MAX_REQUESTS:
                    raise TooMuchPacked(f"more than {MAX_REQUESTS} requests")
                requests.append((text, r, n > 0))
                if (name := _authority(text, r[2], r[3], r[4])) is not None:
                    names[f"request line {BODY_LABEL}", name] = None
            for v in _loose_hosts(text):
                names[f"Host header {BODY_LABEL}", v] = None
                if len(names) > MAX_NAMES:
                    break
            for name in _scan_lines(text, BODY_LABEL):
                names[name] = None
            if len(names) > MAX_NAMES:
                raise TooMuchPacked(f"more than {MAX_NAMES} names")
    except TooMuchPacked as exc:
        return Reading(requests, list(names)[:MAX_NAMES], str(exc))
    return Reading(requests, list(names), None)


def stream_requests(wire: bytes, most: int = MAX_UNCLEAR) -> Iterator[tuple[str, PossibleRequest, bool]]:
    """(text, request in it, only after decoding?) for every request that can be read in ``wire``, as sent and in its
    decoded parts (there only what is not known yet). Raises TooMuchPacked behind the last one that was read."""
    read = _read(wire, most)
    for text, (start, end, method, frm, to, glued), decoded in read.requests:
        yield text, PossibleRequest(start, end, method, text[frm:to].strip(_BLANKS), glued), decoded
    if read.too_much:
        raise TooMuchPacked(read.too_much)


def _authority(text: str, method: str, frm: int, to: int) -> Optional[str]:
    """The host a request names in its request line (a full URL, or CONNECT's target)."""
    return _WORD.match(text, frm, to).group() if method == "CONNECT" else _loose_target(text, frm, to)


_JUNK = r"[\x00-\x20\x7f\x85\xa0]"
_LOOSE_HOST = re.compile(rf"(?:\A|(?<!{_JUNK})(?={_JUNK}))({_JUNK}*+)h{_JUNK}*+o{_JUNK}*+s{_JUNK}*+t{_JUNK}*+:", re.IGNORECASE)
_ANY_END = re.compile(f"[{_ODD_ENDS}]")


def _loose_hosts(text: str) -> Iterator[str]:
    """The values of all lines that a lenient server could take for a ``Host`` header (blanks and control characters
    around or in the name, folded lines, a line break in front of the colon). Raises TooMuchPacked."""
    readings, looks = _readings(text), _Looks()
    for m in _LOOSE_HOST.finditer(text):
        if m.start(1) and not _ANY_END.search(text, *m.span(1)):
            continue                                        # (not at the start of a line)
        looks.one()
        for n, line_end in enumerate(readings):
            if m.start(1) and not line_end.search(text, *m.span(1)):
                continue
            value, at, size = [], m.end(), 0
            while True:
                end = line_end.search(text, at, at + 1000)
                value.append(text[at:end.start() if end else at + 1000])
                size += len(value[-1])
                if not end or size > 1000 or text[end.end():end.end() + 1] not in (" ", "\t"):
                    break                                   # (no name is that long: what is left of it is no name either)
                at = end.end()
            whole = " ".join([value[0], *(v.strip() for v in value[1:])])
            # (what is no line end in this reading still ends the name)
            yield _ODD_LINE_END.split(whole.strip(_BLANKS), maxsplit=1)[0] if n else whole


def _whole_line(start: str, blank: str, end: str) -> tuple["re.Pattern[str]", "re.Pattern[str]"]:
    """A line that is a request line as a whole: exactly method, target and version, or GET and a target. One pair for each of
    the ``_readings``."""
    head, tail = rf"(?:\A|(?<={start})){blank}*+", rf"{blank}*+(?={end}|\Z)"
    return (re.compile(rf"{head}(?P<method>{_T}++){blank}++(?P<target>{_NOT_B}++){blank}++(?i:HTTP/){_NOT_B}*+{tail}"),
            re.compile(rf"{head}(?P<method>GET){blank}++(?=/|{_NOT_B}*?://|(?i:{_LOOSE_AUTHORITY.pattern}))(?P<target>{_NOT_B}++){tail}"))


def _blanks_but(ends: str) -> str:
    return "[" + "".join(c for c in _BLANKS if c not in ends) + "]"


_WHOLE_LINES = {_LINE_END: _whole_line(r"[\r\n]", _blanks_but("\r\n"), r"[\r\n]"), _LF: _whole_line(r"\n", _blanks_but("\n"), r"\n"),
                _CRLF: _whole_line(r"\r\n", rf"(?:{_blanks_but(chr(13) + chr(10))}|\r(?!\n)|(?<!\r)\n)", r"\r\n"),
                _ODD_LINE_END: _whole_line(f"[{_ODD_ENDS}]", _blanks_but(_ODD_ENDS), f"[{_ODD_ENDS}]")}


_MAX_LINE = 1 << 16         # no server reads a longer request line


@functools.lru_cache(maxsize=4)     # (asked for the names and for the conduct rules)
def _starts_behind(text: str) -> tuple[list[tuple], Optional[str]]:
    """(``_request_starts``, why not all of them were read)."""
    out: list[tuple] = []
    if len(text) > MAX_UNCLEAR:
        return out, f"more than {MAX_UNCLEAR} bytes behind a line that is a request"
    try:
        for r in _request_starts(text):
            out.append(r)
    except TooMuchPacked as exc:
        return out, str(exc)
    return out, None


def whole_line_requests(text: str, behind: bool = True) -> Iterator[tuple[int, int, str, str]]:
    """(start, end, method, target) of every line that is a request line as a whole, in one of the ``_readings``: a server that
    does not read a body answers it. ``behind``: then also every request that can begin behind the first of them, in the
    middle of a line too: that one can have a body, and the next stands right behind its last byte. Raises TooMuchPacked."""
    seen: set[int] = set()
    for line_end in _readings(text):
        for rx, sign in zip(_WHOLE_LINES[line_end], ("HTTP/", "GET")):
            for m in rx.finditer(text) if sign in text or sign == "HTTP/" and "http/" in text.lower() else ():
                if m.start("method") not in seen:
                    seen.add(m.start("method"))
                    yield m.start("method"), m.end("target"), m["method"], m["target"]
    if not seen or not behind:
        return
    first = min(seen)
    rest = text[first:]
    starts, too_much = _starts_behind(rest)
    for start, end, method, frm, to, _glued in starts:
        if first + start in seen:
            continue
        target = rest[frm:min(to, frm + _MAX_LINE)].strip(_BLANKS)
        if to < end or method == "GET" and not _BLANK.search(target):       # (without a version: as in ``_whole_line``)
            yield first + start, first + to, method, target
    if too_much:
        raise TooMuchPacked(too_much)


def _whole_line_names(text: str, where: str) -> list[tuple[str, str]]:
    """The names of ``whole_line_requests``, and of the loosely written Host lines in a text that holds one."""
    def name(method: str, target: str) -> Optional[str]:
        return target if method.upper() == "CONNECT" else _loose_target(target)
    found: dict[str, None] = {}
    lines, more = 0, []
    try:
        for _start, _end, method, target in whole_line_requests(text):
            lines += 1
            if lines > _MAX_LOOKS:
                raise TooMuchPacked(f"more than {_MAX_LOOKS} lines that are requests")
            if (v := name(method, target)) is not None:
                found[v] = None
                if len(found) > MAX_NAMES:
                    break
    except TooMuchPacked as exc:
        more = [(f"a part {where} that was not read", f"({exc})")]
    out = [(f"request line {where}", v) for v in found] + more
    if lines:
        try:
            out += [(f"Host header {where}", v) for v in _loose_hosts(text)]
        except TooMuchPacked as exc:
            out.append((f"a part {where} that was not read", f"({exc})"))
    return out


def _with_hidden(wire: bytes, names: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """``names`` and what else a server could read as a name in ``wire`` by any reading."""
    read = _read(wire, MAX_UNCLEAR)
    known = {v.strip(" \t") for _label, v in names}
    # (no host[:port]: counts as a name outside the scope)
    unread = [(f"a part {BODY_LABEL} that was not read", f"({read.too_much})")] if read.too_much else []
    return names + [(label, v) for label, v in read.names if v.strip(" \t") not in known] + unread


def stream_names(wire: bytes) -> list[tuple[str, str]]:
    """Every name in bytes sent as they are, wherever in them a request or a ``Host`` line could begin."""
    return _with_hidden(wire, _head_names(wire)[0])


_PLAIN_LINE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+ [\x21-\x7e\x80-\xff]+ HTTP/1\.[01]")
_PLAIN_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\x00-\x08\x0a-\x1f\x7f]*")


def _ordinary(line: str, headers: list[str], body: bytes, http2: bool = False) -> bool:
    """Is it clear where this request ends? A well-formed head, no Transfer-Encoding, and the one Content-Length is the
    length of the body. A server then reads the body as a whole, or (ignoring it) as requests from its first byte on: a
    request in the middle of a line of it is text. ``http2``: the frames carry the length, a header for it is optional."""
    if not _PLAIN_LINE.fullmatch(line) or not all(map(_PLAIN_HEADER.fullmatch, headers)):
        return False
    lengths = []
    for h in headers:
        name, _, value = h.partition(":")
        name = name.lower().replace("_", "-")               # (some servers read the one as the other)
        if name == "transfer-encoding":
            return False
        if name == "content-length":
            lengths.append(value.strip(" \t"))
    return lengths == [str(len(body))] or not lengths and (http2 or not body)


def _ordinary_wire(raw: bytes) -> bool:
    head, end, body = raw.partition(b"\r\n\r\n")
    line, *headers = head.decode("latin-1").split("\r\n")
    return bool(end) and _ordinary(line, headers, body)


def requests_within(wire: bytes) -> int:
    """How many requests a server may read in ``wire``: 1 in an ordinary one, else every place where one can begin. Raises
    TooMuchPacked for more than ``MAX_REQUESTS``."""
    return 1 if _ordinary_wire(wire) else sum(1 for _ in stream_requests(wire))


def wire_names(wire: Union[str, bytes]) -> list[tuple[str, str]]:
    """Every name the bytes of a request (or several) address. In an ordinary request (``_ordinary``) a line of the body
    counts when it is a Host line or a request line as a whole; in any other bytes a request can begin anywhere
    (``stream_names``)."""
    raw = wire.encode("latin-1", "replace") if isinstance(wire, str) else bytes(wire)
    if not _ordinary_wire(raw):
        return stream_names(raw)
    names, body = _head_names(raw)
    return names + body_names(body)


def message_names(method: str, target: str, headers, body: Optional[bytes], http2: bool = False) -> list[tuple[str, str]]:
    """``wire_names`` of a request that is given in parts."""
    from blackwall import db
    names = header_names(method, target, headers)
    s = lambda x: (x if isinstance(x, (bytes, bytearray)) else db.wire_bytes(str(x))).decode("latin-1")      # noqa: E731
    line, lines, body = f"{s(method)} {s(target)} HTTP/1.1", [f"{s(k)}: {s(v)}" for k, v in headers], body or b""
    if _ordinary(line, lines, body, http2):
        return names + body_names(body)
    return _with_hidden("\r\n".join([line, *lines, "", ""]).encode("latin-1") + bytes(body), names)


def header_names(method: str, target: str, headers) -> list[tuple[str, str]]:
    from blackwall import db

    def s(x):       # text is judged as the bytes it is sent as (db.wire_bytes)
        return (x if isinstance(x, (bytes, bytearray)) else db.wire_bytes(str(x))).decode("latin-1")
    pairs = [(s(k), s(v)) for k, v in headers]
    hosts = [v for k, v in pairs if k.strip().lower() == "host"]
    # a line break inside a header (HTTP/2 and Race send a lone CR): what follows may be read as a Host line of its own
    hosts += [h for k, v in pairs if "\r" in k + v or "\n" in k + v for h in _split_head(f"\n{k}: {v}")[2]
              if k.strip().lower() != "host" or h.strip() != v.strip()]
    return request_names(s(method), s(target), hosts)


# -- the rule --------------------------------------------------------------------------------------
# A well-formed value: ``[IPv6]`` or a name, then an optional ``:port`` (1-5 digits). The name part is checked by
# ``config.bare_host`` (IDNA, then dot-separated ``[a-z0-9_-]`` labels, none empty). Anything else is malformed.
_FORMED = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[^\s:\[\]]+)(?::[0-9]{1,5})?")
_NAME_RUN = re.compile(r"[A-Za-z0-9._-]+")
_ASCII_SEP = re.compile(r"[\x00-\x2c\x2f\x3a-\x40\x5b-\x5e\x60\x7b-\x7f]+")   # every ASCII char outside [A-Za-z0-9._-]
_BRACKETED = re.compile(r"\[([^\]]*)\]")
_PORTISH = re.compile(r"[0-9]{1,5}")
# characters IDNA (nameprep) maps to nothing: a front end may drop them as well
_IGNORED = dict.fromkeys(map(ord, "\u00ad\u034f\u1806\u180b\u180c\u180d\u200b\u200c\u200d\u2060\ufeff"
                              "\ufe00\ufe01\ufe02\ufe03\ufe04\ufe05\ufe06\ufe07\ufe08\ufe09\ufe0a\ufe0b\ufe0c"
                              "\ufe0d\ufe0e\ufe0f"))
_IGNORED.update({0x3002: ".", 0xff0e: ".", 0xff61: "."})       # IDNA's label separators
_MAX_CUT = 512          # a before / after-a-separator reading longer than this is not tried (runs still are)


def formed(value: str) -> Optional[str]:
    """The one host a well-formed ``host[:port]`` / ``[IPv6][:port]`` value names (canonical spelling), else None
    (malformed). The engine's agent sends and the agent listener (``addon``) use this one rule."""
    v = (value or "").strip(" \t")
    if not v or not v.isascii() or not _FORMED.fullmatch(v):
        return None           # non-ASCII: a front end that does not IDNA-map it reads another name (``a。b``)
    return config.bare_host(v) or None


_PERCENT = re.compile("(?:%[0-9A-Fa-f]{2})+")


def _bases(value: str) -> list[str]:
    """The value as servers may read it: as is, its bytes as UTF-8, percent-decoded (repeatedly), NFKC-mapped with IDNA's ignored
    characters dropped."""
    import unicodedata
    out = [value]
    if not value.isascii():
        try:            # wire bytes come one character per byte; a server may read them as UTF-8
            out.append(value.encode("latin-1").decode("utf-8", "surrogateescape"))
        except UnicodeEncodeError:
            pass
    for v in list(out):
        for _ in range(3):
            u = _PERCENT.sub(lambda m: unquote(m[0], errors="surrogateescape"), v)       # (unquote is slow on binary data)
            if u == v:
                break
            out.append(u)
            v = u
    for b in list(out):
        n = unicodedata.normalize("NFKC", b).translate(_IGNORED)
        if n not in out:
            out.append(n)
    return out


def _candidates(value: str) -> set[str]:
    """Every string a server could take as the host out of ``value``: the whole value, everything before / after
    each separator (first / last ``:``, ``,``, ``@``, whitespace ...), each run of name characters, bracket
    contents, the value with the separators deleted, with leading / doubled dots removed - in each reading
    ``_bases`` gives."""
    cands: set[str] = set()
    for b in _bases(value):
        cands.add(b)
        n = len(b)
        for i, ch in enumerate(b):
            if ch.isascii() and (ch.isalnum() or ch in "._-"):
                continue
            if i < _MAX_CUT:
                cands.update((b[:i], b[:i + 1]))
            if n - i <= _MAX_CUT:
                cands.update((b[i + 1:], b[i:]))
        cands.update(m.group() for m in _NAME_RUN.finditer(b))                 # split at every non-name char
        cands.update(p for p in _ASCII_SEP.split(b) if p)                        # split at ASCII separators only
        cands.update(m.group(1) for m in _BRACKETED.finditer(b))
        cands.add(_ASCII_SEP.sub("", b))
        cands.add("".join(m.group() for m in _NAME_RUN.finditer(b)))
    more = set()
    for c in cands:
        s = c.strip(" \t")
        more.add(s)
        s2 = re.sub(r"\.{2,}", ".", s.strip("."))
        more.add(s2)
    return {c for c in cands | more if c}


def _spellings(token: str) -> list[str]:
    """The canonical spelling(s) of one candidate: [] when it names no host. A name the two IDNA standards spell
    differently (``config.canon_host`` refuses it) is judged in both."""
    h = config.bare_host(token)
    if h:
        return [h]
    raw = (token or "").strip().lower()
    if raw.isascii() or ":" in raw:
        return []
    raw = raw.rstrip(".。．｡")
    out = []
    try:
        out.append(raw.encode("idna").decode("ascii").lower().rstrip("."))
    except UnicodeError:
        pass
    try:
        import idna
        out.append(idna.encode(raw, uts46=True, transitional=False).decode("ascii").lower())
    except Exception:  # noqa: BLE001
        pass
    return [x for x in dict.fromkeys(out) if x and config.valid_host(x)]


def _is_port_piece(c: str) -> bool:
    """1-5 decimal digits, not zero: a port, not the IP literal ``parse_ip`` would read (``1`` -> 0.0.0.1). Longer
    digit strings (``2130706433``) and ``0`` (0.0.0.0) are still judged as IP literals."""
    return bool(_PORTISH.fullmatch(c)) and int(c) != 0


def _ports(value: str) -> list[Optional[int]]:
    """Ports a server could take out of ``value`` that are Blackwall's own (for the own-listener check)."""
    own = netguard.own_ports()
    found = {int(m.group()) for b in _bases(value) for m in re.finditer(r"[0-9]+", b) if len(m.group()) <= 5}
    return [None] + sorted(p for p in found if p in own)


def _hard_reason(h: str, port: Optional[int], data: dict) -> Optional[str]:
    """(a): why this name may never be addressed by an agent (None = it may, subject to scope)."""
    if h in config.ui_hosts():
        return "Blackwall's own UI"
    ip = netguard.parse_ip(h)
    if ip is not None:
        if netguard.is_own_endpoint(ip, port):
            return "Blackwall's own listener"
        why = netguard.blocked_reason(ip, data)
        if why:
            return f"internal address ({why})"
    elif h == "localhost" or h.endswith(".localhost"):
        if port is not None and port in netguard.own_ports():
            return "Blackwall's own listener"
        if h not in [config.bare_host(e) for e in data.get("allowed_hosts") or () if "*" not in e]:
            return "loopback name (list it in the scope by name to allow it)"
    ex = config.excluded_by(h, data)
    if ex is not None:
        return f"excluded by '{ex}'"
    return None


def hard_reason(value: str, data: dict) -> Optional[tuple[str, str]]:
    """(name, why) when ANY reading of ``value`` names a host (a) refuses, else None."""
    ports = _ports(value)
    seen: set[str] = set()
    v = (value or "").strip(" \t")
    canon = formed(v)
    # a well-formed value (ASCII host[:port] / [IPv6][:port]) has no other reading; any other value has many
    cands = _candidates(v) if canon is None else {canon}
    for c in sorted(cands, key=len):
        for h in _spellings(c):
            if h in seen or _is_port_piece(h):
                continue
            seen.add(h)
            for port in ports:
                why = _hard_reason(h, port, data)
                if why:
                    return h, why
    return None


def value_key(value: str) -> str:
    """The key a foreign value is reported, audited and allowed for replay under: the value itself, or for a long
    or unprintable one a readable prefix bound to a digest of the WHOLE value (a replay with another value that
    shares the prefix does not match)."""
    import hashlib
    if len(value) <= 200 and value.isprintable() and "\n" not in value:
        return value
    digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:24]
    shown = "".join(ch if ch.isprintable() else "?" for ch in value[:100])
    return f"{shown}... (sha256:{digest}, {len(value)} chars)"


def _pieces(value: str) -> list[str]:
    """The name-like pieces of a malformed value (for the audit row): at most 20, each clipped."""
    runs = [m.group() for b in _bases(value) for m in _NAME_RUN.finditer(b)]
    return [r[:80] for r in dict.fromkeys(runs)][:20]


def _granted(value: str, connect: str, port: Optional[int], data: dict) -> bool:
    """May this Host header go to ``connect``:``port`` by a person's grant (config ``host_name_grants``)? Only the header is
    free: where the request is dialled, SNI, request line, ``:authority`` and names in a body are judged as always. It never
    holds for an excluded name, Blackwall's own UI names / listener ports, a target dialled by a DNS name, or behind an
    upstream proxy (another machine picks the way there)."""
    grants = data.get("host_name_grants")
    if not grants or port is None or (data.get("network") or {}).get("upstream"):
        return False
    h, ip = formed(value), netguard.parse_ip(connect)
    if h is None or ip is None or port in netguard.own_ports() or _ports(value) != [None]:
        return False
    if h in config.ui_hosts() or config.excluded_by(h, data) is not None:
        return False
    to = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    return {"name": h, "to": to} in grants


def judge(names: list[tuple[str, str]], connect: str, allow: Allow = False,
          data: Optional[dict] = None, unscoped: bool = False, port: Optional[int] = None) -> Verdict:
    """The rule above for the names one request addresses; ``connect`` is the host it is dialled to. ``unscoped``
    (``port``: the dialled port; without it no ``host_name_grants`` entry holds) (``netguard.allow_unscoped``: a named third-party lookup such as find_subdomains' crt.sh) exempts from (b) the
    one name that IS the dialled host (canonical spelling); (a) and every other name are judged as always."""
    data = data if data is not None else config.load()
    conn = config.bare_host(connect)
    v = Verdict(connect=conn)
    one_host = sum(label.startswith("Host header") for label, _ in names) == 1
    for label, value in names:
        value = (value or "").strip(" \t")
        if one_host and label == "Host header" and _granted(value, conn, port, data):
            continue
        if not value and label in (":authority", "TLS SNI", "request line"):
            continue
        note = f" ({BODY_NOTE})" if BODY_LABEL in label else ""
        hit = hard_reason(value, data) if value else None
        if hit:
            v.refused = (f"Blocked by Blackwall: an agent request may not address {hit[0][:80]} ({label}"
                         f"{'' if formed(value) else ' ' + repr(value[:80])}: {hit[1]}); no parameter allows it"
                         f"{note}. Nothing was sent.")
            return v
        h = formed(value)
        malformed = h is None
        if malformed:
            out_of_scope = True
            key = value_key(value)
        else:
            out_of_scope = not config.host_in_strict_scope(h, data) and not (unscoped and h == conn)
            key = h
        if out_of_scope:
            ok = (allow is True) or (isinstance(allow, frozenset) and key in allow)
            if not ok:
                what = ("a malformed value (not host[:port]; which name a server reads from it is unknown)"
                        if malformed else "a host outside the scope")
                if isinstance(allow, frozenset):
                    hint = ("a replay may address a foreign name only when the same agent sent the original with "
                            "allow_foreign_host=True (and agent_policy.approval.foreign_host is 'allow')")
                else:
                    hint = ("for a Host header injection test pass allow_foreign_host=True (audited; a shared front "
                            "end may then answer for another site)")
                v.refused = f"Blocked by Blackwall: {label} {value[:80]!r} is {what}; {hint}{note}. Nothing was sent."
                return v
            if key not in v.foreign:
                v.foreign.append(key)
                if malformed:
                    v.pieces[key] = _pieces(value)
        elif h != conn and h not in v.vhost:
            v.vhost.append(h)
    return v


# -- enforcement -----------------------------------------------------------------------------------
def _audit(v: Verdict, names: list[tuple[str, str]]) -> None:
    seen = _audited.get()
    items = [("blocked", v.refused or "")] if v.refused else [("foreign", n) for n in v.foreign]
    todo = []
    for decision, what in items:
        k = (decision, v.connect, what)
        if seen is not None:
            if k in seen:
                continue
            seen.add(k)
        todo.append((decision, what))
    if not todo:
        return
    from blackwall import agentpolicy
    for decision, what in todo:
        try:
            agentpolicy.audit_host(v.connect, what if decision == "foreign" else None,
                                   v.refused if decision == "blocked" else None,
                                   pieces=v.pieces.get(what) if decision == "foreign" else None)
        except Exception as exc:  # noqa: BLE001 - any failure to write the row (locked / broken database ...)
            logging.getLogger("blackwall.hostguard").warning(
                "host_header audit row not written (%s %s): %s: %s", decision, what[:80], type(exc).__name__, exc)
            if decision == "foreign" and not v.refused:
                # allow_foreign_host is an AUDITED permission: no audit row, no foreign name on the wire (the main
                # policy likewise sends nothing when its own audit row cannot be written). A refusal stands as is.
                v.refused = (f"Blocked by Blackwall: the audit row for the foreign name {what[:80]!r} could not be "
                             f"written ({type(exc).__name__}); allow_foreign_host is only honoured when it is "
                             f"audited. Nothing was sent.")
                if seen is not None:
                    seen.discard(("foreign", v.connect, what))


def check(names: list[tuple[str, str]], connect: str, port: Optional[int] = None, *, audit: bool = True) -> Optional[Verdict]:
    """Judge (agent calls only; None for human traffic). Does not raise: ``.refused`` says why."""
    if not netguard.agent_ctx.get():
        return None
    v = judge(names, connect, _allow.get(), unscoped=netguard._unscoped.get(), port=port)
    if audit and (v.refused or v.foreign):
        _audit(v, names)
    return v


def enforce(names: list[tuple[str, str]], connect: str, port: Optional[int] = None) -> Optional[Verdict]:
    """Right before the bytes go out: raise HostRefused for a refused agent request, remember the verdict."""
    if not netguard.agent_ctx.get():
        return None
    v = check(names, connect, port)
    _last.set(v)
    if v is not None and v.refused:
        raise HostRefused(v.refused)
    return v


def enforce_wire(connect: str, wire: Union[str, bytes], port: Optional[int] = None) -> Optional[Verdict]:
    return enforce(wire_names(wire), connect, port) if netguard.agent_ctx.get() else None


# -- stored flows ----------------------------------------------------------------------------------
def flow_marker(host: str, path: str, method: str, req_headers) -> Optional[str]:
    """For a flow an agent call writes: the foreign names it was sent with under that call's permission, one per
    line (the ``flows.foreign_host`` column ``replay_allow`` reads), else None."""
    if not netguard.agent_ctx.get() or not _allow.get():
        return None
    try:
        v = judge(header_names(method or "", path or "", req_headers or []), host or "", _allow.get())
    except Exception:  # noqa: BLE001
        return None
    return "\n".join(v.foreign) if v.foreign and not v.refused else None


def replay_allow(row) -> Allow:
    """What a replay of stored flow ``row`` may address outside the scope: the names it was sent with when the SAME
    agent (flow owner) sent it with allow_foreign_host and the policy still allows it; otherwise nothing."""
    if not netguard.agent_ctx.get() or row is None:
        return False
    try:
        keys = row.keys()
        marker = row["foreign_host"] if "foreign_host" in keys else None
        owner = row["owner"] if "owner" in keys else None
    except AttributeError:
        marker, owner = row.get("foreign_host"), row.get("owner")
    from blackwall import db
    me = db.flow_owner.get()
    if not marker or not owner or owner != me or policy_mode() != "allow":
        return False
    return frozenset(x for x in str(marker).split("\n") if x)


# -- httpcore: every engine httpx client (Repeater, Intruder, authz, macros, crawl, probe, exploit server ...) ----
_installed = False


def _core_names(request) -> tuple[list[tuple[str, str]], str, int]:
    url = request.url
    method = request.method.decode("latin-1") if isinstance(request.method, bytes) else str(request.method)
    target = url.target.decode("latin-1") if isinstance(url.target, bytes) else str(url.target)
    host = url.host.decode("latin-1") if isinstance(url.host, bytes) else str(url.host)
    names = message_names(method, target, request.headers, _stream_bytes(request.stream))
    port = url.port or {b"https": 443, "https": 443}.get(url.scheme, 80)
    if port in netguard.own_ports():        # behind an upstream proxy no address is dialled that netguard could judge
        names.append(("address", f"[{host}]:{port}" if ":" in host else f"{host}:{port}"))
    return names, host, port


def _stream_bytes(stream) -> Optional[bytes]:
    """The body of an httpcore request when it is already in memory (httpx ``ByteStream`` / httpcore
    ``ByteStream``: every engine send of a typed body); None for a streamed body (not read here)."""
    for attr in ("_stream", "_content"):
        b = getattr(stream, attr, None)
        if isinstance(b, (bytes, bytearray)):
            return bytes(b)
    return None


def install() -> None:
    """Judge every agent request in httpcore's connection pool (sync + async), after event hooks, session rules,
    global headers and plugins, right before a connection is used. Idempotent; a no-op for human traffic. A refusal
    is an ``httpcore.ConnectError`` (httpx: ``ConnectError``): nothing is sent."""
    global _installed
    if _installed:
        return
    _installed = True
    import httpcore

    orig_sync = httpcore.ConnectionPool.handle_request
    orig_async = httpcore.AsyncConnectionPool.handle_async_request

    def _guard(names, host: str, port: int) -> None:
        try:
            enforce(names, host, port)
        except HostRefused as exc:
            raise httpcore.ConnectError(str(exc)) from exc

    def handle_request(self, request):
        if netguard.agent_ctx.get():
            _guard(*_core_names(request))
        return orig_sync(self, request)

    async def handle_async_request(self, request):
        if netguard.agent_ctx.get():
            large = len(_stream_bytes(request.stream) or b"") > LARGE
            _guard(*(await asyncio.to_thread(_core_names, request) if large else _core_names(request)))
        return await orig_async(self, request)

    httpcore.ConnectionPool.handle_request = handle_request
    httpcore.AsyncConnectionPool.handle_async_request = handle_async_request
