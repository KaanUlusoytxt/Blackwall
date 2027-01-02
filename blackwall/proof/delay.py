"""The control of a timing proof: does the target wait because it runs the payload, or for the number itself (``?delay=3``)?"""
from __future__ import annotations

import html
import json
import re
from typing import Callable, NamedTuple, Optional
from urllib.parse import quote, unquote, unquote_plus

from blackwall.htmlread import unescape
from blackwall.proof.base import NoControl, ProofError
from blackwall.proof.boolean import _fit_length
from blackwall.proof.flows import (
    _LOGIN_COOKIE, _NO_LOGIN_COOKIE, _USER_COOKIE, _body_params, _cookie_header, _cookie_spans, _headers_of, one_param_variant,
)

NOT_ALONE = ("the payload and the double-delay payload must be the same text apart from the delay: only the number (d, 2 d) may "
             "differ, at one place")
BARE = ("the delay is a bare number there, alone or behind a name (delay=3, {delay: 3}), and a page with a delay setting waits for that "
        "without any vulnerability. Put the number into the payload itself (sleep(3), ;sleep 3), or give control_flow_id: the double-delay "
        "request again, the delay unchanged, with ONE OTHER parameter or cookie value changed so that the payload has no effect")
NOT_BARE = ("control_flow_id is only for a delay that is a bare number: here it stands inside the payload, and the engine sends a "
            "control of its own (the number alone in place of the payload). leave control_flow_id out")

# 3, +3.0, 3s, 3 seconds, 1m3s / 00:00:03 / PT3S
_BARE = re.compile(r"[+-]?(?:\d+[dhm]\s*)*\d+(?:[.,]\d+)?(?:e[+-]?\d+)?\s*[^\W\d_]*\.?|\d+(?::\d+){1,2}(?:[.,]\d+)?|P[\dDTHMS.]+", re.I)
_TAG = re.compile(r"<!\[CDATA\[.*?(?:\]\]>|\Z)|<!--.*?(?:-->|\Z)|<\?.*?(?:\?>|\Z)|<%.*?(?:%>|\Z)|<(?:\"[^\"]*\"|'[^']*'|[^<>\"'])*>", re.S)
_QUOTED = re.compile(r"\"[^\"]*\"|'[^']*'")
_PAIR = re.compile(r"\s*(?:-\s+)?[\"']?[\w.\-\[\]$]+[\"']?\s*(=|:)(\s*)(.*)", re.S)
# A number (a time) of a longer text, and a name of two letters or more right in front of it with what ends a value behind it:
# slow(delay: 3), /slow?delay=3, max-age=3. Not i:3; (PHP), t=3; or DELAY '0:0:3'
_NUMBER = re.compile(r"PT[\dHMS.]+|\d+(?::\d+){1,2}(?:\.\d+)?|\d+(?:\.\d+)?", re.I)
_NAME = re.compile(r"[^\W\d_][\w.\-]*[^\W\d][\w\[\]]*[\"']?\s*[:=]\s*[\"'+]*\Z")
_ENDED = re.compile(r"\s*(?:m?s|secs?|seconds?)?[\"']*(?:\Z|[\s,;&|#/<>()\[\]{}])", re.I)
_SESSION_PARAM = re.compile(r"(?:.*[_.-])?(?:sid|sess(?:ion)?(?:[_-]?(?:id|key))?|(?:php|asp|j)sess(?:ion)?id)", re.I)
# ... and names only this rule reads as a login: a wrong one costs a control here, not an access proof
_LOGIN_PARAM = re.compile(r"(?:.*[_.-])?(?:auth|jwt|sso|api[_-]?key|access[_-]?key|(?:sso|auth)?[_-]?ticket)", re.I)
_LOGIN_NAME = re.compile(r"(?:.*[_.-])?(?:identity|account|ticket|sso)(?:[_.-].*)?", re.I)
_ESCAPED = re.compile(r"%[0-9A-Fa-f]{2}")


class _Span(NamedTuple):
    """A part of a text that holds one value, and how it is written there."""
    start: int
    end: int
    read: Callable[[str], str] = str
    write: Callable[[str], str] = str


def _percent(x: str) -> str:
    return quote(x, safe="", errors="surrogateescape")


def _unpercent(x: str) -> str:
    return unquote(x, errors="surrogateescape")


def _bare(text: str) -> bool:
    return bool(_BARE.fullmatch(_unpercent(text).strip(" \t\r\n\"'()[]{};,")))


def _named(single: str, double: str) -> bool:
    """Every number in which the two differ is the value of a name."""
    a, b = list(_NUMBER.finditer(single)), list(_NUMBER.finditer(double))
    at = [m for n, m in zip(a, b) if n[0] != m[0]]
    return len(a) == len(b) and bool(at) and all(
        _NAME.search(double[max(0, m.start() - 100):m.start()]) and _ENDED.match(double, m.end()) for m in at)


# -- the values a text consists of (none: it is one value) ------------------------------------------------------------
def _json(text: str) -> list[_Span]:
    if not text.lstrip().startswith(("{", "[")):
        return []
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return []
    return [_Span(*m.span(), json.loads, json.dumps) if m[0][0] == '"' else _Span(*m.span())
            for m in re.finditer(r'"(?:[^"\\]|\\.)*"|[^\s\[\]{}:,"]+', text)]


def _markup(text: str) -> list[_Span]:
    """Text nodes, CDATA sections and attribute values; code in a tag (<?php ... ?>, <% ... %>) is one value."""
    if not text.lstrip("\ufeff \t\r\n").startswith("<"):
        return []
    out, pos = [], 0
    for m in [*_TAG.finditer(text), None]:
        s, e = m.span() if m else (len(text), len(text))
        if pos < s:
            out.append(_Span(pos, s, unescape, html.escape))
        pos = e
        if m is None:
            break
        if m[0].startswith("<![CDATA["):
            out.append(_Span(s + 9, e - 3 if m[0].endswith("]]>") else e))
        elif m[0].startswith(("<?", "<%", "<!--")) or not (quoted := list(_QUOTED.finditer(m[0]))):
            out.append(_Span(s, e))
        else:
            out += [_Span(s + q.start() + 1, s + q.end() - 1, unescape, html.escape) for q in quoted]
    return [] if [x[:2] for x in out] == [(0, len(text))] else out


def _lines(text: str) -> list[_Span]:
    return [_Span(*m.span()) for m in re.finditer(r"[^\r\n]+", text)] if re.search(r"[\r\n]", text) else []


def _pairs(text: str) -> list[_Span]:
    """The values of a text that is nothing but k=v, k=v&k=v (; and , too) or ``k: v``."""
    for sep in (r"[^&;,]+", r"[^&]+", r"(?s:.+)"):
        out = []
        for piece in re.finditer(sep, text):
            m = _PAIR.fullmatch(piece[0])
            if not m or m[1] == ":" and not m[2] and not _bare(m[3]):        # (http://x is no pair)
                break
            out.append(_Span(piece.start() + m.start(3), piece.end()))
        else:
            return out
    return []


def _parts(text: str, boundary: str) -> list[_Span]:
    """The content of every part of a multipart body; in its headers the quoted values and what stands between them."""
    out = []
    marks = [m.span() for m in re.finditer(r"(?:\r?\n|\A)--" + re.escape(boundary), text)]
    for (_s, start), (end, _e) in zip(marks, marks[1:]):
        gap = re.compile(r"\r?\n\r?\n").search(text, start, end)
        head = re.compile(r'(?<=")[^"\r\n]*(?=")|[^"\r\n]+').finditer(text, start, gap.start() if gap else end)
        out += [_Span(*m.span()) for m in head]
        if gap:
            out.append(_Span(gap.end(), end))
    return out


class Field(NamedTuple):
    """Where the delay stands: the smallest value that holds it, in the payload and in the double-delay payload."""
    single: str
    double: str
    put: Callable[[str], str]           # the whole double-delay text with this in place of the value


def _narrow(a: str, b: str, in_a: list[_Span], in_b: list[_Span], depth: int = 0) -> Field:
    """The one value in which texts ``a`` and ``b`` differ, and the field in it."""
    diff = [(x, y) for x, y in zip(in_a, in_b) if x.read(a[x.start:x.end]) != y.read(b[y.start:y.end])]
    if len(in_a) != len(in_b) or len(diff) != 1:
        raise ProofError(NOT_ALONE)
    (x, y), = diff
    f = _field(x.read(a[x.start:x.end]), y.read(b[y.start:y.end]), depth + 1)
    return f._replace(put=lambda n: b[:y.start] + y.write(f.put(n)) + b[y.end:])


def _around(text: str, spans: list[_Span]) -> list[str]:
    at = [0, *(p for s in spans for p in s[:2]), len(text)]
    return [text[s:e] for s, e in zip(at[::2], at[1::2])]


def _field(a: str, b: str, depth: int = 0) -> Field:
    if not (_bare(a) or _bare(b)) and depth < 20:
        for values in (_json, _markup, _lines, _pairs):
            in_a, in_b = values(a), values(b)
            if in_a or in_b:
                if _around(a, in_a) != _around(b, in_b):
                    raise ProofError(NOT_ALONE)
                return _narrow(a, b, in_a, in_b, depth)
        if _ESCAPED.search(a) or _ESCAPED.search(b):
            return _narrow(a, b, *([_Span(0, len(t), _unpercent, _percent)] for t in (a, b)), depth)
    return Field(a, b, str)


# -- ... in a request -------------------------------------------------------------------------------------------------
def _values(text: str, name: str, start: int, end: int) -> list[_Span]:
    """The values of ``name`` in the query / form text[start:end]."""
    read = lambda x: unquote_plus(x, errors="surrogateescape")       # noqa: E731
    out = []
    for m in re.finditer(r"[^&]+", text[start:end]):
        k, eq, _v = m[0].partition("=")
        if read(k) == name:
            out.append(_Span(start + m.start() + len(k + eq), start + m.end(), read, _percent))
    return out


def _place(row, pname: str) -> tuple[str, list[_Span], Callable[[str], dict]]:
    """(the text parameter ``pname`` stands in, its values there, the request with another such text)."""
    kind, _, name = pname.partition(":")
    hs = [[k, v] for k, v in _headers_of(row)]
    if kind == "cookie":
        idx, text = _cookie_header(row) or (0, "")
        return (text, [_Span(s, e) for n, s, e in _cookie_spans(text) if n == name],
                lambda t: dict(row, req_headers=json.dumps([[k, t if n == idx else v] for n, (k, v) in enumerate(hs)])))
    if kind == "query":
        url = str(row["url"])
        end = url.find("#") if "#" in url else len(url)
        return url, _values(url, name, url.find("?", 0, end) + 1, end), lambda t: dict(row, url=t)
    text = (row["req_body"] or b"").decode("utf-8", "surrogateescape")
    ctype = next((v for k, v in hs if k.lower() == "content-type"), "")
    what, _names = _body_params(ctype, row["req_body"] or b"")
    boundary = re.search(r"boundary=\"?([^\";]+)", ctype, re.I) if what == "multipart" else None
    spans = (_values(text, name, 0, len(text)) if what == "form" else _json(text) if what == "json" else
             boundary and _parts(text, boundary[1].strip()) or [_Span(0, len(text))])
    return text, spans, lambda t: dict(row, req_body=t.encode("utf-8", "surrogateescape"))


def control_param(proof: dict, rows: dict) -> Optional[str]:
    """The parameter that ``control_flow_id`` changes: the one with the payload, when the delay is a bare number."""
    cid = proof.get("control_flow_id") if proof["kind"] == "timing" else None
    ch, _ = one_param_variant(rows[proof["double_flow_id"]], rows[cid], cookies=True) if cid else (None, "")
    return ch[0] if ch else None


def session_control(proof: dict, rows: dict) -> Optional[str]:
    """Why ``control_flow_id`` shows nothing: what it changes is the session or a token. The page without them is quick by itself, and a
    retest that keeps an old one in every flow would take that for a fix."""
    from blackwall.proof.retesting import _is_token
    cid = proof.get("control_flow_id") if proof["kind"] == "timing" else None
    ch, _ = one_param_variant(rows[proof["double_flow_id"]], rows[cid], cookies=True) if cid else (None, "")
    if not ch:
        return None
    kind, _, name = ch[0].partition(":")
    login = _LOGIN_PARAM.fullmatch(name) or (
        _LOGIN_COOKIE.search(name) and not _NO_LOGIN_COOKIE.search(name) or _USER_COOKIE.fullmatch(name) or _LOGIN_NAME.fullmatch(name)
        if kind == "cookie" else _SESSION_PARAM.fullmatch(name))
    if not (login or "forgery" in name.lower() or _is_token(name, ch[1:])):
        return None
    return (f"the control flow {cid} changes {ch[0]}, which looks like a session or a token: a page that refuses it is quick for that "
            f"reason alone. Change another value, or put the number into the payload itself (sleep(3)) and leave control_flow_id out")


def _locate(proof: dict, rows: dict) -> tuple[str, Field, Callable[[str], dict]]:
    """(the parameter with the delay, its field, the double-delay request with another text there)."""
    ch, why = one_param_variant(rows[proof["baseline_flow_id"]], rows[proof["double_flow_id"]], cookies=True)
    if not ch:
        raise ProofError(f"the double-delay payload is not the baseline with one parameter value changed: {why}")
    a, in_a, _ = _place(rows[proof["flow_id"]], ch[0])
    b, in_b, put = _place(rows[proof["double_flow_id"]], ch[0])
    return ch[0], _narrow(a, b, in_a, in_b), put


def check(proof: dict, rows: dict) -> Field:
    """Which control this proof needs, and that it has it. Raises ProofError."""
    pname, field, _put = _locate(proof, rows)
    did, cid = proof["double_flow_id"], proof.get("control_flow_id")
    if not (_bare(field.single) or _bare(field.double) or _named(field.single, field.double)):
        if cid:
            raise ProofError("proof." + NOT_BARE)
        return field
    if not cid:
        raise NoControl(f"{pname}: {BARE}")
    ch, why = one_param_variant(rows[did], rows[cid], cookies=True)
    if not ch:
        raise ProofError(f"the control flow {cid} must be the double-delay flow {did} with ONE OTHER parameter value changed: {why}")
    if ch[0] == pname:
        raise ProofError(f"the control flow {cid} changes {pname}, where the delay stands: it must keep the delay and change ANOTHER "
                         f"parameter or cookie, the one with the payload. When both are in one value or one multipart / XML / text "
                         f"body, put the number into the payload itself (sleep(3))")
    if (why := session_control(proof, rows)):
        raise ProofError(why)
    return field


def engine_control(proof: dict, rows: dict) -> Optional[dict]:
    """The double-delay request with only the number in place of the payload: what the engine sends when the delay stands inside
    one. None when the proof has a control of its own. Raises ProofError when it has none and needs it."""
    check(proof, rows)
    if proof.get("control_flow_id"):
        return None
    did = proof["double_flow_id"]
    pname, field, put = _locate(proof, rows)
    number = f"{2 * proof['min_delay_s']:g}"
    row = put(field.put(number))
    row["id"] = -abs(int(did))
    row["_label"] = f"engine control: flow {did} with only the number {number} in place of the payload in {pname}"
    _fit_length(row)
    ch, _ = one_param_variant(rows[did], row, cookies=True)
    if not ch or ch[0] != pname:
        raise ProofError(f"the engine cannot build its control (only the number {number} in place of the payload in {pname}) from flow {did}")
    return row
