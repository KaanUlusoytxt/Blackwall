"""The ``script_run`` proof, before anything is sent: where the agent's payload stands and what the engine makes of it.

The agent's payload calls ``alert`` (or ``confirm`` / ``prompt``) with a number, e.g. ``<img src=x onerror=alert(31337)>``.
The engine puts a random number of its own in the place of that number, written as a JavaScript literal with a separator
(``0x3f_9ac21``), and expects the call with the decimal value. The page gets the literal only: ``Number()`` and ``parseInt``
do not read it, so a page that copies, filters or shows what it was sent never says the decimal. The JavaScript engine does,
once the text runs as code. Two controls hold the same kind of number without the payload around it."""
from __future__ import annotations

import json
import random
import re
from typing import Any, Callable, NamedTuple, Optional
from urllib.parse import quote, unquote, unquote_plus, urlsplit

from blackwall.proof.base import ProofError
from blackwall.proof.boolean import _fit_length
from blackwall.proof.flows import _body_params, _headers_of, plain_read

_rng: Any = random.SystemRandom()
PLAIN = ("0x00_00000", "0")             # stands for the random number in a plan and its approval text
MIN_NUMBER, MAX_NUMBER, MAX_FRAGMENT = 10000, 999999999, 4000
STORES = "script_run proof: stores {}"
OPENS = "script_run proof: opens the page in an empty browser, {}"
WHAT = {"payload": "the payload with a random number of the engine's", "value": "only the random number, without the payload",
        "words": "the payload without its punctuation"}
AFTER = "script_run proof: opens the page once more with the session of the flow, when the payload did not run without it"
_FIXED_HEADERS = ("cookie", "authorization", "proxy-authorization", "host", "content-type", "content-length", "transfer-encoding")
HOWTO = ("the payload must call alert, confirm or prompt with a number of 5 to 9 digits that stands nowhere else in the request, "
         "e.g. alert(31337) with \"number\": 31337")


class Visit(NamedTuple):
    what: str                   # payload | value | words
    literal: str
    decimal: str
    store: Optional[dict]       # the request that stores it (a stored XSS)
    page: dict                  # the page that is opened, as a row
    url: str                    # ... its address, fragment included
    text: str                   # what stands in the place of the payload, as the site reads it


def is_xss(vuln_class: str) -> bool:
    v = (vuln_class or "").lower()
    return "xss" in v or "cross-site scripting" in v or "cross site scripting" in v


def number(rng=None) -> tuple[str, str]:
    """(the literal that is sent, the decimal the page has to call with)."""
    if rng is None:
        return PLAIN
    a, b = rng.randrange(1, 256), rng.randrange(1 << 20)
    return f"0x{a:02x}_{b:05x}", str((a << 20) | b)


def _param_span(text: str, start: int, end: int, pos: int) -> tuple[int, int]:
    s = max(start, text.rfind("&", start, pos) + 1)
    e = text.find("&", pos, end)
    eq = text.find("=", s, pos)
    return (eq + 1 if eq >= 0 else s), (e if e >= 0 else end)


def _url_span(url: str, pos: int) -> tuple[int, int]:
    """The value of the query parameter, the path segment or the fragment (value) that holds position ``pos``."""
    h = url.find("#")
    cut = h if h >= 0 else len(url)
    q = url.find("?", 0, cut)
    if h >= 0 and pos > h:
        m = re.match(r"[^=&<>\"'()]*=", url[h + 1:])
        return _param_span(url, h + 1, len(url), pos) if m and h + 1 + m.end() <= pos else (h + 1, len(url))
    if q >= 0 and pos > q:
        return _param_span(url, q + 1, cut, pos)
    e = url.find("/", pos)
    return url.rfind("/", 0, pos) + 1, min(x for x in (e if e >= 0 else cut, q if q >= 0 else cut, cut))


def _words(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", " ", unquote_plus(unquote_plus(text))).strip()


def _in_json(v: Any, literal: str, make: Callable[[str], str]) -> Any:
    if isinstance(v, dict):
        return {k: _in_json(e, literal, make) for k, e in v.items()}
    if isinstance(v, list):
        return [_in_json(e, literal, make) for e in v]
    return make(v) if isinstance(v, str) and literal in v else v


def _ctype(row) -> str:
    return next((v for k, v in _headers_of(row) if k.lower() == "content-type"), "")


def _field(row, num: str) -> Any:
    """Where the number stands: "url", "body" or the index of a header. Raises ProofError unless it is there exactly once."""
    body = bytes(row["req_body"] or b"").decode("latin-1")
    texts = {"url": str(row["url"]), "body": body, **{n: v for n, (_k, v) in enumerate(_headers_of(row))}}
    found = [n for n, text in texts.items() for _ in range(text.count(num))]
    if len(found) != 1:
        raise ProofError(f"the number {num} stands {len(found)} times in the request: {HOWTO}")
    at = found[0]
    if isinstance(at, int) and (name := _headers_of(row)[at][0]).lower() in _FIXED_HEADERS:
        raise ProofError(f"the payload is in the {name} header, which nobody but the sender sets: this proof does not take it")
    return at


def _make(row, num: str, what: str, literal: str, note: Callable[[str], Any] = lambda _t: None) -> dict:
    """A copy of ``row`` with the payload (its number replaced), only the literal, or the words of the payload. ``note`` is told
    the payload that a control takes the place of."""
    at, d = _field(row, num), dict(row)
    turn: Callable[[str], str] = lambda t: note(t) or (literal if what == "value" else _words(t))
    if at == "url":
        url = str(row["url"]).replace(num, literal)
        if what != "payload":
            s, e = _url_span(url, url.index(literal))
            url = url[:s] + quote(turn(url[s:e]), safe="") + url[e:]
        d["url"] = url
    elif at == "body":
        text = bytes(row["req_body"]).decode("latin-1").replace(num, literal)
        kind = _body_params(_ctype(row), bytes(row["req_body"]))[0]
        if kind == "json":
            try:
                got = json.loads(text.encode("latin-1"))
            except ValueError:
                raise ProofError(f"the number {num} is a JSON number of its own, not part of a payload in a string: {HOWTO}")
            if what != "payload":
                new = _in_json(got, literal, turn)
                if new == got and what == "words":
                    raise ProofError(f"the number {num} is not part of a payload in a JSON string value: {HOWTO}")
                text = json.dumps(new).encode().decode("latin-1")
        elif kind == "form":
            if what != "payload":
                s, e = _param_span(text, 0, len(text), text.index(literal))
                text = text[:s] + quote(turn(text[s:e]), safe="") + text[e:]
        elif kind == "multipart":
            pos = text.index(literal)
            s, e = text.rfind("\r\n\r\n", 0, pos) + 4, text.find("\r\n--", pos)
            if s < 4 or e < 0 or "\r\n--" in text[s:pos]:
                raise ProofError("the engine cannot tell which part of the multipart body holds the payload")
            if what != "payload":
                text = text[:s] + turn(text[s:e]) + text[e:]
        else:
            raise ProofError("the payload must be in the URL, a header or a form, JSON or multipart body: the engine cannot build "
                             "its controls in another kind of body")
        d["req_body"] = text.encode("latin-1")
    else:
        hs = [[k, v] for k, v in _headers_of(row)]
        value = hs[at][1].replace(num, literal)
        hs[at][1] = value if what == "payload" else turn(value)
        d["req_headers"] = json.dumps(hs)
    d["_literal"] = literal
    _fit_length(d)
    return d


def _page(row, url: str) -> dict:
    """The GET of an empty browser for ``url`` as a row (what the plan shows; the browser writes its own headers)."""
    u = urlsplit(url)
    return {**dict(row), "id": -abs(int(row["id"])), "method": "GET", "url": url.split("#", 1)[0], "req_body": None,
            "req_headers": json.dumps([["Host", u.netloc.rpartition("@")[2]]])}


def build(proof: dict, rows: dict, rng=None) -> list[Visit]:
    """Payload, the two controls, payload again; each with a number of its own."""
    fid, vid, num = proof["flow_id"], proof.get("view_flow_id"), str(proof["number"])
    row = dict(rows[fid])
    if not vid and proof.get("fragment"):
        row["url"] = f"{row['url']}#{proof['fragment']}"
    out, seen = [], []
    _make(row, num, "words", PLAIN[0], seen.append)
    payload = unquote_plus(seen[0])
    for what in ("payload", "value", "words", "payload"):
        literal, decimal = number(rng)
        made = _make(row, num, what, literal)
        if vid:
            store = {**made, "_label": STORES.format(WHAT[what])}
            url = str(rows[vid]["url"])
            page = _page(rows[vid], url) | {"_label": OPENS.format("after " + WHAT[what] + " was stored")}
        else:
            store, url = None, str(made["url"])
            page = _page(row, url) | {"_label": OPENS.format("with " + WHAT[what])}
        text = {"payload": payload, "value": PLAIN[0], "words": _words(payload)}[what].replace(PLAIN[0], literal)
        out.append(Visit(what, literal, decimal, store, page, url, text))
    return out


def has_session(proof: dict, rows: dict) -> bool:
    """The flow of the page that is opened carries cookies: when the payload does not run without them, one more look."""
    row = rows[proof.get("view_flow_id") or proof["flow_id"]]
    return any(k.lower() == "cookie" and v.strip() for k, v in _headers_of(row))


def planned(proof: dict, rows: dict) -> list[tuple[int, dict]]:
    """[(flow it is built from, request)] of one verification, for its cost and approval text."""
    fid, vid = proof["flow_id"], proof.get("view_flow_id") or proof["flow_id"]
    out = []
    for v in build(proof, rows):
        out += [*([(fid, v.store)] if v.store else []), (vid, v.page)]
    if has_session(proof, rows):
        out.append((vid, out[0 if not proof.get("view_flow_id") else 1][1] | {"_label": AFTER}))
    return out


def check(proof: dict, rows: dict, vuln_class: str) -> None:
    """The flows of a script_run proof before anything is sent. Raises ProofError."""
    if not is_xss(vuln_class):
        raise ProofError("the script_run proof is only for XSS findings (vuln_class containing 'xss'): it shows that script of the "
                         "sender runs in the page, nothing about another class")
    fid, vid, num = proof["flow_id"], proof.get("view_flow_id"), str(proof["number"])
    page = rows[vid or fid]
    if str(page["method"]).upper() != "GET" or not plain_read(page):
        raise ProofError(f"flow {vid or fid} is not a plain GET: " + (
            "view_flow_id is the page where the stored payload shows" if vid else
            "without view_flow_id the payload is in the address of a page (its query, path or fragment), because only an address can "
            "be sent to somebody else as it is. For a stored XSS give view_flow_id"))
    if vid:
        seen = unquote(unquote(str(page["url"])))
        if num in seen or re.search(r"[<>\"'`()]|javascript:", seen, re.I):
            raise ProofError(f"the page of flow {vid} must show the stored payload by itself: its address may hold no payload")
    elif not proof.get("fragment") and _field(rows[fid], num) != "url":
        raise ProofError(f"the number {num} is not in the address of flow {fid}: a payload in a header or cookie works only against "
                         f"the one who sends it. For a stored XSS give view_flow_id")
    elif proof.get("fragment") and _count(rows[fid], num):
        raise ProofError(f"the number {num} is in the request of flow {fid} too, not only in the fragment: {HOWTO}")
    if not vid:
        u = str(rows[fid]["url"]) + ("#" + proof["fragment"] if proof.get("fragment") else "")
        if num not in u or u.index(num) < u.index("/", u.index("://") + 3 if "://" in u else 0):
            raise ProofError(f"the payload is not in the path, query or fragment of the address: {HOWTO}")
    build(proof, rows)


def _count(row, num: str) -> int:
    return str(row["url"]).count(num) + str(row["req_headers"] or "").count(num)
