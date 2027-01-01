"""Whether a marker was sent or written by the tester itself, in any encoding, so that seeing it proves nothing."""
from __future__ import annotations

import base64
import codecs
import html
import json
import re
import time
from typing import Optional
from urllib.parse import unquote, unquote_plus

from blackwall import db
from blackwall.agentpolicy import accounts
from blackwall.proof.base import Stop
from blackwall.proof.flows import _body_params, _cookie_spans, _headers_of, _json_leaves, _params_of, _session_identity


def _decodings(text: str) -> set[str]:
    out = {text}
    cur = text
    for _ in range(3):                                # URL-decoded once, twice, three times (+ and %20 alike)
        cur = unquote_plus(cur)
        out.add(cur)
    for t in list(out):
        out.add(unquote(t))
        try:
            out.add(codecs.decode(t, "unicode_escape"))      # JSON / JS escapes (<, \x3c)
        except (UnicodeDecodeError, ValueError):             # one bad escape: the others are read all the same
            out.add(_ESCAPE.sub(_unescape, t))
    return out


_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|[uU]([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([0-7]{1,3}))")


def _unescape(m: re.Match) -> str:
    try:
        return chr(int(m[4], 8) if m[4] else int(m[1] or m[2] or m[3], 16))
    except (ValueError, OverflowError):
        return m[0]


def _request_variants(r) -> list[str]:
    """The request text in every encoding that is cheap to check, lower-cased."""
    body = (r["req_body"] or b"").decode("utf-8", "replace")
    out: set[str] = set()
    for part in (str(r["url"]), str(r["req_headers"] or ""), body):
        out |= _decodings(part)
    try:
        out.add("\n".join(v for _, v in _json_leaves(json.loads(body))))
        out.add("\n".join(json.loads(v) if v.startswith('"') else v for _, v in _json_leaves(json.loads(body))))
    except (ValueError, TypeError, RecursionError):
        pass
    return [x.lower() for x in out]


def marker_in_request(r, marker: str, whole: bool = False) -> bool:
    """(A hunt: in the request without what the engine added for an account, or a refusal would tell that letter by letter. ``whole``:
    with it; only for text that is known to be on the page and was not sent by the run.)"""
    r, m = r if whole else accounts.seen_row(r), marker.lower()
    if any(m in v for v in _request_variants(r)):
        return True
    raw = " ".join([str(r["url"]), str(r["req_headers"] or ""), (r["req_body"] or b"").decode("utf-8", "replace")])
    enc = (base64.b64encode(marker.encode()), base64.urlsafe_b64encode(marker.encode()))
    return any(e.decode().rstrip("=") in raw for e in enc)


_CHARSET_HEADER = re.compile(r"charset\s*=[\s\"']*([^\s\"';]+)", re.I)
_CHARSET_PAGE = re.compile(rb"""<(?:meta|\?xml)\b[^>]*?(?:charset|encoding)\s*=\s*["']?\s*([\w.:-]+)""", re.I)


def other_charset(marker: str, body: bytes, headers) -> str:
    """Why a marker that a reader of the page sees is not found in ``body``: it is not ASCII and the page is in another
    charset than UTF-8 (the one its Content-Type header or its own markup names). "" when that is not the reason. Only
    the reason: matching in that charset would also need every rule about what the tester sent to read it."""
    if marker.isascii():
        return ""
    names = [m[1] for k, v in headers or [] if str(k).lower() == "content-type" for m in [_CHARSET_HEADER.search(str(v))] if m]
    names += [m[1].decode("ascii") for m in [_CHARSET_PAGE.search(body[:4096])] if m and m[1].isascii()]
    for name in names[:1]:
        try:
            if codecs.lookup(name).name != "utf-8" and marker in body.decode(name, "replace"):
                return (f"holds the marker in the charset {name[:40]}, but a proof compares UTF-8 text, and there a character "
                        f"outside ASCII is other bytes: pick ASCII text (no accented letters) from the "
                        f"same page")
        except (LookupError, ValueError, UnicodeError):      # no such charset, or no text encoding ("hex")
            pass
    return ""


_SENT_BY = "by this agent token / run"


def _sent_rows(a, owner_key: Optional[str], idents: list, cols: str = "id, url, req_headers, req_body",
               ownerless: bool = False):
    """The flows to the host / port of ``a`` of ownership key ``owner_key`` (an agent: everything that token / run
    sent), or for a human (None) the flows with one of the session identities ``idents``. ``ownerless``: instead the
    flows without an owner, such as the agent listener's (see ``marker_elsewhere``)."""
    conn = db.connect()
    try:
        q = f"SELECT {cols} FROM flows WHERE host=? AND port=?"
        args: list = [str(a["host"]).lower(), int(a["port"])]
        if owner_key is not None:
            q, args = (q + " AND owner IS NULL", args) if ownerless else (q + " AND owner=?", args + [owner_key])
        for r in conn.execute(q, args):
            if owner_key is None and _session_identity(r) not in idents:
                continue
            yield accounts.seen_row(r) if owner_key is not None and not ownerless else r
    finally:
        conn.close()


def marker_sent(marker: str, a, owner_key: Optional[str], idents: list) -> Optional[int]:
    """The id of a flow to the host / port of ``a`` whose request carries ``marker`` (``marker_in_request``), among the
    flows of ``_sent_rows``. None when there is none."""
    return next((int(r["id"]) for r in _sent_rows(a, owner_key, idents) if _carries(r, marker)), None)


def marker_elsewhere(marker: str, a) -> bool:
    """Was ``marker``, or a value it contains, sent to the host / port of ``a`` in a flow without an owner? The agent
    listener (agent browser, a caged agent's curl) stores its traffic without one, so a write the agent made there
    counts too. The person's own traffic is there as well, with passwords that are masked for an agent: ask this only
    after the agent's own flows, and never tell an agent the flow or the value. Every row is read, hit or not."""
    mt, hit = _MarkerText(marker), False
    for r in _sent_rows(a, "", [], "id, method, url, req_headers, req_body", ownerless=True):
        found = [mt.echo_of(v, short) is not None for v, short in _written_values(r)]
        hit = _carries(r, marker) or any(found) or hit
    return hit


def _carries(r, marker: str) -> bool:
    m = marker.lower()
    b64 = [e.decode().rstrip("=") for e in (base64.b64encode(marker.encode()), base64.urlsafe_b64encode(marker.encode()))]
    raw = " ".join([str(r["url"]), str(r["req_headers"] or ""),
                    (r["req_body"] or b"").decode("utf-8", "replace")])
    if not any(c in raw for c in "%\\+"):          # nothing to decode: the plain text is every variant
        return m in raw.lower() or any(e in raw for e in b64)
    return marker_in_request(r, marker)


_PACKED = re.compile(r"[A-Za-z0-9+/_-]{16,}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){12,}")


def lines_sent(lines: set[str], a, owner_key: Optional[str], idents: list, deadline: float) -> Optional[int]:
    """The id of a flow to the host / port of ``a`` whose request carries one of ``lines`` (raw, decoded, UTF-16, hex, base64 up
    to twice, or in a compressed body), among the flows of ``_sent_rows``; 0 when it is one without an owner (not to be told which). None when
    there is none. Raises Stop at ``deadline``: what was not read may hold one."""
    want = {x.lower() for x in lines}

    def carries(r) -> bool:
        if time.monotonic() > deadline:
            raise Stop("the time limit was reached while the agent's own requests were searched for the content")
        body = bytes(r["req_body"] or b"")
        plain, _enc, too_large = db.decode_body(body, _headers_of(r)) if body else (b"", None, False)
        if too_large:
            return True                                 # not readable: it may be in there
        for part in {str(r["url"]), str(r["req_headers"] or ""), body.decode("utf-8", "replace"),
                     bytes(plain or b"").decode("utf-8", "replace")}:
            forms = _decodings(part) if any(c in part for c in "%\\+") else {part}
            forms |= {html.unescape(t) for t in forms if "&" in t}
            new = forms
            for _ in range(2):
                found = {bytes.fromhex(m) for t in new for m in _HEX.findall(t)}
                for tok in {m for t in new for m in _PACKED.findall(t)}:
                    t = tok.replace("-", "+").replace("_", "/")
                    t = t[:len(t) - (len(t) % 4 == 1)]
                    found.add(base64.b64decode(t + "=" * (-len(t) % 4)))
                new = {b.decode("utf-8", "replace") for b in found}
                forms = forms | new
            low = "\n".join(forms).replace("\0", "").lower()         # \0: UTF-16
            if any(x in low for x in want):
                return True
        return False
    cols = "id, method, url, req_headers, req_body"
    own = next((int(r["id"]) for r in _sent_rows(a, owner_key, idents, cols) if carries(r)), None)
    if own is not None or owner_key is None:
        return own
    return 0 if any([carries(r) for r in _sent_rows(a, "", [], cols, ownerless=True)]) else None


# Headers whose values are transport / client plumbing, not data a tester writes into an account (the Host name, a
# content type, "keep-alive"): their values would only refuse markers that mention them.
_PLUMBING_HEADERS = frozenset({
    "host", "connection", "content-length", "content-type", "accept", "accept-encoding", "accept-language",
    "cache-control", "pragma", "te", "upgrade-insecure-requests", "priority", "dnt", "keep-alive", "upgrade"})


def _written_values(r) -> list[tuple[str, bool]]:
    """[(value, short pieces count)] of one request: every value the tester may have WRITTEN to the target with it
    (query / form / JSON-leaf values, multipart part contents, the text of an XML / plain body, cookie values, the
    values of non-plumbing headers). Short pieces (1-3 characters, matched as a whole word) count only for a write
    (a method other than GET / HEAD, or a body), and never for header values: a read's page=1 / lang=en writes
    nothing, and a browser's User-Agent is full of short numbers. Path segments are not values (/api/orders/2 would
    refuse every marker with "orders" in it)."""
    write = str(r["method"]).upper() not in ("GET", "HEAD") or bool(r["req_body"])
    out: list[tuple[str, bool]] = []
    for k, vs in _params_of(r).items():
        if k == "body":                                  # an opaque body: its own pieces below
            continue
        for v in vs:
            if k.startswith("body:") and v in ("true", "false", "null"):     # a JSON literal is no written text
                continue
            out.append((v, write))
    headers = _headers_of(r)
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    body = r["req_body"] or b""
    kind = _body_params(ctype, body)[0]
    text = body.decode("utf-8", "replace")
    if kind == "multipart":
        out += [(x, write) for x in re.findall(r"\r?\n\r?\n(.*?)\r?\n--", text, re.S)]
    elif kind == "raw":
        if "<" in text:                                  # XML / HTML: the text nodes and attribute values
            out += [(x, write) for x in re.findall(r">([^<]+)<", text) + re.findall(r'=\s*"([^"]*)"', text)]
        else:
            out.append((text, write))
    for k, v in headers:
        n = k.lower()
        if n == "cookie":
            out += [(v[s:e], write) for _n, s, e in _cookie_spans(v)]
        elif n not in _PLUMBING_HEADERS and not n.startswith("sec-"):
            out.append((v, False))
    return [(v, s) for v, s in out if v.strip()]


def _plain_variants(v: str) -> set[str]:
    """``_value_variants`` without the base64 forms: the readable text the value can show as."""
    out = {v}
    try:
        j = json.loads(v)
        if isinstance(j, str):
            out.add(j)
    except ValueError:
        pass
    for x in list(out):
        out |= _decodings(x)
    return out


_WORD = re.compile(r"[^\W_]+")


class _MarkerText:
    """A marker in every form a value could be found in it: lower-cased, URL / JSON / HTML-decoded, and the set of
    its words (letter / digit runs)."""

    def __init__(self, marker: str) -> None:
        self.forms = {marker.lower(), html.unescape(marker).lower()} | {m.lower() for m in _decodings(marker)}
        self.words = {w for m in self.forms for w in _WORD.findall(m)}

    def echo_of(self, value: Optional[str], short: bool = True) -> Optional[str]:
        """The form of ``value`` that the marker carries, or None: the value (raw, decoded, JSON-unquoted, base64,
        HTML-escaped) of 4+ characters anywhere in the marker; a word of the value as a whole word of the marker
        (4+ characters, or with ``short`` 1-3 characters too: "Profile of zq7" for name=zq7, "zzqq7731</" for
        name="zzqq7731 x")."""
        if value is None:
            return None
        for pv in _value_variants(value):
            for f in {pv, html.escape(pv), html.escape(pv, quote=False)}:
                fl = f.strip().lower()
                if len(fl) >= 4 and any(fl in m for m in self.forms):
                    return f
        for pv in _plain_variants(value):
            for w in _WORD.findall(pv.lower()):
                if (len(w) >= 4 or short) and w in self.words:
                    return w
        return None


def marker_written(marker: str, a, owner_key: Optional[str], idents: list) -> Optional[tuple[int, str]]:
    """(flow id, value) of a value written to the host / port of ``a`` (a flow of ``_sent_rows``) that the marker
    carries (``_MarkerText.echo_of``). None when there is none."""
    mt = _MarkerText(marker)
    for r in _sent_rows(a, owner_key, idents, "id, method, url, req_headers, req_body"):
        for v, short in _written_values(r):
            hit = mt.echo_of(v, short)
            if hit is not None:
                return int(r["id"]), hit
    return None


def _value_variants(v: Optional[str]) -> set[str]:
    """A parameter value as the marker could carry it: raw, JSON-unquoted, URL-decoded (up to 3x), JSON-escaped, base64."""
    if v is None:
        return set()
    out = {v}
    try:
        j = json.loads(v)
        if isinstance(j, str):
            out.add(j)
    except ValueError:
        pass
    for x in list(out):
        out |= _decodings(x)
        out |= {base64.b64encode(x.encode()).decode().rstrip("="), base64.urlsafe_b64encode(x.encode()).decode().rstrip("=")}
    return out
