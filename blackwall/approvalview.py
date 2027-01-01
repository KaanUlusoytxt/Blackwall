"""What a human sees of the requests a pending approval covers: method, URL, headers with values and body.

Built from the same concrete requests as the approval text (``agentpolicy._fact``) when the approval is created, kept
in memory while it is pending, and served only by the human's ``GET /api/agent/approvals``. Secrets follow the rules of
``agentpolicy`` (``redact``, ``mask_named``, ``concealed``); whatever is masked, cut or escaped is marked as such, so a request
cannot hide a part of itself from the person who approves it.
"""
from __future__ import annotations

import base64
import bisect
import hashlib
import json
import re
import unicodedata
from typing import Any

from blackwall import agentpolicy as ap

MAX_REQUESTS = 20             # distinct requests shown per approval, the state-changing ones first
MAX_TOTAL = 128 * 1024        # characters shown per approval, all its requests together
MAX_BODY = 32 * 1024          # ... of one body (bytes when it is binary)
MAX_URL = 4000
MAX_HEADERS = 60
MAX_VALUE = 2000              # ... of one header value
_WINDOW = 256 * 1024          # of a longer body only this much is read (masking looks further than what is shown)
MAX_MARKS = 4                 # combining marks on one character; written languages use up to three or four
REDACTED = "[redacted]"

_NUMBER_PAIR = re.compile(r'"((?:[^"\\]|\\.){1,64}+)"(\s*+:\s*+)(-?\d[\d.eE+-]*)')
# user:password@ of a URL. Anchored on "://", not on the scheme: a scheme scan is quadratic on a long "a.a.a." header.
_USERINFO = re.compile(r"(?i)([a-z0-9+.-]://)[^/?#\s]*@")
# a credential header line of a request inside the body: whole lines only, or `{"a":"cookie: ","role":"admin"}` would
# hide the rest of its line; and only up to an "&": in a form, another field follows it
_SECRET_LINE = re.compile(r"(?im)^[ \t]*(" + "|".join(re.escape(h) for h in ap._SECRET_HEADERS) + r")[ \t]*:[^\r\n&]*")


def digest(fact: dict) -> str:
    """Identity of one concrete request: method, URL, every header and the body."""
    url, headers, body = fact.get("raw") or ("", [], b"")
    h = hashlib.sha256(repr((fact["method"], fact["line"], fact["connect"], url, [tuple(x) for x in headers]))
                       .encode("utf-8", "backslashreplace"))
    h.update(b"\0" + bytes(body))
    return h.hexdigest()


def _visible(text: str, keep: str = "") -> str:
    """Control, bidi and other invisible characters written out (``\\u202e``): they could reorder or hide text. So are
    combining marks after ``MAX_MARKS`` on one character: a stack of them is drawn over the lines above."""
    if text.isascii() and text.isprintable():
        return text
    out, marks = [], 0
    for c in text:
        cat = unicodedata.category(c)
        marks = marks + 1 if cat in ("Mn", "Me") else 0
        out.append(c if c in keep or (cat not in ap._BAD_CHARS and marks <= MAX_MARKS)
                   else f"\\u{ord(c):04x}" if ord(c) < 0x10000 else f"\\U{ord(c):08x}")
    return "".join(out)


def _mask_line(text: str, named=ap.concealed) -> str:
    return _tokens(ap.mask_query(_USERINFO.sub(rf"\1{REDACTED}@", text), named))


def _tokens(text: str) -> str:
    text = ap._BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    return ap._SECRET_QS.sub(lambda m: f"{m.group(1)}={REDACTED}", text)


def _passwords(text: str, multipart: bool = False, named=ap.concealed) -> tuple[str, bool]:
    """(text with password values masked, was it written anew). ``mask_named`` parses JSON and writes it anew: of
    two equal keys only the last is left, and the target may read the first. So the values are masked in place where
    that finds all of them."""
    out, names = ap.mask_named(text, multipart, named)
    if not names:
        return text, False

    def pair(m: re.Match) -> str:
        hide = m.group(3) and named(m.group(1), m.group(3))
        return f'"{m.group(1)}"{m.group(2)}"{ap.MASK}"' if hide else m.group(0)
    try:
        data = json.loads(out)
    except (ValueError, RecursionError):
        return out, False                       # not JSON: masked in place already
    inplace = _NUMBER_PAIR.sub(pair, ap._JSON_PAIR_RE.sub(pair, text))
    try:
        if json.loads(inplace) == data:
            return inplace, False
    except (ValueError, RecursionError):
        pass
    return out, True


def _mask_body(text: str, multipart: bool = False, named=ap.concealed) -> tuple[str, bool, bool]:
    """(text, masked, written anew)."""
    out, anew = _passwords(text, multipart, named)
    out = _SECRET_LINE.sub(lambda m: f"{m.group(1)}: {REDACTED}", out)
    out = _tokens(out)
    return out, out != text, anew


def _field(text: str, masked: str, limit: int) -> dict:
    shown = _visible(masked[:limit])
    return {"size": len(text.encode("utf-8", "surrogatepass")), "masked": masked != text,
            "truncated": len(masked) > limit or len(shown) > limit, "text": shown[:limit]}


def _body(body: bytes, limit: int, multipart: bool = False, named=ap.concealed) -> dict:
    part = body[:_WINDOW]
    try:
        text = part.decode("utf-8")
    except UnicodeDecodeError as exc:
        # a character cut by the window is no reason to call the body binary
        text = part[:exc.start].decode("utf-8") if len(body) > _WINDOW and exc.start > len(part) - 4 else None
    if text is not None:
        out, masked, anew = _mask_body(text, multipart, named)
        shown = _visible(out[:limit], "\r\n\t")
        return {"encoding": "text", "text": shown[:limit], "size": len(body), "masked": masked, "rewritten": anew,
                "truncated": len(body) > _WINDOW or len(out) > limit or len(shown) > limit}
    out, masked, anew = _mask_body(part.decode("latin-1"), multipart, named)
    raw = out.replace(ap.MASK, ap.MASK.encode().decode("latin-1")).encode("latin-1", "backslashreplace")
    return {"encoding": "base64", "base64": base64.b64encode(raw[:limit]).decode("ascii"), "size": len(body),
            "masked": masked, "rewritten": anew, "truncated": len(body) > _WINDOW or len(raw) > limit}


_LINES = re.compile(r"([^\r\n]*)(\r\n|\r|\n|\Z)")
_BYTE = {i: f"\\x{i:02x}" for i in [*range(32), *range(127, 256)]} | {9: "\\t", 92: "\\\\"}


def secret_method(text: str, r, wire: bytes = b"") -> bool:
    """Is the method of this ``hostguard.PossibleRequest`` a word no server knows, at the end of a value that the card masks?
    (``Cookie: s=SECRET\\n/x HTTP/1.1``, for a server that takes the LF for a space). ``wire``: the bytes that ``text`` was decoded from; what is secret there is secret here."""
    from blackwall import hostguard
    if r.method in hostguard._METHODS:
        return False
    if wire:
        whole, at = wire.decode("latin-1"), -1
        for _ in range(20):
            if (at := whole.find(r.method, at + 1)) < 0:
                break
            if secret_method(whole, r._replace(start=at)):
                return True
    ends = [m.end() for m in re.finditer(r"\r\n|\r|\n", text[max(0, r.start - 8192):r.start])][-100:]
    starts = [0, *ends]
    before = text[max(0, r.start - 8192):r.start + len(r.method)]
    line = before[starts[-1]:]
    while starts[1:] and before[starts[-1]:][:1] in (" ", "\t"):         # a folded line belongs to the header above it
        starts.pop()
    if before[starts[-1]:].partition(":")[0].strip().lower() in ap._SECRET_HEADERS:
        return True
    return any(r.method not in _mask_body(line + end)[0][-len(r.method) - 2:] for end in ("", '"', '"}'))


def request_text(text: str, r, wire: bytes = b"") -> str:
    """The request line of a ``hostguard.PossibleRequest`` with one space between its words, without a secret for a method."""
    from blackwall import hostguard
    words = hostguard._WORD.findall(text[r.start:r.end])
    return " ".join([REDACTED if secret_method(text, r, wire) else words[0], *words[1:]])


def _wire(payloads: list[bytes], limit: int, named=ap.concealed) -> dict:
    """All bytes of a raw send, one character per plain ASCII byte, every other one written out (``\\r\\n``, ``\\x00``; a
    backslash as two). Masked piece by piece: a piece ends with its line and in front of every place where a request can
    begin (``hostguard.possible_requests``, over all writes together), and such a request keeps everything but the values in
    its query. So no mask covers a line end or a request. A line of dashes that are no bytes stands between two writes."""
    from blackwall import hostguard
    out, masked, at = [], False, 0
    whole = b"".join(payloads).decode("latin-1")
    requests = list(hostguard.possible_requests(whole))
    starts = {r.start for r in requests}
    secrets = {x for r in requests if secret_method(whole, r) for x in range(r.start, r.start + len(r.method))}
    for n, p in enumerate(payloads, 1):
        if len(payloads) > 1:
            out.append(f"{chr(10) if n > 1 else ''}\u2500\u2500 {n}/{len(payloads)} \u2500\u2500\n")
        text, secret = p.decode("latin-1"), False
        cuts = sorted(x - at for x in starts | {x + 1 for x in secrets if x + 1 not in secrets} if at <= x < at + len(p))
        for m in _LINES.finditer(text):
            line, end = m.groups()
            folded = secret and line[:1] in (" ", "\t")
            secret = folded or line.partition(":")[0].strip().lower() in ap._SECRET_HEADERS
            inside = cuts[bisect.bisect_left(cuts, m.start()):bisect.bisect_left(cuts, m.end())]
            edges = [m.start(), *(x for x in inside if x > m.start()), m.start() + len(line)]
            for a, b in zip(edges, edges[1:]):
                piece = shown = text[a:b]
                if piece.strip() and ap.MASK not in piece:        # (bytes that look like a mask stay what they are)
                    if a + at in secrets:
                        shown = REDACTED
                    elif a + at in starts:
                        shown = _mask_line(piece, named)
                    elif folded:
                        shown = f" {REDACTED}"
                    else:
                        got, _masked, anew = _mask_body(piece, named=named)
                        shown = piece if anew else got
                if shown != piece:
                    masked, shown = True, shown.replace(ap.MASK, "\ue000")
                out.append(shown.translate(_BYTE).replace("\ue000", ap.MASK))
            out.append(end.replace("\r", "\\r").replace("\n", "\\n") + ("\n" if end else ""))
        at += len(p)
    shown = "".join(out)
    return {"encoding": "text", "text": shown[:limit], "size": at, "masked": masked, "rewritten": False,
            "truncated": len(shown) > limit}


def _request(fact: dict, times: int, room: int) -> tuple[dict, int]:
    """(one request as shown, characters it took of ``room``)."""
    url, headers, body = fact["raw"]
    named = fact.get("hides") or ap.secrets_of(fact.get("found"))
    if fact.get("wire"):
        u = _field(url, _mask_line(url, named), min(MAX_URL, room))
        b = _wire(fact["wire"], max(0, room - len(u["text"])), named)
        return {"times": times, "method": fact.get("sent_method") or fact["method"], "url": u, "connect": fact["connect"],
                "state_changing": True, "notes": [*fact.get("account", ()), *fact["why"], *fact.get("adds", ())], "headers": [], "headers_total": 0,
                "headers_truncated": False, "body": b, "raw": True}, len(u["text"]) + len(b["text"])
    u = _field(url, _mask_line(url, named), min(MAX_URL, room))
    used = len(u["text"])
    rows: list[dict] = []
    secret = False
    for name, value in headers:
        if len(rows) >= MAX_HEADERS or used >= room:
            break
        name, value = str(name), str(value).strip()
        folded = name[:1] in (" ", "\t") and bool(rows)      # obs-fold: the line continues the value of the one above
        secret = name.strip().lower() in ap._SECRET_HEADERS or (folded and secret)
        f = _field(value, REDACTED if secret and value else ap.MASK if value and named(name.strip(), value)
                   else _mask_line(value, named), min(MAX_VALUE, room - used))
        # the name of a line without a colon is the whole line
        label = f" {REDACTED}" if folded and secret else _mask_line(name, named)
        shown = _visible(label)
        rows.append({"name": shown[:200], "value": f.pop("text"), **f, "masked": f["masked"] or label != name,
                     "truncated": f["truncated"] or len(shown) > 200})
        used += len(rows[-1]["name"]) + len(rows[-1]["value"])
    types = [str(v).strip().lower() for k, v in headers if str(k).strip().lower() == "content-type"]
    multipart = len(types) == 1 and types[0].startswith("multipart/form-data")
    b = _body(body, max(0, min(MAX_BODY, room - used)), multipart, named)
    used += len(b.get("text") or b.get("base64") or "")
    return {"times": times, "method": fact.get("sent_method") or fact["method"], "url": u, "connect": fact["connect"],
            "state_changing": fact["unsafe"] or bool(fact.get("account")), "notes": [*fact.get("account", ()), *fact["why"], *fact.get("adds", ()), *(n for n in (fact.get("varies"), fact.get("label")) if n)], "headers": rows,
            "headers_total": len(headers), "headers_truncated": len(rows) < len(headers), "body": b}, used


def view(facts: list[dict], total: int, max_requests: int) -> dict[str, Any]:
    """The ``request_details`` of an approval. ``facts``: the concrete requests, ``raw`` missing where only its
    identity (``same``) was kept; ``total``: how many requests the call makes (an estimate where the engine cannot
    know yet: probe, crawl); ``max_requests``: what it is charged for (redirect hops included). A fact may carry
    ``label`` (which request of a proof it is) and ``varies`` (why only the first of these requests is known: it counts
    once and the rest as not shown)."""
    groups: dict[tuple, list] = {}
    for f in sorted(facts, key=lambda f: not (f["unsafe"] or f.get("account"))):
        g = groups.setdefault((f.get("same") or digest(f), f.get("label")), [f, 0])
        g[1] = 1 if f.get("varies") else g[1] + 1
        if g[0].get("raw") is None:
            g[0] = f
    rows, room = [], MAX_TOTAL
    for f, n in groups.values():
        if len(rows) >= MAX_REQUESTS or room <= 0:
            break
        if f.get("raw") is not None:
            row, used = _request(f, n, room)
            rows.append(row)
            room -= used
    return {"requests": rows, "requests_total": total, "max_requests": max_requests,
            "truncated": sum(r["times"] for r in rows) < total}
