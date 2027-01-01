"""Reading stored requests (headers, cookies, parameters, session) and deciding in what two of them differ."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from typing import Any, Callable, Iterable, Optional
from urllib.parse import parse_qsl, unquote, urlsplit

from blackwall import config, db, httpsend
from blackwall.agentpolicy import accounts
from blackwall.htmlread import unescape
from blackwall.proof.base import ProofError


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _origin_of(url: str) -> tuple[str, str, int, str]:
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError as exc:
        raise ProofError(f"url is not a valid URL ({exc})")
    scheme = (u.scheme or "").lower()
    port = port or (443 if scheme == "https" else 80)
    return scheme, (u.hostname or "").lower(), port, u.path or "/"


def same_host(a: str, b: str) -> bool:
    """Two spellings of one host name (``bücher.example`` / ``xn--bcher-kva.example``). A name that cannot be converted
    is only the same as itself."""
    a, b = a.lower(), b.lower()
    return a == b or config.canon_host(a) == config.canon_host(b) != ""


def wire_path(path: str) -> str:
    """A URL path as it is sent: non-ASCII characters percent-encoded, everything else as written."""
    return httpsend.raw_target(path or "/").decode("ascii")


def load_flows(ids: list[int]) -> dict[int, sqlite3.Row]:
    conn = db.connect()
    try:
        return {i: r for i in ids if (r := db.get_flow_raw(conn, i)) is not None}
    finally:
        conn.close()


def check_flows(ids: list[int], host: str, in_scope: Callable[[str], bool]) -> dict[int, sqlite3.Row]:
    """Every flow exists, is on the finding's host and that host is in scope. Raises ProofError. A flow on a host
    outside the scope is reported like one that does not exist: its host name is not told."""
    if not host:
        raise ProofError("url must be an absolute http(s) URL with a host")
    if not in_scope(host):
        raise ProofError(f"host {host} is not in scope")
    rows = load_flows(ids)
    for i in ids:
        fh = str(rows[i]["host"]).lower() if i in rows else ""
        if not fh or not same_host(fh, host) and not in_scope(fh):
            raise ProofError(f"flow {i} does not exist")
        if not same_host(fh, host):
            raise ProofError(f"flow {i} is on host {fh}, the finding is on {host}")
    return rows


# -- binding: the proof flows must be the finding's flows, and differ only where the proof says -----------------
IDENTITY_HEADERS = frozenset({
    "cookie", "authorization", "proxy-authorization", "x-api-key", "x-auth-token", "x-access-token",
    "x-csrf-token", "x-xsrf-token", "x-user", "x-user-id", "x-userid", "x-session-id", "x-session",
    "x-forwarded-user", "x-remote-user"})
_DERIVED_HEADERS = frozenset({"content-length"})


def _headers_of(row) -> list[tuple[str, str]]:
    """The headers a replay of ``row`` carries (``db.resend_headers``): what is compared is what is sent."""
    try:
        hs = [(str(k), str(v)) for k, v in (json.loads(row["req_headers"]) if row["req_headers"] else [])]
    except (ValueError, TypeError):
        return []
    return db.resend_headers(row["source"], hs) if "source" in row.keys() else hs


MAX_DEPTH = 200


def _json_keys(v: Any, prefix: str = "") -> list[str]:
    if isinstance(v, dict):
        out: list[str] = []
        for k, x in v.items():
            out += [f"{prefix}{k}"] + _json_keys(x, f"{prefix}{k}.")
        return out
    if isinstance(v, list):
        return [k for x in v for k in _json_keys(x, f"{prefix}[].")]
    return []


def _body_params(ctype: str, body: bytes) -> tuple[str, frozenset]:
    """(kind, parameter names) of a request body. A body that is none of form / JSON object / multipart is one
    opaque value ('raw'), so its content may differ but its presence and kind may not."""
    if not body:
        return "none", frozenset()
    ct = ctype.lower()
    text = body.decode("utf-8", "replace")
    if "application/x-www-form-urlencoded" in ct:
        return "form", frozenset(k for k, _ in parse_qsl(text, keep_blank_values=True))
    if "multipart/form-data" in ct:
        return "multipart", frozenset(re.findall(r'name="([^"]+)"', text))
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return "raw", frozenset()
    level = [data]
    for _ in range(MAX_DEPTH):
        level = [x for v in level if isinstance(v, (dict, list)) for x in (v.values() if isinstance(v, dict) else v)]
    if level:                                            # nested deeper than can be walked: one opaque value
        return "raw", frozenset()
    if isinstance(data, (dict, list)):
        return "json", frozenset(_json_keys(data))
    return "raw", frozenset()


def _shape(row) -> dict:
    u = urlsplit(str(row["url"]))
    headers = _headers_of(row)
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    kind, names = _body_params(ctype, row["req_body"] or b"")
    plain = sorted((k.lower(), re.sub(r";\s*boundary=[^;]+", "", v) if k.lower() == "content-type" else v)
                   for k, v in headers if k.lower() not in IDENTITY_HEADERS and k.lower() not in _DERIVED_HEADERS)
    return {"method": str(row["method"]).upper(), "scheme": str(row["scheme"]).lower(),
            "host": str(row["host"]).lower(), "port": int(row["port"]), "segments": (u.path or "/").split("/"),
            "query": frozenset(k for k, _ in parse_qsl(u.query, keep_blank_values=True)),
            "body_kind": kind, "body_names": names, "headers": plain}


def bind_reason(a_id: int, a, b_id: int, b) -> Optional[str]:
    """Why flow b is not a variant of flow a (None when it is): only parameter values, one path segment and the
    values of Cookie / Authorization / identity headers may differ."""
    sa, sb = _shape(a), _shape(b)
    pre = f"flow {b_id} is not bound to flow {a_id}: "
    for k, label in (("method", "method"), ("scheme", "scheme"), ("host", "host"), ("port", "port")):
        if sa[k] != sb[k]:
            return pre + f"{label} {sb[k]} vs {sa[k]}"
    if len(sa["segments"]) != len(sb["segments"]) or sum(x != y for x, y in zip(sa["segments"], sb["segments"])) > 1:
        return pre + (f"paths {urlsplit(str(b['url'])).path or '/'} and {urlsplit(str(a['url'])).path or '/'} differ in "
                      f"more than one path segment")
    if sa["query"] != sb["query"]:
        return pre + (f"query parameter names differ ({', '.join(sorted(sb['query'])) or 'none'} vs "
                      f"{', '.join(sorted(sa['query'])) or 'none'}): only values may change")
    if sa["body_kind"] != sb["body_kind"] or sa["body_names"] != sb["body_names"]:
        return pre + (f"body parameters differ ({sb['body_kind']}: {', '.join(sorted(sb['body_names'])) or '-'} vs "
                      f"{sa['body_kind']}: {', '.join(sorted(sa['body_names'])) or '-'}): only values may change")
    if sa["headers"] != sb["headers"]:
        ha, hb = set(sa["headers"]), set(sb["headers"])
        diff = sorted({k for k, _ in (ha ^ hb)})
        return pre + (f"header(s) {', '.join(diff)} differ: only Cookie / Authorization / identity header "
                      f"values may change")
    return None


def _scrub(text: str) -> str:
    """For a reason. (A hunt's: what it may not read is taken out first, half a value would not be recognised.)"""
    return "".join(c if c.isprintable() else "?" for c in accounts.shown(text, None))[:120]


def _params_of(row) -> dict[str, tuple]:
    """name -> values of every query / form / JSON-leaf parameter. An opaque body (XML, multipart, ...) is ONE
    parameter named 'body'."""
    u = urlsplit(str(row["url"]))
    out: dict[str, list] = {}
    for k, v in parse_qsl(u.query, keep_blank_values=True):
        out.setdefault("query:" + k, []).append(v)
    headers = _headers_of(row)
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    body = row["req_body"] or b""
    kind, _names = _body_params(ctype, body)
    text = body.decode("utf-8", "replace")
    if kind == "form":
        for k, v in parse_qsl(text, keep_blank_values=True):
            out.setdefault("body:" + k, []).append(v)
    elif kind == "json":
        for k, v in _json_leaves(json.loads(text)):
            out.setdefault("body:" + k, []).append(v)
    elif kind != "none":
        out["body"] = [hashlib.sha256(body).hexdigest()[:12] + f" ({len(body)} bytes)"]
    return {k: tuple(v) for k, v in out.items()}


def _json_leaves(v: Any, prefix: str = "") -> list[tuple[str, str]]:
    """(dotted name, JSON text) of every value without members; an empty object / list is such a value too."""
    if v == {} or v == []:
        return [(prefix.rstrip("."), json.dumps(v))]
    if isinstance(v, dict):
        return [x for k, e in v.items() for x in _json_leaves(e, f"{prefix}{k}.")]
    if isinstance(v, list):
        return [x for e in v for x in _json_leaves(e, f"{prefix}[].")]
    return [(prefix.rstrip("."), json.dumps(v))]


def _all_headers(row) -> list[tuple[str, str]]:
    return sorted((k.lower(), re.sub(r";\s*boundary=[^;]+", "", v) if k.lower() == "content-type" else v)
                  for k, v in _headers_of(row) if k.lower() not in _DERIVED_HEADERS)


def _cookie_spans(value: str) -> list[tuple[str, int, int]]:
    """[(name, start, end)] of every cookie in one Cookie header value: the name stripped, (start, end) the span of
    its raw value (surrounding blanks excluded). A piece without '=' is a value with the empty name."""
    out, pos = [], 0
    for piece in value.split(";"):
        name, eq, _v = piece.partition("=")
        vs = pos + (len(name) + 1 if eq else 0)
        ve = pos + len(piece)
        while vs < ve and value[vs] in " \t":
            vs += 1
        while ve > vs and value[ve - 1] in " \t":
            ve -= 1
        if piece.strip():
            out.append(((name if eq else "").strip(), vs, ve))
        pos += len(piece) + 1
    return out


def _cookie_header(row) -> Optional[tuple[int, str]]:
    """(index in the header list, value) of the request's ONE Cookie header; None when it has none or several."""
    hs = [(n, v) for n, (k, v) in enumerate(_headers_of(row)) if k.lower() == "cookie"]
    return hs[0] if len(hs) == 1 else None


def _cookies_of(row) -> Optional[list[tuple[str, str]]]:
    """[(name, raw value)] of the request's Cookie header, in order; None when the cookies cannot be one parameter
    each (several Cookie headers, a name twice: which value the application reads is not known; a piece without a
    name, a double quote anywhere: a quoted value may hold ';', which parsers split differently)."""
    ch = _cookie_header(row)
    if ch is None:
        return None if any(k.lower() == "cookie" for k, _ in _headers_of(row)) else []
    if '"' in ch[1]:
        return None
    out = [(n, ch[1][s:e]) for n, s, e in _cookie_spans(ch[1])]
    if any(not n for n, _ in out):
        return None
    return out if len({n for n, _ in out}) == len(out) else None


def _cookie_diff(a, b) -> tuple[Optional[list[tuple[str, str, str]]], str]:
    """([(name, raw value in a, raw value in b)] of the cookies whose VALUE differs, "") when every header but Cookie
    is identical and the Cookie headers hold the same cookie names in the same order; else (None, reason)."""
    rest = lambda r: [x for x in _all_headers(r) if x[0] != "cookie"]       # noqa: E731
    if rest(a) != rest(b):
        diff = sorted({k for k, _ in set(rest(a)) ^ set(rest(b))})
        return None, (f"header(s) {', '.join(diff)} differ: the changed value must be in a cookie or in the query / "
                      f"body (all other headers identical, identity headers included)")
    ca, cb = _cookies_of(a), _cookies_of(b)
    if ca is None or cb is None:
        return None, ("the Cookie header is sent several times, names a cookie twice, has a piece without a name or "
                      "a double quote: a cookie value can be the changed parameter only in one Cookie header of plain "
                      "name=value pairs with distinct names")
    if [n for n, _ in ca] != [n for n, _ in cb]:
        return None, "the Cookie headers name other cookies or in another order: only ONE cookie value may change"
    changed = [(n, va, vb) for (n, va), (_m, vb) in zip(ca, cb) if va != vb]
    # every byte of the Cookie header outside the changed value stays (spaces, separators, an empty piece)
    ha, hb = (_cookie_header(a) or (0, None))[1], (_cookie_header(b) or (0, None))[1]
    if len(changed) == 1:
        n = changed[0][0]
        sa = next((x, y) for m, x, y in _cookie_spans(ha) if m == n)
        sb = next((x, y) for m, x, y in _cookie_spans(hb) if m == n)
        same = ha[:sa[0]] == hb[:sb[0]] and ha[sa[1]:] == hb[sb[1]:]
    else:
        same = len(changed) > 1 or ha == hb
    if not same:
        return None, ("the Cookie headers differ outside the changed cookie value (spaces, separators, an empty "
                      "piece): only ONE cookie value may change, every other byte of the header stays")
    return changed, ""


def one_param_variant(a, b, cookies: bool = False) -> tuple[Optional[tuple[str, str, str]], str]:
    """(changed, reason): ``b`` is ``a`` with exactly ONE parameter value changed (same method, URL path, all
    headers identical, same parameter names) -> ((name, value in a, value in b), ""); else (None, reason).
    ``cookies`` (differential / timing only): the one value may also be a cookie's (``cookie:<name>``, the values
    as ``_plain_value`` reads them): every other header and cookie identical, the same cookie names in the same
    order, every query / body parameter identical."""
    sa, sb = _shape(a), _shape(b)
    if (sa["method"], sa["scheme"], sa["host"], sa["port"]) != (sb["method"], sb["scheme"], sb["host"], sb["port"]):
        return None, "method / scheme / host / port differ"
    if sa["segments"] != sb["segments"]:
        return None, "the paths differ (this proof needs the SAME path)"
    ck: list[tuple[str, str, str]] = []
    if _all_headers(a) != _all_headers(b):
        if not cookies:
            return None, "headers differ (this proof needs identical headers, identity headers included)"
        got, why = _cookie_diff(a, b)
        if got is None:
            return None, why
        ck = got
    pa, pb = _params_of(a), _params_of(b)
    if pa.keys() != pb.keys():
        return None, "the parameter names differ"
    changed = [k for k in pa if pa[k] != pb[k]] + ["cookie:" + n for n, _x, _y in ck]
    if len(changed) != 1:
        return None, (f"{len(changed)} parameters differ ({', '.join(changed) or 'none'}): exactly ONE parameter "
                      f"value may change" + (" (in a cookie or in the query / body, not in two places)"
                                             if cookies else ""))
    k = changed[0]
    if ck:
        return (k, _cookie_plain(ck[0][1]), _cookie_plain(ck[0][2])), ""
    return (k, " ".join(pa[k]), " ".join(pb[k])), ""


def _cookie_plain(raw: str) -> str:
    """A cookie value as the application reads it: percent-escapes decoded ONCE (what PHP, Express' cookie-parser,
    Rails, ... do; '+' stays '+', as everywhere but PHP; no second decoding: no framework decodes a cookie twice)."""
    return unquote(raw) if re.search(r"%[0-9A-Fa-f]{2}", raw) else raw


def identity_only_variant(a, b) -> tuple[Optional[str], str]:
    """(description, reason): ``b`` is the same request as ``a`` (method, URL, body byte-identical, same other
    headers) and differs only in Cookie / Authorization / identity headers."""
    if str(a["method"]).upper() != str(b["method"]).upper() or str(a["url"]) != str(b["url"]) \
            or (a["req_body"] or b"") != (b["req_body"] or b""):
        return None, "method, URL and body must be byte-identical (only the identity may differ)"
    ha, hb = _headers_of(a), _headers_of(b)
    rest = lambda h: sorted((k.lower(), v) for k, v in h if k.lower() not in IDENTITY_HEADERS  # noqa: E731
                            and k.lower() not in _DERIVED_HEADERS)
    if rest(ha) != rest(hb):
        return None, "headers other than Cookie / Authorization / identity headers differ"
    def ident(h) -> dict[str, str]:         # HTTP/2 sends one Cookie header per cookie: together they are the identity
        out: dict[str, str] = {}
        for k, v in h:
            if (n := k.lower()) in IDENTITY_HEADERS:
                out[n] = f"{out[n]}; {v}" if n in out else v
        return out
    ia, ib = ident(ha), ident(hb)
    names = sorted(k for k in set(ia) | set(ib) if ia.get(k) != ib.get(k))
    if not names:
        return None, "the control is the same request as the exploit: it must use another identity (or none)"
    return "identity header(s) differ: " + ", ".join(n.title() for n in names), ""


def browser_of(row) -> str:
    """The User-Agent of a request."""
    return next((v for k, v in _headers_of(row) if k.lower() == "user-agent"), "")


def without_browser(row) -> dict:
    return {k: row[k] for k in row.keys()} | {"req_headers": json.dumps([h for h in _headers_of(row) if h[0].lower() != "user-agent"])}


def own_browsers(proof: dict, rows: dict) -> bool:
    """Does each identity of this access proof have a browser of its own? A hunt sends the session of an account with the User-Agent
    it was recorded with (``accounts.dressed``). Once the hunt is over its accounts are not known any more, but no other proof was
    recorded with a difference in it."""
    cid = proof.get("control_flow_id")
    return bool(proof["kind"] == "replay_marker" and not proof.get("reflection") and proof.get("owner_flow_id")
                and (accounts.mine() or cid and browser_of(rows[proof["flow_id"]]) != browser_of(rows[cid])))


def describe_diff(proof: dict, rows: dict) -> str:
    """Short text of how the control differs from the exploit request (for proof_result / the report)."""
    if not proof.get("control_flow_id"):
        return "no control: the exploit request carries no session (the owner's view without its session is the check)"
    a, b = rows[proof["flow_id"]], rows[proof["control_flow_id"]]
    if own_browsers(proof, rows):
        others = [what for what, r in (("control", b), ("owner", rows[proof["owner_flow_id"]])) if browser_of(r) != browser_of(a)]
        d, _ = identity_only_variant(without_browser(a), without_browser(b))
        return _scrub((d or "") + (f"; other User-Agent than the exploit: {', '.join(others)}" if others else ""))
    ch, _ = one_param_variant(a, b)
    if ch:
        return _scrub(f"parameter {ch[0]}: {ch[1]!r} -> {ch[2]!r}")
    d, _ = identity_only_variant(a, b)
    return _scrub(d or "")


def _plain_values(row, pname: str) -> list[str]:
    """The value of parameter ``pname`` (a name of ``_params_of``, or ``cookie:<name>``) as the application reads it:
    a cookie percent-decoded once (``_cookie_plain``); query / form values
    URL-decoded, a JSON string unquoted, an opaque body (XML, text) with its entities decoded; then percent-escapes
    left in it decoded up to twice (a double-encoded payload). A list: a parameter sent several times (id=1&id=5, a
    JSON array) has several values."""
    kind, _, name = pname.partition(":")
    if kind == "cookie":            # see _cookie_plain: decoded once, not up to twice
        return [_cookie_plain(next((v for k, v in (_cookies_of(row) or []) if k == name), ""))]
    vals: list[str] = []
    if pname == "body":
        vals = [unescape((row["req_body"] or b"").decode("utf-8", "replace"))]
    else:
        if kind == "query":
            vals = [v for k, v in parse_qsl(urlsplit(str(row["url"])).query, keep_blank_values=True) if k == name]
        else:
            body = row["req_body"] or b""
            ctype = next((v for k, v in _headers_of(row) if k.lower() == "content-type"), "")
            bkind, _n = _body_params(ctype, body)
            btext = body.decode("utf-8", "replace")
            if bkind == "form":
                vals = [v for k, v in parse_qsl(btext, keep_blank_values=True) if k == name]
            elif bkind == "json":
                for k, v in _json_leaves(json.loads(btext)):
                    if k == name:
                        j = json.loads(v)
                        vals.append(j if isinstance(j, str) else v)
    for _ in range(2):
        vals = [unquote(v) if re.search(r"%[0-9A-Fa-f]{2}", v) else v for v in vals]
    return vals


def _plain_value(row, pname: str) -> str:
    """``_plain_values`` as one text, a value per line."""
    return "\n".join(_plain_values(row, pname))


def _shown(pname: str, value: str, orig: Optional[str]) -> str:
    """``value`` for a reason / approval text. A cookie's original value may be a session token: for ``cookie:``
    parameters the start ``value`` shares with the original is shown as '…' (the condition added to it stays)."""
    value, orig = accounts.shown(value, None), orig and accounts.shown(orig, None)
    if pname.startswith("cookie:") and orig:
        n = len(os.path.commonprefix([value, orig]))
        if n:
            return "…" + value[n:]
    return value


def _set_cookie(row, name: str, raw: str) -> Optional[dict]:
    """A copy of ``row`` whose cookie ``name`` has the raw value ``raw``: only the characters of that value in the
    Cookie header change; every other cookie, every separator, every other header stays byte for byte."""
    ch = _cookie_header(row)
    if ch is None:
        return None
    idx, value = ch
    span = next(((s, e) for n, s, e in _cookie_spans(value) if n == name), None)
    if span is None:
        return None
    hs = [[k, v] for k, v in _headers_of(row)]
    hs[idx][1] = value[:span[0]] + raw + value[span[1]:]
    return dict(row, req_headers=json.dumps(hs))


# -- state_change: binding ---------------------------------------------------------------------------------------
# The session identity of a request. CSRF tokens are not part of it (they rotate per page and a read has none).
SESSION_HEADERS = IDENTITY_HEADERS - {"x-csrf-token", "x-xsrf-token"}


def _session_identity(row, without: Optional[str] = None) -> dict[str, Any]:
    """The session headers of a request (a Cookie header as the set of its cookies). ``without``: a cookie left out
    (the cookie a differential / timing proof injects into is its parameter, not its session)."""
    out: dict[str, Any] = {}
    for k, v in _headers_of(row):
        n = k.lower()
        if n in SESSION_HEADERS:
            if n == "cookie":
                cs = frozenset(x.strip() for x in v.split(";") if x.strip()
                               and (without is None or x.split("=", 1)[0].strip() != without))
                if cs or without is None:
                    out[n] = cs | out.get(n, frozenset())       # HTTP/2: one header per cookie
            else:
                out[n] = f"{out[n]}, {v}" if n in out else v
    return out


_LOGIN_HEADERS = ("authorization", "x-auth-token", "x-access-token", "x-session-id", "x-session")
_GATE_HEADERS = ("x-api-key", "proxy-authorization")
_USER_HEADERS = ("x-user", "x-user-id", "x-userid", "x-forwarded-user", "x-remote-user")
# cookie names that hold a login ("sid" but not sidebar / inside; not a CSRF or anti-forgery cookie)
_LOGIN_COOKIE = re.compile(r"sess|sid(?!e)|auth|token|jwt|logged_?in|remember|applicationcookie|aspnetcore\.cookies", re.I)
# ... nor one that counts visitors (a firewall, analytics, chat, payment script): one browser keeps it for every account
_NO_LOGIN_COOKIE = re.compile(r"csrf|xsrf|forgery|^visid_incap|^ai_session$|^_hjSess|^__stripe_sid$|"
                              r"^intercom-session-|^aws-waf-token$|^AMP_TOKEN$", re.I)
# may name the browser instead of the user, and a cookie that names the user
_DEVICE_COOKIE = re.compile(r"device|visitor|guest|anon|browser|track", re.I)
_USER_COOKIE = re.compile(r"(?:.*[_.-])?(?:user|uid|user_?id|user_?name|login|member|member_?id|identity)", re.I)
_FLAG = re.compile(r"|0|1|true|false|yes|no|on|off", re.I)


def _login_cookies(ident: dict[str, Any]) -> dict[str, str]:
    """name=value -> name of the cookies of a session identity that hold a login, by their name."""
    out = {}
    for c in ident.get("cookie") or ():
        name, _, value = c.partition("=")
        name = name.strip()
        if _LOGIN_COOKIE.search(name) and not _NO_LOGIN_COOKIE.search(name) and value and (
                re.search(r"sess|sid", name, re.I) or not _FLAG.fullmatch(value.strip())):
            out[c] = name
    return out


def _apart(people: list[dict[str, Any]], device: bool) -> bool:
    """Whether all three (or more) session identities carry one login cookie (``device`` false: or a cookie / header
    that names the user) under the same name, each with another value: then a value they all share separates nobody."""
    def ids(ident) -> dict[str, str]:
        out = {n: c for c, n in _login_cookies(ident).items() if not _DEVICE_COOKIE.search(n)}
        if not device:
            out |= {n: c for c in ident.get("cookie") or () if _USER_COOKIE.fullmatch(n := c.partition("=")[0].strip())
                    and not _DEVICE_COOKIE.search(n)}
            out |= {h: ident[h] for h in _USER_HEADERS if ident.get(h)}
        return out
    each = [ids(i) for i in people]
    return len(each) > 2 and any(len({e.get(n) for e in each} - {None}) == len(each) for n in each[0])


def shared_login(a, b, without: Optional[str] = None, people: Iterable = ()) -> Optional[str]:
    """What shows that requests ``a`` and ``b`` were sent with the SAME login although their session identities differ
    (one session with another language or workspace cookie), None when nothing does. HTTP Basic credentials and an
    X-Api-Key (often a gate in front of the whole site) and a header that names a user count only when no login cookie
    or header differs. ``people``: the requests of all identities of the proof. What all of them share is a gate, or the
    cookie of the one browser they used, when something else tells each from the others (``_apart``)."""
    ia, ib = _session_identity(a, without), _session_identity(b, without)
    who = [_session_identity(r, without) for r in people]
    same = [h for h in _LOGIN_HEADERS if ia.get(h) and ia.get(h) == ib.get(h)]
    gates = [h for h in same if h == "authorization" and ia[h].lower().startswith("basic")]
    ca, cb = _login_cookies(ia), _login_cookies(ib)
    if (h := next((h for h in same if h not in gates), None)):
        return f"the same {h.title()} header"
    both = {c for c in ca.keys() & cb.keys() if not (_DEVICE_COOKIE.search(ca[c]) and _apart(who, True)
                                                    and all(c in _login_cookies(i) for i in who))}
    if both:
        return f"the same cookie {_scrub(sorted(ca[c] for c in both)[0])}"
    gates += [h for h in _GATE_HEADERS if ia.get(h) and ia.get(h) == ib.get(h)]
    weak = [h for h in gates if not (all(i.get(h) == ia[h] for i in who) and _apart(who, False))]
    weak += [h for h in _USER_HEADERS if ia.get(h) and ia.get(h) == ib.get(h)]
    if weak and ca.keys() == cb.keys() and all(ia.get(h) == ib.get(h) for h in _LOGIN_HEADERS + _GATE_HEADERS):
        return f"the same {weak[0].title()} header"
    return None


def _inserted(orig: str, value: str) -> Optional[str]:
    """The one piece that was added to ``orig`` to make ``value`` (None when it is not ``orig`` with one piece added)."""
    p = len(os.path.commonprefix([orig, value]))
    end = len(value) - (len(orig) - p)
    return value[p:end] if end > p and value[end:] == orig[p:] else None


def _filled(a: Any, b: Any, prefix: str = "") -> list[tuple[str, str]]:
    """The leaves (as ``_json_leaves`` names them) of JSON value ``a`` that are an empty object / list where ``b`` has
    members at the same place: the members are the difference ({"roles": []} vs {"roles": ["admin"]} is ONE parameter
    added), not the emptiness as well."""
    if a == {} or a == []:
        return [(prefix.rstrip("."), json.dumps(a))] if isinstance(b, (dict, list)) and b else []
    if isinstance(a, dict) and isinstance(b, dict):
        return [x for k in a if k in b for x in _filled(a[k], b[k], f"{prefix}{k}.")]
    if isinstance(a, list) and isinstance(b, list):
        return [x for e, f in zip(a, b) for x in _filled(e, f, f"{prefix}[].")]
    return []


def _without_filled(params: dict[str, tuple], mine, other) -> dict[str, tuple]:
    """``params`` (``_params_of`` of request ``mine``) without the empty JSON containers that ``other`` fills."""
    ja, jb = (json.loads(r["req_body"].decode("utf-8", "replace")) for r in (mine, other))
    out = {k: list(v) for k, v in params.items()}
    for name, value in _filled(ja, jb):
        out["body:" + name].remove(value)
    return {k: tuple(v) for k, v in out.items() if v}


def state_param_diff(a, b) -> tuple[Optional[tuple[str, Optional[str], Optional[str]]], str]:
    """(change, reason): ``b`` (the control action) is ``a`` (the exploit action) with exactly ONE parameter value
    changed, or exactly ONE parameter added / removed (mass assignment: the extra parameter is absent in the
    control). Same method, scheme, host, port, the SAME path and ALL headers identical (identity headers
    included). -> ((name, value in a or None when absent, value in b or None when absent), "")."""
    sa, sb = _shape(a), _shape(b)
    if (sa["method"], sa["scheme"], sa["host"], sa["port"]) != (sb["method"], sb["scheme"], sb["host"], sb["port"]):
        return None, "method / scheme / host / port differ"
    if sa["segments"] != sb["segments"]:
        return None, "the paths differ (this proof needs the SAME path)"
    if _all_headers(a) != _all_headers(b):
        return None, "headers differ (this proof needs identical headers, identity headers included)"
    pa, pb = _params_of(a), _params_of(b)
    differ = lambda x, y: sorted(k for k in x.keys() | y.keys() if x.get(k) != y.get(k))      # noqa: E731
    diff = differ(pa, pb)
    if sa["body_kind"] == sb["body_kind"] == "json":       # in a query or a form, a={} and a.b=1 are two parameters
        fa, fb = _without_filled(pa, a, b), _without_filled(pb, b, a)
        if (rest := differ(fa, fb)):       # none: an empty element was added or removed, that is the difference
            pa, pb, diff = fa, fb, rest
    if len(diff) != 1:
        return None, (f"{len(diff)} parameters differ ({', '.join(diff) or 'none'}): exactly ONE parameter may change "
                      f"(a value, or the one parameter that is added / removed)")
    k = diff[0]
    return (k, " ".join(pa[k]) if k in pa else None, " ".join(pb[k]) if k in pb else None), ""


def describe_state_diff(a, b) -> str:
    ch, _ = state_param_diff(a, b)
    if not ch:
        return ""
    name, va, vb = ch
    if vb is None:
        return _scrub(f"parameter {name}: only in the exploit action ({va!r}), absent in the control")
    if va is None:
        return _scrub(f"parameter {name}: only in the control, absent in the exploit action")
    return _scrub(f"parameter {name}: {va!r} (exploit) vs {vb!r} (control)")


def _col(row, key: str):
    try:
        return row[key]
    except (KeyError, IndexError):
        return None


def plain_read(row) -> bool:
    """A GET / HEAD without a body: safe to replay once as a witness."""
    return str(row["method"]).upper() in ("GET", "HEAD") and not row["req_body"]
