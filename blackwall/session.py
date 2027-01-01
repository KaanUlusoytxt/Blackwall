"""Session handling (Burp "Settings → Sessions"): cookie jar, macros, session rules.

* **Cookie jar** — Set-Cookie headers seen by the proxy (and by Repeater/Intruder/
  macro responses) are recorded per domain/path. For the tools selected in the
  settings, matching jar cookies are merged into the outgoing Cookie header. Scans and
  other jobs read the jar and keep what they are given to themselves (``own_cookies``).
* **Macros** — a sequence of requests (e.g. GET /login → POST /login). Each step can
  extract values from its response with a regex (``csrf`` = ``name="csrf" value="([^"]+)"``);
  later steps may use them as ``{{csrf}}``. A macro keeps its own cookies (seeded
  from the jar), so concurrent Intruder requests never mix sessions.
* **Session rules** — for selected tools/hosts, run a macro before every request
  (``when: always``, e.g. a fresh CSRF token) or only when the response looks logged
  out (``when: invalid`` + a regex), then retry once. Extracted values update
  same-named parameters in the request (query, urlencoded, JSON, multipart) and
  fill ``{{name}}`` placeholders; macro cookies replace the request's cookies where they
  belong (domain, path, Secure), as in a browser.

Proxy Match & Replace lives in ``matchreplace.py``; these rules apply to the tools
(Repeater, Intruder) — the same split Burp uses.
"""
from __future__ import annotations

import asyncio
import contextlib
import email.utils
import json
import logging
import re
import threading
import time
from datetime import timezone
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, unquote_to_bytes, quote, unquote_plus

import httpx

from blackwall import regexcost
from blackwall.tools import HTTP_WS

TOOLS = ("repeater", "intruder", "race", "crawler", "discovery", "scanner")
WHEN = ("always", "invalid")
INVALID_WHERE = ("any", "body", "status", "location")


# -- settings ----------------------------------------------------------------
def _norm_list(value, lower: bool = True) -> list[str]:
    if isinstance(value, str):
        value = value.replace(",", " ").split()
    out = []
    for v in value or []:
        s = str(v).strip()
        s = s.lower() if lower else s
        if s and s not in out:
            out.append(s)
    return out


def normalize_rule(r: dict, strict: bool = False, spent: Optional[list[int]] = None) -> Optional[dict]:
    """``spent``: what the regexes of the rules before this one cost. Over the limit in sum (a project file with many
    costly ones) a stored regex is not compiled here, only by the regex worker, which has a time limit."""
    if not isinstance(r, dict):
        return None
    rule = {
        "enabled": bool(r.get("enabled", True)),
        "name": str(r.get("name") or "rule").strip() or "rule",
        "tools": [t for t in _norm_list(list(TOOLS) if r.get("tools") is None else r["tools"]) if t in TOOLS],
        "hosts": _norm_list(r.get("hosts")),
        "macro_id": int(r["macro_id"]) if str(r.get("macro_id") or "").isdigit() else None,
        "when": r.get("when") if r.get("when") in WHEN else "always",
        "invalid_where": r.get("invalid_where") if r.get("invalid_where") in INVALID_WHERE else "any",
        "invalid_regex": str(r.get("invalid_regex") or ""),
        "update_params": bool(r.get("update_params", True)),
    }
    if rule["invalid_regex"]:
        try:
            regexcost.check(rule["invalid_regex"])
            if spent is not None:
                spent[0] += regexcost.cost(rule["invalid_regex"])
            if strict or spent is None or spent[0] <= regexcost.MAX_COST:
                regexcost.compile(rule["invalid_regex"])
        except re.error as exc:
            if strict:
                raise ValueError(f"invalid regex {rule['invalid_regex']!r}: {exc}")
            rule["invalid_regex"] = ""
    if strict and rule["when"] == "invalid" and not rule["invalid_regex"]:
        raise ValueError(f"rule {rule['name']!r}: 'invalid' needs a regex that detects a logged-out response")
    return rule


def normalize_settings(data, strict: bool = False) -> dict:
    data = data if isinstance(data, dict) else {}
    jar = data.get("cookie_jar") if isinstance(data.get("cookie_jar"), dict) else {}
    spent = [0]
    rules = [normalize_rule(r, strict, spent) for r in data.get("rules") or []]
    return {
        "cookie_jar": {
            "enabled": bool(jar.get("enabled", True)),      # record cookies
            "from_proxy": bool(jar.get("from_proxy", True)),
            # Tools that SEND jar cookies. Empty by default: Repeater/Intruder send
            # exactly what you wrote unless you opt in (as in Burp).
            "tools": [t for t in _norm_list(jar.get("tools")) if t in TOOLS],
        },
        "rules": [r for r in rules if r],
    }


def _host(host: str) -> str:
    """One spelling per host (``config.canon_host``): the proxy hands over ``www.çiek.test``, httpx
    ``www.xn--iek-1la.test``. A name that has no such spelling stays as it is, in lower case."""
    from blackwall import config
    return config.canon_host(host) or (host or "").lower()


def host_match(host: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    from blackwall import config
    host = _host(host)
    patterns = [config.canon_entry(p) for p in patterns]
    return any(p == host or (p.startswith("*.") and (host == p[2:] or host.endswith(p[1:])))
               for p in patterns)


# -- cookies -----------------------------------------------------------------
MAX_COOKIE_AGE = 10 * 365 * 86400      # seconds; a longer Max-Age (a target may send any number) is cut to this


def set_cookies_of(resp: httpx.Response) -> list[str]:
    """The Set-Cookie values of a response as ``db.header_text``, so a value with non-ASCII bytes goes back
    to the server unchanged (``httpsend.header_bytes``)."""
    from blackwall import db
    return [db.header_text(v) for k, v in resp.headers.raw if k.lower() == b"set-cookie"]


def parse_set_cookie(header: str, req_host: str, req_path: str) -> Optional[dict]:
    """One Set-Cookie header -> cookie dict (``delete`` True when it expires it)."""
    parts = [p.strip(HTTP_WS) for p in header.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    name = name.strip(HTTP_WS)
    if not name:
        return None
    host = _host(req_host)
    cookie = {"name": name, "value": value.strip(HTTP_WS), "domain": host, "host_only": True,
              "path": None, "path_default": False, "expires": None, "delete": False, "secure": False}
    for attr in parts[1:]:
        k, _, v = attr.partition("=")
        k, v = k.strip(HTTP_WS).lower(), v.strip(HTTP_WS)
        if k == "domain" and v:
            d = _host(v.lstrip("."))
            # A server may only set cookies for its own domain or a parent of it.
            if host == d or host.endswith("." + d):
                cookie["domain"], cookie["host_only"] = d, False
        elif k == "path" and v.startswith("/"):
            cookie["path"] = v
        elif k == "secure":
            cookie["secure"] = True
        elif k == "max-age":
            try:
                age = int(v)
                cookie["expires"] = time.time() + max(-1, min(age, MAX_COOKIE_AGE))
                cookie["delete"] = age <= 0
            except ValueError:
                pass
        elif k == "expires" and cookie["expires"] is None:
            try:
                when = email.utils.parsedate_to_datetime(v)
                if when.tzinfo is None:         # no zone written: a cookie date is UTC (RFC 6265), not this computer's time
                    when = when.replace(tzinfo=timezone.utc)
                ts = when.timestamp()
                cookie["expires"] = ts
                cookie["delete"] = ts <= time.time()
            except (TypeError, ValueError, OverflowError, OSError):
                pass
    if cookie["path"] is None:
        # No Path attribute. RFC 6265 says "default-path" (the request path's directory),
        # but a pentest proxy sends the same name from many attack paths (/a/../b,
        # traversal, payload paths): one jar row per path piled up and the stale ones
        # won on specificity. Such a cookie is kept as ONE row per domain+name at "/"
        # (flagged path_default; newest wins) -- a superset of what a browser would send.
        cookie["path"], cookie["path_default"] = "/", True
    return cookie


def jar_store(conn, host: str, path: str, set_cookies: list[str]) -> None:
    from blackwall import config, db
    for header in set_cookies or []:
        c = parse_set_cookie(header, host, path)
        if c is None:
            continue
        old = config._unicode_host(c["domain"])      # the spelling older versions stored for the proxy's cookies
        if old != c["domain"]:
            db.jar_delete_cookie(conn, old, c["path"], c["name"], c["path_default"])
        if c["delete"]:
            db.jar_delete_cookie(conn, c["domain"], c["path"], c["name"], c["path_default"])
        else:
            db.jar_upsert(conn, c)


def _path_match(cookie_path: str, req_path: str) -> bool:
    req_path = (req_path or "/").split("?", 1)[0] or "/"
    cp = cookie_path or "/"
    return req_path == cp or req_path.startswith(cp if cp.endswith("/") else cp + "/") or cp == "/"


def pick_cookies(rows: list[dict], host: str, path: str) -> dict[str, dict]:
    """{name: row} of the cookies (jar rows / ``parse_set_cookie`` dicts) that belong to this host and path. Secure
    is not looked at here (``pick_for_url``)."""
    host = _host(host)
    now = time.time()
    picked: dict[str, tuple[tuple[float, int], dict]] = {}
    for c in rows:
        if c["expires"] is not None and c["expires"] <= now:
            continue
        dom = _host(c["domain"])
        ok = host == dom if c["host_only"] else (host == dom or host.endswith("." + dom))
        if not ok or not _path_match(c["path"], path):
            continue
        # Same name matched by several rows: the newest Set-Cookie wins (a stale row left by an
        # older version, e.g. "/my-account" from a Path-less cookie, must not shadow the fresh
        # one); on a tie the most specific path wins.
        key = (c.get("updated_at") or 0.0, len(c["path"] or "/"))
        if c["name"] not in picked or key > picked[c["name"]][0]:
            picked[c["name"]] = (key, c)
    return {n: c for n, (_, c) in picked.items()}


_own_lock = threading.Lock()
_OWN_MAX = 300          # a target can make up a new name in every answer


def own_cookies(client: httpx.AsyncClient) -> httpx.AsyncClient:
    """The requests of this client (one scan, crawl, discovery or probe job) leave the jar as it is: a target that hands
    out an anonymous session or logs out on some probe would replace the user's. What they are given is kept with the client
    and fills in what neither the request nor the jar has, where the job's tool uses the jar. The price: on a site that
    renews the session with every answer the job goes on with the old one (a session rule can log it in again)."""
    client._bw_own_cookies = []        # type: ignore[attr-defined]
    return client


_FORM_COOKIE = re.compile(r"(?i)csrf|xsrf|requestverification|antiforgery")


def _own_ranked(own: list[dict]) -> tuple[list[dict], list[dict]]:
    """The job's own cookies as (all of them, the CSRF ones). All rank below every cookie of the jar (``pick_cookies``: the
    newest wins), so they go only where the jar has none of that name for the URL. A CSRF cookie goes before the jar's: it
    belongs to the form the job was just given and says nothing about who is logged in."""
    return ([{**c, "updated_at": (c.get("updated_at") or 0.0) * 1e-12} for c in own],
            [c for c in own if _FORM_COOKIE.search(c["name"])])


def _own_rows(client) -> Optional[list[dict]]:
    return getattr(client, "_bw_own_cookies", None)


def takes_secure(url: httpx.URL) -> bool:
    """May a Secure cookie go to this URL? https, or this machine itself (loopback), as browsers do for a local lab."""
    from blackwall import config
    return url.scheme == "https" or config.is_loopback_host(url.host)


def pick_for_url(rows: list[dict], url: httpx.URL) -> dict[str, dict]:
    """``pick_cookies`` for a full URL: a Secure cookie never goes over plain http to another machine."""
    if not takes_secure(url):
        rows = [c for c in rows if not c.get("secure")]
    return pick_cookies(rows, url.host, url.path)


def jar_cookies_for(conn, host: str, path: str) -> list[tuple[str, str]]:
    from blackwall import db
    return [(n, c["value"]) for n, c in pick_cookies(db.jar_list(conn), host, path).items()]


def _row_key(c: dict) -> tuple:
    return _host(c["domain"]), c["path"], c["name"]


def _forget(rows: list[dict], c: dict) -> None:
    key = _row_key(c)
    rows[:] = [r for r in rows if _row_key(r) != key]


def remember_cookies(rows: list[dict], resp: httpx.Response) -> list[dict]:
    """Apply a response's Set-Cookie headers to ``rows`` (in place, one row per domain + path + name, as the jar
    keeps them). Returns the parsed cookies."""
    seen = []
    for header in set_cookies_of(resp):
        c = parse_set_cookie(header, resp.url.host, resp.url.path)
        if c is None:
            continue
        _forget(rows, c)
        if not c["delete"]:
            rows.append({**c, "updated_at": time.time()})
        seen.append(c)
    return seen


def _same_or_upgraded(a: httpx.URL, b: httpx.URL) -> bool:
    """Same origin, or the same host from http (80) to https (443): httpx's own rule for Authorization."""
    default = {"http": 80, "https": 443}
    pa, pb = a.port or default.get(a.scheme), b.port or default.get(b.scheme)
    if a.host != b.host:
        return False
    return (a.scheme, pa) == (b.scheme, pb) or (a.scheme, pa, b.scheme, pb) == ("http", 80, "https", 443)


class HopCookies:
    """The Cookie header of each hop of a followed redirect chain.

    * A cookie whose attributes are known (``req.extensions["bw_cookies"]``: jar and macro rows; and every
      Set-Cookie of the chain) goes where its domain, path and Secure allow.
    * A cookie only written in the request (the user typed it) has no known attributes: it stays on the origin it
      was written for (``_same_or_upgraded``), until the chain sets or deletes a cookie of that name there.
    """

    def __init__(self, req: httpx.Request) -> None:
        from blackwall import httpsend
        self._bytes = lambda s: httpsend.header_bytes([("", s)])[0][1]
        self.origin = req.url
        self.rows = [dict(r) for r in req.extensions.get("bw_cookies") or ()]
        known = {n: self._bytes(c["value"]) for n, c in pick_for_url(self.rows, req.url).items()}
        self.typed: list[tuple[str, bytes]] = []        # (name, the piece of the header as written)
        for k, v in req.headers.raw:
            if k.lower() != b"cookie":
                continue
            for piece in (p.strip() for p in v.split(b";")):
                name, _, value = piece.partition(b"=")
                n = name.strip().decode("latin-1")
                if piece and known.get(n) != value:
                    self.typed.append((n, piece))
        self.fresh: set[tuple] = set()                  # rows this chain set: they replace a typed cookie

    def observe(self, resp: httpx.Response) -> None:
        for c in remember_cookies(self.rows, resp):
            if not c["delete"]:
                self.fresh.add((c["domain"], c["path"], c["name"]))
            elif _same_or_upgraded(self.origin, resp.url) and _path_match(c["path"], resp.url.path):
                self.typed = [(n, p) for n, p in self.typed if n != c["name"]]

    def header_for(self, url: httpx.URL) -> bytes:
        picked = pick_for_url(self.rows, url)
        out: list[bytes] = []
        if _same_or_upgraded(self.origin, url):
            for n, piece in self.typed:
                c = picked.get(n)
                if c is None or (c["domain"], c["path"], n) not in self.fresh:
                    picked.pop(n, None)
                    out.append(piece)
        out += [self._bytes(n) + b"=" + self._bytes(c["value"]) for n, c in picked.items()]
        return b"; ".join(out)


# Tools whose request the user writes by hand: the jar fills in missing cookies but
# never overwrites one the user typed (an edited session cookie, a §payload§ in a
# cookie). Scanners and crawlers replay old requests, so there the jar wins.
# Replays that must test exactly the credentials they were given: the jar neither adds cookies to
# them nor learns from their responses (a low user's Set-Cookie would otherwise reach other tools).
NO_JAR_TOOLS = frozenset({"authz"})
USER_AUTHORED_TOOLS = {"repeater", "intruder", "race"}


# Internal marker a tool adds to say "this cookie carries my payload": the jar and
# macro re-logins must not overwrite it (the active scanner's cookie insertion
# points). Stripped before sending; never reaches the wire.
KEEP_COOKIE_HEADER = "x-blackwall-keep-cookie"


def pop_keep_cookies(headers: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], frozenset]:
    keep = frozenset(v.strip() for k, v in headers if k.lower() == KEEP_COOKIE_HEADER and v.strip())
    if not keep:
        return headers, keep
    return [(k, v) for k, v in headers if k.lower() != KEEP_COOKIE_HEADER], keep


def merge_cookies(headers: list[tuple[str, str]], cookies: list[tuple[str, str]],
                  keep_existing: bool = False, keep_names: frozenset | set = frozenset()) -> list[tuple[str, str]]:
    """Merge cookies into the Cookie header: same names are replaced (kept when
    ``keep_existing``, or when listed in ``keep_names``), new ones added. A replaced name that was written twice stays
    once (the second value would be the old session); a piece without a value (``flag``) stays as written."""
    if not cookies:
        return headers
    existing: list[tuple[Optional[str], str]] = []      # (name or None, the piece as written)
    for k, v in headers:
        if k.lower() == "cookie":
            for part in (p.strip(HTTP_WS) for p in v.split(";")):
                n, sep, _val = part.partition("=")
                if part:
                    existing.append((n if sep and n else None, part))
    new = {n: v for n, v in cookies}
    for n, _part in existing:
        if keep_existing or n in keep_names:
            new.pop(n, None)
    if not new:
        return headers
    replaced = set(new)
    merged = [f"{n}={new.pop(n)}" if n in new else part for n, part in existing if n not in replaced or n in new]
    merged += [f"{n}={v}" for n, v in new.items()]
    out = [(k, v) for k, v in headers if k.lower() != "cookie"]
    out.append(("Cookie", "; ".join(merged)))
    return out


# -- request rewriting ---------------------------------------------------------
_PLACEHOLDER = re.compile(r"\{\{([A-Za-z0-9_.-]+)\}\}")


def fill_placeholders(text: str, values: dict) -> str:
    return _PLACEHOLDER.sub(lambda m: str(values.get(m.group(1), m.group(0))), text)


_ENCODED = re.compile(r"(?=.*%)(?:[A-Za-z0-9._~*'()!+-]|%[0-9A-Fa-f]{2})+")


def _form_value(value) -> str:
    """A value for a query / form parameter. One that is URL-encoded already (taken from a link or a Location
    header) goes in as it is."""
    s = str(value)
    return s if _ENCODED.fullmatch(s) else quote(s, safe="")


def fill_urlencoded(s: str, values: dict) -> str:
    """``fill_placeholders`` for a query string or urlencoded body: a value inside ``name=...`` is URL-encoded (a
    ``+`` in a CSRF token would reach the server as a space). A placeholder that is a whole ``a=1&b=2`` piece or a
    name is filled as is."""
    quoted = {k: _form_value(v) for k, v in values.items()}

    def one(part: str) -> str:
        k, sep, v = part.partition("=")
        return fill_placeholders(k, values) + sep + fill_placeholders(v, quoted)
    return "&".join(one(p) for p in s.split("&"))


def fill_request(target: str, headers: list[tuple[str, str]], body: Optional[bytes],
                 values: dict) -> tuple[str, list[tuple[str, str]], Optional[bytes]]:
    """Fill ``{{name}}`` in a request's target (or URL), headers and body: URL-encoded in the query and in an
    urlencoded body, as is everywhere else."""
    base, qm, query = target.partition("?")
    target = fill_placeholders(base, values) + qm + (fill_urlencoded(query, values) if qm else "")
    headers = [(fill_placeholders(k, values), fill_placeholders(v, values)) for k, v in headers]
    if body:
        ctype = next((v.lower() for k, v in headers if k.lower() == "content-type"), "")
        fill = fill_urlencoded if "x-www-form-urlencoded" in ctype else fill_placeholders
        # surrogateescape: the bytes of an uploaded file next to the placeholder stay what they are
        body = fill(body.decode("utf-8", "surrogateescape"), values).encode("utf-8", "surrogateescape")
    return target, headers, body


def _replace_urlencoded(s: str, values: dict) -> str:
    def one(part: str) -> str:
        k, sep, _ = part.partition("=")
        name = unquote_plus(k)
        if sep and name in values:
            return f"{k}={_form_value(values[name])}"
        return part
    return "&".join(one(p) for p in s.split("&"))


_JSON_WS = re.compile(r"[ \t\n\r]*")
_JSON_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


def _json_like(old, new) -> str:
    """``new`` as JSON text in place of the member value ``old``: an extracted value is text, but where a number (or true /
    false) stood, one that reads as such is written without quotes."""
    if isinstance(new, str) and (new in ("true", "false") if isinstance(old, bool)
                                 else isinstance(old, (int, float)) and _JSON_NUMBER.fullmatch(new)):
        return new
    return json.dumps(new)


def _replace_json(text: str, values: dict) -> Optional[str]:
    """``text`` with the values of the named top-level members replaced and every other character as written
    (duplicate keys, ``1.10``, ``1e999``, spacing). None when it is no JSON object with such a member."""
    obj = json.loads(text)
    if not isinstance(obj, dict) or not any(k in obj for k in values):
        return None
    value, out, last = json.JSONDecoder(), [], 0
    at = _JSON_WS.match(text, _JSON_WS.match(text).end() + 1).end()       # behind "{"
    while text[at] != "}":
        key, at = json.decoder.scanstring(text, at + 1)
        start = _JSON_WS.match(text, _JSON_WS.match(text, at).end() + 1).end()       # behind ":"
        old, end = value.raw_decode(text, start)
        if key in values:              # every member of that name: no old token stays behind
            out += [text[last:start], _json_like(old, values[key])]
            last = end
        at = _JSON_WS.match(text, end).end()
        if text[at] == ",":
            at = _JSON_WS.match(text, at + 1).end()
    return "".join([*out, text[last:]])


def update_params(url: str, headers: list[tuple[str, str]], body: Optional[bytes],
                  values: dict) -> tuple[str, Optional[bytes]]:
    """Set same-named parameters (query, urlencoded, JSON top level, multipart) to ``values``."""
    if not values:
        return url, body
    base, qm, rest = url.partition("?")
    if qm:
        query, hm, frag = rest.partition("#")
        url = base + "?" + _replace_urlencoded(query, values) + (hm + frag if hm else "")
    if not body:
        return url, body
    ctype = next((v.lower() for k, v in headers if k.lower() == "content-type"), "")
    text = body.decode("utf-8", "surrogateescape")      # bytes that are no UTF-8 (an uploaded file) come back as they are
    if "json" in ctype or text.lstrip().startswith("{"):
        try:
            new = _replace_json(text, values)
            if new is not None:
                return url, new.encode("utf-8", "surrogateescape")
        except ValueError:
            pass
    if "multipart/form-data" in ctype:
        for name, val in values.items():
            text = re.sub(
                r'((?<!file)name="' + re.escape(name) + r'"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)[^\r\n]*',
                lambda m: m.group(1) + str(val), text)
        return url, text.encode("utf-8", "surrogateescape")
    if "=" in text and "\n" not in text.strip():
        return url, _replace_urlencoded(text, values).encode("utf-8", "surrogateescape")
    return url, body


def response_text(resp: httpx.Response) -> str:
    head = "\r\n".join(f"{k}: {v}" for k, v in resp.headers.multi_items())
    return f"HTTP/1.1 {resp.status_code} {resp.reason_phrase}\r\n{head}\r\n\r\n{resp.text}"


def is_invalid(rule: dict, resp: httpx.Response, notes: Optional[list] = None) -> bool:
    """Does the response match the rule's ``invalid_regex``? After followed redirects every response of the chain is
    tested (a dead session mostly shows in a 302 to the login page), except for "body": the last one only. The match
    is time-limited; a timeout counts as "valid" and is reported in ``notes`` when given."""
    from blackwall import payloads
    rx = rule.get("invalid_regex")
    if not rx:
        return False
    where = rule.get("invalid_where", "any")
    for r in [resp] if where == "body" else [*resp.history, resp]:
        if where == "status":
            subject = str(r.status_code)
        elif where == "location":
            subject = r.headers.get("location", "")
        elif where == "body":
            subject = r.text
        else:
            subject = response_text(r)
        try:
            match, timed_out = payloads.regex_search(rx, subject)
        except re.error as exc:             # a stored one that was not compiled before (``normalize_rule``)
            if notes is not None:
                notes.append(f"rule '{rule.get('name', '?')}': invalid_regex is not a valid regex ({exc}); session treated as valid")
            return False
        if match is not None:
            return True
        if timed_out:
            if notes is not None:
                notes.append(f"rule '{rule.get('name', '?')}': invalid_regex hit the time limit; session treated as valid")
            return False
    return False


# -- macros --------------------------------------------------------------------
def normalize_macro(m: dict) -> dict:
    steps = []
    for s in (m or {}).get("steps") or []:
        if not isinstance(s, dict) or not str(s.get("request_text") or "").strip():
            continue
        extracts = []
        for e in s.get("extracts") or []:
            if isinstance(e, dict) and str(e.get("name") or "").strip() and e.get("regex"):
                try:
                    regexcost.compile(e["regex"])
                except re.error as exc:
                    raise ValueError(f"invalid extract regex {e['regex']!r}: {exc}")
                extracts.append({"name": str(e["name"]).strip(), "regex": str(e["regex"])})
        steps.append({
            "scheme": "http" if s.get("scheme") == "http" else "https",
            "host": str(s.get("host") or "").strip(),
            "port": int(s.get("port") or 0),
            "request_text": str(s["request_text"]),
            "follow_redirects": bool(s.get("follow_redirects", False)),
            # A urlencoded form step that the server rejects (status >= 400) is sent again
            # with the same fields as a JSON object (login forms posted by JS, jsonSubmit).
            "json_fallback": bool(s.get("json_fallback", False)),
            "extracts": extracts,
        })
    return {"name": str((m or {}).get("name") or "macro").strip() or "macro", "steps": steps}


# A field for a password, by name: form (also a[b]), JSON (also inside a string), multipart, XML; Turkish and a few other languages.
_PASSWORD_FIELD = re.compile(
    rb"(?:(?i:passw|passphrase|passcode|mot_?de_?passe|pwd|parola|sifre|\xc5\x9fifre|contrase|senha|kennwort"
    rb"|(?:\b|(?:user|usr|login|account|admin|my|new)_)pass\b)|(?:user|login|account|admin|my|new)Pass\b)"
    rb"[\w\].\x80-\xff-]{0,64}\\?[\"']?\s*(?:[=:>]|\r?\n)")
_PASSWORD_INPUT = re.compile(r"(?i)<input\b[^>]{0,500}?\btype\s*=\s*[\"']?password")


def _sends_password(body) -> bool:
    return bool(_PASSWORD_FIELD.search(unquote_to_bytes(body or b"")))


def _refused(resp: httpx.Response) -> bool:
    """A login that was refused, as far as one can see: an error status, or a page with a password field again."""
    return resp.status_code >= 400 or bool(_PASSWORD_INPUT.search(resp.text))


def run_macro(macro: dict, *, verify_tls: bool = False, timeout: float = 20.0,
              target: Optional[str] = None, should_send: Optional[Callable[[], bool]] = None) -> dict:
    """Run every step; returns {"values", "cookies", "cookie_rows", "steps", "ok"}.

    Cookies are kept per run (seeded from the jar) and also written back to the jar while it records cookies. Each goes only to the steps
    (and later to the tool's request) its domain, path and Secure allow; ``cookie_rows`` are the cookies the run
    set with those attributes, ``cookies`` their plain name -> value view. ``session_rows`` adds the jar's cookies the
    steps were sent with: a login may keep the session id it was given, without setting it again. ``login``: a step sent a
    password and was not refused (``_refused``), so the run is a login and not, say, a request for a CSRF token.
    ``target`` is the host (``host[:port]``) of the request that triggered the macro:
    ``{{host}}`` in a step's host field or Host header becomes it, so one login macro
    serves every host a rule matches (e.g. each new ``*.web-security-academy.net`` lab).
    It only fills the macro's own requests, never the tool's request.

    Run for an agent's call or job, every request a step really sends (redirect hops and the JSON retry included)
    is charged to that agent's request budget (``agentpolicy.charge_extra``). A request that does not fit is not
    sent and ``agentpolicy.BudgetExceeded`` is raised to the caller: the tool's own request is not sent with a
    half-done login (an "always" rule's refusal gives back the one request the tool's call was charged for up
    front, ``send_sync``), and the refusal shows where the tool reports errors (flow error, crawl page error).

    ``should_send`` (a job's "still running") is asked right before every request goes out, redirect hops included:
    False raises ``httpsend.SendCancelled``. The same after a project switch, for a run started before it.
    """
    from blackwall import agentpolicy, config, db, httpsend, netguard, payloads, project, ratelimit, tools
    charged = [0]
    record = config.load()["session"]["cookie_jar"]["enabled"]
    generation = project.begun()

    def scope_hook(request: httpx.Request) -> None:      # runs after the rate-limit wait
        if (should_send is not None and not should_send()) or project.generation() != generation:
            raise httpsend.SendCancelled("cancelled before the macro's request was sent")
        host = request.url.host
        if netguard.agent_ctx.get():
            # a macro run for an agent's request / job: the STRICT scope (no defined scope = nothing), like the
            # agent's own requests. The connect-time check of netguard does not see the target when the step
            # goes through an upstream proxy, so the name is judged here.
            if not config.host_in_strict_scope(host):
                raise config.OutOfScope(f"{config.BLOCKED_REASON}: {host} (agent: strict scope)")
            agentpolicy.charge_extra("session_macro")      # raises when the budget is spent: not sent
            charged[0] += 1
            return
        config.enforce_scope(host)

    values: dict[str, str] = {}
    builtins = {"host": target} if target else {}
    cookies: list[dict] = []          # rows this run set
    sent: set[tuple] = set()          # keys of the jar's rows the steps sent
    login = False                     # a step sent a password and was not refused
    steps_out: list[dict] = []
    conn = db.connect()
    asks = ratelimit.should_send.set(should_send)      # a cancelled job's step does not wait for its slot either
    try:
        known = db.jar_list(conn)     # the jar's rows, updated with what the run sets
        with httpx.Client(verify=verify_tls, timeout=timeout,
                          event_hooks={"request": [scope_hook]}) as client:
            for i, step in enumerate(macro.get("steps") or []):
                info: dict[str, Any] = {"index": i, "status": None, "url": None,
                                        "error": None, "extracted": {}}
                steps_out.append(info)
                try:
                    fill = {**builtins, **values}
                    method, path, headers, body = tools.parse_request(tools.tidy_request_line(step["request_text"]))
                    method = fill_placeholders(method, fill)
                    path, headers, body = fill_request(path, headers, body, fill)
                    host = fill_placeholders(step["host"], fill) or tools.host_header(headers)
                    if "{{host}}" in host:
                        raise ValueError("{{host}} needs a target: run the macro from a session rule, "
                                         "or give a target host to the test")
                    url = tools.resolve_url(step["scheme"], host, step["port"], path)
                    info["url"] = url
                    mine = pick_for_url(known, httpx.URL(url))
                    sent |= {_row_key(c) for c in mine.values()}
                    headers = merge_cookies(headers, [(n, c["value"]) for n, c in mine.items()])
                    req, _ = httpsend.build_request(client, method=method, url=url,
                                                    headers=headers, body=body, tool="macro")
                    req.extensions["bw_cookies"] = known
                    resp = httpsend.send_sync(client, req, step["follow_redirects"])
                    if (step.get("json_fallback") and resp.status_code >= 400 and body
                            and "x-www-form-urlencoded" in next((v for k, v in headers if k.lower() == "content-type"), "").lower()):
                        as_json = json.dumps(dict(parse_qsl(body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body),
                                                     keep_blank_values=True)))
                        jheaders = [(k, v) for k, v in headers if k.lower() not in ("content-type", "content-length")]
                        jheaders.append(("Content-Type", "application/json"))
                        req, _ = httpsend.build_request(client, method=method, url=url, headers=jheaders,
                                                        body=as_json.encode(), tool="macro")
                        req.extensions["bw_cookies"] = known
                        resp = httpsend.send_sync(client, req, step["follow_redirects"])
                        info["json_fallback"] = True
                    got = [(r, sc) for r in [*resp.history, resp] if (sc := set_cookies_of(r))]
                    same = not project.changed(generation)
                    if same and record and got:
                        with project.storing(conn, generation) as same:
                            for r, sc in got:
                                jar_store(conn, r.url.host, r.url.path, sc)
                    if not same:                                # the jar is another project's now
                        raise httpsend.SendCancelled("cancelled: the project was changed")
                    for r, _ in got:
                        remember_cookies(known, r)
                        remember_cookies(cookies, r)
                    client.cookies.clear()  # cookies are managed explicitly above
                    info["status"] = resp.status_code
                    if _sends_password(body):
                        login = not _refused(resp)
                    told = [n for n in (httpsend.redirect_note(resp), resp.extensions.get("bw_stream_note")) if n]
                    if told:
                        info["note"] = "; ".join(told)
                    subject = response_text(resp)
                    timed_out = []
                    for ex in step["extracts"]:
                        val, slow = payloads.extract_ex(ex["regex"], subject)
                        if val is not None:
                            values[ex["name"]] = val
                        elif slow:
                            timed_out.append(ex["name"])
                        info["extracted"][ex["name"]] = val
                    if timed_out:
                        info["error"] = f"extract regex hit the time limit: {', '.join(timed_out)}"
                        break
                except (agentpolicy.BudgetExceeded, httpsend.SendCancelled) as exc:
                    agentpolicy.audit_extra("session_macro", macro.get("name") or "macro", charged[0],
                                            str(exc) if isinstance(exc, agentpolicy.BudgetExceeded) else None)
                    raise
                except Exception as exc:  # noqa: BLE001
                    info["error"] = f"{type(exc).__name__}: {exc}"
                    break
    finally:
        ratelimit.should_send.reset(asks)
        conn.close()
    if netguard.agent_ctx.get():
        agentpolicy.audit_extra("session_macro", macro.get("name") or "macro", charged[0])
    ok = all(s["error"] is None for s in steps_out) and all(
        v is not None for s in steps_out for v in s["extracted"].values())
    return {"values": values, "cookies": {c["name"]: c["value"] for c in cookies}, "cookie_rows": cookies,
            "session_rows": _session_rows(known, sent, cookies), "login": login,
            "steps": steps_out, "ok": ok}


def _session_rows(known: list[dict], sent: set[tuple], cookies: list[dict]) -> list[dict]:
    """``cookies`` (what the run set) and the jar's session cookies its steps sent. Another cookie of the jar (role, theme)
    is no login: the one the user typed stays. When no name looks like a session, any of them may be it."""
    from blackwall import passive
    mine = {_row_key(c) for c in cookies}
    kept = [c for c in known if _row_key(c) in sent - mine]
    return [c for c in known if _row_key(c) in mine] + ([c for c in kept if passive._is_session_cookie(c["name"])] or kept)


# -- the session-aware send path -------------------------------------------------
def _hunt() -> bool:
    """Is a hunt's call in progress? Its requests take nothing from the user's jar, rules and macros, and add nothing to
    the jar (``agentpolicy.accounts``)."""
    from blackwall import agentpolicy
    return agentpolicy.accounts.mine() is not None


def active_rules(cfg: dict, tool: str, host: str) -> list[dict]:
    if _hunt():
        return []
    return [r for r in cfg["session"]["rules"]
            if r["enabled"] and tool in r["tools"] and host_match(host, r["hosts"])]


def jar_applies(cfg: dict, tool: str, jar: Optional[bool] = None) -> bool:
    """Does the jar add cookies to this request? ``jar`` is the per-request choice
    (Repeater tab / Intruder checkbox); None falls back to the global tool list."""
    if tool in NO_JAR_TOOLS or _hunt():
        return False
    return tool in cfg["session"]["cookie_jar"]["tools"] if jar is None else bool(jar)


def apply_jar(cfg: dict, tool: str, url: str, headers: list[tuple[str, str]], jar: Optional[bool] = None):
    """Jar cookies only (no macros): missing cookies are added, typed ones are kept.
    Returns (headers, notes). Used by tools that bypass send_sync (Race)."""
    notes: list[str] = []
    _u, headers, _b = _prepare(cfg, tool, url, headers, None, [], notes, jar=jar)
    return headers, notes


_MACRO_COOKIES = "macro cookies"        # how the note about cookies of the request that a macro set too begins


def _cookie_values(headers: list[tuple[str, str]]) -> dict[str, str]:
    return {n: val for k, v in headers if k.lower() == "cookie"
            for n, sep, val in (p.strip(HTTP_WS).partition("=") for p in v.split(";")) if sep and n}


def _attempt_notes(notes: list[str], attempt: int, got: list[str]) -> None:
    """The notes ``_prepare`` made for one attempt. The retry repeats those of the first; only what its macro did to the
    request's cookies is new."""
    notes += got if attempt == 0 else [n for n in got if n.startswith(_MACRO_COOKIES) and n not in notes]


def _prepare(cfg, tool, url, headers, body, macro_results: list[dict], notes: list[str],
             keep: frozenset = frozenset(), jar: Optional[bool] = None, known: Optional[list] = None,
             payload_cookies: frozenset = frozenset(), own: Optional[list] = None):
    """The tool's request with macro values, jar cookies and macro cookies applied: (url, headers, body). ``own``: the
    cookies the job itself was given (``own_cookies``). ``known``
    (a list) receives the cookie rows a redirect hop of this request may need (``HopCookies``). ``payload_cookies``: names
    a macro's cookie does not replace (an Intruder payload is in them)."""
    from blackwall import db
    for res in macro_results:
        vals = res["values"]
        if vals:
            if res.get("update_params", True):
                url, body = update_params(url, headers, body, vals)
            url, headers, body = fill_request(url, headers, body, vals)
    u = httpx.URL(url)
    written = _cookie_values(headers)       # before the jar and the macros
    macro_rows = [c for res in macro_results for c in res.get("cookie_rows") or ()]
    withheld: set[str] = set()        # Secure cookies this plain http request goes without
    if not takes_secure(u):
        withheld = {n for n, c in pick_cookies(macro_rows, u.host, u.path).items() if c.get("secure")}
    if jar_applies(cfg, tool, jar):
        conn = db.connect()
        try:
            cookies = jar_cookies_for(conn, u.host, u.path)
            rows = db.jar_list(conn)
        finally:
            conn.close()
        if not takes_secure(u):      # the jar pick does not look at Secure
            macro_secure = withheld      # an older plain row of the jar does not stand in for a fresh login's cookie
            withheld = {n for n, c in pick_cookies(rows + macro_rows, u.host, u.path).items() if c.get("secure")}
            cookies = [(n, c["value"]) for n, c in pick_for_url(rows, u).items() if n not in macro_secure]
        if own:
            low, forms = _own_ranked(own)
            picked = dict(cookies)
            for name, c in pick_for_url(low, u).items():
                if name not in withheld and name not in written:
                    picked.setdefault(name, c["value"])
            for name, c in pick_for_url(forms, u).items():
                if name not in withheld and name not in written:
                    picked[name] = c["value"]
            cookies = list(picked.items())
            rows = rows + low           # all of them: a redirect may lead to where the others belong
        if known is not None:
            known += rows
        if cookies:
            mine = tool in USER_AUTHORED_TOOLS
            typed = {n for k, v in headers if k.lower() == "cookie"
                     for n, sep, _ in (p.strip(HTTP_WS).partition("=") for p in v.split(";")) if sep}
            headers = merge_cookies(headers, cookies, keep_existing=mine, keep_names=keep)
            used = [n for n, _ in cookies if not ((mine or n in keep) and n in typed)]
            kept = [n for n, _ in cookies if (mine or n in keep) and n in typed]
            if used:
                notes.append(f"cookie jar: {', '.join(used)}")
            if kept:
                notes.append(f"cookie jar: kept your {', '.join(kept)}")
    from_macro: dict[str, str] = {}
    for res in macro_results:
        rows = res.get("cookie_rows")       # always there from run_macro; a hand-made result may give plain pairs
        mine = list(res["cookies"].items()) if rows is None else \
            [(n, c["value"]) for n, c in pick_for_url(rows, u).items()]
        from_macro.update(mine)
        headers = merge_cookies(headers, mine, keep_names=keep | payload_cookies)
    if both := [n for n, v in from_macro.items() if n in written and written[n] != v]:
        now = _cookie_values(headers)
        if gone := [n for n in both if now.get(n) != written[n]]:
            notes.append(f"{_MACRO_COOKIES}: replaced your {', '.join(gone)}")
        if kept := [n for n in both if now.get(n) == written[n]]:
            notes.append(f"{_MACRO_COOKIES}: kept your {', '.join(kept)}")
    withheld -= {p.strip(HTTP_WS).partition("=")[0] for k, v in headers if k.lower() == "cookie" for p in v.split(";")}
    if withheld:       # not a "cookie jar: " note: the MCP tools read those as the cookies that were added
        notes.append(f"Secure cookie not sent over plain http: {', '.join(sorted(withheld))}")
    if known is not None:
        for c in macro_rows:
            _forget(known, c)
            known.append(c)
    return url, headers, body


def _macro_for(rule: dict) -> Optional[dict]:
    from blackwall import db
    if rule["macro_id"] is None:
        return None
    conn = db.connect()
    try:
        return db.macro_get(conn, rule["macro_id"])
    finally:
        conn.close()


def _target_of(url: str) -> str:
    """``host[:port]`` of the tool's request — what ``{{host}}`` means in a rule's macro."""
    u = httpx.URL(url)
    host = f"[{u.host}]" if ":" in u.host else u.host
    return host + (f":{u.port}" if u.port else "")


def _run_rule_macros(rules: list[dict], notes: list[str], verify_tls: bool, target: Optional[str] = None,
                     should_send: Optional[Callable[[], bool]] = None) -> list[dict]:
    results = []
    for rule in rules:
        macro = _macro_for(rule)
        if macro is None:
            notes.append(f"rule '{rule['name']}': macro not found")
            continue
        res = run_macro(macro, verify_tls=verify_tls, target=target, should_send=should_send)
        res["update_params"] = rule["update_params"]
        shown = ", ".join(f"{k}={str(v)[:24]}" for k, v in res["values"].items()) or "no values"
        notes.append(f"macro '{macro['name']}' ({rule['name']}): {shown}"
                     + ("" if res["ok"] else " ⚠ incomplete"))
        results.append(res)
    return results


def _observe(resp: httpx.Response, cfg: dict, own: Optional[list] = None) -> None:
    """Record the response's cookies in the jar (in ``own`` for a job that keeps its cookies to itself), unless another
    project was opened since the request began (its generation is in ``resp.extensions["bw_since"]``). A failure here is
    logged; it never costs the user the response."""
    from blackwall import project
    if not cfg["session"]["cookie_jar"]["enabled"] or own is None and _hunt():
        return
    found = [(r, sc) for r in [*resp.history, resp] if (sc := set_cookies_of(r))]
    if not found:
        return
    if own is not None:
        with _own_lock:
            rows = list(own)
            for r, _ in found:
                remember_cookies(rows, r)
            own[:] = rows[-_OWN_MAX:]
        return
    try:
        with project.recording(resp.extensions.get("bw_since")) as (conn, _):
            for r, sc in found:
                jar_store(conn, r.url.host, r.url.path, sc)
    except Exception as exc:  # noqa: BLE001
        logging.getLogger("blackwall.session").warning("cookie jar: a response's cookies were not recorded: %s: %s",
                                                       type(exc).__name__, exc)


def _add_redirect_note(notes: list[str], resp: httpx.Response) -> None:
    from blackwall import httpsend
    note = httpsend.redirect_note(resp)
    if note:
        notes.append(note)


def _plugin_response(tool: str, req: httpx.Request, resp: httpx.Response) -> None:
    """on_response for tools: observe-only (the tool keeps the real response)."""
    from blackwall import db, plugins
    from blackwall.plugin_api import Request, Response
    if not plugins.has("on_response"):
        return
    plugins.run_response(
        tool,
        Request(req.method, str(req.url), [[db.header_text(k), db.header_text(v)] for k, v in req.headers.raw],
                req.content or b""),
        Response(resp.status_code, resp.reason_phrase, [[k, v] for k, v in resp.headers.multi_items()], resp.content))


@contextlib.contextmanager
def _timed(req: httpx.Request):
    """``req.extensions["bw_elapsed"]``: seconds this request took, without its rate-limit wait and without the macros
    that ran before it. What a tool shows and compares as the response time. When the send fails, the error carries it
    (``exc.bw_elapsed``): its caller has no request."""
    started = time.perf_counter()

    def took() -> float:
        return time.perf_counter() - started - req.extensions.get("bw_rate_wait", 0.0)
    try:
        yield
    except Exception as exc:
        exc.bw_elapsed = took()        # type: ignore[attr-defined]
        raise
    req.extensions["bw_elapsed"] = took()


def send_sync(client: httpx.Client, *, tool: str, method: str, url: str,
              headers: list[tuple[str, str]], body: Optional[bytes],
              follow_redirects: bool, verify_tls: bool = False, jar: Optional[bool] = None):
    """Send with session handling. Returns (resp, req, sent_raw, notes)."""
    from blackwall import agentpolicy, config, httpsend, project
    since = project.begun()
    cfg = config.load()
    host = httpx.URL(url).host
    target = _target_of(url)
    headers, keep = pop_keep_cookies(headers)
    # A probe that tampers with a cookie on purpose (scanner payload in the session
    # cookie) makes the session look invalid by design. Re-logging in would rotate
    # the token and break every later probe of the same scan, so no macros run.
    rules = [] if keep else active_rules(cfg, tool, host)
    notes: list[str] = []
    always = [r for r in rules if r["when"] == "always"]
    on_invalid = [r for r in rules if r["when"] == "invalid"]
    results = _always_macros(always, notes, verify_tls, target) if always else []
    for attempt in (0, 1):
        known: list[dict] = []
        told: list[str] = []
        u, h, b = _prepare(cfg, tool, url, headers, body, results, told, keep, jar, known)
        _attempt_notes(notes, attempt, told)
        req, sent_raw = httpsend.build_request(client, method=method, url=u, headers=h, body=b, tool=tool)
        req.extensions["bw_cookies"] = known
        if req.extensions.get("bw_plugins_changed") and attempt == 0:
            notes.append("plugins: request modified")
        with _timed(req):
            resp = httpsend.send_sync(client, req, follow_redirects)
        agentpolicy.accounts.learn_response(resp)
        if not keep:   # a deliberately broken cookie: its Set-Cookie must not replace the real session
            resp.extensions["bw_since"] = since
            _observe(resp, cfg)
        _plugin_response(tool, req, resp)
        # part of an answer says nothing about the session
        bad = [] if resp.extensions.get("bw_cut") else [r for r in on_invalid if is_invalid(r, resp, notes)]
        if attempt == 0 and bad and not project.changed(since):     # (the macros are another project's now)
            notes.append(f"session invalid ({', '.join(r['name'] for r in bad)}) → macro, retry")
            results = results + _login_macros(bad, notes, verify_tls, target)
            _charge_retry(follow_redirects)
            continue
        _add_redirect_note(notes, resp)
        return resp, req, sent_raw, notes
    raise AssertionError("unreachable")


def _login_macros(rules: list[dict], notes: list[str], verify_tls: bool, target: Optional[str] = None,
                  should_send: Optional[Callable[[], bool]] = None) -> list[dict]:
    """The "invalid" rules' macros, for the retry. The session the login went out with is the one that is logged in
    now, so it replaces the expired one of the request also when the login set no new cookie. A login that failed logged
    nothing in."""
    results = _run_rule_macros(rules, notes, verify_tls, target, should_send)
    return _with_session(results)


def _with_session(results: list[dict], which: Callable[[dict], bool] = lambda res: True) -> list[dict]:
    """The results, after one more with the session each login (``which``) went out with but did not set again: what a
    macro of the same turn did set is newer than that, what an earlier turn set is older."""
    kept = []
    for res in results:
        if res.get("ok") and res.get("session_rows") and which(res):
            new = {_row_key(c) for c in res["cookie_rows"]}
            kept += [c for c in res["session_rows"] if _row_key(c) not in new]
    return [{"ok": True, "values": {}, "cookies": {}, "cookie_rows": kept, "steps": []}, *results] if kept else results


def _always_macros(rules: list[dict], notes: list[str], verify_tls: bool, target: Optional[str],
                   should_send: Optional[Callable[[], bool]] = None) -> list[dict]:
    """The "always" rules' macros, run before the tool's request. When the agent budget refuses a macro step,
    the tool's request is not sent either: the one request its call was charged for up front is given back
    (``agentpolicy.refund_unsent``) and the refusal goes on to the tool.
    A login that kept its session id counts like one that set it again (``_login_macros``). A macro that sends no password
    (it fetches a CSRF token) or was refused is no login: the session the user typed stays."""
    from blackwall import agentpolicy
    try:
        return _with_session(_run_rule_macros(rules, notes, verify_tls, target, should_send), lambda res: bool(res.get("login")))
    except agentpolicy.BudgetExceeded:
        agentpolicy.refund_unsent()
        raise


def _charge_retry(follow_redirects: bool) -> None:
    """The retry after an "invalid session" macro is a second send the tool's up-front cost did not cover: for an
    agent it is charged like the first one (``agentpolicy._hops``: the request, and every redirect hop it may
    follow) and, over budget, not sent (BudgetExceeded; what was charged for it is given back)."""
    from blackwall import agentpolicy, netguard
    if not netguard.agent_ctx.get():
        return
    cost = agentpolicy._hops(follow_redirects)
    for charged in range(cost):
        try:
            agentpolicy.charge_extra("session_retry")
        except agentpolicy.BudgetExceeded as exc:
            for _ in range(charged):
                agentpolicy.refund_unsent()
            agentpolicy.audit_extra("session_retry", "retry after an invalid session", 0, str(exc))
            raise
    agentpolicy.audit_extra("session_retry", "retry after an invalid session", cost)


async def send_async(client: httpx.AsyncClient, *, tool: str, method: str, url: str,
                     headers: list[tuple[str, str]], body: Optional[bytes],
                     follow_redirects: bool, verify_tls: bool = False, jar: Optional[bool] = None,
                     should_send: Optional[Callable[[], bool]] = None, payload_cookies: frozenset = frozenset()):
    """Async twin of send_sync (macros run in a worker thread). ``payload_cookies``: names of cookies that hold a
    payload; the macros run, but their cookies do not replace these. ``should_send``: see ``httpsend.send_async``; a
    cancelled job's macro steps and "invalid session" retry are not sent either (cancelled before the retry: the
    first response is the result)."""
    from blackwall import agentpolicy, config, httpsend, project
    since = project.begun()
    cfg = config.load()
    host = httpx.URL(url).host
    target = _target_of(url)
    headers, keep = pop_keep_cookies(headers)
    # A probe that tampers with a cookie on purpose (scanner payload in the session
    # cookie) makes the session look invalid by design. Re-logging in would rotate
    # the token and break every later probe of the same scan, so no macros run.
    rules = [] if keep else active_rules(cfg, tool, host)
    notes: list[str] = []
    headers = agentpolicy.accounts.dressed(url, headers)
    own = _own_rows(client)
    if not rules and not jar_applies(cfg, tool, jar):
        req, sent_raw = httpsend.build_request(client, method=method, url=url, headers=headers, body=body, tool=tool)
        if req.extensions.get("bw_plugins_changed"):
            notes.append("plugins: request modified")
        with _timed(req):
            resp = await httpsend.send_async(client, req, follow_redirects, should_send)
        agentpolicy.accounts.learn_response(resp)
        if cfg["session"]["cookie_jar"]["enabled"] and not keep and tool not in NO_JAR_TOOLS:
            resp.extensions["bw_since"] = since
            await asyncio.to_thread(_observe, resp, cfg, own)
        _plugin_response(tool, req, resp)
        _add_redirect_note(notes, resp)
        return resp, req, sent_raw, notes
    always = [r for r in rules if r["when"] == "always"]
    on_invalid = [r for r in rules if r["when"] == "invalid"]
    results = await asyncio.to_thread(_always_macros, always, notes, verify_tls, target, should_send) if always else []
    first = None                 # what the first attempt returned, while the retry has not been answered
    for attempt in (0, 1):
        known: list[dict] = []
        told: list[str] = []
        u, h, b = await asyncio.to_thread(_prepare, cfg, tool, url, headers, body, results, told, keep, jar, known,
                                          payload_cookies, own)
        _attempt_notes(notes, attempt, told)
        req, sent_raw = httpsend.build_request(client, method=method, url=u, headers=h, body=b, tool=tool)
        req.extensions["bw_cookies"] = known
        if req.extensions.get("bw_plugins_changed") and attempt == 0:
            notes.append("plugins: request modified")
        try:
            with _timed(req):
                resp = await httpsend.send_async(client, req, follow_redirects, should_send)
        except httpsend.SendCancelled:
            if first is None:
                raise
            break
        agentpolicy.accounts.learn_response(resp)
        if not keep:
            resp.extensions["bw_since"] = since
            await asyncio.to_thread(_observe, resp, cfg, own)
        _plugin_response(tool, req, resp)
        bad = [] if resp.extensions.get("bw_cut") else [r for r in on_invalid if is_invalid(r, resp, notes)]
        if attempt == 0 and bad and not project.changed(since) and (should_send is None or should_send()):
            notes.append(f"session invalid ({', '.join(r['name'] for r in bad)}) → macro, retry")
            first = resp, req, sent_raw
            try:
                results = results + await asyncio.to_thread(_login_macros, bad, notes, verify_tls, target, should_send)
            except httpsend.SendCancelled:
                break
            if should_send is not None and not should_send():      # not charged to an agent either
                break
            _charge_retry(follow_redirects)
            continue
        _add_redirect_note(notes, resp)
        return resp, req, sent_raw, notes
    notes.append("cancelled: not sent again")
    resp, req, sent_raw = first
    _add_redirect_note(notes, resp)
    return resp, req, sent_raw, notes
