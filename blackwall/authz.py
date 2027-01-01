"""Authorization tester (like the Autorize extension).

Each original request (made as a privileged user) is replayed twice:

* as a **low-privileged user** — the configured headers (usually ``Cookie`` and/or
  ``Authorization``) replace the originals;
* **unauthenticated** — ``Cookie`` and ``Authorization`` removed.

Each replay is compared with the original response:

* ``enforced``   — status changed to 401/403/404, a redirect to a login page (or, for a
  2xx original, a redirect anywhere else), the enforcement regex matched, or the content
  clearly differs;
* ``bypassed``   — same status and (nearly) the same content as the original;
* ``unknown``    — same status but different content, or another status that is no clear
  denial (429, 5xx, 400 ...; needs a human look).

A ``bypassed`` result becomes an issue. An original that itself failed (4xx / 5xx, a redirect to a login page, 304)
is compared with nothing: its replays are ``unknown``.

Extras:

* the low-privileged session can be lifted from a History flow
  (:func:`extract_session_headers`: Cookie, Authorization and CSRF/XSRF headers; plus
  :func:`body_csrf_fields`: CSRF/XSRF fields of its JSON or form body, which replace the
  same-named fields in the low-privileged replay's body, :func:`swap_body_csrf`);
* ``replace`` — literal ``from -> to`` substitutions in path, query and body
  (:func:`apply_replacements`), e.g. swapping a tenant/object id. They apply to the
  low-privileged replay and to an optional third replay with the privileged session
  and the swapped ids (IDOR test, ``swap``). A replaced request is judged differently:
  other data coming back with a 2xx is the finding, not "identical response".

* ``low_member_of`` (id -> role): organisations / projects the low-privileged account legitimately belongs to. A read of
  one of them that comes back the same is ``unknown`` instead of an issue (:func:`member_access`): the member may be
  entitled to it. What is not certainly one of them, every write, and access without a session are judged as before.

A replay of a state-changing request (not GET/HEAD/OPTIONS) is really sent: one that comes back 2xx and not as a
refusal (:func:`write_succeeded`) is flagged on the replay (``state_changed``) and the row
(``state_changed_as_low`` + ``state_change_note``), next to its verdict. The job option ``skip_writes`` (set by the
MCP tool for host-wide runs) leaves such requests out altogether.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qsl, quote_plus, unquote, unquote_plus, urljoin, urlsplit, urlunsplit
from typing import Awaitable, Callable, Optional

from blackwall import active, agentpolicy, passive, regexcost
from blackwall.payloads import regex_search

passive.CATALOG.update({
    "authz-bypass": {"sev": "high", "name": ("Erişim kontrolü atlatılıyor (düşük yetki)", "Broken access control (low-privileged user)"),
        "desc": ("Düşük yetkili kullanıcının oturumuyla tekrarlanan istek, yetkili kullanıcıyla aynı yanıtı aldı.",
                 "Replayed with the low-privileged session, the request got the same response as the privileged user."),
        "fix": ("Her uç noktada sunucu tarafında yetki kontrolü yapın.", "Enforce authorisation server-side on every endpoint.")},
    "authz-unauth": {"sev": "high", "name": ("Kimlik doğrulamasız erişim", "Access without authentication"),
        "desc": ("Cookie ve Authorization olmadan tekrarlanan istek, yetkili kullanıcıyla aynı yanıtı aldı.",
                 "Replayed without Cookie and Authorization, the request got the same response as the privileged user."),
        "fix": ("Uç noktayı kimlik doğrulaması arkasına alın.", "Put the endpoint behind authentication.")},
    "authz-idor": {"sev": "high", "name": ("Nesne/kiracı kimliği değiştirilince erişim (IDOR)", "Access with swapped object/tenant IDs (IDOR)"),
        "desc": ("Yetkili oturumla, istekteki kimlikler değiştirilerek tekrarlanan istek başarılı yanıt aldı.",
                 "Replayed with the privileged session and swapped object/tenant IDs, the request succeeded."),
        "fix": ("Her nesne erişiminde sahiplik/kiracı kontrolü yapın.", "Check ownership/tenant on every object access.")},
})

AUTH_HEADERS = ("cookie", "authorization")
# headers that carry a credential whatever the configuration says: "without credentials" must be true without them
# (X-Auth-Token, X-Api-Key, apikey, X-Session-Token ...; the CSRF names have their own rule)
_CREDENTIAL_HEADER = re.compile(r"(?i)^((x-)?((auth|access|session|api|user|id|private|bearer)[-_]?)?(token|key)|x-auth|(x-)?jwt"
                                r"|x-session(-id)?)$")
# ... of which an API key may be public: the same value in every client, logged in or not
_CLIENT_KEY = re.compile(r"(?i)key$")
# ... and names that carry one in the URL or, less loosely (a "token" there is often something else), in the body
_URL_CREDENTIAL = re.compile(r"(?i)^((access|auth|session)?[_-]?token|api[_-]?key|jwt)$")
_BODY_CREDENTIAL = re.compile(r"(?i)^((access|auth|session)[_-]?token|api[_-]?key)$")
# analytics / bot-check / consent / load-balancer cookies: no session, and they change by themselves
_TRACKING_COOKIE = re.compile(r"(?i)^(_ga|_gid$|_gat|_gcl_|_fbp$|_fbc$|_hj|_pk_|_clck$|_clsk$|__utm|__cf_bm$"
                              r"|Optanon|CookieConsent|cookieyes|euconsent|forterToken$|AWSALB|AWSELB)")
# cookies that say who the caller is: by name, else a long random value
_SESSION_COOKIE = re.compile(r"(?i)sess|sid$|auth|token|jwt|identity|remember|^wordpress_(logged_in|sec)_")
_RANDOM_COOKIE = re.compile(r"(?=[^=%]*\d)(?=[^=%]*[A-Za-z])[A-Za-z0-9_\-.]{16,}(%3D|=)*")
CSRF_PATTERNS = ("csrf", "xsrf")
# json.loads (and a walk over its result) of a deeply nested body raises RecursionError, which is no ValueError
_BAD_JSON = (ValueError, RecursionError)
SNIPPET_LEN = 200
# a Location that is a login page: /login, /log_in, /users/sign_in, /auth, /authorize ... but not /authors/5
LOGIN_HINT = re.compile(r"(?i)/(log[-_]?in|sign[-_]?in|auth(?!ors?(?:[/?#]|$))|account/login)")


class TimedRegex:
    """A user or agent supplied pattern, matched through :func:`payloads.regex_search`: ``re`` holds the GIL,
    so a catastrophic pattern would freeze the engine. Duck-types the ``search`` / ``pattern`` of a compiled
    pattern. A match that hits the time limit returns ``on_timeout`` (None: "no match", i.e. the rule is not
    applied) and is counted in ``timeouts`` so the caller can say so. Raises re.error for an invalid pattern."""

    def __init__(self, pattern: str, ignorecase: bool = False, on_timeout=None) -> None:
        regexcost.compile(pattern, re.I if ignorecase else 0)
        self.pattern = pattern
        self._rx = "(?i)" + pattern if ignorecase else pattern
        self._on_timeout = on_timeout
        self.timeouts = 0

    def search(self, text: str):
        match, timed_out = regex_search(self._rx, text or "")
        if timed_out:
            self.timeouts += 1
            return self._on_timeout
        return match


def parse_header_lines(text: str) -> list[tuple[str, str]]:
    out = []
    for line in (text or "").splitlines():
        k, sep, v = line.partition(":")
        if sep and k.strip():
            out.append((k.strip(), v.strip()))
    return out


# 2xx JSON bodies that say "no": narrow on purpose (a false "enforced" hides a real finding)
DENY_FLAGS = ("success", "ok", "deleted", "updated", "allowed", "authorized", "authorised", "result")
DENY_STATUS = ("error", "denied", "forbidden", "unauthorized", "unauthorised", "failed", "failure", "fail")


def negative_body(text: str) -> Optional[str]:
    """Why a 2xx JSON body is really a refusal (``{"deleted": false}``, ``{"success": false}``,
    ``{"error": "..."}``, ``{"status": "denied"}``), or None. Top level only (plus one ``data`` /
    ``result`` / ``response`` object); a falsy ``error`` (null, "", [], {}) never counts, nor do GraphQL ``errors``
    next to data that did come (:func:`partial_answer`)."""
    try:
        data = json.loads((text or "").strip())
    except _BAD_JSON:
        return None
    if not isinstance(data, dict):
        return None
    for obj in [data, *(data[k] for k in ("data", "result", "response") if isinstance(data.get(k), dict))]:
        low = {str(k).lower(): v for k, v in obj.items()}
        for k in DENY_FLAGS:
            if low.get(k) is False:
                return f'"{k}": false'
        for k in ("error", "errors"):
            if low.get(k) and not (k == "errors" and _partial(obj)):
                return f'"{k}" is set'
        st = low.get("status")
        if isinstance(st, str) and st.strip().lower() in DENY_STATUS:
            return f'"status": "{st}"'
    return None


def _empty(x) -> bool:
    if isinstance(x, dict):
        return all(_empty(v) for v in x.values())
    if isinstance(x, list):
        return all(_empty(v) for v in x)
    return x is None or x == ""


# members of a GraphQL result that describe the answer, not the object
_RESULT_NOTES = {"success", "ok", "error", "errors", "userErrors", "message", "code", "status", "clientMutationId", "__typename",
                 "pageInfo"}
_REFUSAL_NAME = re.compile(r"(?i)error|denied|forbidden|unauthori[sz]ed|not_?(found|allowed|permitted)")


def _operation_refused(x) -> bool:
    """The result of one operation below a GraphQL ``data`` that hands nothing over: empty, false, an empty connection
    (``{"totalCount": 0, "edges": []}``), or a refusal (``{"success": false}``, errors, ``"code": "FORBIDDEN"``, a
    ``NotFoundError`` type) with no other data next to it. A leaked object may have a ``"success": false`` of its own."""
    if x is False or _empty(x):
        return True
    if not isinstance(x, dict):
        return False
    rest = {k: v for k, v in x.items() if k not in _RESULT_NOTES}
    if not all(_empty(v) or isinstance(v, dict) and _operation_refused(v)
               or k in ("total", "totalCount", "count") and v == 0 for k, v in rest.items()):
        return False
    if x.get("success") is False or x.get("ok") is False or any(x.get(k) for k in ("error", "errors", "userErrors")) \
            or any(isinstance(x.get(k), str) and _REFUSAL_NAME.search(x[k]) for k in ("code", "status", "__typename")):
        return True
    return bool(rest) and not any(x.get(k) for k in ("message", "code", "status"))


def _data_refused(data) -> bool:
    """No operation of a GraphQL ``data`` member handed anything over."""
    try:
        if isinstance(data, dict):
            return all(_operation_refused(v) for k, v in data.items() if k != "__typename")
        return _empty(data)
    except RecursionError:      # nested too deep to look through: it holds something
        return False


def _partial(obj: dict) -> bool:
    """A GraphQL answer with an ``errors`` list and data all the same: one field was refused, the rest came."""
    return isinstance(obj.get("errors"), list) and bool(obj["errors"]) and not _data_refused(obj.get("data"))


def partial_answer(text: str) -> bool:
    """A GraphQL body (or batch) that refuses a part and returns the rest."""
    try:
        data = json.loads((text or "").strip())
        items = [x for x in (data if isinstance(data, list) else [data]) if isinstance(x, dict)]
        return any(x.get("errors") and isinstance(x["errors"], list) for x in items) \
            and any(not _data_refused(x.get("data")) for x in items)
    except _BAD_JSON:
        return False


PARTIAL_WHY = ("the answer refuses a part (GraphQL errors) but returns other data: check by hand whether this user may see "
               "that data")
REDIRECTS = (301, 302, 303, 307, 308)


def _other_location(orig: active.Resp, rep: active.Resp, url: str = "") -> bool:
    """Both answers are redirects, to different places: another host or path, or another query / fragment once dynamic
    values are masked (``?granted=1`` / ``?error=denied``). http -> https and a trailing slash are no difference."""
    if orig.status not in REDIRECTS or rep.status not in REDIRECTS:
        return False

    def place(loc: str):
        try:
            to = urlsplit(urljoin(url, loc))
        except ValueError:          # the target's Location is no URL ("http://[")
            return loc
        return to.netloc.lower(), to.path.rstrip("/"), active.mask_dynamic(to.query), active.mask_dynamic(to.fragment)
    return place(orig.header("location")) != place(rep.header("location"))


def redirected_away(orig: active.Resp, rep: active.Resp, url: str = "") -> bool:
    """The original got content (2xx) and the replay a redirect to another place (another host or path than
    ``url``; any Location when ``url`` is unknown): the replay was sent away instead of served. A redirect to the
    same path (http -> https, a trailing slash) proves nothing."""
    loc = rep.header("location")
    if not (orig.status is not None and 200 <= orig.status < 300 and rep.status in REDIRECTS and loc):
        return False
    if not url:
        return True
    try:
        to, here = urlsplit(urljoin(url, loc)), urlsplit(url)
    except ValueError:      # a Location that is no URL: no known place
        return False
    return (to.netloc.lower(), to.path.rstrip("/")) != (here.netloc.lower(), here.path.rstrip("/"))


MAX_REPLACED = 2       # in-place replacements (a user name in the nav) tolerated per page
_HREF = re.compile(r"""^<a\b[^>]*?\bhref\s*=\s*(["']?)([^"'\s>]*)\1""", re.I)
_ALNUM = re.compile(r"[A-Za-z0-9\x00]+")     # \x00: a masked dynamic value is a word too (a token with no digit is not masked)


def _self_link(chunk: str, url: str) -> bool:
    """``chunk`` is an ``<a>`` tag linking to the requested URL itself or, without a query, to the requested path
    or one of its ancestors on the same host: a link to where we already are, not protected content."""
    m = _HREF.match(chunk)
    if not (url and m and m.group(2)):
        return False
    try:
        to, here = urlsplit(urljoin(url, m.group(2))), urlsplit(url)
    except ValueError:      # a broken link in the page
        return False
    if to.netloc.lower() != here.netloc.lower():
        return False
    p, h = to.path.rstrip("/"), here.path.rstrip("/")
    if to.query:        # with a query only the requested URL itself (``/my-account?id=wiener`` on that very page)
        return p == h and to.query == here.query
    return p == h or h.startswith(p + "/")


def _replaced(a: str, b: str) -> bool:
    """``a`` and ``b`` are the same piece with exactly one word swapped (``Logged in as administrator`` / ``... as
    wiener``): the same number (2+) of alphanumeric tokens, the same text between them, one token different."""
    ta, tb = _ALNUM.findall(a), _ALNUM.findall(b)
    if len(ta) < 2 or len(ta) != len(tb) or _ALNUM.split(a) != _ALNUM.split(b):
        return False
    return sum(x != y for x, y in zip(ta, tb)) == 1


def missing_content(orig: str, rep: str, url: str = "") -> bool:
    """A meaningful piece of the original (a tag, text run, line or JSON item with 3+ letters/digits once dynamic
    values - tokens, numbers, timestamps - are masked) that the replay lacks. Not counted (``url`` given): a link
    to the requested URL itself, or without a query to the requested path or an ancestor of it on the same host, with
    its link text right after it
    (a link to where we already are). Not counted either: up to ``MAX_REPLACED`` pieces replaced in place by a
    replay piece that differs in exactly one of its 2+ words (the user name in ``Logged in as ...`` or in
    ``/my-account?id=...``); a single-word piece (``<td>administrator</td>``) that changed is missing."""
    have: dict[str, int] = {}
    for t in active.chunks(active.mask_dynamic(rep)):
        have[t] = have.get(t, 0) + 1
    ochunks = active.chunks(active.mask_dynamic(orig))
    gone: dict[int, str] = {}
    for i, t in enumerate(ochunks):
        if have.get(t, 0) > 0:
            have[t] -= 1
        elif len(re.findall(r"[A-Za-z0-9]", t)) >= 3:
            gone[i] = t
    if not gone:
        return False
    if url:
        for i in sorted(gone):
            if i in gone and _self_link(gone[i], url):
                del gone[i]
                if i + 1 in gone and not gone[i + 1].startswith("<"):
                    del gone[i + 1]       # the link text ("Admin panel")
    extra = [t for t, n in have.items() for _ in range(n)]
    pairs = 0
    for i in sorted(gone):
        j = next((k for k, e in enumerate(extra) if e is not None and _replaced(gone[i], e)), None)
        if j is None:
            return True
        extra[j] = None
        pairs += 1
        if pairs > MAX_REPLACED:
            return True
    return False


def as_read(r: active.Resp) -> str:
    """The answer as the agent gets it: what its pattern is matched against, or the pattern would tell what is hidden."""
    from blackwall.agentpolicy import accounts
    return accounts.shown(r.text, r)


def verdict(orig: active.Resp, rep: active.Resp, enforce_rx: Optional[re.Pattern], url: str = "") -> str:
    if rep.error or rep.status is None:
        return "error"
    if rep.status in (401, 403, 404) and orig.status not in (401, 403, 404):
        return "enforced"
    loc = rep.header("location")
    if rep.status in REDIRECTS and LOGIN_HINT.search(loc) and not LOGIN_HINT.search(orig.header("location")):
        return "enforced"
    if redirected_away(orig, rep, url):
        return "enforced"
    if enforce_rx and enforce_rx.search(as_read(rep)) and not enforce_rx.search(as_read(orig)):
        return "enforced"
    if 200 <= rep.status < 300 and negative_body(rep.text) and not negative_body(orig.text):
        return "enforced"       # 200 OK, but the body says it was refused
    if rep.status != orig.status:
        return "unknown"        # 429, 5xx, 400 ... say nothing about access control (401 / 403 / 404: above)
    if _other_location(orig, rep, url):
        return "unknown"        # two empty redirect bodies are not "the same content"
    if active.similar(orig, rep):
        return "bypassed"
    if partial_answer(rep.text):
        return "unknown"        # shorter, but data came: neither refused nor the same
    if len(orig.text) and abs(len(rep.text) - len(orig.text)) / max(len(orig.text), 1) > 0.3:
        return "enforced"
    return "unknown"


def unclear_status(status: int) -> str:
    """What an error status that is no clear denial (not 401 / 403 / 404) stands for in a reason."""
    return ("the target's rate limit" if status == 429 else "a server error" if status >= 500
            else "no clear denial") + ", says nothing about access control"


def csrf_regex(patterns=None):
    """Header-name matcher for the CSRF/XSRF header(s) of a session (case-insensitive substrings/regexes).
    Supplied patterns are time limited (:class:`TimedRegex`); a name whose match times out counts as a CSRF
    name, so a replay strips it rather than leak it."""
    if patterns is None:
        return re.compile("|".join(f"(?:{p})" for p in CSRF_PATTERNS), re.I)
    pats = [p for p in patterns if p]
    return TimedRegex("|".join(f"(?:{p})" for p in pats) or r"(?!x)x", ignorecase=True, on_timeout=True)


def extract_session_headers(headers, names=None, csrf_patterns=None) -> list[tuple[str, str]]:
    """The session headers of a recorded request: ``names`` (default Cookie + Authorization)
    plus every header whose name matches a CSRF/XSRF pattern. Everything else is left out."""
    want = {n.lower() for n in (names if names is not None else AUTH_HEADERS)}
    rx = csrf_regex(csrf_patterns)
    return [(k, v) for k, v in headers if k.lower() in want or rx.search(k)]


def origin_of(url: str) -> tuple[str, str, Optional[int]]:
    """(scheme, host, port) a URL is sent to; ("", "", None) when it cannot be read."""
    import httpx
    from blackwall import config
    try:
        u = httpx.URL(url)
        scheme = (u.scheme or "").lower()
        return scheme, config.canon_host(u.host or ""), u.port or {"http": 80, "https": 443}.get(scheme)
    except Exception:  # noqa: BLE001 - reading the host of http://xn--/ raises too
        return "", "", None


def borrowed_session(flow_id: int, src: str, headers, url: str, typed=(), names=()) -> tuple[list[tuple[str, str]], list[str]]:
    """(session headers, names of the bot-check cookies left out) that a request to ``url`` takes from History flow
    ``flow_id`` (``session_from_flow_id``: its URL ``src``, its request ``headers``): Cookie, Authorization and CSRF/XSRF,
    the same rule as run_authz's low_from_flow_id, plus the headers ``names``, minus the names ``typed`` by the caller
    (lower case). Only on the SAME origin: a session never goes to another host. Bot-check cookies (cf_clearance, datadome, _abck, ...) are left out by
    the filter of browser_open's hand-over (``agentbrowser.handoff_cookies``). ValueError: why there is none."""
    from blackwall import agentbrowser
    if not origin_of(url)[1] or origin_of(src) != origin_of(url):
        s, h, p = origin_of(src)
        raise ValueError(f"session_from_flow_id={flow_id} is on another origin ({s}://{h}:{p}) than the "
                         f"target {url}: a session is never sent to another host")
    got = extract_session_headers(headers, [*AUTH_HEADERS, *names])
    if not got:
        raise ValueError(f"session_from_flow_id={flow_id}: the flow carries no Cookie/Authorization/CSRF header")
    cookies = [v for k, v in got if k.lower() == "cookie"] if "cookie" not in typed else []
    kept, skipped = agentbrowser.handoff_cookies(cookies) if cookies else ([], [])
    if skipped:      # the Cookie header(s) rebuilt without them; untouched when there is nothing to leave out
        got = [(k, v) for k, v in got if k.lower() != "cookie"]
        if kept:
            got.append(("Cookie", "; ".join(f"{n}={v}" for n, v in kept)))
        if not got:
            raise ValueError(f"session_from_flow_id={flow_id}: the flow carries only bot-check cookies "
                             f"({', '.join(skipped)}), which are never handed over")
    return [(k, v) for k, v in got if k.lower() not in typed], skipped


def _body_kind(headers, body: bytes) -> str:
    """"json" (a JSON object body), "form" (application/x-www-form-urlencoded), "multipart" or ""."""
    ct = next((v for k, v in headers if k.lower() == "content-type"), "").lower()
    if "x-www-form-urlencoded" in ct:
        return "form"
    if ct.startswith("multipart/form-data"):
        return "multipart"
    if "json" in ct or (not ct and body.lstrip()[:1] == b"{"):
        return "json"
    return ""


def _json_object(body: bytes) -> Optional[dict]:
    try:
        data = json.loads(body.decode("utf-8"))
    except _BAD_JSON:
        return None
    return data if isinstance(data, dict) else None


def _json_fields(node, prefix: str = "", depth: int = 0):
    """(container, key, dotted name) of every object member at any depth: ``{"meta": {"_csrf": ..}}`` gives
    ``meta`` and ``meta._csrf``; list items use their index (``items.0._csrf``)."""
    if depth > 20:
        return
    for k, v in (node.items() if isinstance(node, dict) else enumerate(node)):
        name = f"{prefix}{k}"
        if isinstance(node, dict):
            yield node, k, name
        if isinstance(v, (dict, list)):
            yield from _json_fields(v, name + ".", depth + 1)


def _multipart_text_fields(body: bytes, headers) -> list[tuple[int, int, str]]:
    """(start, end, field name) of the value of every non-file part of a multipart/form-data body, by offset, so
    a value can be replaced without touching any other byte (file parts are binary)."""
    ct = next((v for k, v in headers if k.lower() == "content-type"), "")
    m = re.search(r'boundary=(?:"([^"]+)"|([^\s;,]+))', ct, re.I)
    if not m:
        return []
    delim = b"--" + (m.group(1) or m.group(2)).encode("latin-1", "replace")
    marks = [x.start() for x in re.finditer(rb"(?:(?<=\n)|\A)" + re.escape(delim), body)]
    out = []
    for start, stop in zip(marks, marks[1:]):
        part = re.compile(rb"[^\r\n]*\r?\n((?:[^\r\n]+\r?\n)*)\r?\n").match(body, start, stop)
        if not part:
            continue
        disp = next((h for h in part.group(1).decode("utf-8", "replace").splitlines()
                     if h.lower().startswith("content-disposition:")), "")
        name = re.search(r';\s*name="([^"]*)"', disp, re.I)
        if not name or re.search(r";\s*filename\*?=", disp, re.I):
            continue
        end = stop - (2 if body[stop - 2:stop] == b"\r\n" else 1)
        if end >= part.end():
            out.append((part.end(), end, name.group(1)))
    return out


def _csrf_value(name: str, value) -> bool:
    """A field that is swapped whole: any plain value, and an object / list only at the top level
    (``{"csrf": {"token": ..}}``); a deeper container whose name happens to match is not replaced."""
    return "." not in name or not isinstance(value, (dict, list))


def body_csrf_fields(body: Optional[bytes], headers, rx: re.Pattern) -> list[tuple[str, object]]:
    """(name, value) of the request-body fields whose NAME matches ``rx`` (the CSRF patterns): keys of a JSON
    object body at any depth (named by their dotted path, ``meta._csrf``), parameters of a
    form-urlencoded body (decoded) or text fields of a multipart body. Other bodies give nothing."""
    body = body or b""
    kind = _body_kind(headers, body)
    if kind == "json":
        data = _json_object(body)
        return [(name, box[k]) for box, k, name in _json_fields(data or {})
                if rx.search(k) and _csrf_value(name, box[k])]
    if kind == "multipart":
        got: dict[str, object] = {}
        for a, b, name in _multipart_text_fields(body, headers):
            if rx.search(name):
                got.setdefault(name, body[a:b].decode("utf-8", "replace"))
        return list(got.items())
    if kind == "form":
        out: dict[str, object] = {}
        for part in body.decode("utf-8", "replace").split("&"):
            n, sep, v = part.partition("=")
            n = unquote_plus(n)
            if sep and n and rx.search(n) and n not in out:
                out[n] = unquote_plus(v)
        return list(out.items())
    return []


def swap_body_csrf(base: active.Base, fields) -> tuple[active.Base, list[str]]:
    """``base`` with each same-named CSRF field of its JSON / form / multipart body set to the value in ``fields``
    (the low session's, from :func:`body_csrf_fields`). Returns (new base, names swapped). Content-Length is recomputed;
    a body without such a field is returned unchanged."""
    body = base.body or b""
    want = dict(fields or ())
    kind = _body_kind(base.headers, body) if want else ""
    done: list[str] = []
    if kind == "json":
        data = _json_object(body)
        for box, k, name in list(_json_fields(data or {})):
            if name in want and _csrf_value(name, box[k]) and box[k] != want[name]:
                box[k] = want[name]
                done.append(name)
        if done:
            seps = (", ", ": ") if b'": ' in body else (",", ":")
            body = json.dumps(data, ensure_ascii=False, separators=seps).encode()
    elif kind == "form":
        parts = body.decode("utf-8", "replace").split("&")
        for i, part in enumerate(parts):
            n, sep, v = part.partition("=")
            name = unquote_plus(n)
            if sep and name in want and unquote_plus(v) != str(want[name]):
                new = want[name] if isinstance(want[name], str) else json.dumps(want[name])
                parts[i] = f"{n}={quote_plus(new)}"
                done.append(name)
        if done:
            body = "&".join(parts).encode()
    elif kind == "multipart":
        for a, b, name in reversed(_multipart_text_fields(body, base.headers)):   # from the end: offsets stay valid
            new = want.get(name)
            if name in want and isinstance(new, (str, int, float)):
                raw = (new if isinstance(new, str) else json.dumps(new)).encode()
                if raw != body[a:b]:
                    body = body[:a] + raw + body[b:]
                    done.insert(0, name)
    if not done:
        return base, []
    headers = [(k, str(len(body)) if k.lower() == "content-length" else v) for k, v in base.headers]
    return active.Base(base.method, base.url, headers, body), done


def _swap(text, repl):
    """``text`` (str or bytes) with every pair replaced in one pass, so a new value is never replaced again (101 -> 202 next
    to 202 -> 303, or two ids exchanged). Where two old values start at the same place the longer one counts."""
    to: dict = {}
    for a, b in repl:
        if a:
            to.setdefault(a, b)
    out, pos = [], 0
    at = {a: text.find(a) for a in to}          # the next place of each old value
    while at := {a: i for a, i in at.items() if i >= 0}:
        a = min(at, key=lambda x: (at[x], -len(x)))
        out += [text[pos:at[a]], to[a]]
        pos = at[a] + len(a)
        at = {x: i if i >= pos else text.find(x, pos) for x, i in at.items()}
    return text[:0].join([*out, text[pos:]])


HOLDS_PASSWORD_WHY = "the request holds a password, which an agent may not rewrite: sent without the replacements"


def holds_password(base: active.Base) -> bool:
    """Is a value of this request masked for an agent (its URL or its body)?"""
    from blackwall.agentpolicy import masking
    if masking.mask_url_fields(base.url)[1]:
        return True
    try:
        text = (base.body or b"").decode("utf-8")
    except UnicodeDecodeError:
        text = (base.body or b"").decode("latin-1")
    return bool(masking.mask_passwords(text)[1])


def apply_replacements(base: active.Base, repl: list[tuple[str, str]], agent: bool = False) -> tuple[active.Base, int]:
    """``base`` with the literal substitutions applied, all at once (``_swap``), to path, query and body (host untouched).
    Returns (new base, number of places changed). Content-Length is recomputed.
    ``agent``: the caller reads passwords masked. A request that holds one is left as it is, whatever the
    substitutions are: with its field renamed the password would be shown, and a match would confirm a guess."""
    if not repl or agent and holds_password(base):
        return base, 0
    sp = urlsplit(base.url)
    if agent:                   # (that a text was found there would tell a part of a value that is hidden from a hunt)
        from blackwall.agentpolicy import accounts
        there = accounts.shown("\n".join([sp.path, sp.query, (base.body or b"").decode("utf-8", "surrogateescape")]), None)
        repl = [x for x in repl if x[0] in there]
    path, query = _swap(sp.path, repl), _swap(sp.query, repl)
    body = _swap(base.body or b"", [(a.encode(), b.encode()) for a, b in repl])
    changed = (path != sp.path) + (query != sp.query) + (body != (base.body or b""))
    headers = list(base.headers)
    if body != (base.body or b"") or any(k.lower() == "content-length" for k, _ in headers):
        headers = [(k, str(len(body)) if k.lower() == "content-length" else v) for k, v in headers]
    return active.Base(base.method, urlunsplit((sp.scheme, sp.netloc, path, query, sp.fragment)), headers, body), changed


def snippet(text: str, of: Optional[active.Resp], n: int = SNIPPET_LEN) -> str:
    """The start of ``text``, which is from the body of ``of`` (None: from no body)."""
    from blackwall.agentpolicy import accounts
    t = " ".join(accounts.shown(text or "", of).split())        # (before it is cut: half a value would not be recognised)
    return t[:n] + ("…" if len(t) > n else "")


ERROR_KEYS = ("error", "errors", "err", "exception", "detail", "fault")
ERROR_TEXT = re.compile(r"(?i)\b(not found|no such|does not exist|doesn't exist|forbidden|access denied|"
                        r"unauthori[sz]ed|permission denied|not allowed|invalid (?:id|token|session))\b")
MIN_BODY = 20          # a 2xx body shorter than this proves nothing
MIN_RATIO = 0.5        # ... and neither does one much smaller than the original
SAFE_METHODS = ("GET", "HEAD")   # the unannounced low baseline is sent for these only (see test_request)
ORIG_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")   # the original is re-sent for these only (else History's copy)
OWN_RECORD_WHY = "low session's own record at an identity-free path"


OWN_COOKIE_RATIO = 0.6   # share of the low session's cookies that must keep their value in a History record
OWN_IDENTITY_WHY = "low response carries the low user's own identity"
OTHER_OBJECT_WHY = ("response is about a different object id than the one requested (likely created/upserted "
                    "in the low user's own account)")
EMAIL_RX = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
ID_RX = re.compile(r"\d{3,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


SELF_SCOPED_WHY = ("self-scoped path: each caller gets their own record; identical content proves nothing "
                   "(no object id in the path, query or body)")
# path segments that name the caller themself: /users/me/mfa, /account/self, /current_user, /profile
SELF_SEGMENTS = frozenset({"me", "self", "my", "myself", "current", "current_user", "current-user", "currentuser",
                           "profile", "whoami"})
# ... of which these may be followed by one more segment (/users/me/mfa); "profile", "current", "whoami" only end a
# path (/profile/alice is someone's profile, not the caller's)
SELF_PREFIX_SEGMENTS = frozenset({"me", "self", "my", "myself", "current_user", "current-user", "currentuser"})
_VERSION_SEG = re.compile(r"^(v\d+(\.\d+)?|oauth2)$", re.I)       # a digit that is no id
# ... nor is a bare number or date right after one of these names with more path behind it (/rest/api/3/myself)
_API_SEG = frozenset({"api", "rest", "version"})
_BARE_VERSION = re.compile(r"\d{1,2}(\.\d{1,2})?|\d{4}-\d{2}(-\d{2})?", re.A)
# a query / body key that names an object (its value would be the id): id, user_id, orgId, uuid, owner, tenant...
_ID_KEY = re.compile(r"(?i)(^|[_\-.])(id|ids|uuid|guid|key|slug|handle|username|user|owner|org|organi[sz]ation|"
                     r"tenant|account|team|workspace|project|customer|member|group)$|[a-z0-9](Id|Ids|ID|Uuid|UUID)$")
_RANDOM_TOKEN = re.compile(r"^[A-Za-z0-9_\-]{16,}$")


def _id_like(value: str) -> bool:
    """A value that may identify an object: 3+ digits / a UUID, any digit at all in a path segment
    (``u1``, ``org-7f3a``), or a long random-looking token."""
    v = str(value)
    if ID_RX.search(v) or any(c.isdigit() for c in v):
        return True
    return bool(_RANDOM_TOKEN.fullmatch(v)) and any(c.isupper() for c in v) and any(c.islower() for c in v)


def _carries_id(pairs) -> bool:
    """Query / form / JSON items: a key that names an object with a non-empty value, or an id-like value."""
    for k, v in pairs:
        if isinstance(v, (dict, list)):
            if _carries_id(_json_items(v)):
                return True
            continue
        if v in (None, "", True, False):
            continue
        sv = str(v)
        if _ID_KEY.search(str(k)) or ID_RX.search(sv) or _id_like(sv) and len(sv) >= 16:
            return True
    return False


def _json_items(data) -> list[tuple[str, object]]:
    if isinstance(data, dict):
        return list(data.items())
    if isinstance(data, list):
        return [("", v) for v in data]
    return [("", data)]


def self_scoped(base: active.Base) -> bool:
    """Is ``base`` a request about the caller themself, with nothing in it that names an object? A path segment
    from SELF_SEGMENTS (``/api/v2/users/me/mfa``), at most one segment after it (only after ``me`` / ``self`` / ``my`` /
    ``current_user``; ``profile`` / ``current`` / ``whoami`` must end the path), no segment that looks like an id
    (digits, UUID, random token; ``v2`` is a version), and no id-like value or object-naming key in the query or
    body. Then every caller gets their OWN record, and the low user's reply being equal to the privileged user's
    is a coincidence of two similar accounts, not access to the privileged user's data.
    Deliberately narrow (two segments after ``me`` such as ``/users/me/orgs/acme`` are not taken): a request it
    does not recognise keeps the ordinary verdict."""
    sp = urlsplit(base.url)
    segs = [unquote_plus(x).lower() for x in sp.path.split("/") if x]
    idx = next((i for i, x in enumerate(segs) if x in SELF_SEGMENTS), None)
    after = len(segs) - idx - 1 if idx is not None else 0
    if idx is None or after > 1 or (after and segs[idx] not in SELF_PREFIX_SEGMENTS):
        return False
    return not names_object(base)


def _version_segment(segs: list[str], i: int) -> bool:
    return bool(_VERSION_SEG.fullmatch(segs[i])) or (
        0 < i < len(segs) - 1 and segs[i - 1] in _API_SEG and bool(_BARE_VERSION.fullmatch(segs[i])))


def names_object(base: active.Base, csrf_rx=None) -> bool:
    """Does the request name an object: an id-like path segment (digits, UUID, random token; ``v2`` and the ``3`` of
    ``/api/3/...`` are versions), or an id-like value / object-naming key in the query or body? ``csrf_rx``: top-level
    fields with such a name (a CSRF token looks like an id) are not counted."""
    sp = urlsplit(base.url)
    # lower case: a long camelCase name (notificationSettings) is no random token
    segs = [unquote_plus(x).lower() for x in sp.path.split("/") if x]

    if any(_id_like(x) and not _version_segment(segs, i) for i, x in enumerate(segs)):
        return True

    def carries(pairs) -> bool:
        return _carries_id([(k, v) for k, v in pairs if not (csrf_rx and csrf_rx.search(str(k)))])
    if carries(parse_qsl(sp.query, keep_blank_values=True)):
        return True
    body = base.body or b""
    if body.strip():
        text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body)
        try:
            data = json.loads(text)
            pairs = _json_items(data)
        except _BAD_JSON:
            pairs = parse_qsl(text, keep_blank_values=True)
            if not pairs:
                return bool(ID_RX.search(text))
        try:
            return carries(pairs)
        except RecursionError:      # nested too deep to look through: it may name one
            return True
    return False


# -- low_member_of: what a request is about, for a tester who says "the low account is a member of org-7". Only what is
# certainly that organisation counts; whatever the lists below do not know keeps its ordinary verdict.
MEMBER_LIMITS = (50, 200, 60)       # entries, characters of an id, characters of a role
_API_PREFIX = re.compile(r"(?i)api|rest|version|app|console|web|platform|internal|public|backend"
                         r"|v\d+(\.\d+)?((alpha|beta|rc)\d*)?")
# what one can be a member of: the only names a declared id may stand behind
_CONTAINER_NAME = (r"(org|organi[sz]ation|project|team|workspace|tenant|account|company|companie|group|space|site|store|shop"
                   r"|business|department|environment|repo|repository|repositorie|board)(s|es)?")
_CONTAINER = re.compile("(?i)" + _CONTAINER_NAME)
_CONTAINER_KEY = re.compile("(?i)" + _CONTAINER_NAME + "([_-]?(id|ids|slug|key|uuid))?")
_SAME_CONTAINER = {"organisation": "org", "organization": "org", "companie": "company", "repository": "repo", "repositorie": "repo"}
# query keys that choose a page, a period or a layout, with a value that does; "from=globex" names something
_NUMBER_KEY = re.compile(r"(?i)limit|offset|page|per_?page|page_?size|size|count|first|last|take|skip|top|cursor|start|end"
                         r"|month|year|_|ts|timestamp|timeout")
_TIME_KEY = re.compile(r"(?i)from|to|since|until|start|end|after|before|(start|end|from|to)_?(date|time|at)|date")
_TIME = re.compile(r"(0|\d{10}|\d{13}|\d{4}-\d{2}(-\d{2}([T ][\d:.]+(Z|[+-][\d:]+)?)?)?)?", re.A)     # "to=8" is an id
_LAYOUT_KEY = re.compile(r"(?i)granularity|interval|period|sort|sort_?(by|order)|order|order_?by|direction|format|locale|lang"
                         r"|tz|timezone")
_LAYOUT_VALUE = re.compile(r"[^\W\d][^\W\d+\-:./]{0,40}|[A-Za-z_+\-:./]{0,40}|\d{1,3}[a-z]{1,7}|[+-]\d\d:?\d\d", re.A)
_FLAG_KEY = re.compile(r"(?i)(include_?)?(deleted|archived)|recoverable|verbose|pretty")
# words of a path that name no object: /projects/branches/count, /billing/credit_balance
_PLAIN_WORDS = frozenset("""count usage usage-status usage_status status summary stats search list shared limits balance
    consumption branches projects members teams settings models credit_balance billing ai_gateway""".split())
# headers that choose the tenant, the user or the path in place of the URL
_CHOOSING_HEADER = re.compile(r"(?i)^(?!sec-|user-agent$)(?:.*[-_])?(?:" + _CONTAINER_NAME + r"(?![a-z])|role|admin|client[-_]?id"
                              r"|merchant|partner|member|owner|realm|domain|sudo|path|ur[li]|prefix"
                              r"|(?:uid|sub|subject|principal|actor|identity|persona|profile|acct)(?![a-z])|(?<=[-_])(?:as|host)$)"
                              r"|^(?!sec-).*(?:tenant|workspace|organi[sz]ation|customer|namespace|impersonat|behalf|mail"
                              r"|login|user(?![-_]?agent))")
_CONTAINER_HEADER = re.compile(r"(?i)(?:x[-_])?(" + _CONTAINER_NAME + r"(?:[-_]?(?:id|ids|slug|key|uuid))?)")


def _container_of(m) -> str:
    name = m.group(1).lower()
    return _SAME_CONTAINER.get(name, name)


class MemberError(ValueError):
    """A ``low_member_of`` that cannot be used, in both UI languages (``str``: English, for the tools)."""

    def __init__(self, tr: str, en: str) -> None:
        super().__init__(en)
        self.tr = tr

    @classmethod
    def entry(cls, n: int, entry: str, tr: str, en: str) -> MemberError:
        shown = entry if len(entry) <= 80 else entry[:80] + "…"
        return cls(f"Üyelik (low_member_of), {n}. satır ({shown!r}): {tr}", f"low_member_of entry {n} ({shown!r}): {en}")


def members_need_session() -> MemberError:
    return MemberError("Üyelik bilgisi (low_member_of) için düşük yetkili oturum gerekli: header'larını yapıştırın ya da bir "
                       "akış numarası verin",
                       "low_member_of needs the low-privileged session (low_from_flow_id or low_headers)")


def member_map(raw: dict) -> dict[str, str]:
    """``low_member_of`` checked and tidied: {id: role}, the id percent-decoded; one that may name several things
    (``_plain_id``) is given with its collection, ``orgs/7``, and kept as ``org/7``. ValueError names the bad entry
    (nothing is dropped silently)."""
    most, id_len, role_len = MEMBER_LIMITS
    if len(raw) > most:
        raise MemberError(f"Üyelik (low_member_of): en çok {most} ID yazılabilir", f"low_member_of: at most {most} ids")
    out = {}
    for n, (k, v) in enumerate(raw.items(), 1):
        k, v = str(k).strip().strip("/"), " ".join(str(v or "").split())
        kind, sep, typed = k.rpartition("/")
        ident, box = unquote(typed), _CONTAINER.fullmatch(kind)
        if not typed or len(k) > id_len or len(v) > role_len or any(c.isspace() or c in "?&,;" for c in k) or sep and not box \
                or any(c in "/\\" or not c.isprintable() for c in ident) or ident in (".", ".."):
            raise MemberError.entry(n, k, f"ID'yi URL'de geçtiği gibi yazın (boşluk, '?', '&', ',' ve ';' olmaz; en çok {id_len} "
                                    "karakter), tek başına ya da orgs/<id>, projects/<id> biçiminde; rol en çok "
                                    f"{role_len} karakter",
                                    f"give one id exactly as it stands in the URL (no spaces, '?', '&', ',' or ';'; at most "
                                    f"{id_len} characters), alone or as orgs/<id>, projects/<id> ..., and a role of at most "
                                    f"{role_len} characters")
        if _plain_id(ident) and not box:
            raise MemberError.entry(n, k, "bu kadar kısa ya da sade bir ID başka bir şeyin de olabilir; önüne ne olduğunu yazın, "
                                    "ör. orgs/7 ya da projects/acme",
                                    "another object may have such a short or plain id too; write what it is in front of it, "
                                    "e.g. orgs/7 or projects/acme")
        out[f"{_container_of(box)}/{ident}" if box else ident] = v
    return out


def _path_segments(path: str) -> Optional[list[str]]:
    """The decoded segments, or None when the path may lead elsewhere than it reads (``..``, an encoded slash, ``;``)."""
    segs = [unquote(x) for x in path.split("/") if x]
    for x in segs:
        twice = unquote(x)
        if any(y in (".", "..") or any(c in y for c in "/\\;") for y in (x, twice)):
            return None
    return segs


def _plain_id(ident: str) -> bool:
    """Not unique by its looks: another kind of object may have the same id (7, 1200, acme)."""
    return len(ident) < 8 or ident.isdecimal() or not any(c.isdigit() for c in ident)


def member_access(sent: active.Base, declared: dict, swapped_to=()) -> Optional[tuple[str, list[str]]]:
    """``(declared id, ids further down the path)`` when the request is certainly about something the low account was
    declared a member of, else None (judged as before). The id stands right behind one container name at the start of the
    path (``/api/v2/projects/<id>/...``) or in the query of a path that names no object; everything else in the query is a
    known layout choice or declared too, and no header chooses a tenant, a user or another path. So
    ``/orgs/globex/projects/<id>``, ``/globex/<id>``, ``?project_ids=<id>,<other>``, ``?email=...``,
    ``/projects/<id>/..%2f<other>``, a body, and a swapped-in id that was not declared are not taken."""
    if not declared or (sent.body or b"").strip():
        return None
    if any(unquote(x) not in {k.rpartition("/")[2] for k in declared} for x in swapped_to):
        return None

    def known(ident: str, m) -> Optional[str]:
        return next((k for k in (ident, f"{_container_of(m)}/{ident}") if k in declared), None) if m else None
    for k, v in sent.headers:
        if _CHOOSING_HEADER.search(k) \
                and not known(v.strip(), (h := _CONTAINER_HEADER.fullmatch(k)) and _CONTAINER_KEY.fullmatch(h.group(1))):
            return None
    sp = urlsplit(sent.url)
    segs = _path_segments(sp.path)
    if segs is None:
        return None

    def prefix(i: int) -> bool:
        return bool(_API_PREFIX.fullmatch(segs[i])) or i > 0 and segs[i - 1].lower() in _API_SEG \
            and bool(_BARE_VERSION.fullmatch(segs[i]))
    start = next((i for i in range(len(segs)) if not prefix(i)), len(segs))
    rest = segs[start:]
    found, inside = [], []
    if len(rest) > 1 and (key := known(rest[1], _CONTAINER.fullmatch(rest[0]))):
        found = [key]
        # further down a swapped-in id must be declared for what it stands behind: orgs/7 is, /orgs/7/users/7 is not
        new = {unquote(x) for x in swapped_to}
        if any(x in new and not known(x, _CONTAINER.fullmatch(rest[i - 1])) for i, x in enumerate(rest) if i > 1):
            return None
        inside = [x for x in rest[2:] if _id_like(x.lower()) and x not in declared]
    elif any(x.lower() not in _PLAIN_WORDS and not (i == 0 and _CONTAINER.fullmatch(x)) for i, x in enumerate(rest)):
        return None
    for k, v in parse_qsl(sp.query, keep_blank_values=True):
        if _NUMBER_KEY.fullmatch(k) and v.isdecimal() or _TIME_KEY.fullmatch(k) and _TIME.fullmatch(v) or _LAYOUT_KEY.fullmatch(k) and _LAYOUT_VALUE.fullmatch(v) \
                or _FLAG_KEY.fullmatch(k) and v in ("true", "false", "0", "1", ""):
            continue
        name = re.fullmatch(r"([^\[\]]*)(?:\[\d*\])*", k)      # org_ids[], project_ids[0]
        for x in v.split(","):
            if (key := known(x, name and _CONTAINER_KEY.fullmatch(name.group(1)))) is None:
                return None
            found.append(key)
    return (found[0], inside) if found else None


def member_why(found: tuple[str, list[str]], role: str) -> str:
    ident, inside = found
    return (f"the low-privileged account was declared a member of {snippet(ident, None, 60)}" + (f" ({role})" if role else "")
            + ": it may be entitled to read this; compare it with what that role is allowed to see"
            + (f" (also names {', '.join(snippet(x, None, 40) for x in inside[:3])})" if inside else ""))


def _cookie_pairs(headers) -> dict[str, str]:
    out = {}
    for k, v in headers:
        if k.lower() == "cookie":
            for part in v.split(";"):
                n, sep, val = part.strip().partition("=")
                if sep and n:
                    out[n] = val
    return out


def same_session(low, rec, names=None) -> bool:
    """A History record was made by the low session: Authorization (if the low session has one) is equal and
    at least ``OWN_COOKIE_RATIO`` of the low cookies hold the same value in the record. Exact Cookie equality is
    useless: sites renew tracking cookies on every response, while session-less cookies (consent...) are shared by
    every user and only the ratio keeps another user's record out. ``names``: further session header names
    (``low_header_names``, e.g. X-Api-Key): each one the low session carries must be equal in the record."""
    la = next((v for k, v in low if k.lower() == "authorization"), None)
    ra = next((v for k, v in rec if k.lower() == "authorization"), None)
    if la is not None and la != ra:
        return False
    extra = {n.lower() for n in names or ()} - set(AUTH_HEADERS)
    lx = {k.lower(): v for k, v in low if k.lower() in extra}
    rx = {k.lower(): v for k, v in rec if k.lower() in extra}
    if any(rx.get(k) != v for k, v in lx.items()):
        return False
    lc, rc = _cookie_pairs(low), _cookie_pairs(rec)
    if not lc:
        return la is not None or bool(lx)
    return sum(1 for n, v in lc.items() if rc.get(n) == v) / len(lc) >= OWN_COOKIE_RATIO


def credential_header(name: str) -> bool:
    return bool(_CREDENTIAL_HEADER.fullmatch(name))


def _own_cookies(headers) -> dict[str, str]:
    return {n: v for n, v in _cookie_pairs(headers).items() if not _TRACKING_COOKIE.search(n)}


def _session_headers(headers, names=None) -> dict[str, str]:
    """The session headers of a request but Cookie: Authorization, credential headers and ``names``, by lower-case name."""
    want = {"authorization", *(n.lower() for n in names or ())} - {"cookie"}
    return {k.lower(): v for k, v in headers if k.lower() in want or credential_header(k)}


def own_request(low, rec, names=None) -> bool:
    """The recorded request carries a session, and nothing in it that the low session does not have with the same value:
    it was made as the low user, so replaying it as the low user compares a session with itself. Stricter than
    ``same_session`` (every cookie counts, analytics ones apart): another user's request in the same browser shares many
    cookies and must not be taken for the low user's."""
    lh, rh = _session_headers(low, names), _session_headers(rec, names)
    lc, rc = _own_cookies(low), _own_cookies(rec)
    return bool(rh or rc) and all(lh.get(k) == v for k, v in rh.items()) and all(lc.get(n) == v for n, v in rc.items())


_USER_CLAIMS = ("sub", "user_id", "userId", "uid", "username", "preferred_username", "email", "user")


def _jwt_user(value: str) -> dict:
    """The claims of a JWT (``Bearer`` before it or not) that name its user; {} for anything else."""
    parts = value.split()[-1].split(".") if value.strip() else []
    if len(parts) != 3 or not parts[0].startswith("eyJ") or len(parts[1]) > 20_000:
        return {}
    try:
        data = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except _BAD_JSON:
        return {}
    if not isinstance(data, dict):
        return {}
    for box in (data, data.get("user"), data.get("data")):
        if isinstance(box, dict):
            got = {k: box[k] for k in _USER_CLAIMS if isinstance(box.get(k), (str, int))}
            if got or isinstance(box.get("id"), (str, int)):
                return got or {"id": box["id"]}
    return {}



def probably_own_request(low, rec, names=None) -> bool:
    """The recorded request was probably made as the low user, though something in it differs from the low session: a
    refreshed token of the same user, or the same session cookie next to a changed one (consent, last page). A token of
    another user or another value of a session cookie says no: a second user of the same browser shares the rest. An
    opaque session value that changes on every answer cannot be told from another user's."""
    lh, rh = _session_headers(low, names), _session_headers(rec, names)
    lc, rc = _own_cookies(low), _own_cookies(rec)
    pairs = [(lh[k], rh[k]) for k in lh if k in rh] + [(lc[n], rc[n]) for n in lc if n in rc]
    users = [(a, b) for x, y in pairs if (a := _jwt_user(x)) and (b := _jwt_user(y)) and a.keys() & b.keys()]
    if any(a[k] != b[k] for a, b in users for k in a.keys() & b.keys()):
        return False
    if users:
        return True

    def equal(names) -> Optional[bool]:
        both = [lc[n] == rc[n] for n in names if n in lc and n in rc]
        return all(both) if both else None
    named = equal([n for n in lc if _SESSION_COOKIE.search(n) and not re.search("|".join(CSRF_PATTERNS), n, re.I)])
    if named is not None:
        return named
    personal = {k for k in rh if not _CLIENT_KEY.search(k) or k in {n.lower() for n in names or ()}}
    tokens = [lh[k] == rh[k] for k in personal if k in lh]
    if tokens:
        return all(tokens)
    if personal:       # a credential the low session does not have
        return False
    random = equal([n for n in lc if _RANDOM_COOKIE.fullmatch(lc[n])])
    return random if random is not None else same_session(list(low), rec, names)


def own_record(low, rec, priv, names=None) -> bool:
    """A History record is the low user's own: ``same_session``, and what sets the low session apart from the privileged
    one (``priv``: the tested request's headers) is the low user's in it. Two users of one browser share its theme, language
    and consent cookies, which alone make up the ratio; an analytics cookie with a session-like name changes by itself. Nor
    is it a record without the session cookie the low session has (a visit before the login)."""
    if not same_session(low, rec, names):
        return False
    lh, rh, ph = (_session_headers(h, names) for h in (low, rec, priv))
    if any(rh.get(k) == v != ph.get(k) for k, v in lh.items()):
        return True
    lc, rc, pc = _own_cookies(low), _own_cookies(rec), _own_cookies(priv)
    mark = {n for n, v in lc.items() if pc.get(n) != v}
    mark = {n for n in mark if _SESSION_COOKIE.search(n) and not re.search("|".join(CSRF_PATTERNS), n, re.I)} or mark
    if mark and not mark & rc.keys():
        return False
    as_low, as_priv = any(rc.get(n) == lc[n] for n in mark), any(n in rc and rc[n] == pc.get(n) for n in mark)
    if as_low != as_priv:
        return as_low
    return own_request(low, rec, names) or probably_own_request(low, rec, names)


def session_rank(headers, low=(), names=None) -> int:
    """Which of several recorded requests of one endpoint a host-wide run tests (the highest, then the newest): 4 = made
    with a session (a session cookie, Authorization, a header in ``names``), 3 = with some other cookie or only a
    credential header (an API key may be the same for everyone), 2 = probably with the low user's session, 1 = with the
    low session itself, 0 = without a session (a later, logged-out visit)."""
    cookies, others = _own_cookies(headers), _session_headers(headers, names)
    if not (cookies or others):
        return 0
    if low and own_request(low, headers, names):
        return 1
    if low and probably_own_request(low, headers, names):
        return 2
    sure = {"authorization", *(n.lower() for n in names or ())}
    return 4 if sure & others.keys() or any(_SESSION_COOKIE.search(n) or _RANDOM_COOKIE.fullmatch(v)
                                            for n, v in cookies.items()) else 3


def other_credentials(base: active.Base) -> dict[str, str]:
    """Credentials outside the headers, which no replay removes: ``{"query access_token": value, "body api_key": ..}``."""
    out = {f"query {k}": v for k, v in parse_qsl(urlsplit(base.url).query) if v and _URL_CREDENTIAL.fullmatch(k)}
    return out | {f"body {n}": str(v) for n, v in body_csrf_fields(base.body, base.headers, _BODY_CREDENTIAL) if v}


def other_object(url: str, orig_text: str, rep_text: str) -> bool:
    """An id (3+ digits / UUID) from the request path or query sits in the original body under a JSON key, and the
    reply holds a different value under that key: the server answered about another object."""
    sp = urlsplit(url)
    toks = {t for t in ID_RX.findall(re.sub(r"[/=&]", " ", sp.path + " " + sp.query)) if t in orig_text}
    for t in toks:
        if t in rep_text:
            continue
        for key in re.findall(r'"([^"]+)"\s*:\s*"?' + re.escape(t) + r'\b', orig_text):
            m = re.search(r'"' + re.escape(key) + r'"\s*:\s*"?([^",}\s]+)', rep_text)
            if m and m.group(1) != t:
                return True
    return False


def same_shape_list(a: str, b: str) -> bool:
    """Both bodies are non-empty JSON arrays whose elements look alike (same type, same keys for
    objects): a leaked LIST endpoint with fewer rows (20 vs 5) is still the same kind of data."""
    try:
        x, y = json.loads((a or "").strip()), json.loads((b or "").strip())
    except _BAD_JSON:
        return False
    if not (isinstance(x, list) and isinstance(y, list) and x and y):
        return False
    if isinstance(x[0], dict) and isinstance(y[0], dict):
        return set(x[0]) == set(y[0])
    return type(x[0]) is type(y[0])


def error_shaped(text: str) -> bool:
    """A 2xx body that is really an error / empty result: ``{"error": ...}``, ``[]``, ``{}``,
    ``{"success": false}``, or a short page saying "not found". Of a GraphQL answer: every operation below ``data`` was
    refused; of a GraphQL / JSON-RPC batch: every item is such an answer."""
    t = (text or "").strip()
    try:
        data = json.loads(t)
    except _BAD_JSON:
        return len(t) < 1000 and bool(ERROR_TEXT.search(t))
    if data in (None, [], {}, "", 0, False):
        return True
    if isinstance(data, list):
        try:
            return all(isinstance(x, dict) and ("jsonrpc" in x or x.keys() <= {"data", "errors", "extensions"})
                       and error_shaped(json.dumps(x)) for x in data)
        except RecursionError:
            return False
    if isinstance(data, dict):
        low = {str(k).lower(): v for k, v in data.items()}
        errs = [k for k in ERROR_KEYS if low.get(k) and not (k == "errors" and _partial(data))]
        if errs:
            # A real object may carry a "detail"/"error" field ({"id": 7, "name": ..., "detail":
            # "VIP customer"}): it is an error body only when it is small, or the error text is
            # most of the body.
            err_len = sum(len(json.dumps(low[k], ensure_ascii=False)) for k in errs)
            if len(low) <= 3 or err_len >= 0.5 * len(t):
                return True
        if low.get("success") is False or low.get("ok") is False:
            return True
        if str(low.get("status", "")).lower() in ("error", "fail", "failed", "not_found", "forbidden", "denied"):
            return True
        # a wrapper around nothing: {"data": [], "total": 0}
        payload = [v for k, v in low.items() if k in ("data", "result", "results", "items", "records", "rows")]
        if payload and all(v in (None, [], {}, "") for v in payload):
            return True
        ops = data.get("data")          # {"data": {"deleted": false}} is a plain refusal (negative_body), no operation
        if isinstance(ops, dict) and data.keys() <= {"data", "errors", "extensions"} \
                and not any(ops.get(k) is False for k in DENY_FLAGS) and _data_refused(ops):
            return True
    return False


EMPTY_WHY = "empty response, carries no data: the same reply for every caller proves nothing"
PUBLIC_WHY = ("same response without credentials, and it names neither an id from the request nor any e-mail: "
              "possibly a public response that is the same for everyone (a finding only if the content is not "
              "meant to be public)")
# conditional request headers: dropped from the re-sent original and every replay, so a 304 with no body never
# stands in for the page (a re-sent original's 304 would be compared as an empty response)
CONDITIONAL_HEADERS = ("if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "if-range")
NOT_MODIFIED_WHY = "original answered 304 Not Modified: no body, nothing to compare"
# a replay of a state-changing request (anything but GET/HEAD/OPTIONS) as another identity that came back 2xx and
# not as a refusal (``negative_body`` / enforce_regex): the target may have done it. Extra information next to the
# verdict, which stays as judged (an "unknown" create that really created a record is still "unknown")
WRITE_2XX_NOTE = ("the low-privileged replay of a state-changing request succeeded (2xx): it may have changed the "
                  "target; check and clean up")
# host-wide runs of the MCP tool leave state-changing requests out unless asked (``skip_writes``)
SKIP_WRITE_WHY = ("state-changing request not replayed in a host-wide run; pass flow_ids or replay_writes=True")


OWN_REQUEST_WHY = ("the tested request was recorded with the low-privileged session itself: replaying it with that session "
                   "proves nothing (test a request of the privileged user)")
PROBABLY_OWN_WHY = ("the tested request was probably recorded with the low-privileged user's own session (same session cookie, "
                    "or a token of the same user): the same answer proves nothing (test a request of the privileged user)")
OTHER_VALUES_WHY = "same page and data, but one value differs (the viewer's own id?), check manually"
LOGIN_PAGE_WHY = ("original now shows a login form that the recorded response did not have: its session is stale, nothing "
                  "to compare")
_PASSWORD_FIELD = re.compile(r"""(?i)<input\b[^>]*\btype\s*=\s*["']?password\b""")


def is_write(method: str, headers=()) -> bool:
    """A request that may change state: everything but GET/HEAD/OPTIONS, and any of those with a method-override
    header asking for DELETE/PUT/PATCH (``agentpolicy.override_unsafe``)."""
    return (method or "").upper() not in ORIG_SAFE_METHODS or agentpolicy.override_unsafe(headers) is not None


def write_succeeded(method: str, rep: active.Resp, enforce_rx=None, headers=()) -> bool:
    """A state-changing replay that got a 2xx which is not a refusal (``negative_body``: {"success": false},
    "error" set, ...; or the enforce_regex): it probably did what it asked for."""
    if not is_write(method, headers) or rep.error or rep.status is None or not 200 <= rep.status < 300:
        return False
    if negative_body(rep.text):
        return False
    return not (enforce_rx and enforce_rx.search(as_read(rep)))


def stale_why(status) -> str:
    return f"original is not authorized ({status}): its session is stale, nothing to compare"


def failed_original(orig: active.Resp) -> Optional[str]:
    """Why the privileged original gives nothing to compare a replay with (it got no page of its own: 304, any 4xx /
    5xx, a redirect to a login page), or None."""
    if orig.status == 304:
        return NOT_MODIFIED_WHY
    if session_stale(orig):
        return stale_why(orig.status)
    if orig.status is not None and orig.status >= 400:
        return f"original itself failed ({orig.status}): nothing to compare"
    return None


def session_stale(orig: active.Resp) -> bool:
    """The privileged original was refused or sent to a login page: the session it carries is not valid (any more)."""
    return orig.status in (401, 403) or (orig.status in REDIRECTS and bool(LOGIN_HINT.search(orig.header("location"))))


def login_page_now(orig: active.Resp, stored: Optional[active.Resp]) -> bool:
    """The re-sent original got a 2xx page with a password field where History recorded a clearly different 2xx page
    without one: the application answers an expired session with its login page at the requested URL."""
    return (stored is not None and not stored.error and stored.status is not None and 200 <= stored.status < 300
            and orig.status is not None and 200 <= orig.status < 300 and bool(_PASSWORD_FIELD.search(orig.text))
            and not _PASSWORD_FIELD.search(stored.text) and not active.similar(stored, orig))


def unconditional(base: active.Base) -> active.Base:
    """``base`` without If-None-Match / If-Modified-Since / If-Match / If-Unmodified-Since / If-Range."""
    hs = [(k, v) for k, v in base.headers if k.lower() not in CONDITIONAL_HEADERS]
    return base if len(hs) == len(base.headers) else active.Base(base.method, base.url, hs, base.body)


def names_object_or_user(url: str, text: str) -> bool:
    """The body names the requested object (an id of 3+ digits / a UUID from the path or query) or some user (an
    e-mail address). Without either, a reply that also comes back without credentials may simply be public: a
    constant ``{"serverSocketVersion": "4.7.5"}`` for every caller. Only the finding's confidence and reason
    change on it (tentative), never the verdict: the tool cannot tell a public constant from private data that
    happens to carry no id or e-mail."""
    if EMAIL_RX.search(text or ""):
        return True
    sp = urlsplit(url)
    return any(t in (text or "") for t in ID_RX.findall(re.sub(r"[/=&]", " ", sp.path + " " + sp.query)))


def carries_no_data(text: str) -> bool:
    """A JSON body whose every leaf is empty (``[]``, ``{}``, null, ``""``): ``{"d_1": []}``,
    ``{"data": {"files": {}, "template": null}}``. Replaying it as another user shows no access."""
    try:
        data = json.loads((text or "").strip())
    except _BAD_JSON:
        return False
    try:
        return isinstance(data, (dict, list)) and _empty(data)
    except RecursionError:
        return False


SMALL_DIFF_WHY = "2xx, nearly the same page, but a stable part changed with the ids"


def stable_difference(orig_text: str, orig2_text: str, rep_text: str, payloads=()) -> Optional[str]:
    """The first piece of the original (``active.chunks``, 3+ letters/digits, payloads removed) that the second copy
    of the original also has but the replay lacks: a part of the page that is stable for the original request and
    changed with the ids (another user's API key on an otherwise identical page). A piece that differs between the
    two copies of the original (CSRF token, timestamp) is noise and never returned. Dynamic values are NOT masked:
    the secret is exactly such a value."""
    def pieces(t):
        return active.chunks(active.strip_reflections(t or "", payloads))
    second, replay = set(pieces(orig2_text)), set(pieces(rep_text))
    for t in pieces(orig_text):
        if sum(c.isalnum() for c in t) >= 3 and t in second and t not in replay:
            return t
    return None


_SESSION_VALUE = re.compile(r"(?i)csrf|xsrf|token|nonce|session")


_FRAME_TAG = re.compile(r"(?i)<(/?)(script|nav)\b")


def _page_data(text: str) -> str:
    """``text`` without its scripts and navigation: where a page puts the viewer's own id or customer number."""
    out, pos, inside = [], 0, None
    for m in _FRAME_TAG.finditer(text):
        tag = m.group(2).lower()
        if inside is None and not m.group(1):
            out.append(text[pos:m.start()])
            inside = tag
        elif inside == tag and m.group(1):
            pos, inside = m.start(), None
    return "".join(out) + (text[pos:] if inside is None else "")


def other_values(orig_text: str, orig2_text: str, rep_text: str) -> Optional[tuple[str, bool]]:
    """(item, is it the viewer's id only): the first text run / JSON item of the original with a number (3+ digits: an
    account number, a balance) that a second copy of the original repeats, while the replay has the same item with
    another number: the caller got their own record. A counter or a timestamp differs between the two originals; tags
    (a link with the user's id, a hidden CSRF field) and items that name a token are not looked at, nor are small
    numbers (a badge). The flag is True when only scripts and navigation differ, or few items next to many equal ones
    with a number or an e-mail: the page shows both users the same data, and who is looking at it."""
    def value(m) -> str:
        return "\x00" if sum(c.isdigit() for c in m.group()) >= 3 else m.group()

    def shape(t: str) -> str:
        return re.sub(r"[A-Za-z0-9]+", value, t)

    def compare(a: str, b: str, c: str) -> tuple[list[str], int]:
        second, theirs = set(active.chunks(b)), set(active.chunks(c))
        shapes = {shape(t) for t in theirs}
        differ, same = [], 0
        for t in dict.fromkeys(active.chunks(a)):
            if t not in second or t.startswith("<") or _SESSION_VALUE.search(t):
                continue
            if t in theirs:
                same += shape(t) != t or bool(EMAIL_RX.search(t))
            elif (s := shape(t)) != t and s in shapes:
                differ.append(t)
        return differ, same
    texts = orig_text, orig2_text, rep_text
    differ, same = compare(*texts)
    if not differ:
        return None
    main = compare(*map(_page_data, texts))[0]
    return (main or differ)[0], not main or same >= 5 * len(differ)


def judge(orig: active.Resp, rep: active.Resp, enforce_rx: Optional[re.Pattern], swapped: bool = False,
          payloads=(), baseline: Optional[active.Resp] = None, own: Optional[active.Resp] = None,
          url: str = "", orig2: Optional[active.Resp] = None, self_scope: bool = False,
          read: bool = False) -> tuple[str, str]:
    """(verdict, reason). ``swapped``: the request carried substituted ids, so a differing 2xx
    body is the sign of access to another object (bypassed), and an identical one only means
    the ids may be ignored (unknown). ``payloads`` (the replaced values) are removed from the
    bodies before comparing, so a page echoing the id is not "different data". ``baseline`` is the
    same replay with the original ids and the same session: the swapped reply must differ from it
    too. ``own`` is the low session's own earlier response to the same method + path (History):
    an identity-free path (``/me``, ``/…/self``) hands every caller their own record, so a replay
    equal to it is the low user's data, not a bypass ("unknown"). A bypass needs a confident answer: tiny, much smaller or error-shaped 2xx bodies stay
    "unknown". ``orig2``: a second copy of the original (same request, sent again): a loosely similar swapped reply
    still counts as different when it lacks a piece of the page that both copies of the original share
    (``stable_difference``); such a bypass carries ``SMALL_DIFF_WHY``. ``self_scope``: the request names no object
    and its path is about the caller (``self_scoped``): the same content is "unknown" (``SELF_SCOPED_WHY``) even
    when the low user never called it before (no ``own`` record to compare with). ``read``: the request changes no
    state, so an empty 2xx body carries no data either (for a write an identical 204 can be the proof)."""
    if rep.error or rep.status is None:
        return "error", rep.error or "no response"
    if not swapped:
        v = verdict(orig, rep, enforce_rx, url)
        if v == "bypassed" and (carries_no_data(orig.text) or read and 200 <= rep.status < 300 and not orig.text.strip()):
            return "unknown", EMPTY_WHY
        if v == "bypassed" and own is not None and not own.error and own.status is not None \
                and active.similar(own, rep):
            return "unknown", OWN_RECORD_WHY
        if v == "bypassed" and self_scope:
            return "unknown", SELF_SCOPED_WHY
        if v == "bypassed":
            mine, theirs = set(EMAIL_RX.findall(rep.text)), set(EMAIL_RX.findall(orig.text))
            if mine - theirs and theirs - mine:
                return "unknown", OWN_IDENTITY_WHY
            if url and other_object(url, orig.text, rep.text):
                return "unknown", OTHER_OBJECT_WHY
            if missing_content(orig.text, rep.text, url):
                # nearly the same is not the same: an admin block missing from a large page keeps it "similar".
                # Not missing: a link to the requested path (or an ancestor) and its text, or up to MAX_REPLACED
                # pieces with one word swapped in place (the user name in the nav)
                return "unknown", "same status, nearly the same content, but part of the original is missing"
        if v == "enforced" and redirected_away(orig, rep, url):
            return v, f"redirected elsewhere ({rep.status} to {snippet(rep.header('location'), None, 80)})"
        if v == "unknown" and rep.status != orig.status and rep.status >= 400:
            return v, f"status {orig.status} -> {rep.status}: {unclear_status(rep.status)}, check manually"
        if v == "unknown" and rep.status != orig.status:
            return v, f"status {orig.status} -> {rep.status}, check manually"
        if v == "unknown" and rep.status == orig.status and partial_answer(rep.text):
            return v, PARTIAL_WHY
        if v == "unknown" and _other_location(orig, rep, url):
            return v, (f"both redirect ({rep.status}), but to different places: {snippet(orig.header('location'), None, 80) or '-'} "
                       f"/ {snippet(rep.header('location'), None, 80) or '-'}, check manually")
        return v, {"enforced": "denied or content changed", "bypassed": "same status and content as the original",
                   "unknown": "same status, different content"}[v]
    login = rep.status in (301, 302, 303, 307, 308) and LOGIN_HINT.search(rep.header("location"))
    if rep.status in (401, 403, 404) or login or (enforce_rx and enforce_rx.search(as_read(rep)) and not enforce_rx.search(as_read(orig))):
        return "enforced", f"denied ({rep.status})"
    if rep.status >= 400:
        return "unknown", f"status {rep.status}: {unclear_status(rep.status)}, check manually"
    if 200 <= rep.status < 300:
        no = negative_body(rep.text)
        if no and not negative_body(orig.text) and not error_shaped(rep.text):      # error-shaped: "unknown", below
            return "enforced", f"2xx, but the body refuses: {no}"
        diff = None
        if orig2 is not None and not orig2.error and orig2.status == orig.status:
            diff = stable_difference(orig.text, orig2.text, rep.text, payloads)
        small = False       # a loose similarity was overruled by the stable difference alone
        if active.similar(orig, rep, payloads):
            if diff is None:
                return "unknown", "same response as the original: the replaced ids may be ignored by the server"
            small = True
        if baseline is not None and not baseline.error and baseline.status is not None \
                and active.similar(baseline, rep, payloads):
            # the low session with the original ids sees the stable piece, the swapped reply does not: not the same
            if diff is None or diff not in active.chunks(active.strip_reflections(baseline.text, payloads)):
                return "unknown", "same response as with the original ids: the replaced ids may be ignored by the server"
            small = True
        body = rep.text.strip()
        if len(body) < MIN_BODY:
            return "unknown", "2xx with an empty/tiny body: no evidence of another object's data"
        if carries_no_data(rep.text):
            return "unknown", "2xx, but the answer carries no data: no evidence of another object's data"
        if partial_answer(rep.text) and not partial_answer(orig.text):
            return "unknown", PARTIAL_WHY
        if len(orig.text) and len(rep.text) < MIN_RATIO * len(orig.text) and not same_shape_list(orig.text, rep.text):
            return "unknown", "2xx body much smaller than the original: probably empty or error content"
        if error_shaped(rep.text) and not error_shaped(orig.text):
            return "unknown", "2xx with an error/empty-shaped body: the object was probably not returned"
        if small:
            return "bypassed", f"{SMALL_DIFF_WHY}: {snippet(diff, rep, 80)}"
        return "bypassed", "2xx with different content: another object's data returned"
    return "unknown", f"status {rep.status}, check manually"


async def test_request(job: dict, base: active.Base, send: Callable[..., Awaitable[active.Resp]],
                       report: Callable[..., None], stored: Optional[active.Resp] = None,
                       own: Optional[active.Resp] = None,
                       priv_headers: Optional[list[tuple[str, str]]] = None, priv_csrf=()) -> dict:
    """``stored``: the original response as History recorded it (used instead of re-sending a
    state-changing original). ``own``: the low session's own response to this very request; used only when the request
    names no object (``names_object``): on ``/users/4711`` it is an earlier bypass, not the low user's own record.
    ``priv_headers``: a fresh privileged session (``priv_from_flow_id``): the original, when it is re-sent, and the
    privileged swapped-id replay (always) carry these instead of the flow's own session headers; ``priv_csrf``: that
    session's body CSRF fields, for the same two. Kept out of ``job`` on purpose: the job is served as JSON and must
    never carry their values.
    A request made with the low session itself (``own_request``) gets no low replay with its own ids; one that probably was
    (``probably_own_request``) gets it, but the same answer is ``unknown``.
    An original that got no page (``failed_original``: a stale session, any other 4xx / 5xx, 304) makes every replay
    of the row ``unknown``; nothing else is sent for it and nothing is reported."""
    base = unconditional(base)
    enforce_rx = TimedRegex(job["enforce_regex"]) if job["enforce_regex"] else None
    low_headers = job["low_headers"]
    repl, agent = [tuple(x) for x in job.get("replace") or []], bool(job.get("agent"))
    payloads = [v for a, b in repl for v in (a, b) if v]
    # every replay drops the privileged credentials: Cookie/Authorization, the configured names,
    # the names the low session sets, and anything matching the CSRF patterns
    strip = {*AUTH_HEADERS, *(n.lower() for n in job.get("low_strip") or ()), *(k.lower() for k, _ in low_headers),
             *(k.lower() for k, _ in priv_headers or ())}
    strip_rx = TimedRegex(job["low_strip_rx"], ignorecase=True, on_timeout=True) if job.get("low_strip_rx") \
        else csrf_regex()

    def cleaned(headers, keep=()):
        return [(k, v) for k, v in headers if k in keep
                or not (k.lower() in strip or credential_header(k) or strip_rx.search(k))]

    row = {"method": base.method, "url": base.url, "orig_status": None, "orig_len": None,
           "low": None, "unauth": None, "swap": None}
    if repl and agent and holds_password(base):
        row["replace_skipped"] = HOLDS_PASSWORD_WHY
    # a session is Cookie/Authorization or a configured session header (low_header_names, e.g. X-Api-Key)
    session_names = {*AUTH_HEADERS, *(n.lower() for n in job.get("low_strip") or ()),
                     *(n.lower() for n in job.get("priv_strip") or ())}
    if not any(k.lower() in session_names or credential_header(k) for k, _ in base.headers):
        row.update(skipped="original request carries no session header (Cookie/Authorization/low_header_names)",
                   skip_code="no_session")
        return row
    named = {n.lower() for n in job.get("session_names") or ()}
    low_now = {k.lower(): v for k, v in low_headers}
    # made with the low session itself, or probably so (its token was refreshed, a consent cookie changed)
    mine = bool(low_headers) and own_request(low_headers, base.headers, named)
    maybe_mine = bool(low_headers) and not mine and probably_own_request(low_headers, base.headers, named)
    # an API key that the other user sends with the same value is nobody's credential: it stays in the unauth replay
    client_keys = [] if mine or maybe_mine else [
        k for k, v in base.headers if credential_header(k) and _CLIENT_KEY.search(k) and k.lower() not in named
        and low_now.get(k.lower()) == v]
    removed = sorted({k for k, _ in base.headers if credential_header(k)} - set(client_keys), key=str.lower)
    if removed:
        row["removed_credentials"] = removed        # names only
    # ... of which the low session has none and nobody named them: a denial may only mean that the header is missing (an
    # API key every client sends), not that the low user is refused
    missing = [k for k in removed if k.lower() not in {*low_now, *named}]
    creds = other_credentials(base)
    # CSRF tokens of a state-changing request the low session has no value for: the header is removed, a field in the body
    # or query still holds the privileged user's token. A denial may only mean that
    no_csrf: list[str] = []
    if is_write(base.method, base.headers):
        if not any(strip_rx.search(k) for k, _ in low_headers):
            no_csrf = [k for k, _ in base.headers if k.lower() not in AUTH_HEADERS and strip_rx.search(k)]
        have = {n for n, _ in job.get("low_body_csrf") or ()}
        no_csrf += [f"body {n}" for n, v in body_csrf_fields(base.body, base.headers, strip_rx) if v and n not in have]
        no_csrf += [f"query {k}" for k, v in parse_qsl(urlsplit(base.url).query) if v and strip_rx.search(k)]

    def carried(sent: active.Base) -> list[str]:
        """Credentials in the URL or body that a replay still sends with the original's value."""
        now = other_credentials(sent) if creds else {}
        return [n for n, v in creds.items() if now.get(n) == v]

    write = is_write(base.method, base.headers)
    no_object = not names_object(base, strip_rx)
    # with a fresh privileged session on the original the low replay is compared with that user's answer, not with itself
    if (mine or maybe_mine) and priv_headers and (not write or job.get("resend_original")):
        mine, maybe_mine, own = False, False, own or stored
    if not no_object:
        own = None
    if mine and not job["unauth"] and not apply_replacements(base, repl, agent)[1]:
        row.update(skipped=OWN_REQUEST_WHY, skip_code="own_request")
        return row
    not_fresh: list[str] = []
    pbase = base        # the request as the privileged user sends it: the flow's session or the fresh one
    if priv_headers:
        # same rule as the low session: the flow's session headers out, the fresh flow's in
        # (the configured session names and CSRF patterns; not the names only the low session sets)
        pstrip = {*AUTH_HEADERS, *(n.lower() for n in job.get("priv_strip") or ()), *(k.lower() for k, _ in priv_headers)}
        # a fresh page view has no CSRF header: the recorded one stays then, for a target that only wants to see one
        new_csrf = any(strip_rx.search(k) for k, _ in priv_headers)
        kept = [(k, v) for k, v in base.headers if k.lower() not in pstrip and not (new_csrf and strip_rx.search(k))]
        pbase = active.Base(base.method, base.url, kept + list(priv_headers), base.body)
        # what the fresh session has no value for: a denial may only mean that
        fresh, fields = {k.lower() for k, _ in priv_headers}, {n for n, _ in priv_csrf}
        not_fresh = [k for k, _ in base.headers if k.lower() not in fresh and (
            bool(_own_cookies(base.headers)) if k.lower() == "cookie" else k.lower() in pstrip
            or credential_header(k) and not _CLIENT_KEY.search(k))]
        if write:
            not_fresh += [k for k, _ in base.headers if strip_rx.search(k) and not new_csrf and k not in not_fresh]
            not_fresh += [f"body {n}" for n, _ in body_csrf_fields(base.body, base.headers, strip_rx) if n not in fields]
    fresh_names = sorted({k for k, _ in priv_headers or ()}, key=str.lower)      # names only
    if not write or job.get("resend_original"):
        if priv_headers:
            row["priv_session"] = fresh_names
        pbase = swap_body_csrf(pbase, priv_csrf)[0]
        orig, row["orig_source"] = await send(pbase.url, pbase.headers, pbase.body), "resent"
    elif stored is not None and not stored.error and stored.status is not None:
        # re-sending a POST/PUT/DELETE as the privileged user would change the target's state (a second
        # "grant" fails, a second "delete" finds nothing) and make the comparison meaningless
        orig, row["orig_source"] = stored, "history"
    else:
        row["skipped"] = (f"{base.method} may change state and History has no response for it: the original was not "
                          "re-sent (resend_original=true to allow it)")
        row["skip_code"] = "no_response"
        return row
    row.update(orig_status=orig.status, orig_len=len(orig.text), orig_snippet=snippet(orig.text, orig, 120))
    if orig.error:
        row["error"] = orig.error
        return row
    login_page = row["orig_source"] == "resent" and login_page_now(orig, stored)
    why = LOGIN_PAGE_WHY if login_page else failed_original(orig)
    if why:
        # a replay compared with it proves nothing either way (the same rate-limit or error page for everyone is no
        # bypass), so none is sent and every one the job asked for is "unknown"
        if login_page or session_stale(orig):
            row["stale_original"] = True
        modes = (["low"] if low_headers else []) + (["unauth"] if job["unauth"] else [])
        if job.get("swap"):
            if apply_replacements(base, repl, agent)[1]:
                modes.append("swap")
            else:
                row["swap_skipped"] = row.get("replace_skipped") or "no replacement matched this request"
        for mode in modes:
            row[mode] = {"status": None, "len": None, "verdict": "unknown", "reason": why, "snippet": ""}
        return row
    rbase, changed = apply_replacements(base, repl, agent)

    def judged(*args, **kw):
        # the pattern that says "denied" gave up: a "bypassed" verdict would rest on a check that never ran
        v, why = judge(*args, read=not write, **kw)
        if v == "bypassed" and isinstance(enforce_rx, TimedRegex) and enforce_rx.timeouts:
            return "unknown", "enforce_regex timed out: check manually"
        return v, why

    orig2 = None

    async def second_original(r):
        # a swapped reply loosely like the original but not equal to it: is the small difference in a part of the page
        # that is stable for the original? Sent once per request, only for a safe method: resend_original allows one
        # re-send of a state-changing request, not two
        nonlocal orig2
        if orig2 is None and changed and not write and not r.error \
                and r.status is not None and 200 <= r.status < 300 and active.similar(orig, r, payloads) \
                and active.strip_reflections(orig.text, payloads) != active.strip_reflections(r.text, payloads):
            orig2 = await send(pbase.url, pbase.headers, pbase.body)
            row["orig_resent_twice"] = True
        return orig2

    async def with_own_values(r, v, why):
        # nearly the same page, but with the low user's own numbers? Only for a read that names no object; the second
        # copy of the original tells a stable value from a counter
        nonlocal orig2
        if v != "bypassed" or write or not no_object or r.text == orig.text:
            return v, why
        if orig2 is None:
            orig2 = await send(pbase.url, pbase.headers, pbase.body)
            row["orig_resent_twice"] = True
        if orig2.error or orig2.status != orig.status or not (other := other_values(orig.text, orig2.text, r.text)):
            return v, why
        item, viewer = snippet(other[0], r, 80), other[1]
        if viewer:
            return v, f"{OTHER_VALUES_WHY}: {item}"
        return "unknown", f"same page, but the low user got other values (probably their own record): {item}"

    def as_sent(v, why, sent, low, r):
        # what the low / unauthenticated replay really carried decides what its answer can show
        if v == "bypassed" and (left := carried(sent)):
            return "unknown", f"the replay still carried a credential of the original ({', '.join(left)}): proves nothing"
        if v == "enforced" and low and missing:
            return "unknown", (f"{why}; but {', '.join(missing)} was removed and the low-privileged session has none: the "
                               "denial may only mean that this header is missing (add the low user's value)")
        to_login = r.status in REDIRECTS and LOGIN_HINT.search(r.header("location"))
        if v == "enforced" and low and no_csrf and r.status != 401 and not to_login:
            return "unknown", (f"{why}; but the low-privileged session has no CSRF token of its own for {', '.join(no_csrf)}: the "
                               "denial may only mean that (add the low user's token, or take the session from a request that "
                               "carries it)")
        if v == "enforced" and not low and (keys := [k for k in missing if _CLIENT_KEY.search(k)]):
            return "unknown", (f"{why}; but {', '.join(keys)} was removed too: if every client sends this key, the denial says "
                               "nothing about the login (name the header in low_header_names if it is a personal credential)")
        return v, why

    def not_mine(v, why):
        return ("unknown", PROBABLY_OWN_WHY) if v == "bypassed" and maybe_mine else (v, why)

    members = job.get("low_member_of") or {}

    def as_member(v, why, sent, swapped=False) -> tuple[str, str, dict]:
        # only a read: a change that a member's session got through is still an issue
        # (``sent`` has the recorded headers; the replay adds the low session's, which may hold a method override)
        sent = active.Base(sent.method, sent.url, cleaned(sent.headers) + low_headers, sent.body)
        if v != "bypassed" or write or is_write(sent.method, sent.headers):
            return v, why, {}
        if found := member_access(sent, members, [b for _a, b in repl] if swapped else ()):
            return "unknown", member_why(found, members[found[0]]), {"member": {"id": found[0], "role": members[found[0]]}}
        return v, why, {}

    # about the caller, naming no object: the low replay's equal answer is the low user's own record
    mine_only = not changed and self_scoped(base)

    async def cell(r, swapped, baseline=None, own=None, second=None, self_scope=False, sent=None, low=False):
        v, why = judged(orig, r, enforce_rx, swapped, payloads, baseline, own, base.url, orig2=second,
                        self_scope=self_scope)
        if sent is not None:        # None: the privileged session's own replay
            v, why = as_sent(v, why, sent, low, r)
        if low and not swapped:
            v, why = await with_own_values(r, *not_mine(v, why))
        v, why, member = as_member(v, why, sent, swapped) if low else (v, why, {})
        if swapped and not low and v == "enforced" and not_fresh:
            v, why = "unknown", (f"{why}; but the fresh privileged session has no value for {', '.join(not_fresh)}: the denial "
                                 "may only mean that (take priv_from_flow_id from a request that carries it)")
        return v, {"status": r.status, "len": len(r.text), "verdict": v, "reason": why, "snippet": snippet(r.text, r), **member,
                   **({"replaced": changed} if swapped else {}), **wrote(r)}

    def wrote(r) -> dict:
        # a 2xx to a state-changing replay as another identity: it may have changed the target
        if write_succeeded(base.method, r, enforce_rx, base.headers):
            row["state_changed_as_low"] = True
            row["state_change_note"] = WRITE_2XX_NOTE
            return {"state_changed": True}
        return {}

    low_hit = None
    if low_headers and mine and not changed:
        row["low"] = {"status": None, "len": None, "verdict": "unknown", "reason": OWN_REQUEST_WHY, "snippet": ""}
    elif low_headers:
        # the low session's own body CSRF token(s) replace the privileged user's in its replays
        csrf_body = [tuple(x) for x in job.get("low_body_csrf") or []]
        baseline = None
        if changed:         # the low session asking for the original ids: what "ids ignored" looks like
            if mine:        # the original is that request
                row["low_baseline_skipped"] = OWN_REQUEST_WHY
            elif (base.method.upper() in SAFE_METHODS and not write) or job.get("baseline_unsafe"):
                lbase, swapped_csrf = swap_body_csrf(base, csrf_body)
                baseline = await send(lbase.url, cleaned(lbase.headers) + low_headers, lbase.body)
                bv, bwhy = as_sent(*judged(orig, baseline, enforce_rx, url=base.url), lbase, True, baseline)
                bv, bwhy = await with_own_values(baseline, *not_mine(bv, bwhy))
                bv, bwhy, member = as_member(bv, bwhy, lbase)
                row["low_baseline"] = {"status": baseline.status, "len": len(baseline.text), "verdict": bv, "reason": bwhy, **member,
                                       **({"csrf_body": swapped_csrf} if swapped_csrf else {}), **wrote(baseline)}
                if bv == "bypassed":
                    report("authz-bypass", base,
                           f"low-privileged session, original ids: {baseline.status}, {len(baseline.text)} B"
                           + (f"; {bwhy}" if bwhy.startswith(OTHER_VALUES_WHY) else ""), baseline,
                           "tentative" if bwhy.startswith(OTHER_VALUES_WHY) else "firm")
            else:           # a state-changing request must not be sent unannounced with the original ids
                row["low_baseline_skipped"] = (f"{base.method} may change the privileged user's object: "
                                               "no baseline sent (baseline_unsafe_methods=true to allow it)")
        lbase, swapped_csrf = swap_body_csrf(rbase, csrf_body)
        r = await send(lbase.url, cleaned(lbase.headers) + low_headers, lbase.body)
        v, row["low"] = await cell(r, bool(changed), baseline, own, await second_original(r), self_scope=mine_only,
                                   sent=lbase, low=True)
        if swapped_csrf:
            row["low"]["csrf_body"] = swapped_csrf
        if v == "bypassed":
            low_hit = r     # reported below, once the reply without credentials is known
    public = False
    if job["unauth"]:
        r = await send(base.url, cleaned(base.headers, client_keys), base.body)
        v, row["unauth"] = await cell(r, False, sent=base)
        with_key = f"; sent with {', '.join(client_keys)}, which both users send with the same value" if client_keys else ""
        if v == "bypassed":
            # same reply with no credentials at all: if it names no requested id and no user, it may be public
            public = not names_object_or_user(base.url, r.text)
            if public:
                row["unauth"]["reason"] = PUBLIC_WHY
            report("authz-unauth", base, f"same {r.status} response ({len(r.text)} B) without credentials" + with_key
                   + (f"; {PUBLIC_WHY}" if public else ""), r, "tentative" if public or client_keys else "firm")
        row["unauth"]["reason"] += with_key
    if low_hit is not None:
        if public and not changed:
            row["low"]["reason"] = PUBLIC_WHY
        why = PUBLIC_WHY if public and not changed else row["low"]["reason"]
        report("authz-bypass", base, f"{why}: {low_hit.status}, {len(low_hit.text)} B", low_hit,
               "tentative" if (public and not changed) or why.startswith((SMALL_DIFF_WHY, OTHER_VALUES_WHY)) else "firm")
    if job.get("swap"):
        if not changed:
            row["swap_skipped"] = row.get("replace_skipped") or "no replacement matched this request"
        else:
            # the original's session, or the fresh one: also when the original itself was judged from History
            sbase = swap_body_csrf(apply_replacements(pbase, repl, agent)[0], priv_csrf)[0]
            if priv_headers:
                row["priv_session"] = fresh_names
            r = await send(sbase.url, sbase.headers, sbase.body)
            v, row["swap"] = await cell(r, True, second=await second_original(r))
            if v == "bypassed":
                report("authz-idor", sbase, f"privileged session, swapped ids: {r.status}, {len(r.text)} B", r,
                       "tentative" if row["swap"]["reason"].startswith(SMALL_DIFF_WHY) else "firm")
    _note_timeouts(job, row, base, enforce_rx, strip_rx)
    return row


def _note_timeouts(job: dict, row: dict, base: active.Base, enforce_rx, strip_rx) -> None:
    """Make a time-limited pattern that gave up visible in the row and the job log."""
    notes = []
    if isinstance(enforce_rx, TimedRegex) and enforce_rx.timeouts:
        notes.append("enforce_regex timed out: a bypassed verdict of this request is reported as unknown")
    if isinstance(strip_rx, TimedRegex) and strip_rx.timeouts:
        notes.append("CSRF/strip pattern timed out: the header(s) concerned were stripped")
    if notes:
        row["regex_timeout"] = "; ".join(notes)
        job.setdefault("log", []).append(f"{base.method} {base.url}: " + "; ".join(notes))
