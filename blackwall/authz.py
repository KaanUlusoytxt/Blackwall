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

A replay of a state-changing request (not GET/HEAD/OPTIONS) is really sent: one that comes back 2xx and not as a
refusal (:func:`write_succeeded`) is flagged on the replay (``state_changed``) and the row
(``state_changed_as_low`` + ``state_change_note``), next to its verdict. The job option ``skip_writes`` (set by the
MCP tool for host-wide runs) leaves such requests out altogether.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote_plus, unquote_plus, urljoin, urlsplit, urlunsplit
from typing import Awaitable, Callable, Optional

from blackwall import active, agentpolicy, passive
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
CSRF_PATTERNS = ("csrf", "xsrf")
SNIPPET_LEN = 200
# a Location that is a login page: /login, /log_in, /users/sign_in, /auth, /authorize ... but not /authors/5
LOGIN_HINT = re.compile(r"(?i)/(log[-_]?in|sign[-_]?in|auth(?!ors?(?:[/?#]|$))|account/login)")


class TimedRegex:
    """A user or agent supplied pattern, matched through :func:`payloads.regex_search`: ``re`` holds the GIL,
    so a catastrophic pattern would freeze the engine. Duck-types the ``search`` / ``pattern`` of a compiled
    pattern. A match that hits the time limit returns ``on_timeout`` (None: "no match", i.e. the rule is not
    applied) and is counted in ``timeouts`` so the caller can say so. Raises re.error for an invalid pattern."""

    def __init__(self, pattern: str, ignorecase: bool = False, on_timeout=None) -> None:
        re.compile(pattern, re.I if ignorecase else 0)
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
    ``result`` / ``response`` object); a falsy ``error`` (null, "", [], {}) never counts."""
    try:
        data = json.loads((text or "").strip())
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    for obj in [data, *(data[k] for k in ("data", "result", "response") if isinstance(data.get(k), dict))]:
        low = {str(k).lower(): v for k, v in obj.items()}
        for k in DENY_FLAGS:
            if low.get(k) is False:
                return f'"{k}": false'
        for k in ("error", "errors"):
            if low.get(k):
                return f'"{k}" is set'
        st = low.get("status")
        if isinstance(st, str) and st.strip().lower() in DENY_STATUS:
            return f'"status": "{st}"'
    return None


REDIRECTS = (301, 302, 303, 307, 308)


def redirected_away(orig: active.Resp, rep: active.Resp, url: str = "") -> bool:
    """The original got content (2xx) and the replay a redirect to another place (another host or path than
    ``url``; any Location when ``url`` is unknown): the replay was sent away instead of served. A redirect to the
    same path (http -> https, a trailing slash) proves nothing."""
    loc = rep.header("location")
    if not (orig.status is not None and 200 <= orig.status < 300 and rep.status in REDIRECTS and loc):
        return False
    if not url:
        return True
    to, here = urlsplit(urljoin(url, loc)), urlsplit(url)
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
    to, here = urlsplit(urljoin(url, m.group(2))), urlsplit(url)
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
    if enforce_rx and enforce_rx.search(rep.text) and not enforce_rx.search(orig.text):
        return "enforced"
    if 200 <= rep.status < 300 and negative_body(rep.text) and not negative_body(orig.text):
        return "enforced"       # 200 OK, but the body says it was refused
    if rep.status != orig.status:
        return "unknown"        # 429, 5xx, 400 ... say nothing about access control (401 / 403 / 404: above)
    if active.similar(orig, rep):
        return "bypassed"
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
    except ValueError:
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


def _swap(text: str, repl: list[tuple[str, str]]) -> str:
    for a, b in repl:
        if a:
            text = text.replace(a, b)
    return text


def apply_replacements(base: active.Base, repl: list[tuple[str, str]]) -> tuple[active.Base, int]:
    """``base`` with the literal substitutions applied to path, query and body (host untouched).
    Returns (new base, number of places changed). Content-Length is recomputed."""
    if not repl:
        return base, 0
    sp = urlsplit(base.url)
    path, query = _swap(sp.path, repl), _swap(sp.query, repl)
    body = base.body or b""
    for a, b in repl:
        if a:
            body = body.replace(a.encode(), b.encode())
    changed = (path != sp.path) + (query != sp.query) + (body != (base.body or b""))
    headers = list(base.headers)
    if body != (base.body or b"") or any(k.lower() == "content-length" for k, _ in headers):
        headers = [(k, str(len(body)) if k.lower() == "content-length" else v) for k, v in headers]
    return active.Base(base.method, urlunsplit((sp.scheme, sp.netloc, path, query, sp.fragment)), headers, body), changed


def snippet(text: str, n: int = SNIPPET_LEN) -> str:
    t = " ".join((text or "").split())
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
EMAIL_RX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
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


def names_object(base: active.Base, csrf_rx=None) -> bool:
    """Does the request name an object: an id-like path segment (digits, UUID, random token; ``v2`` and the ``3`` of
    ``/api/3/...`` are versions), or an id-like value / object-naming key in the query or body? ``csrf_rx``: top-level
    fields with such a name (a CSRF token looks like an id) are not counted."""
    from urllib.parse import parse_qsl
    sp = urlsplit(base.url)
    # lower case: a long camelCase name (notificationSettings) is no random token
    segs = [unquote_plus(x).lower() for x in sp.path.split("/") if x]

    def version(i: int) -> bool:
        return bool(_VERSION_SEG.fullmatch(segs[i])) or (
            0 < i < len(segs) - 1 and segs[i - 1] in _API_SEG and bool(_BARE_VERSION.fullmatch(segs[i])))
    if any(_id_like(x) and not version(i) for i, x in enumerate(segs)):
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
        except ValueError:
            pairs = parse_qsl(text, keep_blank_values=True)
            if not pairs:
                return bool(ID_RX.search(text))
        return carries(pairs)
    return False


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
    except ValueError:
        return False
    if not (isinstance(x, list) and isinstance(y, list) and x and y):
        return False
    if isinstance(x[0], dict) and isinstance(y[0], dict):
        return set(x[0]) == set(y[0])
    return type(x[0]) is type(y[0])


def error_shaped(text: str) -> bool:
    """A 2xx body that is really an error / empty result: ``{"error": ...}``, ``[]``, ``{}``,
    ``{"success": false}``, or a short page saying "not found"."""
    t = (text or "").strip()
    try:
        data = json.loads(t)
    except ValueError:
        return len(t) < 1000 and bool(ERROR_TEXT.search(t))
    if data in (None, [], {}, "", 0, False):
        return True
    if isinstance(data, dict):
        low = {str(k).lower(): v for k, v in data.items()}
        errs = [k for k in ERROR_KEYS if low.get(k)]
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
    return not (enforce_rx and enforce_rx.search(rep.text))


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
    except ValueError:
        return False

    def empty(x) -> bool:
        if isinstance(x, dict):
            return all(empty(v) for v in x.values())
        if isinstance(x, list):
            return all(empty(v) for v in x)
        return x is None or x == ""
    return isinstance(data, (dict, list)) and empty(data)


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


def judge(orig: active.Resp, rep: active.Resp, enforce_rx: Optional[re.Pattern], swapped: bool = False,
          payloads=(), baseline: Optional[active.Resp] = None, own: Optional[active.Resp] = None,
          url: str = "", orig2: Optional[active.Resp] = None, self_scope: bool = False) -> tuple[str, str]:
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
    when the low user never called it before (no ``own`` record to compare with)."""
    if rep.error or rep.status is None:
        return "error", rep.error or "no response"
    if not swapped:
        v = verdict(orig, rep, enforce_rx, url)
        if v == "bypassed" and carries_no_data(orig.text):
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
            return v, f"redirected elsewhere ({rep.status} to {snippet(rep.header('location'), 80)})"
        if v == "unknown" and rep.status != orig.status and rep.status >= 400:
            return v, f"status {orig.status} -> {rep.status}: {unclear_status(rep.status)}, check manually"
        if v == "unknown" and rep.status != orig.status:
            return v, f"status {orig.status} -> {rep.status}, check manually"
        return v, {"enforced": "denied or content changed", "bypassed": "same status and content as the original",
                   "unknown": "same status, different content"}[v]
    login = rep.status in (301, 302, 303, 307, 308) and LOGIN_HINT.search(rep.header("location"))
    if rep.status in (401, 403, 404) or login or (enforce_rx and enforce_rx.search(rep.text) and not enforce_rx.search(orig.text)):
        return "enforced", f"denied ({rep.status})"
    if rep.status >= 400:
        return "unknown", f"status {rep.status}: {unclear_status(rep.status)}, check manually"
    if 200 <= rep.status < 300:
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
        if len(orig.text) and len(rep.text) < MIN_RATIO * len(orig.text) and not same_shape_list(orig.text, rep.text):
            return "unknown", "2xx body much smaller than the original: probably empty or error content"
        if error_shaped(rep.text) and not error_shaped(orig.text):
            return "unknown", "2xx with an error/empty-shaped body: the object was probably not returned"
        if small:
            return "bypassed", f"{SMALL_DIFF_WHY}: {snippet(diff, 80)}"
        return "bypassed", "2xx with different content: another object's data returned"
    return "unknown", f"status {rep.status}, check manually"


async def test_request(job: dict, base: active.Base, send: Callable[..., Awaitable[active.Resp]],
                       report: Callable[..., None], stored: Optional[active.Resp] = None,
                       own: Optional[active.Resp] = None,
                       priv_headers: Optional[list[tuple[str, str]]] = None) -> dict:
    """``stored``: the original response as History recorded it (used instead of re-sending a
    state-changing original). ``own``: the low session's own response to this very request; used only when the request
    names no object (``names_object``): on ``/users/4711`` it is an earlier bypass, not the low user's own record.
    ``priv_headers``: a fresh privileged session (``priv_from_flow_id``): when the original is re-sent, it
    and the privileged swapped-id replay carry these instead of the flow's own session headers. Kept out of
    ``job`` on purpose: the job is served as JSON and must never carry their values.
    An original that got no page (``failed_original``: a stale session, any other 4xx / 5xx, 304) makes every replay
    of the row ``unknown``; nothing else is sent for it and nothing is reported."""
    base = unconditional(base)
    enforce_rx = TimedRegex(job["enforce_regex"]) if job["enforce_regex"] else None
    low_headers = job["low_headers"]
    repl = [tuple(x) for x in job.get("replace") or []]
    payloads = [v for a, b in repl for v in (a, b) if v]
    # every replay drops the privileged credentials: Cookie/Authorization, the configured names,
    # the names the low session sets, and anything matching the CSRF patterns
    strip = {*AUTH_HEADERS, *(n.lower() for n in job.get("low_strip") or ()), *(k.lower() for k, _ in low_headers),
             *(k.lower() for k, _ in priv_headers or ())}
    strip_rx = TimedRegex(job["low_strip_rx"], ignorecase=True, on_timeout=True) if job.get("low_strip_rx") \
        else csrf_regex()

    def cleaned(headers):
        return [(k, v) for k, v in headers if k.lower() not in strip and not strip_rx.search(k)]

    row = {"method": base.method, "url": base.url, "orig_status": None, "orig_len": None,
           "low": None, "unauth": None, "swap": None}
    # a session is Cookie/Authorization or a configured session header (low_header_names, e.g. X-Api-Key)
    session_names = {*AUTH_HEADERS, *(n.lower() for n in job.get("low_strip") or ()),
                     *(n.lower() for n in job.get("priv_strip") or ())}
    if not any(k.lower() in session_names for k, _ in base.headers):
        row["skipped"] = "original request carries no session header (Cookie/Authorization/low_header_names)"
        return row
    write = is_write(base.method, base.headers)
    if own is not None and names_object(base, strip_rx):
        own = None
    pbase = base        # the privileged request as re-sent: the flow's session or the fresh one
    if not write or job.get("resend_original"):
        if priv_headers:
            # same rule as the low session: the flow's session headers out, the fresh flow's in
            # (the configured session names and CSRF patterns; not the names only the low session sets)
            pstrip = {*AUTH_HEADERS, *(n.lower() for n in job.get("priv_strip") or ()), *(k.lower() for k, _ in priv_headers)}
            kept = [(k, v) for k, v in base.headers if k.lower() not in pstrip and not strip_rx.search(k)]
            pbase = active.Base(base.method, base.url, kept + list(priv_headers), base.body)
            row["priv_session"] = sorted({k for k, _ in priv_headers}, key=str.lower)    # names only
        orig, row["orig_source"] = await send(pbase.url, pbase.headers, pbase.body), "resent"
    elif stored is not None and not stored.error and stored.status is not None:
        # re-sending a POST/PUT/DELETE as the privileged user would change the target's state (a second
        # "grant" fails, a second "delete" finds nothing) and make the comparison meaningless
        orig, row["orig_source"] = stored, "history"
    else:
        row["skipped"] = (f"{base.method} may change state and History has no response for it: the original was not "
                          "re-sent (resend_original=true to allow it)")
        return row
    row.update(orig_status=orig.status, orig_len=len(orig.text), orig_snippet=snippet(orig.text, 120))
    if orig.error:
        row["error"] = orig.error
        return row
    why = failed_original(orig)
    if why:
        # a replay compared with it proves nothing either way (the same rate-limit or error page for everyone is no
        # bypass), so none is sent and every one the job asked for is "unknown"
        if session_stale(orig):
            row["stale_original"] = True
        modes = (["low"] if low_headers else []) + (["unauth"] if job["unauth"] else [])
        if job.get("swap"):
            if apply_replacements(base, repl)[1]:
                modes.append("swap")
            else:
                row["swap_skipped"] = "no replacement matched this request"
        for mode in modes:
            row[mode] = {"status": None, "len": None, "verdict": "unknown", "reason": why, "snippet": ""}
        return row
    rbase, changed = apply_replacements(base, repl)

    def judged(*args, **kw):
        # the pattern that says "denied" gave up: a "bypassed" verdict would rest on a check that never ran
        v, why = judge(*args, **kw)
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

    # about the caller, naming no object: the low replay's equal answer is the low user's own record
    mine_only = not changed and self_scoped(base)

    def cell(r, swapped, baseline=None, own=None, second=None, self_scope=False):
        v, why = judged(orig, r, enforce_rx, swapped, payloads, baseline, own, base.url, orig2=second,
                        self_scope=self_scope)
        return v, {"status": r.status, "len": len(r.text), "verdict": v, "reason": why, "snippet": snippet(r.text),
                   **({"replaced": changed} if swapped else {}), **wrote(r)}

    def wrote(r) -> dict:
        # a 2xx to a state-changing replay as another identity: it may have changed the target
        if write_succeeded(base.method, r, enforce_rx, base.headers):
            row["state_changed_as_low"] = True
            row["state_change_note"] = WRITE_2XX_NOTE
            return {"state_changed": True}
        return {}

    low_hit = None
    if low_headers:
        # the low session's own body CSRF token(s) replace the privileged user's in its replays
        csrf_body = [tuple(x) for x in job.get("low_body_csrf") or []]
        baseline = None
        if changed:         # the low session asking for the original ids: what "ids ignored" looks like
            if (base.method.upper() in SAFE_METHODS and not write) or job.get("baseline_unsafe"):
                lbase, swapped_csrf = swap_body_csrf(base, csrf_body)
                baseline = await send(lbase.url, cleaned(lbase.headers) + low_headers, lbase.body)
                bv, bwhy = judged(orig, baseline, enforce_rx, url=base.url)
                row["low_baseline"] = {"status": baseline.status, "len": len(baseline.text), "verdict": bv, "reason": bwhy,
                                       **({"csrf_body": swapped_csrf} if swapped_csrf else {}), **wrote(baseline)}
                if bv == "bypassed":
                    report("authz-bypass", base,
                           f"low-privileged session, original ids: {baseline.status}, {len(baseline.text)} B", baseline)
            else:           # a state-changing request must not be sent unannounced with the original ids
                row["low_baseline_skipped"] = (f"{base.method} may change the privileged user's object: "
                                               "no baseline sent (baseline_unsafe_methods=true to allow it)")
        lbase, swapped_csrf = swap_body_csrf(rbase, csrf_body)
        r = await send(lbase.url, cleaned(lbase.headers) + low_headers, lbase.body)
        v, row["low"] = cell(r, bool(changed), baseline, own, await second_original(r), self_scope=mine_only)
        if swapped_csrf:
            row["low"]["csrf_body"] = swapped_csrf
        if v == "bypassed":
            low_hit = r     # reported below, once the reply without credentials is known
    public = False
    if job["unauth"]:
        r = await send(base.url, cleaned(base.headers), base.body)
        v, row["unauth"] = cell(r, False)
        if v == "bypassed":
            # same reply with no credentials at all: if it names no requested id and no user, it may be public
            public = not names_object_or_user(base.url, r.text)
            if public:
                row["unauth"]["reason"] = PUBLIC_WHY
            report("authz-unauth", base, f"same {r.status} response ({len(r.text)} B) without credentials"
                   + (f"; {PUBLIC_WHY}" if public else ""), r, "tentative" if public else "firm")
    if low_hit is not None:
        if public and not changed:
            row["low"]["reason"] = PUBLIC_WHY
        why = PUBLIC_WHY if public and not changed else row["low"]["reason"]
        report("authz-bypass", base, f"{why}: {low_hit.status}, {len(low_hit.text)} B", low_hit,
               "tentative" if (public and not changed) or why.startswith(SMALL_DIFF_WHY) else "firm")
    if job.get("swap"):
        if not changed:
            row["swap_skipped"] = "no replacement matched this request"
        else:
            sbase = apply_replacements(pbase, repl)[0] if pbase is not base else rbase   # the original's session
            r = await send(sbase.url, sbase.headers, sbase.body)
            v, row["swap"] = cell(r, True, second=await second_original(r))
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
