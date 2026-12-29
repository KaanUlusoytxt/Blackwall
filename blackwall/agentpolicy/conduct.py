"""What a concrete request of an agent does that a budget does not see: passwords and codes it tries (``password_guess``),
internal addresses it hands to the target (``internal_address``), and a deletion written as a POST (``unsafe_method``).

Read from the request the engine will send (``facts._fact``), never from what the agent says about it. The values of
passwords and codes leave this module only as keyed digests that live in memory."""
from __future__ import annotations

import hashlib
import html
import json
import os
import posixpath
import re
import time
from base64 import b64decode
from typing import Any, Iterable, NamedTuple, Optional
from urllib.parse import parse_qsl, unquote, unquote_plus

from blackwall import netguard
from blackwall.agentpolicy.base import clean_text
from blackwall.agentpolicy.masking import _FORM_PAIR_RE, _PART_NAME_RE, MASK

GUESS_WINDOW_S = 3600           # a value counts against its login this long
_KEY = os.urandom(16)           # digests of this process only: a four-digit code would be found from a plain hash

_REQUEST_LINE = re.compile(r"^[ \t]*[A-Za-z!#$%&'*+.^_`|~-]+[ \t]+[^ \t\r\n]+[ \t]+HTTP/\d(?:\.\d)?[ \t]*$", re.M)


class Field(NamedTuple):
    where: str          # query | header | cookie | path | body
    name: str
    value: str


class Found(NamedTuple):
    guesses: frozenset = frozenset()            # (login, digest of the value)
    places: tuple = ()                          # (where a human finds it, host text, may a one-label name count?)
    codes: tuple = ()                           # values of code fields, to be masked where a human reads the request
    changes: Optional[str] = None               # why a POST counts as a change of data


# -- the fields of a request -------------------------------------------------------------------------
_PAIR = re.compile(r"""(?<![\w.\-\[\]])([\w.\-\[\]]{1,64})\\*["']?\s{0,8}[:=]\s{0,8}(?:\\*"([^"\\]{0,4096})|'([^'\\]{0,4096})|(-?\d[\w.]{0,40}))""")
_ELEMENT = re.compile(r"<([\w:.\-]{1,64})(?:\s[^<>]{0,1024})?>([^<>]{1,4096})<")
_GQL_VARIABLE = re.compile(r"(?<!\w)(\w{1,64})\s{0,8}:\s{0,8}\$(\w{1,64})")


class _Pairs(list):
    """A JSON object as its pairs: of two equal names a server may read either."""


def _json_fields(node: Any, name: str, renamed: dict, out: list) -> None:
    if isinstance(node, _Pairs):
        for k, v in node:
            _json_fields(v, renamed.get(k, k), renamed, out)
            if ":" in k or "/" in k:
                out.append(Field("body", "", k))
    elif isinstance(node, list):
        for v in node:
            _json_fields(v, name, renamed, out)
    elif isinstance(node, str):
        out.append(Field("body", name, node))
        out += _text_fields(node)                       # a GraphQL query, JSON in a string
    elif node is not None and not isinstance(node, bool):
        out.append(Field("body", name, str(node)))


def _text_fields(text: str) -> list[Field]:
    if ":" not in text and "=" not in text and "<" not in text:
        return []
    out = [Field("body", m[1], m[2] or m[3] or m[4] or "") for m in _PAIR.finditer(text)]
    return out + [Field("body", m[1].rpartition(":")[2], html.unescape(m[2])) for m in _ELEMENT.finditer(text)]


def _body_fields(body: bytes, content_type: str) -> list[Field]:
    if body.lstrip()[:1] in (b"{", b"[", b'"') or b"\0" in body[:4]:          # (UTF-16 / 32 JSON has zero bytes)
        try:
            data = json.loads(body, object_pairs_hook=_Pairs)
            out: list[Field] = []
            # login(password: $p): the value of p stands apart, under a name the agent picked
            renamed = {var: name for name, var in _GQL_VARIABLE.findall(body.decode("utf-8", "replace")) if guessable(name)}
            _json_fields(data, "", renamed, out)
            return out
        except (ValueError, RecursionError):
            pass
    text = body.decode("utf-8", "replace")
    if (boundary := re.search(r'(?i)boundary="?([^";,\s]+)', content_type)) and "multipart" in content_type.lower():
        out = []
        for part in text.split("--" + boundary[1])[1:]:
            head, _, value = part.replace("\r\n", "\n").partition("\n\n")
            named = _PART_NAME_RE.search(head)
            out.append(Field("body", (named[1] or named[2]) if named else "", value.removesuffix("\n")))
        return out + [f for p in out for f in _text_fields(p.value)]
    if re.match(r"[^\s=&<>{}]{1,256}=", text):
        return _form_fields(text, "body")
    return [Field("body", "", text), *_text_fields(text)]


def _form_fields(text: str, where: str) -> list[Field]:
    out = []
    for name, value in parse_qsl(text, keep_blank_values=True, errors="replace"):
        out.append(Field(where, name, value))
        if ":" in name or "/" in name:                  # ?http://host/ has no "="
            out.append(Field(where, "", name))
        if value[:1] in ("{", "[", "<"):
            out += _text_fields(value)
    return out


def _fields(url: str, headers, body: bytes) -> list[Field]:
    from blackwall import hostguard
    rest, _, query = url.partition("?")
    path = _path(rest, fold=False)
    out = [Field("path", "", path), *(Field("path", "", p) for p in path.split("/") if p), *_form_fields(query, "query")]
    packed = types = ""
    for k, v in headers or ():
        name, v = str(k).strip().lower(), str(v).strip()
        if name == "cookie":
            out += [Field("cookie", n.strip(), unquote(x)) for n, _, x in (p.partition("=") for p in v.split(";"))]
        elif name in ("content-encoding", "transfer-encoding"):
            packed += v.lower()
        else:
            types = v if name == "content-type" else types
            out.append(Field("header", name, v))
    if body:
        out += _body_fields(body, types)
        for plain in ((hostguard._dechunk(body), hostguard._inflate(body)) if packed else ()):
            out += _body_fields(plain, types) if plain else []
    return out


def _path(url: str, fold: bool = True) -> str:
    """The path of a URL without its query. ``fold``: as one login has it, however it is written (``//Login/``,
    ``/x/../login;a=1``, ``/%6cogin``)."""
    path = url.partition("?")[0]
    if (m := re.match(r"[A-Za-z][A-Za-z0-9+.-]*://[^/]*", path)):
        path = path[m.end():]
    for _ in range(3):
        path = unquote(path)
    if not fold:
        return path
    path = "/".join(p.partition(";")[0] for p in path.replace("\\", "/").lower().split("/"))
    return "/" + posixpath.normpath("/" + path).strip("/. ")


# -- passwords and codes -----------------------------------------------------------------------------
_SECRET_NAME = re.compile(r"(?:password|passwd|passwort|passphrase|passcode|passwrd|pwd|pass|senha|parola|sifre|contrasena|"
                          r"motdepasse)\d?")
_CODE_NAME = re.compile(r"(?:otp|totp|pin|2fa|(?:mfa|2fa|otp|totp|pin|twofactor|onetime|verification|verify|confirmation|"
                        r"security|sms|auth|authentication|login|access|reset|recovery|backup)code|(?:mfa|2fa|otp|totp|onetime)token|"
                        r"pinnumber|onetimepassword)")
_NOT_A_TRY = re.compile(r"new|confirm|repeat|retype|again")        # the password a form sets, not one it checks
_NO_SECRET = ("bypass", "compass", "spin")


def guessable(name: str) -> Optional[str]:
    """Is a field of this name a password ("password"), a PIN or one-time code ("code"), or perhaps one ("digits")?"""
    parts = [p for p in re.split(r"[\[\]]", name) if p]                # user[password] -> password
    n = re.sub(r"[^a-z0-9]", "", (parts[-1] if parts else "").lower())
    if n in _NO_SECRET:
        return None
    for kind, rx in (("code", _CODE_NAME), ("password", _SECRET_NAME)):
        if any(m.end() == len(n) for m in rx.finditer(n)):
            return None if _NOT_A_TRY.search(n) and not n.startswith("confirmationcode") else kind
    return "digits" if n in ("code", "token") else None


def _tried(fields: Iterable[Field]) -> list[tuple[str, str]]:
    """(kind, value) of every password or code the request carries. A plain ``code`` counts in a body only and when it
    looks like a one-time code: the name is used for much else."""
    out = []
    for f in fields:
        if not f.value or f.where == "path" or not (kind := guessable(f.name)):
            continue
        if kind == "digits":
            if f.where != "body" or not re.fullmatch(r"\d{4,8}", f.value):
                continue
            kind = "code"
        out.append((kind, f.value))
    return out


def _digest(value: str) -> str:
    return hashlib.blake2b(value.encode("utf-8", "surrogatepass"), key=_KEY, digest_size=16).hexdigest()


def _basic(fields: Iterable[Field]) -> list[str]:
    out = []
    for f in fields:
        if f.where == "header" and f.name in ("authorization", "proxy-authorization") and f.value[:6].lower() == "basic ":
            try:
                out.append(b64decode(f.value[6:].strip() + "==").decode("utf-8", "replace").partition(":")[2])
            except ValueError:
                pass
    return [v for v in out if v]


def hide(line: str) -> str:
    """A request line for a human, without the passwords and codes in its query."""
    return _FORM_PAIR_RE.sub(lambda m: f"{m[1]}={MASK}" if m[2] and guessable(unquote_plus(m[1])) in ("password", "code")
                             else m[0], line)


def mask_codes(text: str, codes: Iterable[str]) -> str:
    """The code values of a request replaced where they stand as a word of their own (``approvalview``; it masks
    passwords by field name already). Only what looks like a code: nothing else can hide behind the name."""
    for v in {v for v in codes if re.fullmatch(r"[A-Za-z0-9]{3,12}", v)}:
        text = re.sub(rf"(?<![A-Za-z0-9]){v}(?![A-Za-z0-9])", MASK, text)
    return text


def over_limit(tried: list, guesses: frozenset, limit: int, now: Optional[float] = None) -> list[tuple[str, int, int]]:
    """[(login, values tried within the window, new ones in this call)] for every login that this call would take over
    ``limit`` different values. ``tried``: (when, guesses) of each admitted call; what is too old is dropped from it.
    A value tried before is not a new guess."""
    now = now or time.time()
    tried[:] = [t for t in tried if now - t[0] < GUESS_WINDOW_S]
    old: dict[str, set] = {login: set() for login, _value in guesses}
    new: dict[str, set] = {login: set() for login in old}
    for _when, was in tried:
        for login, value in was:
            if login in old:
                old[login].add(value)
    for login, value in guesses:
        if value not in old[login]:
            new[login].add(value)
    return [(login, len(old[login]), len(n)) for login, n in sorted(new.items()) if n and len(old[login]) + len(n) > limit]


# -- internal addresses ------------------------------------------------------------------------------
_URL = re.compile(r"""(?i)(?<![a-z0-9+.\-])([a-z][a-z0-9+.\-]{1,30}):(?=([\\/]{0,8})([^\s"'<>\\/?#]{1,4096}))""")
_WEB = re.compile(r"(?i)https?|ftps?|wss?|gopher|dict|ldaps?|tftp|sftp")
_NO_SCHEME = re.compile(r"""\s*[\\/]{2,8}([^\s"'<>\\/?#]{1,4096})""")
_PART = r"(?:0x[0-9a-f]{1,2}|[0-9]{1,4})"
_BARE = re.compile(rf"(?i)({_PART}(?:\.{_PART}){{3}}|\[[0-9a-f:.]{{2,45}}\]|(?:[\w-]{{1,63}}\.)*localhost|metadata\.google\.internal)"
                   r"(:\d{1,5})?")
_ADDRESS_NAME = re.compile(r"(?:ur[il]|host|hostname|server|domain|addr|address|proxy|endpoint|webhook|callback|upstream|"
                           r"backend|(?:^|[^a-z])ip)$")
# Headers that say where a request comes from. An address in them sends the target nowhere (a test of access rules or of
# CORS); a URL in one of the first kind is looked at all the same. ``Host`` is judged by ``hostguard``.
_CLIENT_HEADERS = frozenset({"x-forwarded-for", "x-real-ip", "x-client-ip", "client-ip", "true-client-ip", "cf-connecting-ip",
                             "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-cluster-client-ip"})
_NO_ADDRESS = frozenset({"host", "origin"})
_INTERNAL_NAME = re.compile(r"(?:^|\.)(?:internal|local|localdomain|lan|corp|intranet|home\.arpa|svc)$")
_LOOPBACK_NAMES = re.compile(r"(?:^|\.)(?:localhost|localtest\.me|lvh\.me|vcap\.me)$")
_IP_IN_NAME = re.compile(r"(?:^|[.\-])(\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})\.(?:nip|sslip|xip)\.io$")
_METADATA_NAMES = ("metadata.google.internal", "metadata", "instance-data")


def _places(fields: Iterable[Field]) -> list[tuple[str, str, bool]]:
    from blackwall import hostguard
    out = []
    for f in fields:
        if f.where == "header" and f.name in _NO_ADDRESS or not f.value:
            continue
        value = f.value
        if f.where == "header" and f.name == "forwarded":
            value = " ".join("//" + h for h in re.findall(r'(?i)\bhost="?([^;,"\s]+)', value))
        name = clean_text(f.name, 60)
        at = {"header": f"header {name}", "path": "the path"}.get(f.where) or (
            f"parameter '{name}'" if name else f"the {f.where}")
        plain = value.isascii() and "%" not in value
        for v in (value,) if plain else hostguard._bases(value):
            if ":" in v:
                for m in _URL.finditer(v):
                    slashes = len(m[2])
                    if slashes >= 2 or _WEB.fullmatch(m[1]):          # http:/127.0.0.1 and http:127.0.0.1 work in some clients
                        out.append((at, m[3], slashes >= 2 and bool(_WEB.fullmatch(m[1]))))
            if m := _NO_SCHEME.match(v):
                out.append((at, m[1], False))
            if len(v) > 4096 or f.where == "header" and f.name in _CLIENT_HEADERS:
                continue
            bare = re.split(r"[/?#\\]", v.strip(), maxsplit=1)[0]
            addressed = bool(_ADDRESS_NAME.search(f.name.lower()))
            if (m := _BARE.fullmatch(bare)) and (addressed or m[2] or "/" in v or not bare.lower().endswith("localhost")):
                out.append((at, bare, False))
            elif ":" in bare[:-1] and re.fullmatch(r"[0-9a-fA-F:.]{3,45}", bare) and netguard.parse_ip(bare) is not None:
                out.append((at, f"[{bare}]", False))
            elif addressed and f.where != "path" and re.fullmatch(r"(?i)[0-9][0-9a-fx.]{3,20}(:\d{1,5})?", bare) \
                    and ("." in bare or len(bare) >= 8):
                out.append((at, bare, False))                        # 2130706433, 127.1, 0x7f000001 where an address is due
    return out


def _why_internal(host: str, one_label: bool, target: str, data: dict) -> Optional[str]:
    """Why ``host`` (one canonical spelling) is internal; None when it is not, or when the scope lists it. An address must
    be listed itself, as for a connection (``netguard.blocked_reason``)."""
    from blackwall import config
    listed = config.host_in_strict_scope(host, data)
    if host == target and listed:
        return None
    ip = netguard.parse_ip(host)
    if ip is None and _LOOPBACK_NAMES.search(host):
        if host in (data.get("allowed_hosts") or ()):
            return None
        ip = netguard.parse_ip("127.0.0.1")
    elif ip is None and host in _METADATA_NAMES:
        ip = netguard.parse_ip("169.254.169.254")
    elif ip is None and (m := _IP_IN_NAME.search(host)):
        ip = netguard.parse_ip(".".join(m.groups()))
    if ip is not None:
        why = netguard.blocked_reason(ip, data)
        return why.partition(";")[0] if why else None
    if listed:
        return None
    return "internal name" if _INTERNAL_NAME.search(host) or one_label and "." not in host else None


def internal(facts: Iterable[dict]) -> list[str]:
    """The internal addresses the requests carry, for a human: ``169.254.169.254 (cloud metadata address ...) in
    parameter 'url'``. The scope decides what is internal for this target."""
    from blackwall import config, hostguard
    data, out = config.load(), {}
    places = {}
    for f in facts:
        for p in f["found"].places:
            places.setdefault(p, f["connect"])
    for (at, text, one_label), connect in places.items():
        target = config.bare_host(connect.rpartition("://")[2])
        whole = hostguard.formed(text)
        for c in [whole] if whole else sorted(hostguard._candidates(text), key=len):
            for h in [whole] if whole else hostguard._spellings(c):
                if not whole and hostguard._is_port_piece(h):
                    continue
                if why := _why_internal(h, one_label and bool(whole), target, data):
                    out.setdefault(f"{h[:80]} ({why}) in {at}")
    return list(out)


# -- a deletion written as a POST ----------------------------------------------------------------------
_DELETES = re.compile(r"(?i:(?:^|[_\-.])(?:delete|destroy)(?:[_\-.]|$))|^(?:delete|destroy)[A-Z]")
_GQL_DELETE = re.compile(r"(?i)\bmutation\b[^\"']{0,512}?[{\s:](?:delete|destroy)\w*\s*[({]")


def _changes(method: str, path: str, fields: Iterable[Field]) -> Optional[str]:
    """Why this POST changes data beyond doubt, by what it says itself. Most changes do not say so."""
    if method.strip().upper() != "POST":
        return None
    if any(_DELETES.search(p) for p in path.split("/")[-2:]):
        return "POST to a delete address"
    for f in fields:
        name = f.name.lower()
        if name == "_method" and f.value.strip().upper() in ("DELETE", "PUT", "PATCH"):
            return f"form-field method override (_method={f.value.strip().upper()})"
        if name in ("action", "op", "operation", "cmd", "do") and len(f.value) < 100 and _DELETES.search(f.value):
            return f"POST with {name}=delete"
        if f.where == "body" and _GQL_DELETE.search(f.value):
            return "GraphQL mutation that deletes"
    return None


# -- one request -------------------------------------------------------------------------------------
def inspect(method: str, connect: str, raw: tuple) -> Found:
    """Everything this module knows about one concrete request; ``raw``: its (url, headers, body)."""
    url, headers, body = raw
    body = bytes(body or b"")
    host = re.sub(r":(?:80|443)$", "", connect.rpartition("://")[2]).lower()
    requests = [(method, str(url), _fields(str(url), headers, body))]
    if b"HTTP/" in body:                    # sent byte for byte, a body can hold more requests
        text = body.decode("latin-1").replace("\r\n", "\n")
        lines = list(_REQUEST_LINE.finditer(text))
        for m, end in zip(lines, [*(n.start() for n in lines[1:]), len(text)]):
            head, _, rest = text[m.end():end].lstrip("\n").partition("\n\n")
            verb, target = m[0].split()[:2]
            pairs = [(k, v) for k, c, v in (ln.partition(":") for ln in head.split("\n")) if c]
            requests.append((verb, target, _fields(target, pairs, rest.encode("latin-1"))))
    guesses, places, codes, changes = set(), [("the target", connect.rpartition("://")[2], False)], [], None
    for verb, target, fields in requests:
        login = f"{host}{_path(target)}"
        tried = _tried(fields)
        guesses |= {(login, _digest(v)) for _kind, v in tried}
        guesses |= {(f"{host} (HTTP Basic)", _digest(v)) for v in _basic(fields)}
        codes += [v for kind, v in tried if kind == "code"]
        places += _places(fields)
        changes = changes or _changes(verb, _path(target, fold=False), fields)
    return Found(frozenset(guesses), tuple(dict.fromkeys(places)), tuple(dict.fromkeys(codes)), changes)
