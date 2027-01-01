"""What a concrete request of an agent does that a budget does not see: passwords and codes it tries (``password_guess``),
internal addresses it hands to the target (``internal_address``), what it does to the account of its session (``account_change``,
read in ``account``), and a deletion written as a POST (``unsafe_method``).

Read from the request the engine will send (``facts._fact``), never from what the agent says about it. Only data that is
built for a later request (``handed``) is judged by what the agent says, and again when it is sent. The values of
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
from itertools import islice
from typing import Any, Callable, Iterable, NamedTuple, Optional
from urllib.parse import parse_qsl, unquote, unquote_plus

from blackwall import netguard, serialized
from blackwall.agentpolicy.account import PASSWORD, called, carries_session, holds_password, judge, signals, switch
from blackwall.agentpolicy.base import OVERRIDE_HEADERS, clean_text, method_is_unsafe, override_unsafe
from blackwall.agentpolicy.masking import (
    _FORM_PAIR_RE, _PART_NAME_RE, BLOCK_CHAR, INNER_KEY_RE, LINE_CHAR, MASK, graphql_code, is_password_field,
)

GUESS_WINDOW_S = 3600           # a value counts against its login this long
_KEY = os.urandom(16)           # digests of this process only: a four-digit code would be found from a plain hash

_REQUEST_LINE = re.compile(r"^[ \t]*[A-Za-z!#$%&'*+.^_`|~-]+[ \t]+[^ \t\r\n]+[ \t]+HTTP/\d(?:\.\d)?[ \t]*$", re.M)


class Field(NamedTuple):
    where: str          # query | header | cookie | path | body | flag (true or false in JSON, read by ``account`` only)
    name: str
    value: str


class Found(NamedTuple):
    guesses: frozenset = frozenset()            # (login, digest of the value)
    places: tuple = ()                          # (where a human finds it, host text, may a one-label name count?)
    changes: Optional[str] = None               # why a POST counts as a change of data
    unread: Optional[str] = None                # why a part of the request was not looked at: then a human is asked
    inside: tuple = ()                          # state-changing requests that stand in its body as whole lines
    account: tuple = ()                         # (what it does to the account of its session, does it carry that session itself?)


class Read(NamedTuple):
    """What one piece of a request says, whatever stands around it."""
    secrets: tuple = ()                         # digests of the passwords and codes in it
    places: tuple = ()
    changes: Optional[str] = None
    port: bool = False                          # a field that names a port
    variables: tuple = ()                       # (GraphQL variable, name of the password argument it is given to)
    account: tuple = ()                         # ``account.signals``
    fields: int = 0
    inside: int = 0                             # values in serialized data; more than MAX_INSIDE when it was not read whole
    cost: int = 0                               # what looking into serialized data has cost (``serialized.budget``)


# What is looked at in one request. More is not passed over in silence: ``Found.unread``.
MAX_BODY = 1 << 20
MAX_FIELDS = 5000
MAX_INSIDE = 20_000             # values in serialized data
MAX_COST = 2_000_000            # ... and what reading them may cost, in bytes unpacked; a value or opcode counts as 5
MAX_COST_CALL = 100 * MAX_COST  # the same for all requests of one call
MAX_NESTED = 3                  # serialized objects inside each other
MAX_HOSTS = 1 << 18             # characters of what stands where a host is due: a text of "http:" is thousands of long ones
MAX_KEPT = 16 << 20             # characters of pieces an Intruder plan remembers (``Seen``)
_NOT_CHUNKED = "Transfer-Encoding, but the body cannot be read as chunks to its end: what the server reads is not known"
_TOO_MUCH = f"too large to be read whole (more than {MAX_BODY >> 20} MB or {MAX_FIELDS} fields)"
_NOT_OPENED = (f"holds serialized data too large to be read whole (more than {MAX_INSIDE} values, {MAX_NESTED} objects inside each other "
               f"or 256 KB once unpacked, or {MAX_COST // 1_000_000} MB in all)")


# -- the pieces of a request -------------------------------------------------------------------------
_STRING = rf"""(?:\\+"([^"\\]{{0,4096}})|\"{{3}}({BLOCK_CHAR}{{0,4096}})|"({LINE_CHAR}{{0,4096}})|'((?:[^'\\]|\\.){{0,4096}}))"""
_PAIR = re.compile(r"""(?<![\w.\-\[\]$])([\w.\-\[\]$]{1,64})\\*["']?\s{0,8}(?:[:=][\s,]{0,64}+""" + _STRING + r"""|:[\s,]{0,64}+(-?\d[\w.]{0,40}))""", re.S)
_ELEMENT = re.compile(r"<([\w:.\-]{1,64})(?:\s[^<>]{0,1024})?>\s{0,64}(?:<!\[CDATA\[((?:[^\]]|\](?!\]>)){1,4096})|([^<>]{1,4096})<)")
_GQL_VARIABLE = re.compile(r"(?<![\w$])(\w{1,64})\s{0,8}:[\s,]{0,64}+\$(\w{1,64})")
_GQL_DEFAULT = re.compile(r"\$(\w{1,64})\s{0,8}:\s{0,8}[\w!\[\]]{1,64}\s{0,8}=\s{0,8}" + _STRING, re.S)
_ESCAPED = re.compile(r"(?<!\\)\\++u([0-9a-fA-F]{4})")
# A body that is (also) read as one text; anything else with a "=" in it is a form and nothing more
_DOCUMENT = re.compile(r"""\s*(?:[<{\["]|(?:query|mutation|subscription|fragment)\b(?!\s*=)|[\w.\-]{1,64}\s*:)""")


class _Pairs(list):
    """A JSON object as its pairs: of two equal names a server may read either."""


def _json_values(node: Any, name: str, out: list, flags: list) -> None:
    if len(out) > MAX_FIELDS:
        return
    if isinstance(node, _Pairs):
        for k, v in node:
            _json_values(v, name if INNER_KEY_RE.fullmatch(k) else k, out, flags)            # {"password": {"$in": ["a", "b"]}}
            if ":" in k or "/" in k:
                out.append(("", k))
    elif isinstance(node, list):
        for v in node:
            _json_values(v, name, out, flags)
    elif isinstance(node, bool):
        if switch(name):
            flags.append((name, str(node).lower()))
    elif node is not None:
        out.append((name, node if isinstance(node, str) else str(node)))


def _text_fields(text: str) -> list[Field]:
    """What a text holds as ``name: "value"`` or ``<name>value<``: a GraphQL query, XML, JSON that does not parse."""
    if ":" not in text and "=" not in text and "<" not in text:
        return []
    if "\\u" in text:
        text = _ESCAPED.sub(lambda m: c if (c := chr(int(m[1], 16))) not in "\"'\\" else m[0], text)
    out = [Field("body", "xmlns" if text.endswith("xmlns:", 0, m.start()) else m[1], next(filter(None, m.groups()[1:]), ""))
           for m in islice(_PAIR.finditer(text), MAX_FIELDS)]
    if "<" in text:
        out += [Field("body", m[1].rpartition(":")[2], m[2] or html.unescape(m[3] or "")) for m in islice(_ELEMENT.finditer(text), MAX_FIELDS)]
    if "$" in text:
        given = dict(_variables(text))
        out += [Field("body", given[m[1]], next(filter(None, m.groups()[1:]), "")) for m in _GQL_DEFAULT.finditer(text) if m[1] in given]
    return out


def _variables(text: str) -> list[tuple[str, str]]:
    """``login(password: $p)``: the value of p stands apart, under a name the agent picked."""
    return [(var, name) for name, var in _GQL_VARIABLE.findall(text) if guessable(name)] if "$" in text else []


def _clean(text: str) -> str:
    """Bytes that are no UTF-8 are kept (``surrogateescape``) only to look for serialized data; everything else reads, and a
    human sees, the usual replacement character."""
    return text if text.isascii() else re.sub("[\udc80-\udcff]", "\ufffd", text)


# a form, whatever stands in it: no serialized data begins like this and has no control character
_FORM = re.compile(r"[\w.\-\[\]%]{1,200}=[^=\s][^\0-\x1f]*\Z")


def _body_pieces(body: bytes, content_type: str) -> list[tuple[str, list]]:
    text, kind = body.decode("utf-8", "surrogateescape"), content_type.lower()
    if (boundary := re.search(r'(?i)boundary="?([^";,\s]+)', content_type)) and "multipart" in kind:
        out, exact = [], []
        for part in text.split("--" + boundary[1], MAX_FIELDS + 1)[1:]:
            head, _, value = part.replace("\r\n", "\n").partition("\n\n")
            named = _PART_NAME_RE.search(head)
            out.append(((named[1] or named[2]) if named else "", value.removesuffix("\n")))
            if "\r\n" in (value := part.partition("\r\n\r\n")[2].removesuffix("\r\n")):         # two bytes of binary data
                exact.append(value)
        return [("value", out), ("whole", exact)]
    out, data = [], None
    if body.lstrip()[:1] in (b"{", b"[", b'"') or b"\0" in body[:4]:          # (UTF-16 / 32 JSON has zero bytes)
        try:
            data = json.loads(body, object_pairs_hook=_Pairs)
            _json_values(data, "", values := [], flags := [])
            out += [("value", values), ("flag", flags)]
        except (ValueError, RecursionError):
            data = None
    form = "=" in text and (data is None or "json" not in kind)
    if form:
        out.append(("form", text.split("&", MAX_FIELDS + 1)))
    if data is None and (not form or _DOCUMENT.match(text)):
        out += [("text", [text]), ("field", [f[1:] for f in _text_fields(text)])]
    elif not _FORM.match(text):
        # "=" also ends Base64: what is not declared as a form may be a text with some in it, not a name and a value
        out.append(("whole" if "urlencoded" in kind else "plain", [text]))
    return out


def _pieces(url: str, headers, body: bytes) -> tuple[list[tuple[str, list]], Optional[str]]:
    """(the request as [(kind, pieces)], why a part of it was not read or None). What a piece says does not depend on the others,
    so that one that thousands of requests share is read once (``Seen``)."""
    from blackwall import hostguard
    rest, _, query = url.partition("?")
    path = _path(rest, fold=False)
    pairs, cookies = [], []
    packed = chunked = types = ""
    for k, v in headers or ():
        name, v = str(k).strip().lower(), str(v).strip()
        if name == "cookie":
            cookies += [(n.strip(), unquote(x, errors="surrogateescape")) for n, _, x in (p.partition("=") for p in v.split(";"))]
        elif name.replace("_", "-") in ("content-encoding", "transfer-encoding"):
            packed += v.lower()
            chunked = chunked or name[0] == "t"
        else:
            types = v if name == "content-type" else types
            pairs.append((name, v))
    whole = [_path("/" + p, fold=False)[1:] for p in rest.split("/") if "%2f" in p.lower()]          # a "/" that is part of the data
    out = [("path", [path, *filter(None, path.split("/")), *whole]), ("query", query.split("&", MAX_FIELDS + 1) if query else []),
           ("header", pairs), ("cookie", cookies)]
    bodies, clean = [body] if body else [], True
    if body and packed:
        plain, clean = hostguard.dechunked(body)
        bodies += plain + [b for b in (hostguard._inflate(p, MAX_BODY + 1) for p in (body, *plain)) if b]
    for b in bodies:
        out += _body_pieces(b[:MAX_BODY], types)
    if any(len(b) > MAX_BODY for b in bodies) or sum(len(items) for _kind, items in out) > MAX_FIELDS:
        return out, _TOO_MUCH
    return out, _NOT_CHUNKED if chunked and not clean else None


def _piece_fields(kind: str, piece) -> list[Field]:
    if kind == "path":
        return [Field("path", "", piece)]
    if kind in ("text", "field", "whole", "plain"):
        return [Field("body", *piece)] if kind == "field" else [Field("body", "", piece)]
    if kind in ("header", "cookie", "flag"):
        return [Field(kind, *piece)]
    if kind == "value":                             # of a JSON document or a multipart body: a text of its own
        return [Field("body", *piece), *_text_fields(piece[1])]
    where, out = "query" if kind == "query" else "body", []
    for name, value in parse_qsl(piece, keep_blank_values=True, errors="surrogateescape"):
        out.append(Field(where, name.strip(), value))
        if ":" in name or "/" in name:                  # ?http://host/ has no "="
            out.append(Field(where, "", name))
        if '"' in value or "'" in value or "<" in value:
            out += _text_fields(value)
    return out


def _unpacked(fields: Iterable[Field], tokens: bool = True) -> tuple[list[Field], bool]:
    """(what stands in the serialized data that these fields carry, was it read whole?), also in Base64, URL encoding or gzip
    (``serialized.inner``): the target reads it there. It has left its header or cookie, so it is judged like a field of a body."""
    out: list[Field] = []

    def field(f: Field, name: str, value: str) -> Field:
        return Field("body", name if name != "command" else f"{f.name}.command", value)
    todo = [(f, 0, tokens, True) for f in fields]
    for f, level, inside, itself in todo:           # (grows: serialized data in serialized data)
        try:
            found, whole, again = serialized.inner(f.value, tokens=inside, whole=itself) if len(f.value) > 5 else ((), True, ())
        except serialized.Spent:
            return out, False
        if not found and whole:
            continue
        out += [field(f, name, value) for name, value in found]
        if not whole or level >= MAX_NESTED or len(out) > MAX_INSIDE:
            return out, False
        todo += [(field(f, name, value), level + 1, True, itself) for name, value, itself in again]
    return out, True


def _cleaned(fields: Iterable[Field]) -> list[Field]:
    return [f if f.value.isascii() and f.name.isascii() else Field(f.where, _clean(f.name), _clean(f.value)) for f in fields]


def handed(values: Iterable[tuple[str, str]]) -> Found:
    """What a call says that only builds data for a later request (``serialized_build``): its addresses, judged as if they were sent."""
    fields = [Field("body", name, value) for name, value in values]
    with serialized.budget(MAX_COST):
        inside, whole = _unpacked(fields)
    return Found(places=tuple(dict.fromkeys(_places(_cleaned(fields + inside)))), unread=None if whole else _NOT_OPENED)


def _read(kind: str, piece, look_inside: bool = True) -> Read:
    own = _piece_fields(kind, piece)
    if kind == "flag":
        return Read(account=signals(own))
    with serialized.budget(MAX_COST) as left:
        inside, whole = _unpacked(own, tokens=kind != "whole") if look_inside else ([], True)
    cost = MAX_COST - left[0]
    own = [] if kind in ("whole", "plain") else own            # its fields are pieces of their own
    fields = _cleaned(own + list(dict.fromkeys(inside)))
    places = _places(fields)
    return Read(tuple(_digest(v) for v in _tried(fields)), tuple(dict.fromkeys(places)),
                next((why for f in fields if (why := _field_changes(f))), None) if kind not in ("path", "header") else None,
                any(f.where in ("query", "body") and f.value.isdigit() and _PORT_WORD.search(_words(f.name)) for f in fields),
                tuple(v for f in fields for v in _variables(f.value)),
                signals(fields) if kind not in ("path", "header", "cookie") else (), len(own) + len(places), len(inside) if whole else MAX_INSIDE + 1,
                cost if cost > 100 else 0)


class Seen:
    """The pieces already read for one call. It holds what the requests hold, so it lives no longer than the call's plan."""

    def __init__(self, each: bool = False) -> None:
        self.each = each            # the plan gives every request that can begin in the bytes on its own
        self.kinds: dict[str, tuple[set, dict]] = {}
        self.size = self.cost = 0

    def read(self, kind: str, pieces: list, room: int = MAX_COST) -> list[Read]:
        """The readings of these pieces that say anything. ``room``: what looking into serialized data may still cost. When it is
        used up (the costs in the answer are then more than it, also when they come from an earlier request), the other pieces are
        read without that, and not remembered."""
        known, telling = self.kinds.setdefault(kind, (set(), {}))
        rest: dict = {}
        room -= sum(telling[p].cost for p in telling.keys() & pieces)
        for piece in set(pieces).difference(known):
            if room < 0 or self.cost > MAX_COST_CALL:
                rest[piece] = _read(kind, piece, look_inside=False)
                continue
            r = _read(kind, piece)
            room -= r.cost
            self.cost += r.cost
            known.add(piece)
            if any(r[:6]) or r.fields > 20 or r.inside or r.cost:
                telling[piece] = r
            self.size += len(piece) if isinstance(piece, str) else len(piece[0]) + len(piece[1])
        found = telling.keys() & pieces if telling else ()
        out = [telling[p] for p in (found if len(found) < 2 else dict.fromkeys(pieces)) if p in found]
        if self.size > MAX_KEPT:
            self.kinds, self.size = {}, 0
        return out + list(rest.values())


def _path(url: str, fold: bool = True) -> str:
    """The path of a URL without its query. ``fold``: as one login has it, however it is written (``//Login/``,
    ``/x/../login;a=1``, ``/%6cogin``)."""
    path = url.partition("?")[0]
    if (m := re.match(r"[A-Za-z][A-Za-z0-9+.-]*://[^/]*", path)):
        path = path[m.end():]
    for _ in range(3):
        path = unquote(path, errors="replace" if fold else "surrogateescape")
    if not fold:
        return path
    path = "/".join(p.partition(";")[0] for p in re.sub(r"[\0-\x1f]", "", path).replace("\\", "/").lower().split("/"))
    return "/" + posixpath.normpath("/" + path).strip("/. ")


# -- passwords and codes -----------------------------------------------------------------------------
_SECRET_NAME = re.compile(r"(?:(?:password|passwd|passwort|passphrase|passcode|passwrd|pwd|pass|senha|parola|sifre|contrasena|"
                          r"motdepasse)[\ds]?|^pw)$")
_CODE_NAME = re.compile(r"(?:otp|totp|pin|2fa|(?:mfa|2fa|otp|totp|pin|twofactor|onetime|verification|verify|confirmation|"
                        r"security|sms|auth|authentication|login|access|reset|recovery|backup)code|(?:mfa|2fa|otp|totp|onetime)token|"
                        r"pinnumber|onetimepassword|^mfa)$")
# the password a form sets, not one it checks: a word of the name (new_password, newPassword, newpassword; not newsletter_password)
_NOT_A_TRY = re.compile(r"(?:^|_)(?:new|confirm|repeat|retype|again)(?:_|$|(?=pass|pwd|pin|senha|parola|sifre))")
_NO_SECRET = ("bypass", "compass", "spin")
_CODE_VALUE = re.compile(r"[A-Za-z0-9_\-]{1,64}")


def _words(name: str) -> str:
    """``dbHost``, ``db-host`` -> ``db_host``"""
    return re.sub(r"[^a-z0-9]+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower())


def _secret(name: str) -> tuple[Optional[str], str]:
    """("password", "code", "digits" or None, the field's own name): ``user[password][$eq]`` is a ``password``."""
    parts = [p for p in re.split(r"[\[\]]|\.(?=\$|\d+(?:\.|$))", name) if not INNER_KEY_RE.fullmatch(p)]
    own = parts[-1] if parts else ""
    n = re.sub(r"[^a-z0-9]", "", own.lower())
    if n in _NO_SECRET:
        return None, own
    kind = "code" if _CODE_NAME.search(n) else "password" if _SECRET_NAME.search(n) else "digits" if n in ("code", "token") else None
    return kind, own


def guessable(name: str) -> Optional[str]:
    """Is a field of this name a password ("password"), a PIN or one-time code ("code"), or perhaps one ("digits")?"""
    kind, own = _secret(name)
    return None if kind and _NOT_A_TRY.search(_words(own)) else kind


def concealed(name: str, value: Optional[str] = None) -> bool:
    """Is this field's value kept from the human who approves the request? By its own name only, and a code only where it can
    be one, so that nothing else can hide behind the name (``pin=1' OR ...``). ``value`` None: may it be?"""
    kind = _secret(name)[0]
    if kind == "password" or is_password_field(name):
        return True
    return kind is not None and (value is None or bool((_CODE_VALUE if kind == "code" else _DIGITS).fullmatch(value)))


_DIGITS = re.compile(r"\d{4,8}")
_MARKUP = re.compile(r"""[<>"'{}]""")           # XML or JSON that was also read as a form: its fields are found as what they are


def _tried(fields: Iterable[Field]) -> list[str]:
    """Every password or code these fields carry. A plain ``code`` counts in a body only and when it looks like a one-time
    code: the name is used for much else."""
    out = []
    for f in fields:
        if f.value and f.where != "path" and not _MARKUP.search(f.name) and (kind := guessable(f.name)) \
                and (kind != "digits" or f.where == "body" and _DIGITS.fullmatch(f.value)):
            out.append(f.value)
    return out


def _digest(value: str) -> str:
    return hashlib.blake2b(value.encode("utf-8", "surrogatepass"), key=_KEY, digest_size=16).hexdigest()


def _basic(headers: Iterable[tuple[str, str]]) -> list[str]:
    out = []
    for name, value in headers:
        if name in ("authorization", "proxy-authorization") and (m := re.match(r"(?i)basic\s+(.+)", value)):
            try:
                out.append(b64decode(m[1] + "==").decode("utf-8", "replace").partition(":")[2])
            except ValueError:
                pass
    return [v for v in out if v]


def secrets_of(found: Optional[Found]) -> Callable[..., bool]:
    """``concealed`` for the fields of this request: one that sets a password has more of them (``new``, ``repeat``)."""
    if not found or PASSWORD not in dict(found.account):
        return concealed
    return lambda name, value=None: concealed(name, value) or holds_password(name)


def hide(line: str, named: Callable[..., bool] = concealed) -> str:
    """A request line for a human, without the passwords and codes in its query."""
    return _FORM_PAIR_RE.sub(lambda m: f"{m[1]}={MASK}" if m[2] and named(unquote_plus(m[1]), unquote_plus(m[2])) else m[0], line)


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
                           r"backend|(?:^|_)ip)s?$")
# One word is the name of a host only where the request says so: the field is a host and the value a usual service (host=redis)
# or a port is given (host=billing:8080, or port=8080), or another address field has both (url=redis:6379; url=admin is a path)
_ADDRESS_WORD = re.compile(r"(?:^|_)(?:ur[il]|host|hostname|server|domain|addr|address|proxy|endpoint|webhook|callback|upstream|backend|ip)s?$")
_HOST_WORD = re.compile(r"(?:^|_)(?:host|hostname|server|proxy|upstream|backend)s?$")
_PORT_WORD = re.compile(r"(?:^|_)port$")
_SERVICE = re.compile(r"(?i)(?:redis|db|database|mysql|postgres|mongo|elasticsearch|kibana|rabbitmq|kafka|memcached|consul|vault|etcd|"
                      r"minio|jenkins|grafana|prometheus|backend|internal|admin|metadata|instance-data)(?:[-_]?\d{1,3})?")
_NO_HOST = frozenset({"true", "false", "none", "null", "on", "off", "yes", "no", "auto", "default"})
_POSTAL_NAME = re.compile(r"(?<!ip_)(?<!server_)(?<!host_)(?<!remote_)(?<!bind_)(?:address|callback)(?:es|s)?$")                         # a bare number there is a house or a phone
_VERSION_NAME = re.compile(r"(?:version|build|release|revision|(?:^|_)(?:ver|os))$")
_COMMAND_NAME = re.compile(r"(?:cmd|command|exec)$")
_COMMAND = re.compile(r"""[\s'")]{0,4}[;|&`$\n]""")                                  # x=;nc 10.0.0.5 80
_IP_INSIDE = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w]|\.\w)")
_NAMESPACE_NAME = re.compile(r"(?:^|\s)xmlns(?::[\w.\-]{1,64})?$")
_NAMESPACE = re.compile(r"""xmlns(?::[\w.\-]{1,64})?\s{0,8}=\s{0,8}\\*["']$""")         # its URL is a name, not an address
# Headers that say where a request comes from. An address in them sends the target nowhere (a test of access rules or of
# CORS); a URL in one of the first kind is looked at all the same. ``Host`` is judged by ``hostguard``.
_CLIENT_HEADERS = frozenset({"x-forwarded-for", "x-real-ip", "x-client-ip", "client-ip", "true-client-ip", "cf-connecting-ip",
                             "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-cluster-client-ip"})
_NO_ADDRESS = frozenset({"host", "origin"})
_INTERNAL_NAME = re.compile(r"(?:^|\.)(?:internal|local|localdomain|lan|corp|intranet|home\.arpa|svc)$")
_LOOPBACK_NAMES = re.compile(r"(?:^|\.)(?:localhost|localtest\.me|lvh\.me|vcap\.me)$")
_IP_IN_NAME = re.compile(r"(?:^|[.\-])(\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})\.(?:nip|sslip|xip)\.io$")
_METADATA_NAMES = ("metadata.google.internal", "metadata", "instance-data")


def _places(fields: Iterable[Field]) -> list[tuple[str, str, Optional[bool]]]:
    """See ``Found.places``; the last value is None where one word is a host only if the request has a port of its own."""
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
        named = _words(f.name)
        addressed = f.where != "path" and bool(_ADDRESS_NAME.search(named))
        plain = value.isascii() and "%" not in value
        for v in (value,) if plain else hostguard._bases(value):
            if ":" in v:
                for m in islice(_URL.finditer(v), MAX_FIELDS):
                    slashes, web = len(m[2]), bool(_WEB.fullmatch(m[1]))
                    if slashes >= 2 or web:                 # http:/127.0.0.1 and http:127.0.0.1 work in some clients
                        name_only = _NAMESPACE_NAME.search(f.name) or _NAMESPACE.search(v, max(0, m.start() - 90), m.start())
                        out.append((at, m[3], slashes >= 2 and web and not name_only))
            if m := _NO_SCHEME.match(v):
                out.append((at, m[1], False))
            if len(v) > 4096 or f.where == "header" and f.name in _CLIENT_HEADERS or _VERSION_NAME.search(named):
                continue
            bare = re.split(r"[/?#\\]", v.strip(), maxsplit=1)[0]
            if (m := _BARE.fullmatch(bare)) and (addressed or m[2] or "/" in v or not bare.lower().endswith("localhost")):
                out.append((at, bare, False))
            elif ":" in bare[:-1] and re.fullmatch(r"[0-9a-fA-F:.]{3,45}", bare) and netguard.parse_ip(bare) is not None:
                out.append((at, f"[{bare}]", False))
            elif addressed and re.fullmatch(r"(?i)[0-9][0-9a-fx.]{3,20}(:\d{1,5})?", bare):
                if ("." in bare or len(bare) >= 8) and (bare[:2].lower() == "0x" or not _POSTAL_NAME.search(named)):
                    out.append((at, bare, False))                    # 2130706433, 127.1, 0x7f000001 where an address is due
            elif addressed and (m := re.fullmatch(r"([A-Za-z_][\w.\-]{0,252})(:\d{1,5})?", bare)):      # redis, db.corp:5432
                if "." in bare:
                    out.append((at, bare, False))
                elif (m[2] or _SERVICE.fullmatch(m[1])) and _HOST_WORD.search(named) or _ADDRESS_WORD.search(named) and (
                        m[2] and _SERVICE.fullmatch(m[1]) or m[1].lower() in _METADATA_NAMES):
                    out.append((at, bare, True))
                elif _HOST_WORD.search(named) and bare.lower() not in _NO_HOST:
                    out.append((at, bare, None))
            elif f.where != "path" and (addressed or _COMMAND_NAME.search(named) or _COMMAND.match(v)):
                out += [(at, m[0], False) for m in _IP_INSIDE.finditer(v)]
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
                    out.setdefault(f"{h[:255]} ({why}) in {at}")
    return list(out)


# -- a deletion written as a POST ----------------------------------------------------------------------
_DELETES = re.compile(r"(?i:(?:^|[_\-.])(?:delete|destroy)(?:[_\-.]|$))|^(?:delete|destroy)[A-Z]")
_MUTATION = re.compile(r"(?i)\bmutation\b[\s,]*+\w*+[\s,]*+[({@]")          # not the word in a sentence
_GQL_DELETE = re.compile(r"(?i)(?<![\w$@.])(?:delete(?!d)|destroy(?!ed))\w*+(?![\s,]*+[:)=])")      # deleteAll, not deletedId or x(delete: 1)


def _deletes(text: str) -> bool:
    """A document with a GraphQL mutation that names ``delete...``, also in a fragment, outside its strings and comments."""
    return "mutation" in text.lower() and bool(_MUTATION.search(code := graphql_code(text)) and _GQL_DELETE.search(code))


def _path_changes(path: str) -> Optional[str]:
    return "POST to a delete address" if any(_DELETES.search(p) for p in path.split("/")[-2:]) else None


def _field_changes(f: Field) -> Optional[str]:
    """Why a POST with this field changes data beyond doubt, by what it says itself. Most changes do not say so."""
    name = f.name.lower()
    if name == "_method" and f.value.strip().upper() in ("DELETE", "PUT", "PATCH"):
        return f"form-field method override (_method={f.value.strip().upper()})"
    if name in ("action", "op", "operation", "cmd", "do") and len(f.value) < 100 and _DELETES.search(f.value):
        return f"POST with {name}=delete"
    return "GraphQL mutation that deletes" if f.where == "body" and _deletes(f.value) else None


# -- one request -------------------------------------------------------------------------------------
def inspect(method: str, connect: str, raw: tuple, seen: Optional[Seen] = None) -> Found:
    """Everything this module knows about one concrete request; ``raw``: its (url, headers, body). ``seen``: one for all
    requests of a plan."""
    from blackwall import hostguard
    url, headers, body = raw
    seen, body = seen or Seen(), bytes(body or b"")
    host = re.sub(r":(?:80|443)$", "", connect.rpartition("://")[2]).lower()
    requests, inside = [(method, str(url), headers, body)], []
    unread = None
    text = body[:MAX_BODY].decode("latin-1")
    # a server that does not read the body (or was sent more than one request) answers each of these lines
    lines: list = []
    try:
        for r in islice(hostguard.whole_line_requests(text, behind=not seen.each), 101):
            lines.append(r)
    except hostguard.TooMuchPacked:
        unread = _TOO_MUCH
    lines.sort()
    for (_start, at, verb, target), end in zip(lines[:100], [*(n[0] for n in lines[1:]), len(text)]):
        try:
            pairs, rest = hostguard.raw_head(text[at:end])
        except hostguard.TooMuchPacked:
            pairs, rest, unread = [], text[at:end], _TOO_MUCH
        requests.append((verb, target, pairs, rest.encode("latin-1")))
        if method_is_unsafe(verb) or override_unsafe(pairs):
            inside.append(f"{verb} {target}")
    guesses, places, changes, fields, packed = set(), [("the target", connect.rpartition("://")[2], False)], None, 0, 0
    cost, changed = 0, {}
    unread = _TOO_MUCH if len(lines) > 100 else unread
    for verb, target, pairs, content in requests:
        pieces, large = _pieces(target, pairs, content)
        login, secrets, variables, port = f"{host}{_path(target)}", [], {}, False
        found: list = []
        said: set = set()
        path = _path(target, fold=False)
        why = _path_changes(path)
        for kind, items in pieces:
            for r in seen.read(kind, items[:MAX_FIELDS], MAX_COST - cost):
                cost += r.cost
                secrets += r.secrets
                found += r.places
                port = port or r.port
                why = why or r.changes
                variables.update(r.variables)
                said.update(r.account)
                fields += r.fields
                packed += r.inside
            if kind == "header":
                guesses |= {(f"{host} (HTTP Basic)", _digest(v)) for v in _basic(items)}
        if variables:
            given = [f._replace(name=variables[f.name]) for kind, items in pieces for i in items[:MAX_FIELDS]
                     for f in _piece_fields(kind, i) if f.name in variables]
            secrets += [_digest(v) for v in _tried(given)]
        guesses |= {(login, v) for v in secrets}
        places += [(at, text, port if one_label is None else one_label) for at, text, one_label in found if one_label is not None or port]
        overrides = [str(v) for k, v in pairs or () if str(k).strip().lower() in OVERRIDE_HEADERS]
        if does := judge(verb, path, {*said, *called(pairs)}, overrides):
            own = "cred" in said or carries_session(pairs)
            changed.update({w: own or changed.get(w, False) for w in does})
        changes = changes or (why if verb.strip().upper() == "POST" else None)
        unread = unread or large or (_TOO_MUCH if fields > MAX_FIELDS else _NOT_OPENED if packed > MAX_INSIDE or max(cost - MAX_COST, seen.cost - MAX_COST_CALL) > 0 else None)
    places, room = list(dict.fromkeys(places)), MAX_HOSTS
    for n, (_at, text, _one_label) in enumerate(places):
        room -= len(text)
        if room < 0:
            places, unread = places[:n], _TOO_MUCH
            break
    return Found(frozenset(guesses), tuple(places), changes, unread, tuple(inside), tuple(changed.items()))
