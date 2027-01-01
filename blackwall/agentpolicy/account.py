"""Can a request cost the account of its session (``account_change``): log it out, change its password, e-mail address, phone
number or two-step login, close it?

Read from the words a request is made of, together: its path, the names of its fields, its action parameters and GraphQL
mutations. A phrase counts only when every word in it is known, so ``/account/delete-photo`` deletes a photo and
``/account/delete`` an account; opening a page does not count. A sign, not a lock: a site may call these things otherwise."""
from __future__ import annotations

import posixpath
import re
from functools import lru_cache
from itertools import islice
from typing import Iterable, NamedTuple, Optional

from blackwall.agentpolicy.masking import INNER_KEY_RE, graphql_code

LOGOUT = "ends the session it carries (logout)"
PASSWORD = "changes the password of the session's account"
EMAIL = "changes the e-mail address of the session's account"
PHONE = "changes the phone number of the session's account"
TWO_STEP = "changes or turns off the two-step login of the session's account"
CLOSE = "deletes, closes or disables an account"
UNREAD = "was not read whole: it could change the session's account"

MAX_NAME = 100                  # characters of a name or an action that is looked at
MAX_ACTS = 200                  # actions of one request
MAX_NAMES = 2000                # names of one GraphQL document

# -- words -------------------------------------------------------------------------------------------
# Found inside a word too (deleteaccount, useremail); each stands for all its spellings. The order matters.
_LONG = re.compile("|".join(f"(?P<{word}>{spelled})" for word, spelled in {
    "twofactor": r"(?:two|2|multi|second|dual)_?(?:factor|step)|(?:two|2)_?fa|authenticator|webauthn|passkeys?|security_?keys?|(?:backup|recovery)_?codes?",
    "logout": r"(?:log|sign)_?out(?!l)|log_?off(?!er)",
    "signoff": r"sign_?off",
    "register": r"register|registration|sign_?up|onboarding|invit(?:e|ation)s?(?![a-z])",
    "username": r"(?:user|login|nick)_?name",
    "person": r"(?:first|last|full|given|family|sur)_?name",
    "login": r"(?:log|sign)_?in|logon|authenticate",
    "new": r"(?<![a-z])new(?=_?(?:pass|pw|pin|e_?mail|phone|mobile))",
    "password": r"pass_?(?:word|wd|wort|phrase|code)(?!s)|contrasena|motdepasse",
    "email": r"(?:email|(?<![a-z])e_mail)(?:s(?![a-z]))?(?:_?address(?:es)?)?",
    "phone": r"(?:tele|cell|mobile_?)?phone(?:s(?![a-z]))?(?:_?(?:number|no|num)(?![a-z]))?|mobile_?(?:number|no)(?![a-z])|msisdn",
    "user": r"user(?:s(?![a-z]))?",
    "account": r"(?:account|profile)(?:s(?![a-z]))?|customer(?!s)|personal_?data",
    "settings": r"settings?(?![a-z])",
    "session": r"session(?:s(?![a-z]))?",
    "token": r"token(?!s)",
    "remove": r"remov(?:e(?!d)|al)",
    "deactivate": r"deactivat(?:e(?!d)|ion)",
    "delete": r"delet(?:e(?!d)|ion)|destroy(?!ed)|clos(?:e(?!d)|ure)|disable(?!d)|turn_?off|terminat(?:e(?!d)|ion)|erase(?!d)|purge(?!d)|suspend(?!ed)"
              r"|(?:un|de)register|cancel(?:lation)?(?!l?ed)",
    "revoke": r"revoke(?!d)|invalidate(?!d)",
    "reset": r"reset",
    "enable": r"enable(?!d)|enroll?(?:ment)?|(?:re)?generate(?!d)|set_?up|configure(?!d)",
    "change": r"chang(?:e|ing)(?!d|log)|updat(?:e|ing)(?!d)|modify|edit(?!or|ion|ed)|replace(?!d)",
    "create": r"create(?!d)",
}.items()))
# Only as a word of its own
_SHORT = {w: word for word, spelled in {
    "password": "pw pwd pass senha parola sifre", "email": "mail eposta", "phone": "tel telefon mobile cell", "twofactor": "mfa tfa totp",
    "me": "me myself self viewer", "user": "uid", "member": "member members", "session": "oturum oturumu", "account": "hesap hesabi hesabim hesabimi",
    "logout": "cikis", "delete": "lock sil kapat", "kill": "kill end expire clear", "change": "set degistir guncelle", "save": "save", "create": "add insert",
    "register": "join", "new": "yeni",
}.items() for w in spelled.split()}

_END = frozenset({"delete", "remove", "deactivate"})
_VERBS = ("delete", "deactivate", "remove", "revoke", "kill", "reset", "change", "save", "enable", "create", "new")         # the first one found decides
_NOUNS = ("logout", "signoff", "twofactor", "otp", "password", "pin", "email", "phone", "session", "token", "user", "member", "me", "account", "settings")
_KNOWN = frozenset(_VERBS + _NOUNS)
_ACCOUNT = frozenset({"user", "member", "me", "account"})
_AROUND = _ACCOUNT | {"settings"}
# Path parts that say nothing about what is behind them, and words that change nothing in a phrase
_SKIP = frozenset("api rest rpc graphql v1 v2 v3 v4 admin manage management auth authentication oauth oauth2 oidc connect identity sso iam my "
                  "security index php wp app web backend internal service".split())
_TAIL = frozenset("confirm confirmation confirmed submit process perform do now all everywhere others permanently".split())
_DATA = frozenset("form info information details data".split())
_QUIET = _SKIP | _TAIL | _DATA                  # at the end of a path
_FILL = _QUIET | frozenset("your own the this current action ajax asp aspx jsp html htm json xml cgi cfm py pl permanent id by pk from to for or and "
                                  "yap global mutation default jspa browser".split())
_WEAK = _DATA | frozenset("request other active device devices".split())             # only beside a noun: delete-request is any request
_NOT_NOW = frozenset("auto no not before after on about without idle how b".split())
_MANY = re.compile(r"(?i)(?:users|accounts|profiles|members)")
_VERSION = re.compile(r"(?i)v\d{1,2}")          # /users/v1/carlos
_ITEM = re.compile(r"\d+|(?i:[0-9a-f]{8}-[0-9a-f-]{27})|(?=\D*\d)[\w\-=.]{12,}|[{:$<].*")
_STATIC = re.compile(r"(?i)\.(?:css|m?js|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm|pdf|txt|md)$")
_READING = frozenset("docs doc help faq faqs kb guide guides article articles news learn academy static assets tags search".split())


@lru_cache(maxsize=4096)
def _words(name: str) -> tuple[str, ...]:
    """``changeEmailAddress``, ``change-email_address`` -> ("change", "email")"""
    if len(name) > MAX_NAME:
        return ()
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name).lower()
    s = _LONG.sub(lambda m: f"_{m.lastgroup}_", re.sub(r"[^a-z0-9]+", "_", s))
    return tuple(_SHORT.get(w) or _SHORT.get(w.rstrip("0123456789"), w) for w in s.split("_") if w)


class _Phrase(NamedTuple):
    verb: str = ""
    noun: str = ""
    around: bool = False            # the account is named in it: user-email


@lru_cache(maxsize=4096)
def _phrase(name: str) -> Optional[_Phrase]:
    """What a path part or an action says; None when a word in it is not known."""
    words = _words(name)
    if words[-1:] == ("logout",) and _NOT_NOW.isdisjoint(words):            # j_spring_security_logout
        return _Phrase("", "logout")
    nouns = [n for n in _NOUNS if n in words]
    rest = {w for w in words if w not in _KNOWN} - _FILL
    if not words or rest and not (nouns and rest <= _WEAK) or sum(w in _END for w in words) > 1:         # cancel-deletion
        return None
    noun = "password" if nouns[:1] == ["pin"] else nouns[0] if nouns else ""
    return _Phrase(next((v for v in _VERBS if v in words), ""), noun, not _AROUND.isdisjoint(nouns[1:]))


class _Said(NamedTuple):
    verb: str
    noun: str
    around: bool                    # the account or its settings are named in front of the noun
    lone: bool                      # what stands in front of it is not known
    item: bool                      # one of many is named behind it: /users/5
    confirm: bool
    many: bool                      # the noun is the list: /users
    inner: bool                     # it belongs to something else: /projects/5/users/7
    apart: bool                     # the verb is a part of its own: /settings/delete, not delete-settings


def _is_item(parts: list[str], n: int) -> bool:
    return bool(_ITEM.fullmatch(parts[n])) and _KNOWN.isdisjoint(_words(parts[n])) or \
        n > 0 and bool(_MANY.fullmatch(parts[n - 1])) and _phrase(parts[n]) is None


def _before(parts: list[str], n: int) -> tuple[int, Optional[_Phrase]]:
    while n and (_is_item(parts, n - 1) or (w := _words(parts[n - 1])) and _SKIP.issuperset(w)):
        n -= 1
    return n - 1, _phrase(parts[n - 1]) if n else _Phrase()


def _look(parts: list[str], whole: bool = False) -> Optional[_Said]:
    """What the end of a path is about. ``whole``: the method is for what the path names, so /users/carlos is one user."""
    n, item, confirm = len(parts), False, False
    while n:
        words = _words(parts[n - 1])
        if _ITEM.fullmatch(parts[n - 1]) and _KNOWN.isdisjoint(words) or whole and _is_item(parts, n - 1):
            item = True
        elif words and _QUIET.issuperset(words):
            confirm = confirm or words[0].startswith("confirm")
        else:
            break
        n -= 1
    if not n or (p := _phrase(parts[n - 1])) is None:
        return None
    verb, noun, around = p
    confirm = confirm or "confirm" in _words(parts[n - 1])
    at = n - 1
    k, q = _before(parts, at)
    if apart := bool(verb and not noun):           # /account/delete
        if q is None or q.verb in _END:             # (/delete-account/cancel)
            return None
        noun, around, at = q.noun, q.around, k
        k, q = _before(parts, max(k, 0))
    elif noun and not verb and q and q.verb and not q.noun:         # /delete/account
        verb = q.verb
    return _Said(verb, noun, around or bool(q and q.noun in _AROUND), q is None, item, confirm, at >= 0 and bool(_MANY.fullmatch(parts[at])),
                 at > 0 and q is None and bool(_ITEM.fullmatch(parts[at - 1])), apart)


# -- fields ------------------------------------------------------------------------------------------
_ACTION = frozenset("action _action act mode op operation operationname cmd command do task func function method intent submit btn button a".split())
_PLACE = frozenset("page route rest_route controller module mod option r c m p".split())
_OLD = frozenset("old current cur existing previous present eski".split())
_AGAIN = frozenset("confirm confirmation confirmed conf repeat retype reenter again tekrar c verify verification re match".split())
_ALONE = frozenset("new old current cur eski confirm confirmation conf repeat retype reenter again tekrar verify".split())
_NEWER = frozenset("new recovery backup secondary alternate alternative rescue".split())
_PLAIN = frozenset("user account me login my primary main plain form txt input field the id".split())
_SWITCH = frozenset("enable enabled disabled active status required is use user account method state on off auth authentication".split())
_THING = frozenset("name key file filename path item slug".split())
_CREDENTIAL = re.compile(r"(?i)(?:access|auth|session|refresh|id)[_-]?token|api[_-]?key|(?:php|j)?sess(?:ion)?_?id")
_NO = frozenset({"", "0", "false", "no", "off", "null", "none", "disabled", "disable"})
_YES = frozenset({"1", "true", "yes", "on", "enabled", "enable"})
_GONE = frozenset("disabled inactive deleted closed deactivated suspended locked".split())


def _own(name: str) -> str:
    """The field's own name: ``email`` of ``user[email][0]``; ``plainPassword`` of ``form[plainPassword][first]``, which is sent twice."""
    parts = [p for p in re.split(r"[\[\]]", name) if not INNER_KEY_RE.fullmatch(p)]
    if len(parts) > 1 and parts[-1] in ("first", "second"):
        parts.pop()
    return next((p for p in reversed(re.split(r"[.$:]", parts[-1])) if p and not p.isdigit()), "") if parts else ""


@lru_cache(maxsize=4096)
def _field(name: str) -> tuple[str, ...]:
    """What a field of this name can say; see ``signals``."""
    own = _own(name)
    low, words = own.lower(), set(_words(own))
    if low in ("_method", "title"):
        return ("via",) if low == "_method" else ("title",)
    if low in _ACTION or low in _PLACE:
        return ("do",) if low in _ACTION else ("at",)
    out = []
    if "password" in words or "pin" in words:
        rest = words - {"password", "pin"}
        out = ["new"] if "new" in words else ["old"] if rest & _OLD else ["confirm"] if rest & _AGAIN or low[-1] == "2" else \
            ["pass"] if "password" in words and {w.rstrip("0123456789") for w in rest} <= _PLAIN | {""} else []
    for noun in ("email", "phone"):
        if noun in words:
            rest = words - {noun}
            out += ["new" + noun] if rest & _NEWER else [noun] if rest <= _PLAIN else []
    if words & {"twofactor", "otp"} and words - {"twofactor", "otp"} <= _SWITCH and low not in ("otp", "totp"):
        out.append("2fa")
    if words & {"username", "person", "login"} and words <= _PLAIN | {"username", "person"}:
        out.append("who")
    if words & {"username", "user", "account"} and words <= {"username", "user", "account", "id"}:
        out.append("whom")
    elif words & {"id", "ids", "uuid"} or words and words <= _THING:
        out.append("thing")
    if low == "new":
        out.append("fresh")
    said = _phrase(own)
    if said and (said.noun == "logout" or said.verb in _END | {"change"} and said.noun and (said.verb, said.noun) != ("remove", "user")
                 and said.noun not in ("session", "token", "settings")):
        out.append("name")
    plain = re.sub(r"[^a-z]", "", low)
    if plain.removeprefix("is").removeprefix("account") in ("active", "status", "state") or plain.removeprefix("is") in _GONE:
        out.append("off")
    elif plain.removeprefix("is") in ("enabled", "enable"):
        out.append("unset")
    if _CREDENTIAL.fullmatch(own):
        out.append("cred")
    return tuple(out)


def holds_password(name: str) -> bool:
    """In a request that sets a password: is the field of this name one, old or new? There ``new``, ``repeat`` and
    ``confirm`` are; anywhere else they can be all kinds of things."""
    if len(name) > MAX_NAME:
        return False
    words = {w.rstrip("0123456789") for w in _words(_own(name))}
    return bool(words) and words <= _ALONE or not {"new", "old", "confirm", "pass"}.isdisjoint(_field(name))


def switch(name: str) -> bool:
    """Can ``true`` or ``false`` in a field of this name say something here?"""
    return 0 < len(name) <= MAX_NAME and not {"2fa", "off", "unset", "name"}.isdisjoint(_field(name))


_CALLED_BY = ("soapaction", "x-amz-target")
_MUTATION = re.compile(r"(?i)\bmutation\b[\s,]*+\w*+[\s,]*+[({@]")
_CALLED = re.compile(r"(?<![\w$@.])[A-Za-z_]\w{2,63}+(?![\s,]*+[:)=!])")
_INLINE = re.compile(r"(?<![\w$])(\w{1,64}+)\s{0,8}:\s{0,8}(\$\w|(?:true|false)\b)")


def _said(text: str) -> str:
    """An action in one spelling: ``User/Delete-Account`` -> ``user/delete_account``; "?" for one that says nothing known."""
    parts = [p for p in text.split("/") if p]
    known = parts and (_phrase(parts[-1]) or len(parts) > 1 and _ITEM.fullmatch(parts[-1]) and _phrase(parts[-2]))      # (/wp/v2/users/5)
    return "/".join("_".join(_words(p)) for p in parts) if known else "?"


def signals(fields: Iterable) -> tuple[str, ...]:
    """What the fields (``conduct.Field``) of a URL or body say, each on its own: ``new`` (a password that is set), ``old``, ``confirm``,
    ``pass``, ``fresh`` (only "new"), ``email``, ``newemail``, ``phone``, ``newphone``, ``2fa``, ``off``, ``unset`` (enabled=false), ``who`` /
    ``whom`` (names a person), ``thing`` (something else, by its id), ``cred`` (a session), ``unread``,
    ``via:DELETE``, ``do:delete_account``, ``at:account``, ``name:...`` (``bare:`` without a value) and ``gql:...``."""
    out: dict[str, None] = {}
    for f in fields:
        value = f.value
        if f.where in ("query", "body") and "mutation" in value.lower() and _MUTATION.search(code := graphql_code(value)):
            names = {m[0] for m in _CALLED.finditer(code)}
            if len(names) > MAX_NAMES:
                out["unread"] = None
            for name in islice(names, MAX_NAMES):
                if (p := _phrase(name)) and (p.noun == "logout" or p.verb) or "register" in _words(name):
                    out["gql:" + "_".join(_words(name))] = None
            for m in _INLINE.finditer(code):
                if m[2][0] == "$" or switch(m[1]):
                    out.update(dict.fromkeys(_read(m[1], m[2])))
        if f.where in ("query", "body", "flag") and f.name and len(f.name) <= MAX_NAME:
            out.update(dict.fromkeys(_read(f.name, value)))
    return tuple(out)


def _read(name: str, value: str) -> list[str]:
    kinds = _field(name)
    if not kinds:
        return []
    value, out = value.strip(), []
    low = value.lower() if len(value) <= MAX_NAME else "?"
    for kind in kinds:
        if kind in ("do", "at"):
            if low and not low.isdigit():
                said = _said(value) if low != "?" else "?"
                if said != "?" or kind == "at" and len(name) > 1:
                    out.append(f"{kind}:{said}")
        elif kind == "title":                   # (MediaWiki; else it is a text)
            out += ["at:" + _said(value[8:])] * low.startswith("special:")
        elif kind == "via":
            out.append("via:" + low.upper()[:10])
        elif kind == "name":
            if low not in _NO or not low:
                out.append(("name:" if low else "bare:") + "_".join(_words(name)))
        elif kind == "2fa":
            if low and low in _NO | _YES:
                out.append(kind)
        elif kind in ("off", "unset"):
            plain = re.sub(r"[^a-z]", "", name.lower())
            if low in _GONE or low in (_YES if plain.endswith(tuple(_GONE)) and not plain.endswith("active") else _NO - {""}):
                out.append(kind)
        elif value:
            out.append(kind)
    return out


def called(headers: Iterable[tuple]) -> list[str]:
    """``do:...`` for the operation that a header names: ``SOAPAction: "http://a/UserService/DeleteAccount"``, ``X-Amz-Target``."""
    return ["do:" + _said(re.split(r"[/.#:]", str(v).strip("\"' \t")[-MAX_NAME:])[-1]) for k, v in headers or () if str(k).strip().lower() in _CALLED_BY]


def carries_session(headers: Iterable[tuple]) -> bool:
    """Do these headers hold a session, as ``authz`` knows one? A cookie for analytics or against CSRF is none."""
    from blackwall import authz, passive
    pairs = [(str(k).strip(), str(v).strip()) for k, v in headers or ()]
    return any(authz._session_headers(pairs).values()) or any(
        v and not passive.CSRF_COOKIE.match(n) for n, v in authz._own_cookies(pairs).items())


# -- one request -------------------------------------------------------------------------------------
def _update(p: _Said, read: bool, puts: bool, s: dict) -> list[str]:
    """What a change of an account changes: by its fields."""
    if read and not p.verb or p.many and not p.item and not p.verb and not puts:          # POST /users makes a new one
        return []
    if not p.verb and not puts and not p.item and p.noun in ("user", "account") and not p.around and "pass" in s and s.keys() & {"who", "email"} and not s.keys() & {"new", "old"}:
        return []                                                                         # ... and so may POST /account, or log in
    out = [PASSWORD] if s.keys() & {"new", "confirm", "pass"} else []
    out += [EMAIL] if s.keys() & {"email", "newemail"} else []
    out += [PHONE] if s.keys() & {"phone", "newphone"} else []
    if not read:
        out += [TWO_STEP] * ("2fa" in s) + [CLOSE] * ("off" in s or "unset" in s and p.noun == "user" and p.item)
    return out


def _verdict(p: _Said, read: bool, deletes: bool, puts: bool, s: dict) -> list[str]:
    verb, noun = p.verb or ("delete" if deletes else ""), p.noun
    off = verb in _END
    if noun in ("logout", "signoff"):           # /orders/5/signoff is no logout
        return [] if noun == "signoff" and p.inner else [LOGOUT]
    if noun == "session":
        return [LOGOUT] if (off or verb in ("revoke", "kill")) and not p.lone else []
    if noun in ("", "token"):
        if (verb == "revoke" or noun and off and not p.item) and not p.lone:
            return [LOGOUT]
        return [CLOSE] if not noun and p.verb in ("deactivate", "delete") and "whom" in s and "thing" not in s else []
    if noun in ("twofactor", "otp"):
        on = noun == "twofactor" and not read and (bool(verb) or p.around or "unset" in s)
        return [TWO_STEP] if off or on else []
    if noun == "password":
        given = s.keys() & {"new", "confirm", "pass", "fresh"}
        if p.confirm and not off:               # "confirm your password"
            return []
        sets = not read and (verb == "change" or off or puts)
        return [PASSWORD] if sets or verb and given or not read and (p.around and given or s.keys() & {"new", "confirm", "old"}) else []
    if noun in ("email", "phone"):
        given = s.keys() & {noun, "new" + noun}
        if off or verb == "create":             # (one more address costs nothing)
            done = off and (p.around or noun == "phone" and bool(p.verb) and not p.apart and not p.lone and "thing" not in s)
        elif not (verb == "change" or p.around):
            done = False
        else:
            done = bool(given and (verb or not read) or not read and (verb == "change" or puts))
        return [EMAIL if noun == "email" else PHONE] if done else []
    if off:
        if noun == "settings":
            return [CLOSE] if p.apart and "thing" not in s else []
        return [] if p.inner or p.lone and (noun == "member" or verb == "remove" and noun == "user") else [CLOSE]
    return _update(p, read, puts, s) if verb in ("", "change", "save", "reset") and not p.inner else []


def judge(method: str, path: str, said: Iterable[str], overrides: Iterable[str] = ()) -> tuple[str, ...]:
    """Why this request can cost the account of the session it carries; () when nothing says so. ``path``: decoded, without the
    query; ``said``: the ``signals`` of its fields; ``overrides``: the values of its method override headers."""
    s = dict.fromkeys(sorted(said))
    methods = {m.strip().upper() for m in (method, *(v for o in overrides for v in o.split(",")), *(x[4:] for x in s if x[:4] == "via:"))} - {""}
    if methods <= {"OPTIONS"}:
        return ()
    read, deletes, puts = methods <= {"GET", "HEAD", "OPTIONS"}, "DELETE" in methods, bool(methods & {"PUT", "PATCH"})
    plain = "/".join(p.partition(";")[0] for p in re.sub(r"[\0-\x1f]", "", path).replace("\\", "/").split("/"))
    parts = [p for p in posixpath.normpath("/" + plain).split("/") if p][-12:]
    if read and parts and (_STATIC.search(parts[-1]) or not _READING.isdisjoint(p.lower() for p in parts[:-1])):
        return ()
    parts = [p[:MAX_NAME + 1] for p in parts if not _VERSION.fullmatch(p)]           # (kept in a cache, so never whole when long)
    places = [x[3:].split("/") for x in s if x[:3] == "at:"]
    acts = [x[3:].split("/") for x in s if x[:3] == "do:"]
    if read and parts and parts[-1].lower() == "login":             # /login?logout says "you are logged out" (Spring)
        s.pop("bare:logout", None)
    named = [x.partition(":")[2] for x in s if x[:4] == "gql:" or x[:5] in ("name:", "bare:")]
    if len(places) > 10 or max(len(acts), len(named)) > MAX_ACTS:
        s["unread"] = None
        places, acts, named = places[:10], acts[:MAX_ACTS], named[:MAX_ACTS]
    read = read and not any(x[:4] == "gql:" for x in s)
    out: list[str] = []
    seen, makes = [_look(parts, puts or deletes)], False
    seen += [_look(parts + at) for at in places]
    seen += [_look(parts + at + do) for at in places or [[]] for do in acts]
    for p in seen:
        if p:
            makes = makes or p.verb in ("create", "new") and p.noun in _ACCOUNT
            out += _verdict(p, read, deletes, puts, s)
    for p in map(_look, ([n] for n in named)):
        if p and not (read and p.verb == "change" and p.noun != "logout"):          # ?change_password=1 opens a form
            makes = makes or p.verb in ("create", "new") and p.noun in _ACCOUNT
            out += _verdict(p._replace(around=True), False, False, False, s)
    words = {w for part in (*parts, *(x for a in (*places, *acts) for x in a), *named) for w in _words(part)}
    if makes or "register" in words:            # who signs up sets a password and an address too
        return tuple(w for w in (LOGOUT, CLOSE) if w in out)
    if "new" in s or "old" in s and s.keys() & {"pass", "confirm"} or "confirm" in s and "pass" in s and not s.keys() & {"who", "email"}:
        out.append(PASSWORD)
    out += [EMAIL] * ("newemail" in s) + [PHONE] * ("newphone" in s) + [TWO_STEP] * ("2fa" in s and not read and "login" not in words)
    out += [UNREAD] * ("unread" in s)
    return tuple(w for w in (LOGOUT, CLOSE, PASSWORD, EMAIL, PHONE, TWO_STEP, UNREAD) if w in out)
