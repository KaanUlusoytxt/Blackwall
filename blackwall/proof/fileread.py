"""The ``file_read`` proof, before anything is sent: where a request names a known file, the requests the engine builds from
it, and what the content of those files looks like in an answer. The run is in ``fileread_run``.

The engine only ever asks for the files named here: short, harmless and readable by every user of the machine. No password
hashes, keys, logs or files of the application."""
from __future__ import annotations

import base64
import json
import re
from typing import NamedTuple, Optional
from urllib.parse import quote, unquote, urlsplit

from blackwall.htmlread import unescape
from blackwall.proof.base import MAX_BODY, ProofError
from blackwall.proof.boolean import _fit_length
from blackwall.proof.flows import (
    _all_headers, _cookie_spans, _cookies_of, _headers_of, _params_of, _plain_values, _scrub, _session_identity,
    one_param_variant, plain_read, same_host,
)

# name -> its path in pieces (a drive or root in front of it stays as the agent wrote it)
FILES = {
    "passwd": ("etc", "passwd"), "group": ("etc", "group"), "os-release": ("etc", "os-release"),
    "win.ini": ("windows", "win.ini"), "system.ini": ("windows", "system.ini"),
    "protocol": ("windows", "system32", "drivers", "etc", "protocol"),
}
SETS = {"posix": ("passwd", "group", "os-release"), "windows": ("win.ini", "system.ini", "protocol")}
LIVE = ("proc", "sys", "kernel", "random", "uuid")      # the kernel writes another value at every read
TWIN = ("usr", "lib", "os-release")                     # the same file as /etc/os-release under its other name
ROUNDS = 2
NAME = "N" * 12                                         # what a random name is shown as before it is sent

_CLASS = re.compile(r"file (?:read|inclusion|include|disclosure|download)|traversal|\blfi\b|\bssrf\b|server side request forgery|"
                    r"\bxxe\b|xml external|template inclu", re.I)
CLASSES = "file read, path traversal, LFI / file inclusion, SSRF or XXE"


def is_file_read(vuln_class: str) -> bool:
    c = re.sub(r"[-_\s]+", " ", vuln_class or "")
    return bool(_CLASS.search(c)) and not re.search(r"\brfi\b|remote file inclu", c, re.I)


def shown(segs, os_name: str = "posix") -> str:
    return "/" + "/".join(segs) if os_name == "posix" else "C:\\" + "\\".join(segs)


# -- where the request names the file ------------------------------------------------------------------------------------
_SEP = (r"(?:\\\\|\\/|\\u002[fF]|\\u005[cC]|[/\\]|%(?:25)*(?:2[fF]|5[cC])|%(?:25)*[cC]0%(?:25)*[aA][fF])")


def _letter(c: str, any_case: bool) -> str:
    codes = {f"{ord(x):02x}" for x in ((c.lower(), c.upper()) if any_case else c)}
    return "(?:" + re.escape(c) + "|%(?:25)*(?:" + "|".join(
        "".join(f"[{h}{h.upper()}]" if h.isalpha() else h for h in code) for code in sorted(codes)) + "))"


def _named(segs, os_name: str) -> re.Pattern:
    parts = ["".join(_letter(c, os_name == "windows") for c in s) for s in segs]
    return re.compile(rf"(?:{_SEP}|^|[^A-Za-z0-9%\\])(?P<f>{parts[0]}(?P<sep>{_SEP}){f'{_SEP}'.join(parts[1:])})(?![A-Za-z0-9_-])",
                      re.I if os_name == "windows" else 0)


_NAMED = {f: (o, _named(FILES[f], o)) for o, fs in SETS.items() for f in fs}
_B64_TOKEN = re.compile(r"(?:[A-Za-z0-9+/_-]|%2[BbFf]){12,}(?:=|%3[Dd]){0,2}")


class Place(NamedTuple):
    """Where a request names the file: ``field`` ("url", "req_body" or the index of a header), the span there, and how the
    agent wrote it (the separator, how often letters are percent-encoded, -1 = not). ``b64``: the span is a base64 token and
    (text before, text after, URL-safe letters, padded, percent-encoded) is what is packed in it with the file."""
    field: object
    start: int
    end: int
    sep: str
    level: int
    b64: Optional[tuple]
    file: str
    os: str
    param: str = ""


def _fields(row) -> list[tuple[object, str]]:
    body = bytes(row["req_body"] or b"")
    return [("url", str(row["url"])), *((n, v) for n, (_k, v) in enumerate(_headers_of(row))),
            *([("req_body", body.decode("latin-1"))] if body else [])]


def _search(text: str) -> list[tuple]:
    out = []
    for f, (os_name, rx) in _NAMED.items():
        for m in rx.finditer(text):
            enc = re.search(r"%((?:25)*)(?!25)", m["f"].replace(m["sep"], ""))
            out.append((m.start("f"), m.end("f"), m["sep"], len(enc[1]) // 2 if enc else -1, f, os_name))
    return out


def places(row) -> list[Place]:
    """Every place where the request names one of the known files, in plain text or, when there is none, inside base64."""
    out = [Place(n, s, e, sep, lv, None, f, o) for n, text in _fields(row) for s, e, sep, lv, f, o in _search(text)]
    if out:
        return out
    for n, text in _fields(row):
        for m in _B64_TOKEN.finditer(text):
            tok = unquote(m[0])
            bare = tok.rstrip("=")
            try:
                plain = base64.b64decode(bare.replace("-", "+").replace("_", "/") + "=" * (-len(bare) % 4)).decode("latin-1")
            except ValueError:
                continue
            out += [Place(n, m.start(), m.end(), sep, lv, (plain[:s], plain[e:], bool(re.search("[-_]", tok)),
                                                           tok != bare or len(bare) % 4 == 0, n == "url" or "%" in m[0]), f, o)
                    for s, e, sep, lv, f, o in _search(plain)]
    return out


def _write(row, at: Place, segs) -> dict:
    """A copy of ``row`` that names the file ``segs`` at ``at``, every other byte unchanged."""
    enc = (lambda s: s) if at.level < 0 else (lambda s: "".join("%" + "25" * at.level + f"{ord(c):02x}" for c in s))
    new = at.sep.join(map(enc, segs))
    if at.b64:
        before, after, urlsafe, padded, percent = at.b64
        tok = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)((before + new + after).encode("latin-1")).decode()
        tok = tok if padded else tok.rstrip("=")
        new = quote(tok, safe="") if percent else tok
    text = dict(_fields(row))[at.field]
    text = text[:at.start] + new + text[at.end:]
    d = dict(row)
    if at.field == "url":
        d["url"] = text
    elif at.field == "req_body":
        d["req_body"] = text.encode("latin-1")
    else:
        hs = [[k, v] for k, v in _headers_of(row)]
        hs[at.field][1] = text
        d["req_headers"] = json.dumps(hs)
    _fit_length(d)
    return d


HOWTO = ("send the request so that it names /etc/passwd, /etc/group or /etc/os-release (Windows: windows/win.ini, "
         "windows/system.ini) once, in a query / body parameter, a cookie, a header or the path")


def locate(row) -> Place:
    """The one place where the request names a known file. Raises ProofError when there is none or it is not certain."""
    found = places(row)
    if not found:
        raise ProofError(f"the engine finds no known file in the request: {HOWTO}")
    if len(found) > 1:
        raise ProofError(f"the request names a known file in {len(found)} places, so it is not certain which one is read: {HOWTO}")
    at = found[0]
    other = _write(row, at, ("blackwall", "probe"))
    if at.field == "url":
        same = urlsplit(str(row["url"])).path == urlsplit(other["url"]).path
        changed = _changed(row, other) if same else ["path"]
    elif at.field == "req_body":
        changed = _changed(row, other)
    else:
        name, value = _headers_of(row)[at.field]
        changed = ["header:" + name.lower()]
        if name.lower() == "cookie":
            if _cookies_of(row) is None:
                raise ProofError("the Cookie header is not one line of plain name=value pairs with distinct names: the engine "
                                 "cannot tell which cookie names the file")
            changed = ["cookie:" + n for n, s, e in _cookie_spans(value) if s <= at.start and at.end <= e]
        elif name.lower() in ("host", "authorization", "proxy-authorization", "content-type", "content-length"):
            raise ProofError(f"the file is named in the {name} header, which this proof does not change: {HOWTO}")
    if len(changed) != 1:
        raise ProofError(f"the engine cannot tell which parameter names the file: {HOWTO}")
    at = at._replace(param=changed[0])
    if (why := _not_local(row, at)):
        raise ProofError(why)
    return at


def _changed(a, b) -> list[str]:
    pa, pb = _params_of(a), _params_of(b)
    return [k for k in pa.keys() | pb.keys() if pa.get(k) != pb.get(k)]


def value_of(row, param: str) -> object:
    """What ``row`` sends as the parameter of ``Place.param``."""
    kind, _, name = param.partition(":")
    if kind == "path":
        return urlsplit(str(row["url"])).path
    if kind == "header":
        return [v for k, v in _headers_of(row) if k.lower() == name]
    return bytes(row["req_body"] or b"") if param == "body" else _plain_values(row, param)


# -- the file must be one of the target's own machine -------------------------------------------------------------------------
_LOCAL_SCHEMES = {"file", "netdoc", "local_file", "url", "php"}
_PHP_OK = re.compile(r"php://filter/(?:read=)?(?:convert\.base64-encode/)?resource=(?!.*php:)", re.I | re.S)
_OTHER_URL = re.compile(r"\b(?:https?|ftps?|sftp|tftp|smb|gopher|dict|ldaps?)://([^/\\\s\"'<>?#]*)", re.I)
_HOSTLIKE = re.compile(r"(?:[\w-]+\.)+[\w-]+(?::\d+)?|[^/\\]*@[^/\\]*|[\w.-]*:\d+|localhost", re.I)
_NAMESPACES = re.compile(r"""\b(?:xmlns(?::[\w.-]+)?|[\w.-]+:(?:noNamespaceS|s)chemaLocation)\s*=\s*(?:"[^"]*"|'[^']*')""")
_SERVER_FIELD = re.compile(r"host|server|domain|url|base|backend|upstream|origin|remote|proxy|mirror|cdn|addr", re.I)
_NO_URL_HEADERS = {"user-agent", "referer", "origin", "host", "accept", "accept-language", "accept-encoding"}
REMOTE = ("a file fetched from another server proves nothing about the target's own files (what that server answers may be the "
          "agent's own text)")


def _levels(text: str) -> list[str]:
    out = [text.replace("\\/", "/")]
    for _ in range(4):
        out.append(unquote(out[-1]))
    return list(dict.fromkeys(out + [unescape(t) for t in out]))


def _not_local(row, at: Place) -> Optional[str]:
    """Why what is read may be something else than a local file of the target: a URL of another server, a wrapper that hands
    back what is in the request. "" / None when nothing says so."""
    host = (urlsplit(str(row["url"])).hostname or "").lower()
    if at.param == "body":
        texts = [_NAMESPACES.sub("", bytes(row["req_body"] or b"").decode("utf-8", "replace"))]
    elif at.b64:
        texts = [at.b64[0]]
    elif at.param == "path":
        texts = [urlsplit(str(row["url"])).path]
    else:
        texts = [str(v) for v in value_of(row, at.param)]       # type: ignore[attr-defined]
    names = [rx for _f, (_o, rx) in _NAMED.items()]
    for t in (x for text in texts for x in _levels(text)):
        schemes = re.findall(r"(?<![\w+.-])([a-z][a-z0-9+._-]+)" + ("://" if at.param == "body" else ":"), t, re.I)
        schemes += re.findall(r"\b(data|expect|jar|phar|zip|zlib|glob):", t, re.I)
        if (bad := next((s for s in schemes if s.lower() not in _LOCAL_SCHEMES), None)):
            return f"the value holds {_scrub(bad)[:30]}: before or around the file: {REMOTE}. Use a plain path or file:///"
        if re.search(r"\bphp:", t, re.I) and not _PHP_OK.search(t):
            return ("of PHP's wrappers only php://filter/resource= and php://filter/convert.base64-encode/resource= are accepted: "
                    "others can hand back or build text that is in no file")
        for m in re.finditer(r"\bfile:([/\\]*)([^/\\\"'<>\s]*)", t, re.I):
            if len(m[1]) == 2 and m[2].strip(".") and m[2].lower() not in ("localhost", "127.0.0.1") or len(m[1]) > 3:
                return f"file:{_scrub(m[1] + m[2])[:40]} can name another machine: {REMOTE}. Use file:///"
        if at.param == "body":
            if re.search(r"""["'][/\\]{2}[^/\\.]""", t):
                return f"the body holds an address that starts with //: {REMOTE}"
            continue
        ends = [m.start("f") for rx in names for m in rx.finditer(t)]
        before = t if at.b64 or not ends else t[:min(ends)]
        if at.param == "path":
            words = [p + "/" for p in re.split(r"[/\\]", before) if re.search(r"\.[a-z]{2,}(?::\d+)?$|(?:\d+\.){3}\d|[@:]", p, re.I)]
        else:
            words = re.split(r"[\s;|&`$()<>'\"=,]+", before)
            if re.match(r"\s*[/\\]{2}[^/\\.]", before):
                words.append(before.lstrip().lstrip("/\\"))
                if re.search(r"[/\\]", words[-1]):
                    return f"the value starts with // and a name, which can be another server: {REMOTE}. Use one / or ../"
        for w in words:
            head = re.match(r"([^/\\]+)[/\\]", w)
            if head and _HOSTLIKE.fullmatch(head[1]) and not (at.param != "path" and re.fullmatch(r"[A-Za-z]:", head[1])):
                return (f"{_scrub(head[1])[:60]!r} in front of the file can be the name of a server: {REMOTE}. Start the value "
                        f"with / or ../")
    if at.param != "body":                              # another field may say where the path is fetched from
        others = {k: vs for k, vs in _params_of(row).items() if k not in (at.param, "body")}
        others |= {k: (v,) for k, v in _headers_of(row) if k.lower() not in _NO_URL_HEADERS}
        others["body"] = (bytes(row["req_body"] or b"").decode("utf-8", "replace"),) if at.field != "req_body" else ()
        for k, vs in others.items():
            texts = [t.strip().strip('"') for v in vs for t in _levels(str(v))]
            named = [m[1] for t in texts for m in _OTHER_URL.finditer(t)]
            if _SERVER_FIELD.search(k.partition(":")[2] or k):          # backend=files.example, X-Forwarded-Host
                named += [h for t in texts if _HOSTLIKE.fullmatch(h := re.split(r"[/\\]", t.lstrip("/\\"))[0])]
            for h in named:
                name = re.sub(r":\d*$", "", h.rpartition("@")[2])
                if not same_host(name, host):
                    return (f"{_scrub(k)[:40]} holds the address of another server, which may be where the file comes from: {REMOTE}. "
                            f"Send the request without it")
    return None


# -- the requests ------------------------------------------------------------------------------------------------------------
class Step(NamedTuple):
    """One request the engine builds. ``want``: a name of FILES, "live", "twin", or "" (this file does not exist);
    ``segs``: the path without the other spelling; ``row`` None: the stored request itself."""
    want: str
    segs: tuple
    row: Optional[dict]


READS, AGAIN = "file_read proof: reads {}", "file_read proof: reads {} again, written another way"
LIVE_LABEL = "file_read proof: reads {}, which holds another random value at every read"
MISSING = "file_read proof: a file that does not exist (" + NAME + " stands for a random name)"


def _spelled(segs, os_name: str, n: int, rng) -> tuple:
    """The same file written another way: /etc/./passwd, /etc//passwd; on Windows in mixed letter case, then also with a dot
    behind the first folder (Windows drops it)."""
    if os_name == "posix":
        return (*segs[:-1], "." if n == 1 else "", segs[-1])
    out = [s.upper() for s in segs]
    if rng is not None:
        for _ in range(50):
            out = ["".join(rng.choice((c.lower(), c.upper())) for c in s) for s in segs]
            if all(o not in (s, s.upper(), s.capitalize()) for o, s in zip(out, segs)):
                break
    return tuple(out if n == 1 else [out[0] + ".", *out[1:]])


def build(row, rng=None) -> tuple[Place, list[Step], list[list[Step]]]:
    """(place, the first look, the rounds): every request one verification may send besides the stored ones. ``rng`` None:
    placeholders for the random names, for the plan and the approval."""
    at = locate(row)
    posix = at.os == "posix"

    def name() -> str:
        return "".join(rng.choice("bcdfghjkmnpqrstvwxz23456789") for _ in NAME) if rng else NAME

    def step(want: str, segs, label: str, written=None) -> Step:
        d = _write(row, at, written or segs)
        d["id"] = -abs(int(row["id"]))
        d["_label"] = label.format(shown(segs, at.os))
        return Step(want, tuple(segs), d)
    own = FILES[at.file]
    first = [Step(f, FILES[f], None) if f == at.file else step(f, FILES[f], READS) for f in SETS[at.os]]
    first.append(step("", (own[0], name() + ("" if posix else ".ini")), MISSING))
    if posix:
        first.append(step("live", LIVE, LIVE_LABEL))
    rounds = []
    for n in range(1, ROUNDS + 1):
        r = [step(f, FILES[f], AGAIN, _spelled(FILES[f], at.os, n, rng)) for f in SETS[at.os]]
        r += [step("", (*own[:-1], name(), own[-1]), MISSING), step("", (*own[:-1], own[-1] + name()), MISSING)]
        if posix:
            r += [step("live", LIVE, LIVE_LABEL, _spelled(LIVE, at.os, n, rng)), step("", (*LIVE[:-1], LIVE[-1] + name()), MISSING),
                  step("twin", TWIN, READS, TWIN if n == 1 else _spelled(TWIN, at.os, n, rng))]
        rounds.append(r)
    return at, first, rounds


def planned(row) -> list[dict]:
    """The requests of one verification besides the stored ones, for its cost and approval text."""
    _at, first, rounds = build(row)
    return [s.row for s in [*first, *(s for r in rounds for s in r)] if s.row is not None]


# -- what the files look like ------------------------------------------------------------------------------------------------
_START = r"(?<![\w:.$-])"
_ACCOUNT = r"[A-Za-z_][\w.-]{0,63}\$?"
_PASSWD_LINE = rf"{_ACCOUNT}:[^:\n]{{0,200}}:\d{{1,10}}:\d{{1,10}}:[^:\n]{{0,300}}:/[^:\n]{{0,300}}:[^\s:<>\"'`]{{0,300}}"
_GROUP_LINE = rf"{_ACCOUNT}:[^:\n]{{0,200}}:\d{{1,10}}:[^\s:<>\"'`]*"
_RELEASE_LINE = r"[A-Z][A-Z0-9_]{0,60}=(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s\"'<>`]*)"
_INI_LINE = r"(?:;[^\n<]*|\[[^\]\n<]+\]|[\w .()-]+=[^\n<\"]*|[ \t]*(?=\n))"
_RUNS = {
    "passwd": re.compile(rf"{_START}{_PASSWD_LINE}(?:\n{_PASSWD_LINE})*"),
    "group": re.compile(rf"{_START}{_GROUP_LINE}(?:\n{_GROUP_LINE})*(?!:)"),
    "os-release": re.compile(rf"{_START}{_RELEASE_LINE}(?:\n(?:{_RELEASE_LINE}|#[^\n<]*|(?=\n)))*"),
    "live": re.compile(r"(?<![\w-])[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![\w-])"),
    "win.ini": re.compile(rf"; for 16-bit app support(?:\n{_INI_LINE})*"),
    "system.ini": re.compile(rf"; for 16-bit app support(?:\n{_INI_LINE})*"),
    "protocol": re.compile(r"# Copyright \(c\) \d{4}[^\n]*(?:\n(?:#[^\n]*(?=\n)|[ \t]*(?=\n)|[\w.-]+[ \t]+\d{1,3}\b[^\n<\"]*))*"),
}


def _is(kind: str, text: str) -> bool:
    """The whole of ``text`` has the structure of that file."""
    lines = [x.strip() for x in text.split("\n") if x.strip()]
    if kind == "passwd":
        rows = [x.split(":") for x in lines]
        return len(rows) >= 3 and len({r[0] for r in rows}) == len(rows) and any(r[0] == "root" and r[2:4] == ["0", "0"] for r in rows)
    if kind == "group":
        rows = [x.split(":") for x in lines]
        return len(rows) >= 3 and len({r[0] for r in rows}) == len(rows) and any(r[0] in ("root", "wheel") and r[2] == "0" for r in rows)
    if kind == "os-release":
        d = dict(x.split("=", 1) for x in lines if not x.startswith("#"))
        return len(d) >= 3 and "NAME" in d and bool(re.fullmatch(r"[\"']?[a-z0-9._-]+[\"']?", d.get("ID", "")))
    if kind in ("win.ini", "system.ini"):
        heads = {x.lower() for x in lines if x.startswith("[")}
        return heads >= ({"[fonts]", "[extensions]", "[mci extensions]", "[files]"} if kind == "win.ini" else {"[386enh]", "[drivers]", "[mci]"})
    if kind == "protocol":
        d = dict(re.findall(r"(?m)^([\w.-]+)[ \t]+(\d+)\b", text))
        return (d.get("ip"), d.get("tcp"), d.get("udp")) == ("0", "6", "17")
    return True


_JSON_ESC = re.compile(r"\\(?:u([0-9a-fA-F]{4})|([nrtbf\"\\/']))")
_JSON_CHARS = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}
_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")


def _views(body: str) -> dict[str, str]:
    """The answer as it is, and without its JSON escapes, HTML entities and <br>, in every combination."""
    out = {"text": body, "json": _JSON_ESC.sub(lambda m: chr(int(m[1], 16)) if m[1] else _JSON_CHARS.get(m[2], m[2]), body)}
    out |= {k + "+html": unescape(t) if "&" in t else t for k, t in out.items()}
    out |= {k + "+br": re.sub(r"<br\s*/?>(?:\r?\n)?", "\n", t, flags=re.I) for k, t in out.items()}
    return {k: t.replace("\r\n", "\n") for k, t in out.items()}


def _around(text: str, start: int, end: int, segs) -> tuple[str, str]:
    """The few characters before and after a file's content, without what changes from file to file: its name, numbers."""
    name = re.compile(r"[/\\.]+".join(map(re.escape, segs)) + "|" + re.escape(segs[-1]), re.I)

    def plain(t: str) -> str:
        return re.sub(r"\d+", "0", name.sub("\0", t)).strip()
    return plain(text[max(0, start - 400):start])[-8:], plain(text[end:end + 400])[:8]


def contents(body: bytes, os_name: str, segs) -> dict[str, dict[tuple, str]]:
    """kind -> {place in the page: content} of everything in an answer that has the structure of one of the files. The place is
    how it is encoded and what stands around it: the files a page reads for the same parameter all come out at one place."""
    text = body[:MAX_BODY].decode("utf-8", "replace")
    kinds = (*SETS[os_name], *(("live",) if os_name == "posix" else ()))
    out: dict[str, dict[tuple, str]] = {k: {} for k in kinds}
    views = _views(text)
    same: dict[str, list[str]] = {}                     # a reading that changes nothing still counts: another file may need it
    for view, t in views.items():
        same.setdefault(t, []).append(view)
    for t, names in same.items():
        for k in kinds:
            for m in _RUNS[k].finditer(t):
                if _is(k, m[0]):
                    around = _around(t, m.start(), m.end(), segs)
                    for view in names:
                        out[k].setdefault((view, *around), m[0].strip())
    for view in ("text", "json"):
        for m in list(_B64_RUN.finditer(views.get(view, "")))[:50]:
            try:
                inner = base64.b64decode(m[0] + "=" * (-len(m[0]) % 4)).decode("utf-8").replace("\r\n", "\n").strip()
            except ValueError:
                continue
            for k in kinds:
                if (r := _RUNS[k].match(inner)) and not inner[r.end():].strip() and _is(k, inner):
                    out[k].setdefault((view + "+base64", *_around(views[view], m.start(), m.end(), segs)), inner)
    return out


def same_machine(passwd: str, group: str) -> bool:
    """The two files belong together: at least two thirds of the accounts have a main group that the other file knows."""
    gids = {x.split(":")[2] for x in group.split("\n") if x.count(":") >= 3}
    mine = [x.split(":")[3] for x in passwd.split("\n") if x.count(":") >= 6]
    return bool(mine) and 3 * sum(g in gids for g in mine) >= 2 * len(mine)


# -- the static rules --------------------------------------------------------------------------------------------------------
def check(proof: dict, rows: dict, vuln_class: str) -> None:
    """The flows of a file_read proof before anything is sent. Raises ProofError."""
    fid, cid = proof["flow_id"], proof.get("control_flow_id")
    if not is_file_read(vuln_class):
        raise ProofError(f"the file_read proof is only for findings of the class {CLASSES}: it shows that a file was read, nothing "
                         f"about another class")
    a = rows[fid]
    at = locate(a)
    body = a["resp_plain"] if "resp_plain" in a.keys() and a["resp_plain"] is not None else a["resp_body"]
    if not contents(bytes(body or b""), at.os, FILES[at.file])[at.file]:
        raise ProofError(f"the stored answer of flow {fid} does not show {shown(FILES[at.file], at.os)} (whole lines of it, as "
                         f"text, HTML, JSON or base64): give the request whose answer holds the file")
    if not cid:
        return
    c = rows[cid]
    if places(c):
        raise ProofError(f"the control flow {cid} names a known file too: it must be the same request with an ordinary value")
    if at.param.partition(":")[0] in ("path", "header"):
        origin = lambda r: (str(r["method"]).upper(), str(r["scheme"]).lower(), str(r["host"]).lower(), int(r["port"]))   # noqa: E731
        drop = at.param.partition(":")[2]
        rest = lambda r: [h for h in _all_headers(r) if h[0] != drop]        # noqa: E731
        if origin(a) != origin(c) or not plain_read(c) or rest(a) != rest(c) or _session_identity(a) != _session_identity(c):
            raise ProofError(f"the control flow {cid} must be a plain GET of the same site with the same headers as flow {fid}")
        return
    ch, why = one_param_variant(a, c, cookies=True)
    if not ch or ch[0] != at.param:
        raise ProofError(f"the control flow {cid} must be flow {fid} with an ordinary value in {_scrub(at.param)} and nothing else "
                         f"changed{': ' + why if why else ''}")
