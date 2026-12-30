"""``file_read``: is what is read a file of the target itself, and nothing the agent's own server or command could give?

Two rules, both on the fully decoded request:
- the text in front of the file is on a list of what a path of the same machine can start with (``_path_problem``);
- no other text of the request names a server that is not the target (``_server_in``).
An XML entity or XInclude of ``file:///`` is the second way to name the file: the parser reads that address by itself.
In doubt the answer is no: the agent can send the request without the value that is in doubt."""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import unicodedata
from typing import Iterable, Optional
from urllib.parse import unquote, urlsplit

from blackwall.htmlread import unescape
from blackwall.proof.base import ProofError
from blackwall.proof.flows import _body_params, _col, _headers_of, _params_of, _plain_values, _scrub, same_host

REMOTE = "a file fetched from another server proves nothing about the target's own files"
# file endings that are no top-level domain (.pl, .py, .sh, .md, .do, .zip are some that are)
_ENDINGS = frozenset("php phtml html htm xhtml shtml asp aspx ashx jsp jspx jsf action cgi js mjs css json xml xsl xslt xsd dtd wsdl svg txt csv "
                     "log ini conf cfg yml yaml toml pdf doc docx xls xlsx ppt pptx odt rtf png jpg jpeg gif webp bmp ico tif tiff "
                     "woff ttf eot mp3 mp4 webm wav avi tpl tmpl twig ftl erb ejs hbs dll exe jar war tar gz tgz rar bak old tmp sql db".split())
_PLUMBING = {"host", "user-agent", "accept", "accept-language", "accept-encoding", "content-type", "content-length", "connection"}
_SERVER_FIELD = re.compile(r"(?:host|server|backend|upstream|proxy|remote|endpoint)(?:name)?$", re.I)
_WORDS = re.compile(r"[\s/?#\"'<>,;&()|=\[\]{}!*`^$]+")
_ADDRESS = re.compile(r"(?:\b(?!file:|php:)[a-z][a-z0-9+.-]{1,30}:|(?<![^\s\"'=(<>,;|]))//+([^/\s\"'<>?#]+)", re.I)
_IPV6 = re.compile(r"\[[0-9a-f:.]{0,40}:[0-9a-f:.]{0,40}(?:%[^\]\s]{0,40})?\]", re.I)
_XMLNS = re.compile(r"""\s(?:xmlns(?::[\w.-]{1,80})?|[\w-]{1,80}:(?:noNamespaceS|s)chemaLocation)\s{0,9}=\s{0,9}(?:"[^"]*"|'[^']*')""")
# the public DTDs an ordinary document names; nobody can put a file there
_PUBLIC_DTD = re.compile(r"""(<!DOCTYPE\s+[\w:.-]{1,80}\s+PUBLIC\s+(?:"[^"<>]*"|'[^'<>]*')\s+)["']https?://(?:www\.w3\.org|java\.sun\.com|"""
                         r"""xmlns\.jcp\.org|www\.oasis-open\.org|www\.springframework\.org|hibernate\.org|www\.hibernate\.org)/[^"'<>\s@]*["']""", re.I)
_SCRIPT = re.compile(r"(?<![/:])/[\w-]+\.(?:do|pl|py)$|(?<=/cgi-bin)/[\w-]+\.sh$", re.A)
_XML_LEAF = re.compile(r"<(?:[\w-]{1,80}:)?([\w.-]{1,80})(?:\s[^<>]*)?>([^<>]+)</")
_PART = re.compile(r"name=\"([^\"\r\n]*)\"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n){0,9}\r?\n([^\r\n]*)")
_MAIL_FIELD = re.compile(r"mail|user|login|account", re.I)

_FILTER = r"php://filter/(?:read=)?(?:convert\.base64-encode/)?resource="
_SCHEME = re.compile(rf"(?:{_FILTER})?(?:(?:url:)?(?:file|netdoc|local_file):(?://(?:localhost|127\.0\.0\.1)?(?=/))?)?", re.I)
_BY_PARSER = re.compile(r"(?:<!ENTITY\s+(?:%\s+)?[\w.:-]+\s+(?:SYSTEM|PUBLIC\s+\\?(?:\"[^\"<>]*\"|'[^'<>]*'))\s+|"
                        rf"<(?:[\w-]+:)?include\s(?:[^<>]*\s)?href\s*=\s*)\\?[\"'](?:{_FILTER})?file://(?:localhost)?/(?:\.\./|/)*$", re.I)
_XINCLUDE = "http://www.w3.org/2001/XInclude"
_TAG = re.compile(r"</?[A-Za-z][^<>]*>\s*$|<!\[CDATA\[$")
_COMMAND = re.compile(r"[;|`]|\$\(|&&|>>")
_WRAPPER = re.compile(r"\b(?:php|data|expect|phar|zip|zlib|jar|glob|ogg|rar|compress\.\w{1,9}):[^\s\"']", re.I)
_ARGUMENT = re.compile(r"(?:^|[\s{(])(?!SYSTEM|PUBLIC|include|extends|import|source|SELECT)[\w./-]+\s+\\?[\"']$|"
                       r"(?<!load_file)(?<!pg_read_file)\(\s*\\?[\"']$", re.I)


def _form(row) -> str:
    """The body when it is a form, else ""."""
    body = bytes(row["req_body"] or b"")
    ctype = next((v for k, v in _headers_of(row) if k.lower() == "content-type"), "")
    return body.decode("utf-8", "replace") if _body_params(ctype, body)[0] == "form" else ""


def _pairs(text: str) -> list[tuple[str, str]]:
    """(name, value) of a query string or form, the value still percent-encoded (bytes like %c0%af are lost in decoding)."""
    pairs = [x.partition("=") for x in text.replace("+", " ").split("&") if x]
    return [(unquote(k), v) for k, _e, v in pairs]


def value_of(row, param: str) -> list[str]:
    """What ``row`` sends as the parameter of ``Place.param``."""
    kind, _, name = param.partition(":")
    if kind == "path":
        return [urlsplit(str(row["url"])).path]
    if kind == "header":
        return [v for k, v in _headers_of(row) if k.lower() == name]
    if param == "body":
        return [bytes(row["req_body"] or b"").decode("utf-8", "replace")]
    text = urlsplit(str(row["url"])).query if kind == "query" else _form(row) if kind == "body" else ""
    return [v for k, v in _pairs(text) if k == name] if text else _plain_values(row, param)


def _decoded(text: str) -> str:
    """``text`` with every layer of percent and entity encoding taken off."""
    text = text.replace("\\/", "/")
    for _ in range(9):
        plain = re.sub(r"%c0%a([ef])", lambda m: "/" if m[1] in "fF" else ".", text, flags=re.I)
        plain = re.sub(r"%c1%9c", r"\\", plain, flags=re.I)
        plain = unescape(unquote(plain))
        if plain == text:
            return re.sub("[\u3002\uff61]", ".", unicodedata.normalize("NFKC", text)).replace("\0", "")
        text = plain
    raise ProofError("a value of the request is encoded too many times to be read")


def _ordinary_number(value: str, sent_at: float) -> bool:
    """A number of the size of an IPv4 address that is a date (20261230) or the time of the request itself, in seconds."""
    if re.fullmatch(r"[0-9]{10}", value):
        return abs(int(value) - sent_at) <= 86400
    try:
        return bool(re.fullmatch(r"[0-9]{8}", value)) and 1990 <= datetime.datetime.strptime(value, "%Y%m%d").year <= 2040
    except ValueError:
        return False


def _names_server(word: str, strict: bool = False) -> bool:
    """Can ``word`` be the name or address of a server on the internet? A number of the right size is an IPv4 address in one
    piece. ``strict``: any dotted number counts, also the short forms of an address (10.1)."""
    if word.count(":") > 1:
        try:
            ipaddress.ip_address(word)
            return True
        except ValueError:
            pass
    name = re.sub(r":\d*$", "", word.rpartition("@")[2]).strip(".").lower()
    labels = name.split(".")
    if len(labels) <= 4 and all(re.fullmatch(r"0x[0-9a-f]{1,8}|[0-9]{1,11}", x) for x in labels):
        if len(labels) == 1:
            return (name[:2] == "0x" and len(name) > 8 or name.isdigit() and 1 << 24 <= int(name) < 1 << 32
                    or len(name) == 11 and name[0] == "0")
        return strict or len(labels) == 4 or labels[0] in ("127", "0x7f", "0177") or bool(re.search(r":\d+$", word))
    last = labels[-1]
    return len(labels) > 1 and last not in _ENDINGS and (2 <= len(last) <= 24 and last.isalpha() or last[:4] == "xn--")


def _bare(name: str) -> str:
    """The host of ``user@host:port``."""
    name = name.rpartition("@")[2].strip()
    if name.startswith("["):
        return name[1:].partition("]")[0]
    return (name if name.count(":") > 1 else re.sub(r":\d*$", "", name)).strip(".")


def _readings(text: str) -> list[str]:
    """A decoded text as a reader of addresses may take it: without characters nobody sees, and with a tab (in a value of one
    word also a line end) as a gap or as nothing."""
    if not text.isascii():
        text = "".join(c for c in text if unicodedata.category(c) != "Cf" and not "\ufe00" <= c <= "\ufe0f" and c not in "\u034f\u180b\u180c\u180d")
        text = re.sub("[\u3002\uff61]", ".", unicodedata.normalize("NFKC", text))
    joined = re.sub(r"\t" if " " in text.strip() else r"[\t\r\n]", "", text)
    return [text] if joined == text else [text, joined]


def _server_in(field: str, text: str, host: str, sent_at: float) -> Optional[str]:
    """The first server in a decoded text that is not the target. A mail address in a field for one is none."""
    text = text.replace("\\", "/")
    if "<" in text:
        text = _PUBLIC_DTD.sub(r"\1", _XMLNS.sub(" ", text))

    def foreign(name: str) -> bool:
        return not same_host(_bare(name), host)
    for m in _ADDRESS.finditer(text):
        if foreign(m[1]):
            return m[1]
    if (six := _IPV6.search(text)) and foreign(six[0]):
        return six[0]
    value = text.strip().strip("\"'")
    if len(value) < 256 and _SERVER_FIELD.search(field) and re.fullmatch(r"[\w-]*[A-Za-z][\w-]*(?::\d*)?", value) and foreign(value):
        return value
    if _ordinary_number(value, sent_at) and not _SERVER_FIELD.search(field):
        return None
    for w in _WORDS.split(text):
        w = w if w.count(":") > 1 else w.strip(":")
        bare = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*:", "", w)           # http:2130706433
        if w and (_names_server(w) or bare != w and _names_server(bare)) and foreign(w):
            if not (_MAIL_FIELD.search(field) and re.fullmatch(r"[^@:]+@[^@:]*[A-Za-z]", w)):
                return w
    return None


def _path_problem(path: str, os_name: str) -> Optional[str]:
    """What in the text between the start of a path and the file is on no list: scheme of a local file, / and ../ in their many
    spellings, and names of folders that can be no server."""
    p = path.replace("\\", "/").lstrip()                # (a tab in between is taken out by some URL readers, and ends a word of a command)
    rest = p[_SCHEME.match(p).end():]           # type: ignore[union-attr]
    if rest.startswith("//") and (os_name == "windows" or re.search(r"[^/.]", rest)):
        return rest
    for t in (rest, rest.replace("../", ""), rest.replace("./", "")):       # a filter may take these out
        for seg in t.split("/"):
            if re.fullmatch(r"\.*;?|[A-Za-z]:", seg):
                continue
            if not re.fullmatch(r"[\w.@~+-]+", seg) or seg.lower() == "unc" or _names_server(seg, True):
                return seg
    return None


def _split(text: str, raw: bool) -> tuple[str, str]:
    """(what is around the path, the path) of the text in front of the file: a path starts at the start of the value, after a
    quote or a tag, and in an opaque body also after = or a new line."""
    at = max(text.rfind(c) for c in ("\"'=\n" if raw else "\"'")) + 1
    if text[:at].endswith("resource="):
        at = max(text.rfind(c) for c in "\"'\n") + 1
    tag = text.rfind(">") + 1
    if tag > at and _TAG.search(text[max(0, tag - 2000):tag]):
        at = tag
    return text[:at], text[at:]


def _document(text: str, start: int, end: int) -> tuple[int, int]:
    """The span of the multipart part (or the whole text) around the file."""
    s, e = text.rfind("\r\n\r\n", 0, start), text.find("\r\n--", end)
    return (s + 4 if s >= 0 and e >= 0 else 0), (e if s >= 0 and e >= 0 else len(text))


def problem(row, at, named: re.Pattern) -> Optional[str]:
    """Why what is read at the place ``at`` may be no file of the target. None when nothing says so."""
    host, raw = (urlsplit(str(row["url"])).hostname or "").lower(), at.param == "body"
    around: list[tuple[str, str]] = []                  # (field, text) of everything that is not the path of the file
    texts = value_of(row, at.param)
    label = at.param.partition(":")[2]
    if at.b64:
        fields = {"url": str(row["url"]), "req_body": bytes(row["req_body"] or b"").decode("latin-1")}
        field = fields[at.field] if at.field in fields else _headers_of(row)[at.field][1]
        tok = unquote(field[at.start:at.end])
        texts = [t if tok in t else unquote(t) for t in texts]
        n = next((i for i, t in enumerate(texts) if tok in t), None)
        if n is None:
            return "the engine cannot read the value around the base64 text"
        before, _t, after = texts.pop(n).partition(tok)
        head, path = _split(_decoded(before), raw)
        if path:
            return f"the base64 text must be the whole value: {_scrub(path)[:40]!r} stands in front of it"
        around += [(label, head), (label, _decoded(after))]
        front, back = _decoded(at.b64[0]), _decoded(at.b64[1])
    else:
        hit = None
        for n, t in enumerate(texts):
            if (hit := named.search(plain := _decoded(t))):
                texts.pop(n)
                break
        if hit is None:
            return "the engine cannot read the value that names the file"
        front, back = plain[:hit.start("f")], plain[hit.end("f"):]
        s, e = _document(plain, hit.start("f"), hit.end("f")) if raw else (0, len(plain))
        if plain[s:e].lstrip("\ufeff \t\r\n").startswith("<") and _BY_PARSER.search(front[-4000:]) and re.match(r"[^\s\"'<>]*\\?[\"']", back) and \
                ("include" not in front[-4000:].rpartition("<")[2] or _XINCLUDE in front + back):
            around.append((label, plain))               # read by the XML parser: how the address starts is known, the rest is looked at
            front = back = ""
    head, path = _split(front, raw)
    line = head.rpartition("\n")[2] if raw else head
    after = re.split(r"[\r\n]", back)[0] if raw else back
    if _COMMAND.search(line) or _ARGUMENT.search(line) or _WRAPPER.search(line) or _COMMAND.search(after) or \
            not raw and "<" not in head and re.search(r"[&<>\n]", after):
        return ("the value is more than a path (it can be a command or text of its own): the engine repeats only requests that do nothing but read. "
                "Send the path alone")
    if (bad := _path_problem(path, at.os)) is not None:
        return (f"{_scrub(bad)[:60]!r} in front of the file can name another server or is no plain path: {REMOTE}. Start the value with "
                f"/, ../ or file:/// (of PHP's wrappers only php://filter/resource= and "
                f"php://filter/convert.base64-encode/resource= are accepted)")
    around += [(label, head), (label, back)]
    around += [(label, _decoded(t)) for t in texts]
    around += _others(row, at)
    around += [(k, v) for _f, t in around if "<" in t for k, v in _XML_LEAF.findall(t)]
    sent_at = float(_col(row, "created_at") or 0)
    for field, text in ((f, r) for f, t in around for r in _readings(t)):
        if (name := _server_in(field, text, host, sent_at)):
            return (f"{_scrub(name)[:60]!r}{f' in {_scrub(field)[:40]}' if field else ''} can be the address of another server, which may be "
                    f"where the file comes from: {REMOTE}. Send the request without it")
    sent_host = next((v for k, v in _headers_of(row) if k.lower() == "host"), "")
    if sent_host and not same_host(_bare(sent_host), host):
        return f"the Host header names another server than the address: {REMOTE}. Send the request without it"
    return None


def _others(row, at) -> Iterable[tuple[str, str]]:
    """(field, decoded value) of everything in the request besides the parameter that names the file: the URL's path, query
    and body fields, each cookie, the other headers, the leaves of an XML or multipart body."""
    kind, _, name = at.param.partition(":")
    form = _form(row)
    out = [] if kind == "path" else [("", _SCRIPT.sub("/", urlsplit(str(row["url"])).path))]
    out += [(k, v) for k, v in _pairs(urlsplit(str(row["url"])).query) if at.param != "query:" + k]
    out += [(k, v) for k, v in _pairs(form) if at.param != "body:" + k]
    out += [(k[5:], str(json.loads(v))) for k, vs in _params_of(row).items() if not form and k[:5] == "body:" and k != at.param for v in vs]
    for k, v in _headers_of(row):
        if k.lower() == "cookie":
            cookies = [c.partition("=") for c in v.split(";")]
            out += [(n.strip(), c) for n, _e, c in cookies if not (kind == "cookie" and n.strip() == name)]
        elif k.lower() not in _PLUMBING and k.lower()[:4] != "sec-" and not (kind == "header" and k.lower() == name):
            out.append((k, v))
    if "body" in _params_of(row):
        text = bytes(row["req_body"] or b"").decode("utf-8", "replace")
        if at.param != "body":
            out.append(("", text))
        out += [m for rx in (_XML_LEAF, _PART) for m in rx.findall(text)]
    return [(k, _decoded(v)) for k, v in out]
