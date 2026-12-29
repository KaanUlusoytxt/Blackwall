"""Passive scanner (Burp "passive scanning"): finds issues in traffic that already
happened, without sending anything.

Every stored flow (proxy, Repeater, Intruder results that were stored, crawler,
discovery) is checked once. Findings go to the ``issues`` table, de-duplicated by
a key (per host for header issues, per host+path+parameter for reflections, ...).

Checks: missing security headers (CSP, clickjacking, HSTS, nosniff), cookie flags,
reflected input (and unencoded special characters), CORS misconfiguration, error
messages / stack traces / SQL errors, version disclosure, secrets in responses,
sensitive data in URLs, cleartext password submission, password autocomplete,
open-redirect candidates, mixed content, directory listing, exposed .git / .env,
interesting HTML comments, JWTs, missing Content-Type.
"""
from __future__ import annotations

import calendar
import codecs
import hashlib
import json
import logging
import re
import sqlite3
import time
from email.utils import parsedate_tz
from itertools import islice
from typing import Callable, Iterator, Optional
from urllib.parse import parse_qsl, urljoin, urlsplit

from blackwall.htmlread import unescape

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# id -> severity, names / descriptions / remediation (TR + EN)
CATALOG: dict[str, dict] = {
    "csp-missing": {"sev": "low", "name": ("Content-Security-Policy yok", "Content-Security-Policy missing"),
        "desc": ("HTML yanıtında CSP başlığı yok; XSS'in etkisini sınırlayan katman eksik.",
                 "The HTML response has no CSP header, so nothing limits the impact of XSS."),
        "fix": ("Sıkı bir Content-Security-Policy (script-src 'self', object-src 'none') ekleyin.",
                "Send a strict Content-Security-Policy (script-src 'self', object-src 'none').")},
    "clickjacking": {"sev": "low", "name": ("Clickjacking koruması yok", "Frameable response (clickjacking)"),
        "desc": ("Sayfa başka bir sitede iframe içine alınabilir (X-Frame-Options / frame-ancestors yok ya da etkisiz).",
                 "The page can be framed by another site (X-Frame-Options / frame-ancestors missing or without effect)."),
        "fix": ("X-Frame-Options: DENY veya CSP frame-ancestors 'none' gönderin.",
                "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.")},
    "hsts-missing": {"sev": "low", "name": ("HSTS yok ya da etkisiz", "Strict-Transport-Security missing or without effect"),
        "desc": ("HTTPS yanıtında HSTS yok ya da kapalı (max-age=0); bağlantı HTTP'ye düşürülebilir.",
                 "HTTPS response without HSTS, or with one that is off (max-age=0); a visit can be downgraded to HTTP."),
        "fix": ("Strict-Transport-Security: max-age=31536000; includeSubDomains ekleyin.",
                "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.")},
    "nosniff-missing": {"sev": "info", "name": ("X-Content-Type-Options yok", "X-Content-Type-Options missing"),
        "desc": ("Tarayıcı içerik türünü tahmin edebilir (MIME sniffing).", "Browsers may MIME-sniff the content."),
        "fix": ("X-Content-Type-Options: nosniff gönderin.", "Send X-Content-Type-Options: nosniff.")},
    "cookie-secure": {"sev": "low", "name": ("Cookie'de Secure bayrağı yok", "Cookie without Secure flag"),
        "desc": ("HTTPS üzerinden konan cookie Secure değil; HTTP'de açık metin gidebilir.",
                 "A cookie set over HTTPS lacks Secure and may be sent in cleartext over HTTP."),
        "fix": ("Cookie'ye Secure ekleyin.", "Add the Secure attribute.")},
    "cookie-httponly": {"sev": "low", "name": ("Cookie'de HttpOnly bayrağı yok", "Cookie without HttpOnly flag"),
        "desc": ("Oturum benzeri cookie JavaScript'ten okunabilir; XSS ile çalınabilir.",
                 "A session-like cookie is readable from JavaScript and can be stolen via XSS."),
        "fix": ("Oturum cookie'lerine HttpOnly ekleyin.", "Add HttpOnly to session cookies.")},
    "cookie-samesite": {"sev": "info", "name": ("Cookie'de SameSite yok", "Cookie without SameSite"),
        "desc": ("SameSite belirtilmemiş; CSRF koruması tarayıcı varsayılanına kalıyor.",
                 "No SameSite attribute; CSRF protection relies on browser defaults."),
        "fix": ("SameSite=Lax veya Strict belirtin.", "Set SameSite=Lax or Strict.")},
    "reflected-input": {"sev": "info", "name": ("Girdi yanıtta yansıyor", "Input returned in response (reflected)"),
        "desc": ("Bir parametre değeri yanıtta aynen görünüyor; XSS ve enjeksiyon için başlangıç noktası.",
                 "A parameter value appears verbatim in the response: a starting point for XSS/injection."),
        "fix": ("Çıktıyı bağlamına göre kodlayın (HTML/attribute/JS).", "Encode output for its context (HTML/attribute/JS).")},
    "reflected-xss": {"sev": "medium", "name": ("Olası yansıyan XSS", "Possible reflected XSS"),
        "desc": ("Özel karakter içeren (<, >, \", ') bir parametre değeri yanıtta kodlanmadan yansıyor.",
                 "A parameter value containing special characters (<, >, \", ') is reflected unencoded."),
        "fix": ("Çıktıyı kodlayın; Repeater'da bir XSS payload'ı ile doğrulayın.",
                "Encode the output; confirm with an XSS payload in Repeater.")},
    "cors-reflect": {"sev": "medium", "name": ("CORS: Origin yansıtılıyor (credentials)", "CORS: arbitrary origin trusted with credentials"),
        "desc": ("Access-Control-Allow-Origin isteğin Origin'ini yansıtıyor ve credentials izinli; başka site oturumla veri okuyabilir.",
                 "Access-Control-Allow-Origin echoes the request Origin with credentials allowed: other sites can read data with the user's session."),
        "fix": ("Origin'i sabit bir izin listesine göre doğrulayın.", "Validate Origin against a fixed allow-list.")},
    "cors-null": {"sev": "medium", "name": ("CORS: null origin güveniliyor", "CORS: null origin trusted"),
        "desc": ("Access-Control-Allow-Origin: null; sandbox iframe'ler bunu taklit edebilir.",
                 "Access-Control-Allow-Origin: null can be produced by sandboxed iframes."),
        "fix": ("null origin'e izin vermeyin.", "Do not allow the null origin.")},
    "cors-wildcard": {"sev": "info", "name": ("CORS: her origin'e açık", "CORS: wildcard origin"),
        "desc": ("Access-Control-Allow-Origin: * — herkese açık veri için sorun değil, hassas veri için kontrol edin.",
                 "Access-Control-Allow-Origin: * — fine for public data, check if the data is sensitive."),
        "fix": ("Hassas uç noktalarda wildcard kullanmayın.", "Avoid the wildcard on sensitive endpoints.")},
    "sql-error": {"sev": "medium", "name": ("SQL hata mesajı", "SQL error message"),
        "desc": ("Yanıtta veritabanı hata mesajı var; SQL enjeksiyonuna işaret edebilir.",
                 "The response contains a database error message, which can indicate SQL injection."),
        "fix": ("Hata ayrıntısını kullanıcıya göstermeyin, parametreli sorgu kullanın; isteği Repeater'da test edin.",
                "Hide error details, use parameterised queries; test the request in Repeater.")},
    "stack-trace": {"sev": "low", "name": ("Hata ayrıntısı / stack trace", "Error details / stack trace"),
        "desc": ("Yanıtta stack trace ya da ayrıntılı hata var; iç yapı sızıyor.",
                 "The response contains a stack trace or detailed error, leaking internals."),
        "fix": ("Üretimde genel hata sayfası kullanın.", "Use a generic error page in production.")},
    "version-disclosure": {"sev": "info", "name": ("Yazılım sürümü açığa çıkıyor", "Software version disclosed"),
        "desc": ("Server / X-Powered-By başlığı ya da sayfadaki hata/banner metni sürüm bilgisi veriyor.",
                 "Server / X-Powered-By headers or an error page / banner in the body reveal versions."),
        "fix": ("Sürüm bilgisini başlıklardan kaldırın.", "Remove version details from headers.")},
    "secret-in-response": {"sev": "high", "name": ("Yanıtta gizli anahtar", "Secret in response"),
        "desc": ("Yanıtta özel anahtar ya da bulut erişim anahtarına benzeyen bir değer var.",
                 "The response contains what looks like a private key or cloud access key."),
        "fix": ("Anahtarı iptal edip yenileyin, istemciye göndermeyin.", "Revoke and rotate the key; never send it to clients.")},
    "private-ip": {"sev": "info", "name": ("Özel IP adresi açığa çıkıyor", "Private IP address disclosed"),
        "desc": ("Yanıtta iç ağ IP adresi var.", "The response contains an internal IP address."), "fix": ("İç adresleri yanıtlardan çıkarın.", "Remove internal addresses from responses.")},
    "email-disclosure": {"sev": "info", "name": ("E-posta adresi açığa çıkıyor", "Email address disclosed"),
        "desc": ("Yanıtta e-posta adresi var (kullanıcı adı tahmini için faydalı).", "The response contains email addresses (useful for username guessing)."),
        "fix": ("Gereksiz e-posta adreslerini kaldırın.", "Remove unnecessary email addresses.")},
    "sensitive-url": {"sev": "medium", "name": ("URL'de hassas veri", "Sensitive data in URL"),
        "desc": ("Parola ya da oturum token'ı URL'de gönderiliyor; loglara ve Referer'a sızar.",
                 "A password or session token is sent in the URL and leaks to logs and Referer."),
        "fix": ("Hassas değerleri gövde veya header'da gönderin.", "Send sensitive values in the body or headers.")},
    "cleartext-password": {"sev": "high", "name": ("Parola açık metin gönderiliyor", "Cleartext submission of password"),
        "desc": ("Parola alanı olan form HTTP üzerinden gönderiliyor.", "A form with a password field submits over HTTP."),
        "fix": ("Tüm siteyi HTTPS'e taşıyın.", "Serve the whole site over HTTPS.")},
    "password-form-http": {"sev": "low", "name": ("Parola formu HTTP sayfasında", "Password form on a page loaded over HTTP"),
        "desc": ("Form parolayı HTTPS'e gönderiyor, ama sayfanın kendisi HTTP ile geliyor: aradaki biri formu değiştirebilir.",
                 "The form submits the password over HTTPS, but the page itself comes over HTTP: someone in between can change the form."),
        "fix": ("Sayfayı da HTTPS üzerinden sunun.", "Serve the page over HTTPS too.")},
    "password-autocomplete": {"sev": "info", "name": ("Parola alanında autocomplete açık", "Password field with autocomplete enabled"),
        "desc": ("Tarayıcı parolayı kaydedebilir.", "The browser may store the password."), "fix": ("autocomplete=\"off\" / \"new-password\" kullanın.", "Use autocomplete=\"off\" / \"new-password\".")},
    "open-redirect": {"sev": "medium", "name": ("Olası açık yönlendirme", "Possible open redirect"),
        "desc": ("Bir parametredeki URL, Location başlığına aynen yazılıyor.", "A URL taken from a parameter is used verbatim in the Location header."),
        "fix": ("Yönlendirme hedefini izin listesine göre doğrulayın; Repeater'da dış bir alan adıyla test edin.",
                "Validate redirect targets against an allow-list; test with an external domain in Repeater.")},
    "mixed-content": {"sev": "low", "name": ("Karışık içerik", "Mixed content"),
        "desc": ("HTTPS sayfa HTTP üzerinden script, stil ya da çerçeve yüklüyor.", "An HTTPS page loads scripts, styles or frames over HTTP."),
        "fix": ("Tüm kaynakları HTTPS'ten yükleyin.", "Load every resource over HTTPS.")},
    "directory-listing": {"sev": "low", "name": ("Dizin listeleme açık", "Directory listing enabled"),
        "desc": ("Sunucu dizin içeriğini listeliyor.", "The server lists directory contents."), "fix": ("Dizin listelemeyi kapatın.", "Disable directory listing.")},
    "exposed-file": {"sev": "high", "name": ("Hassas dosya erişilebilir", "Sensitive file exposed"),
        "desc": (".git, .env ya da benzeri bir dosya herkese açık.", "A .git, .env or similar file is publicly reachable."),
        "fix": ("Dosyayı web kökünden kaldırın ve erişimi engelleyin.", "Remove the file from the web root and block access.")},
    "interesting-comment": {"sev": "info", "name": ("İlginç HTML/JS yorumu", "Interesting comment"),
        "desc": ("Yorumda TODO, parola, anahtar, gizli yol gibi bilgiler geçiyor.", "A comment mentions TODOs, passwords, keys or hidden paths."),
        "fix": ("Yorumları üretim çıktısından kaldırın.", "Strip comments from production output.")},
    "jwt": {"sev": "info", "name": ("JWT kullanılıyor", "JWT detected"),
        "desc": ("İstekte JWT var; JWT sekmesindeki saldırılarla (alg:none, algorithm confusion, jku/jwk) deneyin.",
                 "The request carries a JWT; try the JWT tab attacks (alg:none, algorithm confusion, jku/jwk)."),
        "fix": ("İmzayı sabit algoritmayla doğrulayın, header'daki anahtarlara güvenmeyin.", "Verify with a fixed algorithm; never trust keys from the header.")},
    "jwt-none": {"sev": "high", "name": ("JWT alg:none", "JWT with alg:none"),
        "desc": ("İstekte imzasız (alg:none) bir JWT var.", "The request carries an unsigned (alg:none) JWT."), "fix": ("alg:none'ı reddedin.", "Reject alg:none.")},
    "content-type-missing": {"sev": "info", "name": ("Content-Type belirtilmemiş", "Content type not specified"),
        "desc": ("Gövdeli yanıtta Content-Type yok.", "A response with a body has no Content-Type."), "fix": ("Doğru Content-Type gönderin.", "Send a correct Content-Type.")},
}

# -- helpers -----------------------------------------------------------------------
def _h(headers: list, name: str) -> list[str]:
    n = name.lower()
    return [str(v) for k, v in headers or [] if str(k).lower() == n]


def _h1(headers: list, name: str) -> str:
    v = _h(headers, name)
    return v[0] if v else ""


def _split(url: str):
    """``urlsplit`` that keeps at least the query of a URL it cannot parse (``http://[::1/?a=1``, stored as sent)."""
    try:
        return urlsplit(url)
    except ValueError:
        return urlsplit("?" + url.partition("?")[2])


def _params(url: str, req_headers: list, req_body: Optional[bytes], charset: str = "utf-8") -> list[tuple[str, str]]:
    out = [(k, v) for k, v in parse_qsl(_split(url).query, keep_blank_values=True, encoding=charset)]
    ctype = _h1(req_headers, "content-type").lower()
    if req_body and ("x-www-form-urlencoded" in ctype or (not ctype and b"=" in req_body[:200])):
        try:
            out += parse_qsl(req_body.decode(charset), keep_blank_values=True, encoding=charset)
        except UnicodeDecodeError:
            pass
    elif req_body and "json" in ctype:
        try:
            obj = json.loads(req_body)
            if isinstance(obj, dict):
                out += [(k, str(v)) for k, v in obj.items() if isinstance(v, (str, int, float))]
        except (ValueError, RecursionError):
            pass
    return out


SQL_ERRORS = re.compile(
    r"(You have an error in your SQL syntax|SQLSTATE\[|(?<![A-Za-z0-9])(?-i:ORA-\d{5})(?!\d)|PostgreSQL.{0,40}ERROR|pg_query\(\)|"
    # not the bare "unterminated quoted string": the shell dash says that too
    r"unterminated quoted string at or near|SQLite3?::|sqlite3\.OperationalError|Microsoft OLE DB Provider for SQL Server|"
    r"Unclosed quotation mark after the character string|quoted string not properly terminated|"
    r"syntax error at or near|Warning: mysqli?_|"
    # syntax errors only: a data or cast error also comes from a bound parameter, which is not injection
    r"SQLSyntaxErrorException|Syntax error in SQL statement|SQLITE_ERROR: |near \"[^\"\n]{0,60}\": syntax error|"
    r"Incorrect syntax near|Dynamic SQL Error)", re.I)
STACK = re.compile(
    r"(Traceback \(most recent call last\)|"
    # Java frames, incl. module prefixes (java.base/java.lang.X) and obfuscated
    # frames without line numbers: "(Unknown Source)", "(Native Method)"
    r"at [a-zA-Z0-9_$./]+\((?:[A-Za-z0-9_$]+\.java:\d+|Unknown Source|Native Method)\)|"
    r"Exception in thread \"|<b>(Fatal error|Warning|Parse error)</b>:|Stack trace:|"
    # one start per run of names and a bounded length: linear on "System.System.System..."
    # (the letter of an escaped line break in a JSON string is no part of the name)
    r"(?:(?<![A-Za-z.])|(?<=\\[nrt]))System\.[A-Za-z.]{1,200}Exception|Server Error in '/' Application|node_modules/[^ ]{1,300}:\d+:\d+)")
# A PEM header counts only with key data behind it (also escaped, or in joined string literals): crypto libraries
# hold the header alone.
SECRETS = re.compile(r"(-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
                     r"(?=(?:[\s\"'`+,]|\\{1,4}[nr])*(?:Proc-Type|[A-Za-z0-9+/=]{40}))|AKIA[0-9A-Z]{16}|"
                     r"AIza[0-9A-Za-z_\-]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|ghp_[0-9A-Za-z]{36}|"
                     r"sk_live_[0-9a-zA-Z]{24,})")
MAX_SECRETS = 10          # different secrets reported per response
PRIVATE_IP = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                        r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
# The body patterns below must stay linear on hostile bodies: ``re`` holds the GIL, so a
# quadratic match stalls the whole process. EMAIL only starts where a run of local-part
# characters starts (skipping leading punctuation, as the old leading \b did) and both
# parts are bounded (RFC 5321: local <= 64, domain <= 253); the address is group "addr".
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[.%+-]{0,64}\b(?P<addr>[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\."
                   r"(com|net|org|io|dev|test|local|co|edu|gov|[a-z]{2})\b)")
VERSION = re.compile(r"\d+\.\d+")
# Framework / server banners that error pages print in the body (headers are checked separately).
BODY_VERSION = re.compile(
    r"(Apache Struts(?: 2)? \d+\.\d+(?:\.\d+)*|Apache Tomcat/\d+\.\d+(?:\.\d+)*|Jetty\(?\d+\.\d+[\w.-]*|"
    r"Spring Boot v?\d+\.\d+(?:\.\d+)*|PHP Version \d+\.\d+(?:\.\d+)*|Werkzeug/\d+\.\d+(?:\.\d+)*|"
    r"Django(?: version)? \d+\.\d+(?:\.\d+)*|ASP\.NET Version:\s*\d+\.\d+(?:\.\d+)*)")
BODY_VERSION_HINTS = ("struts", "tomcat", "jetty", "spring boot", "php version", "werkzeug", "django", "asp.net version")
# Cheap substring pre-checks (on the lower-cased body) before the slower patterns:
# a pattern can only match when one of its literals is present.
SQL_HINTS = ("sql", "ora-", "postgres", "pg_query", "unterminated quoted", "ole db", "unclosed quotation",
             "quoted string not properly", "syntax error at or near", ": syntax error", "incorrect syntax near")
DIR_HINTS = ("index of /", "directory listing for /")
PRIVATE_IP_HINTS = ("10.", "192.168.", "172.")
JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
COMMENT_WORDS = re.compile(r"(?i)\b(todo|fixme|hack|password|passwd|secret|api[_-]?key|token|admin|debug|internal|"
                           r"credentials?|remove (this|before))\b")
# Session cookie names, matched on the lower-cased name with camelCase split by "_" (authToken -> auth_token):
# "sess" starts a word (session, ci_session), auth / sid / jwt / login / user are whole words (not "author"),
# token / sessid / sessionid end one (access_token, refreshtoken, PHPSESSID, JSESSIONID).
SESSION_NAMES = re.compile(r"(?<![a-z])sess|(?<![a-z])(auth[nz]?|authtoken|authentication|authorization|sid|jwt|"
                           r"login|user)(?![a-z])|(token|sessid|sessionid)(?![a-z])|aspsessionid|aspxauth")
# CSRF token cookies are readable by JavaScript on purpose (double-submit), so no HttpOnly finding.
CSRF_COOKIE = re.compile(r"(?i)^(__host-|__secure-)?_*(x[-_])?[cx]srf([-_]?token)?$")
SENSITIVE_PARAMS = re.compile(r"(?i)^(password|passwd|pwd|pass|secret|token|access_token|api_?key|session(id)?|"
                              r"jsessionid|phpsessid|sid)$")


_FORM_OPEN = re.compile(r"(?i)<form\b")
_FORM_CLOSE = re.compile(r"(?i)</form>")
_INPUT_OPEN = re.compile(r"(?i)<input")
_PASSWORD_TYPE = re.compile(r"(?i)type\s*=\s*[\"']?password")
_HTTP_SRC = re.compile(r"(?i)(?:src|href)\s*=[\s\"']*http:")       # cheap: is there anything to read the tags for
# <link rel> values the browser does not fetch (navigation / metadata, or only a connection is opened)
_REL_NOT_FETCHED = {"alternate", "author", "bookmark", "canonical", "dns-prefetch", "external", "help", "license",
                    "me", "next", "nofollow", "noopener", "noreferrer", "pingback", "preconnect", "prev",
                    "profile", "search", "shortlink", "tag", "edit", "edituri", "wlwmanifest", "openid.server",
                    "openid.delegate", "openid2.provider", "openid2.local_id", "hub", "webmention", "home"}


def _fetched(rel: str) -> bool:
    """False for a <link> whose rel values are all ones the browser does not load."""
    rels = rel.lower().split()
    return not rels or not set(rels) <= _REL_NOT_FETCHED


def _mixed_content(text: str) -> Optional[str]:
    """The first <script>, <iframe> or fetched <link> of an https page with an http address: its text up to the end of the address."""
    if not _HTTP_SRC.search(text):
        return None
    for name, attrs in _start_tags(text):
        attr = {"script": "src", "iframe": "src", "link": "href"}.get(name)
        url = unescape(attrs.get(attr, "")).strip() if attr else ""
        if url[:7].lower() == "http://" and (name != "link" or _fetched(attrs.get("rel", ""))) \
                and not (name == "iframe" and "srcdoc" in attrs):
            at = text.find(attrs[attr])
            tag = text[text.rfind("<", 0, at):at] + attrs[attr]
            # (the address may stand in another tag first, or after a "<" or ">" in an earlier value)
            return tag if re.match(rf"(?i)<{name}\b[^>]*\Z", tag) else f'<{name} {attr}="{url}'
    return None


def _cookie_deleted(attrs: list[str], sent_at: float) -> bool:
    """Whether a Set-Cookie removes the cookie: Max-Age (it wins over Expires, the last one counts) of 0 or less, or an
    Expires that had passed when the answer was sent. Values no browser understands say nothing."""
    age = until = None
    for a in attrs:
        name, _, value = (x.strip() for x in a.partition("="))
        if name == "max-age" and re.fullmatch(r"-?[0-9]+", value):
            age = value
        elif name == "expires" and (when := _http_date(value)) is not None:
            until = when
    if age is not None:
        return age.startswith("-") or not age.strip("0")
    return until is not None and until <= sent_at


def _http_date(value: str) -> Optional[float]:
    """An HTTP date (also ``Thu, 01-Jan-1970``) as seconds, None if it is none. It is always GMT."""
    try:
        t = parsedate_tz(value)
        return calendar.timegm((*t[:6], 0, 0, 0)) if t else None
    except (ValueError, OverflowError, IndexError, TypeError):
        return None


def _is_session_cookie(name: str) -> bool:
    if CSRF_COOKIE.fullmatch(name):
        return False
    return bool(SESSION_NAMES.search(re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()))


# History sources whose requests a tester or an agent wrote
_TOOL_SOURCES = ("repeater", "race", "mcp", "ws-repeater", "proof")
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def key_host(url: str, host: Optional[str] = None) -> str:
    """Host part of an issue key: ``host`` (default: the URL's hostname), plus ``:port`` only when
    the port is not the scheme's default, so another app on e.g. :8443 gets its own issues while
    keys of default-port targets stay what they were (no duplicates in existing databases)."""
    sp = _split(url)
    host = host if host is not None else sp.hostname
    try:
        port = sp.port
    except ValueError:
        port = None
    if port is None or port == _DEFAULT_PORTS.get((sp.scheme or "").lower()):
        return f"{host}"
    return f"{host}:{port}"


def _between(text: str, start: str, end: str, limit: int) -> list[str]:
    """What re.findall(start + "(.*?)" + end, text, re.S) returns (first ``limit``), but
    linear: an unclosed ``start`` ends the scan instead of being retried at every later one."""
    out, pos = [], 0
    while len(out) < limit and (i := text.find(start, pos)) != -1:
        j = text.find(end, i + len(start))
        if j == -1:
            break
        out.append(text[i + len(start):j])
        pos = j + len(end)
    return out


def _forms(text: str) -> list[tuple[str, str]]:
    """(attrs, inner) of each <form ...>...</form>, like
    re.findall(r"(?is)<form\\b([^>]*)>(.*?)</form>", text) but linear, and a ">" in a quoted value does not end the tag."""
    out, pos = [], 0
    while m := _FORM_OPEN.search(text, pos):
        gt = _attrs(text, m.end())[1]
        close = _FORM_CLOSE.search(text, gt + 1) if gt != -1 else None
        if close is None:       # no later <form can be closed either
            break
        out.append((text[m.end():gt], text[gt + 1:close.start()]))
        pos = close.end()
    return out


def _tag_with(text: str, opener: re.Pattern, attr: re.Pattern, closed: bool,
              accept: Optional[Callable[[str], bool]] = None) -> Optional[str]:
    """First tag opened by ``opener`` whose attributes (up to the next '>') match ``attr``
    (and, with ``accept``, whose text up to that '>' it accepts): the tag text from its '<'
    to the end of the ``attr`` match, or with ``closed`` to its '>' (an unterminated tag
    then does not count). Linear: when a tag fails, every opener before its '>' fails too,
    so the scan resumes after that '>'."""
    pos = 0
    while m := opener.search(text, pos):
        gt = text.find(">", m.end())
        if gt == -1:
            if closed:
                return None
            gt = len(text)
        a = attr.search(text, m.end(), gt)
        if a and (accept is None or accept(text[m.start():gt + 1])):
            return text[m.start():gt + 1] if closed else text[m.start():a.end()]
        pos = gt + 1
    return None


def _is_html(ctype: str, body: str) -> bool:
    return "html" in ctype or body.lstrip()[:15].lower().startswith(("<!doctype", "<html"))


def _may_run_script(ctype: str, body: str) -> bool:
    """A type in which an echoed value can become script: markup (HTML, XML, SVG), a script itself (JSONP), or no usable
    type, which the browser guesses. Not JSON or plain text."""
    mime = ctype.split(";", 1)[0].strip()
    return _is_html(ctype, body) or "/" not in mime or bool(re.search(r"[/+]xml$|javascript|ecmascript", mime))


def _frame_protection(headers: list) -> bool:
    """Whether a browser refuses to show the page in a frame of any other site. ``frame-ancestors`` wins over
    X-Frame-Options; every policy sent is enforced, so one that restricts is enough."""
    policies = []
    for csp in _h(headers, "content-security-policy"):
        for policy in csp.lower().split(","):
            sources = next((d.split()[1:] for d in policy.split(";") if d.split()[:1] == ["frame-ancestors"]), None)
            if sources is not None:
                policies.append(sources)
    if policies:
        return any(not set(p) & {"*", "http:", "https:", "http://*", "https://*"} for p in policies)
    values = {v.strip().lower() for h in _h(headers, "x-frame-options") for v in h.split(",")} - {""}
    known = values & {"deny", "sameorigin", "allowall"}
    return bool(known) if len(values) > 1 else bool(known - {"allowall"})      # contradicting values: refused


def _hsts_on(headers: list) -> bool:
    m = re.search(r"(?i)(?:^|;)\s*max-age\s*=\s*\"?(\d+)", _h1(headers, "strict-transport-security"))
    return bool(m and m[1].strip("0"))


# One attribute, as a browser reads it: a name inside another attribute's value is none
_ATTR = re.compile(r"[\s/]*([^\s/>][^\s/>=]*)(?:\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]*)))?")
_TAG_OR_COMMENT = re.compile(r"<(?:(!--)|([A-Za-z][^\s/>]*))")
_COMMENT_CLOSE = re.compile(r"--!?>")
_RAW_CLOSE = {t: re.compile(rf"(?i)</{t}(?=[\s/>])") for t in ("script", "style", "textarea", "title")}


def _attrs(text: str, pos: int) -> tuple[dict[str, str], int]:
    """The attributes of the tag whose name ends at ``pos`` (the first of a name counts), and where its ">" is (-1:
    never closed)."""
    attrs: dict[str, str] = {}
    while m := _ATTR.match(text, pos):
        attrs.setdefault(m[1].lower(), m[2] or m[3] or m[4] or "")
        pos = m.end()
    return attrs, text.find(">", pos)


def _start_tags(text: str) -> Iterator[tuple[str, dict[str, str]]]:
    """(name, attributes) of every start tag, without those in a comment or in the text of a script. Linear."""
    pos = 0
    while m := _TAG_OR_COMMENT.search(text, pos):
        if m[1]:
            close = _COMMENT_CLOSE.search(text, m.start() + 2)       # <!--> is a whole comment
            if close is None:
                return
            pos = close.end()
            continue
        name = m[2].lower()
        attrs, gt = _attrs(text, m.end())
        if gt == -1:
            return
        yield name, attrs
        pos = gt + 1
        if name in _RAW_CLOSE:
            if (close := _RAW_CLOSE[name].search(text, pos)) is None:
                return
            pos = close.start()


def _submits_over_http(page_url: str, page_scheme: str, base: str, attrs: str, inner: str) -> bool:
    """Whether a form (its attributes and content) sends to an http address: its ``action`` or a button's
    ``formaction``, read against the page's address and its <base href>."""
    buttons = (a["formaction"] for name, a in _start_tags(inner) if name in ("button", "input") and "formaction" in a)
    for target in [_attrs(attrs, 0)[0].get("action", ""), *islice(buttons, 50)]:
        target = unescape(target).strip()
        try:
            # an empty action is the page itself, whatever <base> says
            scheme = urlsplit(urljoin(urljoin(page_url, base), target) if target else page_url).scheme.lower()
        except ValueError:
            scheme = page_scheme
        if (scheme if scheme in ("http", "https") else page_scheme) == "http":     # javascript: sends from the page
            return True
    return False


_COMMENT_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_COMMENT_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")


def _comment_key(comment: str) -> str:
    """The text that tells comments apart, without what changes on every load: numbers, times, ids and tokens."""
    def token(m: re.Match) -> str:
        s = m[0]
        return "#" if re.search(r"\d", s) and re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) else s

    def word(m: re.Match) -> str:
        w = m[0]
        if re.search(r"\d", w) and (len(w) >= 20 or len(w) >= 8 and re.fullmatch(r"[0-9a-fA-F]+", w)):
            return "#"
        return re.sub(r"\d+", "#", w)
    text = _COMMENT_TOKEN.sub(token, _COMMENT_UUID.sub("#", comment.strip()[:400]))
    return re.sub(r"#(?:[.:,]#)+", "#", re.sub(r"\w+", word, text))[:80]


# -- the checks ----------------------------------------------------------------------
def check_flow(f: dict) -> list[dict]:
    """f: url, scheme, host, path, method, req_headers, req_body(bytes), status_code,
    resp_headers, resp_text(str, decoded), id. Returns issue dicts."""
    out: list[dict] = []
    url, host, scheme = f["url"], f["host"], f["scheme"]
    path = (f["path"] or "/").split("?", 1)[0]
    rh, qh = f["resp_headers"] or [], f["req_headers"] or []
    body = f.get("resp_text") or ""
    status = f.get("status_code")
    ctype = _h1(rh, "content-type").lower()
    html = _is_html(ctype, body)
    khost = key_host(url, host)

    def add(tid, key, evidence="", detail="", where=None, severity=None, confidence=None):
        issue = {"type": tid, "key": f"{tid}|{khost}|{key}", "evidence": evidence[:500],
                 "detail": detail[:1000], "path": where if where is not None else path}
        if severity:
            issue["severity"] = severity
        if confidence:
            issue["confidence"] = confidence
        out.append(issue)

    if status is None:
        return out

    # security headers (once per host, on HTML 2xx pages)
    if html and 200 <= status < 300:
        if not _h1(rh, "content-security-policy"):
            add("csp-missing", "", "", url, where="/")
        if not _frame_protection(rh):
            xfo = ", ".join(_h(rh, "x-frame-options"))
            add("clickjacking", "", f"X-Frame-Options: {xfo}" if xfo else "", url, where="/")
        if scheme == "https" and not _hsts_on(rh):
            sts = _h1(rh, "strict-transport-security")
            add("hsts-missing", "", f"Strict-Transport-Security: {sts}" if sts else "", url, where="/")
        if not _h1(rh, "x-content-type-options"):
            add("nosniff-missing", "", "", url, where="/")

    # cookies
    sent_at = _http_date(_h1(rh, "date")) or f.get("created_at") or time.time()
    for sc in _h(rh, "set-cookie"):
        name = sc.split("=", 1)[0].strip()
        attrs = [a.strip().lower() for a in sc.split(";")[1:]]
        if not name or _cookie_deleted(attrs, sent_at):
            continue
        if scheme == "https" and "secure" not in attrs:
            add("cookie-secure", name, sc[:200], f"cookie: {name}", where="/")
        if _is_session_cookie(name) and "httponly" not in attrs:
            add("cookie-httponly", name, sc[:200], f"cookie: {name}", where="/")
        if not any(a.startswith("samesite") for a in attrs):
            add("cookie-samesite", name, sc[:200], f"cookie: {name}", where="/")

    # parameters: reflection, open redirect, sensitive data in URL
    params = _params(url, qh, f.get("req_body"))      # decoded once, as the server does: never decode again
    if f.get("charset"):                              # a page in another charset takes its parameters in that one
        have = set(params)
        params += [p for p in _params(url, qh, f.get("req_body"), f["charset"]) if p not in have]
    runs = _may_run_script(ctype, body)
    location = _h1(rh, "location")
    for k, v in params:
        if location and re.match(r"(?i)^(https?:)?//", v) and location.startswith(v[:60]):
            add("open-redirect", f"{path}|{k}", f"{k}={v} → Location: {location}", f"parameter: {k}")
        if len(v) >= 4 and body and v in body and not v.isdigit() and v.lower() not in ("true", "false", "null"):
            if runs and any(c in v for c in "<>\"'"):   # special characters came back unencoded
                add("reflected-xss", f"{path}|{k}", f"{k}={v[:120]}", f"parameter: {k}")
            else:
                idx = body.find(v)
                add("reflected-input", f"{path}|{k}", body[max(0, idx - 60): idx + len(v) + 60],
                    f"parameter: {k} = {v[:80]}")
    for k, _v in parse_qsl(_split(url).query, keep_blank_values=True):
        if SENSITIVE_PARAMS.fullmatch(k):
            add("sensitive-url", f"{path}|{k}", f"{k}=…", f"parameter: {k}")
    if ";jsessionid=" in url.lower():
        add("sensitive-url", f"{path}|jsessionid", "jsessionid in path", "jsessionid")

    # JWTs in the request
    reqtext = url + "\n" + "\n".join(f"{k}: {v}" for k, v in qh)
    if f.get("req_body"):
        try:
            reqtext += "\n" + f["req_body"][:20000].decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            pass
    jwts = list(dict.fromkeys(m.group(0) for m in islice(JWT.finditer(reqtext), 20)))
    for token in jwts:
        import base64
        try:
            head = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
            if str(head.get("alg", "")).lower() == "none":
                if status in (401, 403):
                    pass                              # refused: the server does what it should
                elif f.get("source") in _TOOL_SOURCES:
                    # its own key: it must not hide the same token in the application's own traffic
                    add("jwt-none", "sent by a tool", token[:80], "alg: none; sent by a tool (Repeater, an agent), so it "
                        "may be a forged test token: check whether the answer accepted it", where="/",
                        severity="low", confidence="tentative")
                else:
                    add("jwt-none", "", token[:80], "alg: none", where="/")
                break
        except Exception:  # noqa: BLE001
            pass
    if jwts:
        add("jwt", "", jwts[0][:80], url, where="/")

    # CORS
    acao = _h1(rh, "access-control-allow-origin")
    acac = _h1(rh, "access-control-allow-credentials").lower() == "true"
    origin = _h1(qh, "origin")
    if acao:
        if acao == "null":
            # without credentials a null-origin page can only read what any page could. The two cases have
            # their own key: record() keeps the first severity of a key, so one would hide the other
            add("cors-null", f"{path}|credentials" if acac else path, f"Access-Control-Allow-Origin: null{' / credentials: true' if acac else ''}",
                "" if acac else "no Access-Control-Allow-Credentials: true, so no session data is exposed",
                severity=None if acac else "info")
        elif origin and acao == origin and acac and _split(origin).hostname != host:
            # one Origin seen: a static allow-list echoes its members the same way
            add("cors-reflect", path, f"Origin: {origin} → ACAO: {acao}, ACAC: true",
                "Only one Origin value was seen; this may be an allow-list. Re-send with a forged Origin "
                "(e.g. https://attacker.example) and check that it is reflected too.")
        elif acao == "*":
            add("cors-wildcard", "", "Access-Control-Allow-Origin: *", url, where="/")

    # versions
    for hname in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        v = _h1(rh, hname)
        if v and VERSION.search(v):
            add("version-disclosure", hname, f"{hname}: {v}", url, where="/")

    if body:
        sample = body[:500_000]
        low = sample.lower()
        m = SQL_ERRORS.search(sample) if any(h in low for h in SQL_HINTS) else None
        if m:
            add("sql-error", path, sample[max(0, m.start() - 80): m.end() + 120])
        m = STACK.search(sample)
        if m and not (f.get("source") == "discovery"):
            add("stack-trace", path, sample[max(0, m.start() - 60): m.end() + 200])
        m = BODY_VERSION.search(sample) if any(h in low for h in BODY_VERSION_HINTS) else None
        if m:
            add("version-disclosure", f"body|{m.group(0)}", m.group(0), url, where=path)
        secrets: dict[str, str] = {}             # value -> key part: one issue each, at most MAX_SECRETS
        for m in SECRETS.finditer(body):         # the whole text: script bundles are often larger than the sample
            value = m.group(0)
            if value not in secrets:             # Slack tokens of one workspace start alike: a hash tells them apart
                part = value[:20]
                secrets[value] = part if part not in secrets.values() else \
                    f"{part}|{hashlib.sha256(value.encode()).hexdigest()[:12]}"
            if len(secrets) >= MAX_SECRETS:
                break
        for value, part in secrets.items():
            add("secret-in-response", f"{path}|{part}", value[:60] + "…")
        ips = PRIVATE_IP.finditer(sample) if any(h in sample for h in PRIVATE_IP_HINTS) else ()
        for ip in sorted({x.group(0) for x in ips})[:5]:
            add("private-ip", ip, ip, url, where="/")
        emails = sorted({x.group("addr") for x in EMAIL.finditer(sample)})[:10] if "@" in sample else []
        for email in emails:
            add("email-disclosure", email, email, url)
        if any(h in low for h in DIR_HINTS) and \
                re.search(r"(?i)<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /", sample):
            add("directory-listing", path, "Index of …")
        if (path.endswith("/.git/HEAD") and sample.startswith("ref: refs/")) or \
           (path.endswith("/.git/config") and "[core]" in sample) or \
           (path.endswith(".env") and re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", sample)) or \
           (path.endswith(".DS_Store") and sample.startswith("\x00\x00\x00\x01Bud1")):
            add("exposed-file", path, sample[:120])
        if status and status < 400 and not ctype and len(body) > 0:
            add("content-type-missing", path, "")
        if html:
            for c in _between(sample, "<!--", "-->", 50):
                if COMMENT_WORDS.search(c):
                    add("interesting-comment", _comment_key(c), "<!--" + c.strip()[:300] + "-->")
            base: Optional[str] = None                 # read only for a page with a password form
            for attrs, inner in _forms(sample):
                if not re.search(r"(?i)type\s*=\s*[\"']?password", inner):
                    continue
                if base is None:
                    base = next((unescape(a["href"]).strip() for n, a in _start_tags(sample) if n == "base" and "href" in a), "")
                if _submits_over_http(url, scheme, base, attrs, inner):
                    add("cleartext-password", path, f"<form {attrs.strip()[:160]}>")
                elif scheme == "http":
                    add("password-form-http", path, f"<form {attrs.strip()[:160]}>")
                pw = _tag_with(inner, _INPUT_OPEN, _PASSWORD_TYPE, closed=True)
                if pw and not re.search(r"(?i)autocomplete\s*=\s*[\"']?(off|new-password)", pw + attrs):
                    add("password-autocomplete", path, pw[:200])
            if scheme == "https":
                if m := _mixed_content(sample):
                    add("mixed-content", path, m[:200])
    return out


# -- storage + incremental runner -------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS issues (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key         TEXT NOT NULL UNIQUE,
    type        TEXT NOT NULL,
    severity    TEXT NOT NULL,
    confidence  TEXT NOT NULL DEFAULT 'firm',
    host        TEXT NOT NULL,
    path        TEXT NOT NULL,
    url         TEXT NOT NULL,
    flow_id     INTEGER,
    evidence    TEXT,
    detail      TEXT,
    origin      TEXT NOT NULL DEFAULT 'passive',   -- passive | active
    status      TEXT NOT NULL DEFAULT 'open',      -- open | false_positive
    count       INTEGER NOT NULL DEFAULT 1,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_issues_host ON issues (host);
CREATE TABLE IF NOT EXISTS scan_meta (key TEXT PRIMARY KEY, value TEXT);
"""

CONFIDENCE = {"cors-reflect": "tentative", "reflected-input": "certain", "reflected-xss": "tentative", "open-redirect": "tentative",
              "sql-error": "firm", "interesting-comment": "tentative", "private-ip": "tentative",
              "email-disclosure": "certain", "secret-in-response": "firm"}


def init(conn) -> None:
    conn.executescript(SCHEMA)


_RANK = "CASE {}.confidence WHEN 'certain' THEN 2 WHEN 'firm' THEN 1 ELSE 0 END"
# A later, surer proof replaces the evidence and its request together; severity and the user's status stay
_SURER = ", ".join(f"{c} = CASE WHEN {_RANK.format('excluded')} > {_RANK.format('issues')} THEN excluded.{c} ELSE issues.{c} END"
                   for c in ("confidence", "evidence", "detail", "url", "flow_id"))


def record(conn, issue: dict, f: dict, origin: str = "passive") -> None:
    cat = CATALOG.get(issue["type"], {"sev": issue.get("severity", "info")})
    now = time.time()
    conn.execute(
        "INSERT INTO issues (key, type, severity, confidence, host, path, url, flow_id, evidence, detail,"
        " origin, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"
        " ON CONFLICT(key) DO UPDATE SET count = count + 1, updated_at = excluded.updated_at, " + _SURER,
        (issue["key"], issue["type"], issue.get("severity") or cat["sev"],
         issue.get("confidence") or CONFIDENCE.get(issue["type"], "firm"), f["host"], issue["path"],
         f["url"], f["id"], issue.get("evidence", ""), issue.get("detail", ""), origin, now, now))


def _utf16(body: bytes, declared: str) -> Optional[str]:
    """The text of a UTF-16 page (byte order mark, or declared and with the NUL bytes its markup must have), else None:
    it also decodes as UTF-8, to text with a NUL behind every letter."""
    name = declared.lower().replace("_", "-")
    if body[:2] in (b"\xff\xfe", b"\xfe\xff"):
        name = "utf-16"
    elif name not in ("utf-16", "utf-16le", "utf-16be") or b"\0" not in body:
        return None
    elif name == "utf-16":
        name = "utf-16le"                       # what browsers take without a mark
    try:
        return codecs.getincrementaldecoder(name)().decode(body)      # half a character at the cut is left out
    except UnicodeDecodeError:
        return None


def _other_charset(body: bytes, declared: str, was_cut: bool = False) -> tuple[str, str]:
    """(text, charset) of a body that is no UTF-8: the declared charset if it can read the body, else latin-1."""
    try:
        name = codecs.lookup(declared).name
        if name not in ("idna", "punycode", "utf-8") and not name.startswith("utf-16"):
            try:
                return body.decode(name), name      # refuses codecs that are no charset ("hex", ...)
            except UnicodeDecodeError as exc:
                if not was_cut or exc.start < len(body) - 4:
                    raise
                return body[:exc.start].decode(name), name          # only the character at the cut is broken
    except Exception:  # noqa: BLE001 - the target chose the name
        pass
    return body.decode("latin-1"), "latin-1"


def page_text(body: Optional[bytes], content_type: str, limit: int = 1_000_000) -> tuple[str, bytes, str]:
    """(text, bytes, charset) of the first ``limit`` bytes of a body, without half a character at the cut. The charset
    is "" for UTF-8 and UTF-16, else the declared one if it can read the body, else latin-1."""
    cut = (body or b"")[:limit]
    m = re.search(r"(?i)charset\s*=\s*[\"']?([^\s;\"']+)", content_type)
    declared = m[1] if m else ""
    if (wide := _utf16(cut, declared)) is not None:
        return wide, cut, ""
    try:
        # a character split by the cut is left out; it does not make the page "not UTF-8"
        dec = codecs.getincrementaldecoder("utf-8")()
        text = dec.decode(cut, final=len(body or b"") <= limit)
        return text, cut[:len(cut) - len(dec.getstate()[0])], ""        # nor for a plugin, which reads the bytes
    except UnicodeDecodeError:
        text, charset = _other_charset(cut, declared, len(body or b"") > limit)
        return text, cut, charset


def shown_text(body: bytes, content_type: str, limit: int) -> str:
    """``page_text`` for links and titles: a page declared as UTF-8 keeps its other letters when one byte is broken, as
    in a browser, and no half surrogate pair (utf-7 can hold them) is left, which SQLite refuses."""
    text, cut, charset = page_text(body, content_type, limit)
    if charset == "latin-1" and re.search(r"(?i)charset\s*=\s*[\"']?utf-?8\b", content_type):
        text = cut.decode("utf-8", "replace")
    return text.encode("utf-8", "replace").decode("utf-8")


def flow_for_check(row) -> dict:
    from blackwall import db
    resp_headers = json.loads(row["resp_headers"]) if row["resp_headers"] else []
    plain = row["resp_plain"] if "resp_plain" in row.keys() else None
    body = plain if plain is not None else db.decode_content(row["resp_body"], resp_headers)[0]
    text, cut, charset = page_text(body, _h1(resp_headers, "content-type"))
    return {"id": row["id"], "url": row["url"], "scheme": row["scheme"], "host": row["host"],
            "path": row["path"], "method": row["method"], "source": row["source"], "created_at": row["created_at"],
            "req_headers": json.loads(row["req_headers"]) if row["req_headers"] else [],
            "req_body": row["req_body"], "status_code": row["status_code"],
            "resp_headers": resp_headers, "resp_text": text, "resp_bytes": cut,
            "charset": charset}           # what the page is in when that is not UTF-8 (or UTF-16)


def _text(v, limit: int) -> str:
    """A plugin's value as text SQLite can store (None -> "", a lone surrogate -> "?")."""
    return ("" if v is None else str(v))[:limit].encode("utf-8", "replace").decode("utf-8")


def _plugin_checks(row, f: dict) -> list[dict]:
    """Issues of the plugins' passive_check for one flow. An issue that cannot be used goes to the plugin
    log; it stops neither the other issues nor the scanner."""
    from blackwall import plugins
    from blackwall.plugin_api import CONFIDENCES, Request, Response
    if f["status_code"] is None or not plugins.has("passive_check"):
        return []
    req = Request(f["method"], f["url"], [[k, v] for k, v in f["req_headers"]], f["req_body"] or b"")
    resp = Response(f["status_code"], row["reason"] or "", [[k, v] for k, v in f["resp_headers"]], f["resp_bytes"])
    path = (f["path"] or "/").split("?", 1)[0]
    out = []
    for p, issue in plugins.passive(req, resp):
        try:
            t = plugins.register_issue_type(p, issue)
            out.append({"type": t, "path": path,
                        "key": _text(issue.key, 2000) or f"{t}|{key_host(f['url'], f['host'])}|{path}",
                        "evidence": _text(issue.evidence, 2000), "detail": _text(issue.detail, 1000),
                        "severity": issue.severity if issue.severity in SEV_ORDER else "info",
                        "confidence": issue.confidence if issue.confidence in CONFIDENCES else "firm"})
        except Exception as exc:  # noqa: BLE001
            plugins._fail(p, "passive_check", exc)
    return out


def _stopped_early(flow_id: int, exc: BaseException) -> None:
    # a single odd response must not stop the scanner, but its remaining checks are lost (the flow is not
    # scanned again): say so
    logging.getLogger("blackwall.passive").warning(
        "passive checks of flow %s stopped early: %s: %s", flow_id, type(exc).__name__, exc)


def _bookmark(conn) -> Optional[str]:
    row = conn.execute("SELECT value FROM scan_meta WHERE key='passive_upto'").fetchone()
    return row["value"] if row else None


def scan_new(conn, batch: int = 300) -> int:
    """Passively scan flows not scanned yet. Returns how many flows were checked.

    The checks run first; their issues and the bookmark are then written in one transaction, and only when
    the same flows and bookmark are still there. New / open project (and a rescan) can replace them while
    the checks run: the batch is then dropped (returns 0), and the next call reads what is there now."""
    init(conn)
    mark = _bookmark(conn)
    rows = conn.execute("SELECT * FROM flows WHERE id > ? ORDER BY id LIMIT ?", (int(mark or 0), batch)).fetchall()
    if not rows:
        return 0
    results: list[tuple[dict, list[dict]]] = []
    for r in rows:
        if r["source"] in ("blocked", "scanner", "intruder", "authz", "raw"):   # attack traffic would only add noise
            continue
        issues: list[dict] = []
        try:
            f = flow_for_check(r)
        except Exception as exc:  # noqa: BLE001
            _stopped_early(r["id"], exc)
            continue
        try:
            issues += check_flow(f)
        except Exception as exc:  # noqa: BLE001
            _stopped_early(r["id"], exc)
        issues += _plugin_checks(r, f)
        results.append(({"id": f["id"], "host": f["host"], "url": f["url"]}, issues))
    last = rows[-1]["id"]
    conn.execute("BEGIN IMMEDIATE")
    try:
        now = conn.execute("SELECT id, created_at, url FROM flows WHERE id > ? AND id <= ? ORDER BY id",
                           (int(mark or 0), last)).fetchall()
        if _bookmark(conn) != mark or [tuple(r) for r in now] != [(r["id"], r["created_at"], r["url"]) for r in rows]:
            conn.execute("ROLLBACK")
            return 0
        for ref, issues in results:
            for issue in issues:
                try:
                    record(conn, issue, ref)
                except sqlite3.OperationalError:        # the database itself (disk full, ...): retry the batch
                    raise
                except Exception as exc:  # noqa: BLE001 - a value SQLite cannot store
                    _stopped_early(ref["id"], exc)
        conn.execute("INSERT INTO scan_meta (key, value) VALUES ('passive_upto', ?)"
                     " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(last),))
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    return len(rows)


def reset(conn) -> None:
    init(conn)
    conn.execute("DELETE FROM scan_meta WHERE key='passive_upto'")


def clear(conn) -> int:
    """Delete every issue and count every stored flow as scanned, together: a batch that is running notices the moved
    bookmark and records nothing. Returns how many issues there were."""
    init(conn)
    conn.execute("BEGIN IMMEDIATE")
    try:
        n = conn.execute("DELETE FROM issues").rowcount
        last = conn.execute("SELECT MAX(id) FROM flows").fetchone()[0] or 0
        if last > int(_bookmark(conn) or 0):
            conn.execute("INSERT INTO scan_meta (key, value) VALUES ('passive_upto', ?)"
                         " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(last),))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return n


def list_issues(conn, lang: str = "tr", host: Optional[str] = None,
                include_fp: bool = False) -> list[dict]:
    init(conn)
    where, args = [], []
    if host:
        where.append("host = ?")
        args.append(host)
    if not include_fp:
        where.append("status != 'false_positive'")
    sql = "SELECT * FROM issues" + (" WHERE " + " AND ".join(where) if where else "")
    li = 0 if lang == "tr" else 1
    out = []
    for r in conn.execute(sql, args):
        d = dict(r)
        cat = CATALOG.get(d["type"], {})
        fallback = d["type"].split(":", 2)[-1].replace("-", " ") + " [" + d["type"].split(":")[1] + "]" \
            if d["type"].startswith("plugin:") else d["type"]
        d["name"] = cat.get("name", (fallback, fallback))[li]
        d["description"] = cat.get("desc", ("", ""))[li]
        d["remediation"] = cat.get("fix", ("", ""))[li]
        out.append(d)
    out.sort(key=lambda d: (SEV_ORDER.get(d["severity"], 9), d["name"], d["host"], d["path"]))
    return out
