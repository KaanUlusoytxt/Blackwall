"""Bug bounty report draft (HackerOne's report form) from a finding.

The draft fills the fields the form asks for — title, asset, weakness (CWE),
severity — and a Markdown body: summary, steps to reproduce (with a curl
command), the request and response as evidence, impact and remediation.
Credentials (Cookie, Set-Cookie, Authorization, token and API key headers, password, token and API key
fields, private keys, JWTs, known token formats) are
masked by default everywhere in the draft — headers, curl, bodies and the finding's evidence —
since a report is read by people outside the engagement.

It is a draft: the reporter checks the steps, writes the real-world impact for
the program and attaches the proof (screenshots, PoC page) before sending.
"""
from __future__ import annotations

import base64
import re
import shlex
from typing import Optional
from urllib.parse import unquote_plus, urlsplit

from blackwall import agentpolicy, db, passive

# HackerOne weakness names are CWE based; (CWE id, name).
CWE = {
    "csp-missing": (693, "Protection Mechanism Failure"),
    "clickjacking": (1021, "Improper Restriction of Rendered UI Layers or Frames"),
    "hsts-missing": (319, "Cleartext Transmission of Sensitive Information"),
    "nosniff-missing": (693, "Protection Mechanism Failure"),
    "cookie-secure": (614, "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"),
    "cookie-httponly": (1004, "Sensitive Cookie Without 'HttpOnly' Flag"),
    "cookie-samesite": (1275, "Sensitive Cookie with Improper SameSite Attribute"),
    "reflected-input": (79, "Cross-site Scripting (XSS) - Reflected"),
    "reflected-xss": (79, "Cross-site Scripting (XSS) - Reflected"),
    "xss": (79, "Cross-site Scripting (XSS) - Reflected"),
    "xss-blind": (79, "Cross-site Scripting (XSS) - Stored"),
    "cors-reflect": (942, "Permissive Cross-domain Policy with Untrusted Domains"),
    "cors-null": (942, "Permissive Cross-domain Policy with Untrusted Domains"),
    "cors-wildcard": (942, "Permissive Cross-domain Policy with Untrusted Domains"),
    "sql-error": (209, "Generation of Error Message Containing Sensitive Information"),
    "stack-trace": (209, "Generation of Error Message Containing Sensitive Information"),
    "version-disclosure": (200, "Information Disclosure"),
    "secret-in-response": (200, "Information Disclosure"),
    "private-ip": (200, "Information Disclosure"),
    "email-disclosure": (200, "Information Disclosure"),
    "sensitive-url": (598, "Use of GET Request Method With Sensitive Query Strings"),
    "cleartext-password": (319, "Cleartext Transmission of Sensitive Information"),
    "password-form-http": (319, "Cleartext Transmission of Sensitive Information"),
    "password-autocomplete": (522, "Insufficiently Protected Credentials"),
    "open-redirect": (601, "Open Redirect"),
    "open-redirect-active": (601, "Open Redirect"),
    "mixed-content": (319, "Cleartext Transmission of Sensitive Information"),
    "directory-listing": (548, "Exposure of Information Through Directory Listing"),
    "exposed-file": (538, "Insertion of Sensitive Information into Externally-Accessible File or Directory"),
    "interesting-comment": (615, "Inclusion of Sensitive Information in Source Code Comments"),
    "jwt": (200, "Information Disclosure"),
    "jwt-none": (347, "Improper Verification of Cryptographic Signature"),
    "content-type-missing": (436, "Interpretation Conflict"),
    "sqli": (89, "SQL Injection"),
    "ssti": (1336, "Server-Side Template Injection"),
    "csti": (1336, "Improper Neutralization of Special Elements Used in a Template Engine (Client-Side Template Injection)"),
    "nosqli": (943, "Improper Neutralization of Special Elements in Data Query Logic (NoSQL Injection)"),
    "ldapi": (90, "LDAP Injection"),
    "xpathi": (643, "XPath Injection"),
    "sspp": (1321, "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')"),
    "cmdi": (78, "OS Command Injection"),
    "path-traversal": (22, "Path Traversal"),
    "xxe": (611, "XML External Entities (XXE)"),
    "xinclude": (611, "XML External Entities (XXE)"),
    "ssrf": (918, "Server-Side Request Forgery (SSRF)"),
    "oob-interaction": (918, "Server-Side Request Forgery (SSRF)"),
    "crlf": (113, "HTTP Response Splitting"),
    "dom-xss": (79, "Cross-site Scripting (XSS) - DOM"),
    "dom-open-redirect": (601, "Open Redirect"),
    "dom-cookie": (565, "Reliance on Cookies without Validation and Integrity Checking"),
    "dom-flow": (79, "Cross-site Scripting (XSS) - DOM"),
    "proto-pollution": (1321, "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')"),
    "web-message": (345, "Insufficient Verification of Data Authenticity"),
    "dom-clobbering": (79, "Cross-site Scripting (XSS) - DOM"),
    "authz-bypass": (639, "Insecure Direct Object Reference (IDOR)"),
    "authz-unauth": (306, "Missing Authentication for Critical Function"),
    "authz-idor": (639, "Insecure Direct Object Reference (IDOR)"),
    "hidden-param": (912, "Hidden Functionality"),
    "hidden-header": (912, "Hidden Functionality"),
    "host-header-reflect": (644, "Improper Neutralization of HTTP Headers for Scripting Syntax"),
    "url-override-header": (284, "Improper Access Control - Generic"),
    "ip-header-trust": (290, "Authentication Bypass by Spoofing"),
}

# What an attacker gains — the part triagers read first. (tr, en)
IMPACT = {
    "xss": ("Saldırgan, kurbanın oturumunda hedef sitenin kökeninde JavaScript çalıştırır: hesap adına işlem yapabilir, sayfadaki verileri ve CSRF token'larını okuyabilir, oturumu ele geçirebilir.",
            "An attacker runs JavaScript in the victim's session on the target's origin: they can act as the victim, read data and CSRF tokens on the page, and take over the session."),
    "sqli": ("Saldırgan veritabanı sorgusunu değiştirir: yetkisi olmayan verileri okuyabilir, değiştirebilir ya da kimlik doğrulamayı atlatabilir.",
             "An attacker alters the database query: they can read or modify data they should not reach, or bypass authentication."),
    "ssti": ("Şablon motoru saldırganın ifadesini çalıştırır; çoğu motorda bu sunucuda kod çalıştırmaya varır.",
             "The template engine evaluates the attacker's expression; with most engines this leads to code execution on the server."),
    "nosqli": ("Saldırgan NoSQL sorgusunu değiştirir: kimlik doğrulamayı atlatabilir, yetkisi olmayan kayıtları okuyabilir; $where ile sunucuda JavaScript çalıştırabilir.",
               "An attacker alters the NoSQL query: they can bypass authentication, read records they should not reach and, through $where, run JavaScript on the database server."),
    "ldapi": ("Saldırgan LDAP filtresini değiştirir: dizindeki yetkisi olmayan kayıtları okuyabilir ya da filtreyle yapılan kimlik doğrulamayı atlatabilir.",
              "An attacker alters the LDAP filter: they can read directory entries they should not reach, or bypass authentication that relies on the filter."),
    "xpathi": ("Saldırgan XPath ifadesini değiştirir: XML belgesinin tamamını okuyabilir ya da ifadeyle yapılan kimlik doğrulamayı atlatabilir.",
               "An attacker alters the XPath expression: they can read the whole XML document, or bypass authentication that relies on it."),
    "sspp": ("Saldırgan sunucu sürecinin Object.prototype nesnesine özellik ekler; uygun bir gadget ile yetki atlatma, hizmet reddi ya da uzaktan kod çalıştırmaya varır.",
             "An attacker adds properties to Object.prototype in the server process; with a suitable gadget this leads to privilege escalation, denial of service or remote code execution."),
    "csti": ("Saldırgan AngularJS ifadesi enjekte eder; sandbox kaçışlarıyla kurbanın tarayıcısında JavaScript çalıştırır (XSS).",
             "An attacker injects an AngularJS expression; with a sandbox escape this runs JavaScript in the victim's browser (XSS)."),
    "cmdi": ("Saldırgan sunucuda işletim sistemi komutu çalıştırır.",
             "An attacker executes operating system commands on the server."),
    "path-traversal": ("Saldırgan uygulama dizini dışındaki dosyaları okur (yapılandırma, anahtarlar, kaynak kod).",
                       "An attacker reads files outside the intended directory (configuration, keys, source code)."),
    "xxe": ("XML ayrıştırıcı dış varlıkları çözer: sunucudaki dosyalar okunabilir, iç ağa istek attırılabilir.",
            "The XML parser resolves external entities: files on the server can be read and requests sent into the internal network."),
    "ssrf": ("Sunucu saldırganın seçtiği adrese istek atar: iç servislere, bulut metadata uç noktasına ve güvenlik duvarı arkasına erişim sağlar.",
             "The server sends requests to an address the attacker chooses, reaching internal services, cloud metadata endpoints and hosts behind the firewall."),
    "open-redirect": ("Güvenilen alan adı, saldırganın sitesine yönlendirmek için kullanılır (oltalama, OAuth token sızdırma zincirleri).",
                      "The trusted domain is used to redirect to the attacker's site (phishing, OAuth token theft chains)."),
    "cors": ("Saldırganın sitesi, kurbanın oturumuyla hedefin yanıtlarını okuyabilir (kişisel veri, API anahtarları, CSRF token'ları).",
             "The attacker's site can read the target's responses with the victim's session (personal data, API keys, CSRF tokens)."),
    "crlf": ("Saldırgan yanıta header ya da gövde ekler: cookie basma, önbellek zehirleme, XSS.",
             "An attacker injects headers or body into the response: setting cookies, cache poisoning, XSS."),
    "clickjacking": ("Saldırgan sayfayı görünmez bir çerçevede açıp kurbanı istemediği bir işleme tıklatır.",
                     "An attacker frames the page invisibly and tricks the victim into clicking an action they did not intend."),
    "proto-pollution": ("Saldırgan nesne prototipine özellik ekler; uygun bir gadget ile istemci tarafında XSS'e varır.",
                        "An attacker adds properties to the object prototype; with a suitable gadget this leads to client-side XSS."),
    "web-message": ("Herhangi bir site, mesaj dinleyicisine veri gönderip sayfanın davranışını değiştirebilir.",
                    "Any site can post data to the message listener and change what the page does."),
    "access": ("Saldırgan, yetkisi olmayan veriye ya da işleve erişir (başka kullanıcının kaydı, yönetici işlevi).",
               "An attacker reaches data or functions they are not allowed to (another user's records, admin functions)."),
    "jwt-none": ("İmzasız token kabul edilir: saldırgan istediği kullanıcı ya da rol adına token üretir.",
                 "Unsigned tokens are accepted: the attacker mints tokens for any user or role."),
    "disclosure": ("Açığa çıkan bilgi, başka saldırıları kolaylaştırır; tek başına etkisi sınırlı olabilir.",
                   "The disclosed information helps further attacks; on its own the impact may be limited."),
    "hardening": ("Eksik bir koruma katmanı; tek başına sömürülebilir olduğu gösterilmedikçe çoğu program bunu bilgi düzeyinde değerlendirir.",
                  "A missing defence-in-depth layer; most programs rate it informational unless an exploit is shown."),
}
_IMPACT_KEY = {
    "reflected-input": "xss", "reflected-xss": "xss", "xss": "xss", "xss-blind": "xss", "dom-xss": "xss", "dom-flow": "xss",
    "dom-clobbering": "xss", "sqli": "sqli", "ssti": "ssti", "nosqli": "nosqli", "ldapi": "ldapi", "xpathi": "xpathi", "sspp": "sspp", "csti": "csti", "cmdi": "cmdi", "path-traversal": "path-traversal",
    "xxe": "xxe", "xinclude": "xxe", "ssrf": "ssrf", "oob-interaction": "ssrf", "open-redirect": "open-redirect",
    "open-redirect-active": "open-redirect", "dom-open-redirect": "open-redirect", "cors-reflect": "cors",
    "cors-null": "cors", "crlf": "crlf", "clickjacking": "clickjacking", "proto-pollution": "proto-pollution",
    "web-message": "web-message", "jwt-none": "jwt-none",
    "authz-bypass": "access", "authz-unauth": "access", "authz-idor": "access", "url-override-header": "access", "ip-header-trust": "access",
    "host-header-reflect": "crlf", "dom-cookie": "crlf",
    "csp-missing": "hardening", "hsts-missing": "hardening", "nosniff-missing": "hardening",
    "cookie-secure": "hardening", "cookie-httponly": "hardening", "cookie-samesite": "hardening",
    "password-autocomplete": "hardening", "content-type-missing": "hardening", "cors-wildcard": "hardening",
}
# Blackwall severity → HackerOne rating (the reporter can raise it with a CVSS vector).
H1_SEVERITY = {"high": "high", "medium": "medium", "low": "low", "info": "none"}

SECRET_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key", "x-auth-token",
                  "x-csrf-token", "x-xsrf-token"}
# Other names an API gives its credential header (X-Access-Token, Private-Token, Api-Key, X-Session-Id ...).
_SECRET_NAME = re.compile(r"token|secret|session|password|passwd|credential|jwt|csrf|xsrf|api[-_]?key|"
                          r"(?:access|private|subscription|auth)[-_]?key|(?:^|[-_])auth$")
_SKIP_CURL = {"content-length", "connection"}


def is_secret_header(name: str) -> bool:
    n = str(name).strip().lower()
    if n.startswith("access-control-"):      # Access-Control-Allow-Credentials: true is the proof of a CORS finding
        return False
    return n in SECRET_HEADERS or _SECRET_NAME.search(n) is not None


# Names (without separators, lower case) of a body or query field that holds a credential: access_token, X-Amz-Security-Token,
# clientSecret, user[api_key] ... Passwords are agentpolicy's.
_TOKEN_FIELD = re.compile(r"(?:token|secret|apikey|secretkey|accesskey|privatekey|sessionid|sessid|jwt)$|^(?:sid|csrf|xsrf)$")
# Its value, up to a character a token does not hold: a payload in such a field (%3Cscript, ' OR 1=1) is the finding's proof.
_TOKEN_VALUE = r"""(?:\\/|%(?!0|2[0278]|29|3[CEce]|7[BDbd])|[^\s&#%<>"'(){}\\]){6,}"""
_JSON_TOKEN = re.compile(r"""(\\?["']([^"'\\]{1,64})\\?["']\s*:\s*\\?["'])(?:\\/|[^\s<>"'{}\\]){6,}""")
_FORM_TOKEN = re.compile(r"((?:\A\s*|(?<=[?&#])|(?<=&amp;))([^=&?#\s<>\"']{1,64})=)" + _TOKEN_VALUE)


def _is_token_field(name: str) -> bool:
    parts = [p for p in re.split(r"[\[\]]", unquote_plus(name)) if p]
    return bool(parts) and _TOKEN_FIELD.search(re.sub(r"[\s_.\-]", "", parts[-1]).lower()) is not None


def _token_fields(text: str) -> str:
    """``text`` with the values of token fields (JSON, form or query, multipart) masked; everything else stays as sent."""
    def pair(m: "re.Match[str]") -> str:
        return m.group(1) + "<redacted>" if _is_token_field(m.group(2)) else m.group(0)
    text = agentpolicy.masking._mask_multipart(text, [], _is_token_field).replace(agentpolicy.MASK, "<redacted>")
    return _FORM_TOKEN.sub(pair, _JSON_TOKEN.sub(pair, text))


def _mask(name: str, value: str) -> str:
    n = name.lower()
    if n in ("cookie",):
        return "; ".join(p.split("=", 1)[0] + "=<redacted>" if "=" in p else p for p in value.split("; "))
    if n == "set-cookie":
        first, _, rest = value.partition(";")
        k = first.split("=", 1)[0]
        return f"{k}=<redacted>" + (";" + rest if rest else "")
    if n in ("authorization", "proxy-authorization"):
        scheme = value.split(" ", 1)[0] if " " in value else ""
        return (scheme + " " if scheme else "") + "<redacted>"
    return "<redacted>"


def _headers(pairs: list, redact: bool) -> list[tuple[str, str]]:
    if not redact:
        return [(k, v) for k, v in pairs]
    pairs = agentpolicy.mask_header_urls(pairs)[0] or []        # a password in the query of a Referer / Location
    return [(k, _mask(k, v) if is_secret_header(k) else _token_fields(v.replace(agentpolicy.MASK, "<redacted>")))
            for k, v in pairs]


# Header values shorter than this are not scrubbed from free text (a 2-character cookie value such
# as "en" would otherwise blank every "en" in the report); the header lines themselves are always masked.
_MIN_SECRET = 6
# A header known only by its name's pattern may hold a plain word (X-Token-Type: Bearer): a longer value is asked for.
_MIN_NAMED = 8
_JWT_ANY = re.compile(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{5,})\.eyJ[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*)?")


# A cookie with such a name may hold a credential, whatever its value looks like (sid=opensesame).
_SECRET_COOKIE = re.compile(r"sess|(?:^|[-_.])sid|sid$|auth|login|remember|passw|(?:^|[-_.])(?:pass|pw|pwd|pin|code|key|id)$|token|secret|"
                            r"credential|jwt|csrf|xsrf|api[-_]?key", re.I)
_PLAIN_WORD = re.compile(r"(?:[a-z]+|[A-Z][a-z]+|[A-Z]{1,3})(?:[-_.](?:[a-z]+|[A-Z][a-z]+|[A-Z]{1,3}))*")
_PLAIN_ORIGIN = re.compile(r"https?://[a-z0-9.-]+(?::[0-9]{1,5})?(?=/|$)")


def _plain_cookie(name: str, value: str) -> bool:
    """Is this cookie a word or a place in the site (view=orders, last_visited=/products), and no credential? Such a value is
    hidden in the Cookie line only: cut out of the whole text it took the target's own address along."""
    if _SECRET_COOKIE.search(name.strip()):
        return False
    value = unquote_plus(value).strip('"')
    path = _PLAIN_ORIGIN.sub("", value, count=1)
    if path == value and not value.startswith("/"):
        return len(value) < 16 and _PLAIN_WORD.fullmatch(value) is not None
    return all(not p or len(p) < 16 and (_PLAIN_WORD.fullmatch(p) or p.isdigit() and len(p) < 13) for p in path.split("/"))


def _secret_values(flow: Optional[dict]) -> list[str]:
    """The credential values the flow's request / response headers carry (cookie values, Set-Cookie
    values, Authorization credentials, API key headers), longest first."""
    vals: set[str] = set()
    if flow:
        for k, v in list(flow.get("req_headers") or []) + list(flow.get("resp_headers") or []):
            n, v = k.lower(), str(v)
            if not is_secret_header(n):
                continue
            if n == "cookie":
                vals |= {p.split("=", 1)[1].strip() for p in v.split(";") if "=" in p and not _plain_cookie(*p.split("=", 1))}
            elif n == "set-cookie":
                first = v.split(";", 1)[0]
                if "=" in first and not _plain_cookie(*first.split("=", 1)):
                    vals.add(first.split("=", 1)[1].strip())
            elif n in ("authorization", "proxy-authorization"):
                vals.add(v.split(" ", 1)[1].strip() if " " in v.strip() else v.strip())
            elif n in SECRET_HEADERS or len(v.strip()) >= _MIN_NAMED:
                vals |= {v.strip(), v.strip().rpartition(" ")[2]}        # "Bearer abc": also "abc" alone
    return sorted((x for x in vals if len(x) >= _MIN_SECRET), key=len, reverse=True)


def _scrub(text: str, secrets: list[str], tail: bool = False) -> str:
    """``text`` with every credential shown as <redacted>: the flow's header credential values (with
    ``tail``, also a value cut off at the end of the text: evidence is clipped to a length), JWTs (the header segment stays: it names
    the algorithm) and the token formats passive.SECRETS recognises (a short prefix stays: it names
    the kind of key)."""
    if not text:
        return text
    text = _JWT_ANY.sub(lambda m: m.group(1) + ".<redacted>", text)
    text = passive.SECRETS.sub(lambda m: m.group(0) if m.group(0).startswith("-----BEGIN")
                               else m.group(0)[:8] + "<redacted>", text)
    for s in secrets:
        text = text.replace(s, "<redacted>")
        for k in range(len(s) - 1, _MIN_SECRET - 1, -1) if tail else ():
            if text.endswith(s[:k]):
                text = text[:-k] + "<redacted>"
                break
    return text


_PRIVATE_KEY = re.compile(r"(-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----)(.*?)"
                          r"(-----END [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)


def _clean(text: str, secrets: list[str], tail: bool = False) -> str:
    """One whole piece of the draft (a body, the evidence) with ``_scrub``, the inside of a private key (up to its END line,
    or to the end of the piece when that is missing), password and token fields masked. Done before the piece is cut to a length:
    a value cut in half is not found any more."""
    text = _token_fields((agentpolicy.mask_passwords(text)[0] or "").replace(agentpolicy.MASK, "<redacted>"))
    text = _PRIVATE_KEY.sub(lambda m: m.group(1) + "\n<redacted>\n" + m.group(3) if m.group(2).strip() else m.group(0), text)
    return _scrub(text, secrets, tail=tail)


def _url(url: str, redact: bool) -> str:
    return _token_fields((agentpolicy.mask_url(url) or "").replace(agentpolicy.MASK, "<redacted>")) if redact else url


def _evidence(issue: dict, flow: Optional[dict], redact: bool) -> str:
    ev = issue.get("evidence") or ""
    if not redact:
        return ev
    if issue.get("type", "").startswith("cookie-"):
        ev = _mask("set-cookie", ev)       # the evidence is the Set-Cookie line: mask even a short value
    return _clean(ev, _secret_values(flow), tail=True)


# A binary body up to this size is written into the curl line (base64); a larger one has to be attached as a file.
_INLINE_BINARY = 6000


def _sent(flow: dict) -> tuple[list, bytes, str]:
    """(headers, body bytes, kind) of the request as curl has to send it; kind: "" (no body), "text" or "binary" (not UTF-8,
    or with a NUL byte, which no shell argument can hold)."""
    stored = flow.get("req_body") or {}
    headers, sent = db.resend_decoded(flow.get("source"), flow["req_headers"], base64.b64decode(stored["base64"])
                                      if stored.get("base64") else (stored.get("text") or "").encode("utf-8", "surrogatepass"))
    try:
        kind = "" if not sent else "binary" if "\0" in sent.decode("utf-8") else "text"
    except UnicodeDecodeError:
        kind = "binary"
    return headers, sent, kind


def _body_file(flow: dict, redact: bool) -> int:
    """Size of the body the curl line reads from body.bin, 0 when it carries the body itself. With masking on a binary body
    is never written out: base64 (or a compressed body) would hide a credential from the masking and from the reader."""
    _, sent, kind = _sent(flow)
    return len(sent) if kind == "binary" and (redact or len(sent) > _INLINE_BINARY) else 0


def _own_host(url: str, value: str) -> bool:
    """Is ``value`` the Host header curl sends for ``url`` by itself (the default port may be written or not)?"""
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return False
    host = u.netloc.rpartition("@")[2].lower()
    default = {"http": 80, "https": 443}.get(u.scheme.lower())
    if port == default and port is not None:
        host = host.rpartition(":")[0]
    return value.strip().lower() in ({host, f"{host}:{default}"} if port in (None, default) else {host})


def _shell_arg(text: str) -> str:
    """One shell argument with the bytes a header had on the wire. A byte that is not UTF-8 is a private character in
    the stored text: it is written as ``\\351`` in ``$'...'`` (bash, zsh)."""
    raw = db.wire_bytes(text)
    if raw == text.encode("utf-8", "surrogatepass"):
        return shlex.quote(text)
    return "$'" + "".join(chr(b) if 0x20 <= b < 0x7f and b not in b"\\'" else f"\\{b:03o}" for b in raw) + "'"


def curl_command(flow: dict, redact: bool = True) -> str:
    """One curl line that sends the same request (headers as sent, body verbatim)."""
    headers, sent, kind = _sent(flow)
    # the method is quoted too: it is stored as sent, and a page / agent can send any token as a method
    method = ["-I"] if flow["method"] == "HEAD" and not kind else ["-X", shlex.quote(flow["method"])]   # -X HEAD waits for a body
    # -g --path-as-is: {} [] and ../ in the URL are sent as they are. -S: an error is shown in spite of -s.
    parts = [" ".join(["curl", "-i", "-s", "-k", *method, shlex.quote(_url(flow["url"], redact))]), "-g --path-as-is -S"]
    for k, v in _headers(headers, redact):
        if k.lower() in _SKIP_CURL or k.startswith(":") or (k.lower() == "host" and _own_host(flow["url"], v)):
            continue
        parts.append("-H " + _shell_arg(f"{k}: {v}" if v.strip() else f"{k};"))      # "Name:" would remove the header
    if any(k.lower() == "accept-encoding" and v.strip() for k, v in headers):
        parts.append("--compressed")            # the header above stays as sent; curl shows the answer decoded
    if kind and not any(k.lower() == "content-type" for k, _ in headers):
        parts.append("-H 'Content-Type:'")                     # or curl adds its own
    if kind == "text":
        text = sent.decode("utf-8")
        # not --data-binary: that reads a file when the body starts with "@"
        parts.append("--data-raw " + shlex.quote(_clean(text, _secret_values(flow)) if redact else text))
    elif kind and _body_file(flow, redact):         # body.bin: the body without its chunk lines
        parts.append("--data-binary @body.bin")
    elif kind:
        parts[0] = f"printf %s '{base64.b64encode(sent).decode('ascii')}' | base64 -d | " + parts[0]
        parts.append("--data-binary @-")
    return " \\\n  ".join(parts)


def _raw(flow: dict, redact: bool, limit: int) -> tuple[str, str]:
    secrets = _secret_values(flow) if redact else []

    def cut(s: str) -> str:
        return s if len(s) <= limit else s[:limit] + f"\n… [{len(s) - limit} more characters]"

    def message(first: str, headers: list, body: Optional[dict]) -> str:
        body = body or {}
        text = body.get("text") or (f"[binary body, {body.get('size')} bytes]" if body.get("base64") else "")
        head = first + "\n" + "\n".join(f"{k}: {v}" for k, v in _headers(headers, redact)) + "\n\n"
        return cut((_scrub(head, secrets) + _clean(text, secrets, tail=True) if redact else head + text).rstrip())
    req = message(f"{flow['method']} {_url(flow['path'], redact)} {flow.get('http_version') or 'HTTP/1.1'}",
                  db.resend_headers(flow.get("source"), flow["req_headers"]), flow["req_body"])
    if flow.get("status_code") is None:
        return req, ""
    return req, message(f"{flow.get('http_version') or 'HTTP/1.1'} {flow['status_code']} {flow.get('reason') or ''}",
                        flow["resp_headers"], flow["resp_body"])


_CONTROL = re.compile(r"[\x00-\x1f\x7f\u0085\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _visible(text: str) -> str:
    """Control, line-break and bidi characters as ``\\n`` / ``\\u202e`` escapes: the text stays on one line."""
    def esc(m: "re.Match[str]") -> str:
        c = m.group(0)
        return {"\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(c, f"\\u{ord(c):04x}")
    return _CONTROL.sub(esc, text)


def _code(text: str) -> str:
    """Inline Markdown code span for target-controlled text (URL, parameter): one line, and a backtick run
    longer than any inside it, so a backtick cannot close the span and the rest cannot become Markdown."""
    text = _visible(str(text))
    run = max((len(r) for r in re.findall(r"`+", text)), default=0)
    tick = "`" * (run + 1)
    pad = " " if text.startswith("`") or text.endswith("`") or not text.strip() else ""
    return f"{tick}{pad}{text}{pad}{tick}"


def _fence(text: str, lang: str = "") -> str:
    tick = "```"
    while tick in text:
        tick += "`"
    return f"{tick}{lang}\n{text}\n{tick}"


def draft(conn, issue_id: int, *, lang: str = "en", redact: bool = True, limit: int = 3000) -> Optional[dict]:
    """The report draft for one finding, or None if it does not exist."""
    li = 0 if lang == "tr" else 1
    issue = next((i for i in passive.list_issues(conn, lang, include_fp=True) if i["id"] == issue_id), None)
    if issue is None:
        return None
    L = (lambda a, b: (a, b)[li])  # noqa: E731
    flow = db.get_flow(conn, issue["flow_id"]) if issue.get("flow_id") else None
    cwe_id, cwe_name = CWE.get(issue["type"], (None, None))
    weakness = f"CWE-{cwe_id}: {cwe_name}" if cwe_id else ""
    where = _url(issue["url"], redact)
    point = f" ({_code(issue['detail'])})" if issue.get("detail") else ""
    # the title is plain text (one line): target-controlled host / path cannot add lines to it
    title = " ".join(_visible(f"{issue['name']} — {issue['host']}{_url(issue['path'], redact)}").split())
    if issue["type"].startswith("plugin:"):         # what it means only the plugin and the reporter know
        impact = L("_[Bu bulguyla bir saldırganın ne yapabileceğini yazın.]_", "_[Describe what an attacker can do with this finding.]_")
    else:
        impact = IMPACT.get(_IMPACT_KEY.get(issue["type"], "disclosure"), IMPACT["disclosure"])[li]

    md = [f"## {L('Özet', 'Summary')}", "",
          f"{issue['description']}".strip(), "",
          f"- **{L('Adres', 'URL')}:** {_code(where)}" + point]
    if weakness:
        md.append(f"- **{L('Zafiyet', 'Weakness')}:** {weakness}")
    md.append(f"- **{L('Güven', 'Confidence')}:** {issue['confidence']} ({issue['origin']})")
    md += ["", f"## {L('Yeniden üretme adımları', 'Steps to reproduce')}", ""]
    step = 1
    if flow:
        md += [f"{step}. {L('Aşağıdaki isteği gönderin', 'Send the following request')}"
               f"{L(' (oturum açmış bir test hesabıyla)', ' (as a logged-in test account)') if any(k.lower() in ('cookie', 'authorization') for k, _ in flow['req_headers']) else ''}:",
               "", _fence(curl_command(flow, redact), "bash"), ""]
        if n := _body_file(flow, redact):
            md += [L(f"`body.bin`, isteğin ikili gövdesidir ({n} bayt); taslakta yoktur. Rapora dosya olarak ekleyin.",
                     f"`body.bin` is the request's binary body ({n} bytes). It is not in this draft: attach it to the report as a file."), ""]
        step += 1
    if issue.get("evidence"):
        md += [f"{step}. {L('Yanıtta şunu görün', 'Observe in the response')}:", "", _fence(_evidence(issue, flow, redact)), ""]
        step += 1
    md += [f"{step}. {L('_[Tarayıcıda etkiyi gösteren adımı ve ekran görüntüsünü ekleyin.]_', '_[Add the step that shows the impact in a browser, with a screenshot.]_')}", ""]
    if flow:
        rq, rs = _raw(flow, redact, limit)
        md += [f"## {L('Destekleyici materyal', 'Supporting material')}", "",
               f"**{L('İstek', 'Request')}**", "", _fence(rq, "http"), ""]
        if rs:
            md += [f"**{L('Yanıt', 'Response')}**", "", _fence(rs, "http"), ""]
    md += [f"## {L('Etki', 'Impact')}", "", impact, ""]
    if issue.get("remediation"):
        md += [f"## {L('Çözüm önerisi', 'Remediation')}", "", issue["remediation"], ""]
    text = "\n".join(md).rstrip() + "\n"
    if redact:
        # evidence, detail, URL, bodies: a credential the header masking above did not reach (a cookie value
        # echoed in a body, a JWT in the query, a token in a finding's evidence) is masked here
        secrets = _secret_values(flow)
        text = _scrub(text, secrets)
        title = _scrub(title, secrets)
        text += f"\n_{L('Tanınan kimlik bilgileri <redacted> olarak gizlendi. Göndermeden önce gövdeleri ve URL\'leri kendiniz de denetleyin.', 'Recognised credentials are shown as <redacted>. Check the bodies and URLs yourself before you send it.')}_\n"
    return {"issue_id": issue_id, "title": title, "asset": issue["host"], "weakness": weakness,
            "severity": H1_SEVERITY.get(issue["severity"], "none"), "impact": impact,
            "markdown": text}
