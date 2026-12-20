"""Param Miner: find hidden parameters and request headers the application reacts to.

Parameters are guessed in batches (query, or the urlencoded body for POSTs); a
batch that changes the response is split in halves until the responsible names
are isolated. Each guessed value is a unique canary, so reflection pinpoints the
name directly. Headers are tried one by one with a value that suits them (host
names for host-override headers, 127.0.0.1 for IP headers, a path for URL
override headers, a canary otherwise).

Findings become issues: hidden parameter (info), reflected host-type header
(possible cache poisoning / host header injection), URL override header support,
IP header changing the response (possible access-control bypass).
"""
from __future__ import annotations

import random
import string
from typing import Awaitable, Callable
from urllib.parse import quote, urlsplit, urlunsplit

from blackwall import active, passive, target

passive.CATALOG.update({
    "hidden-param": {"sev": "info", "name": ("Gizli parametre bulundu", "Hidden parameter discovered"),
        "desc": ("Uygulama belgelenmemiş bir parametreye tepki veriyor; debug, yetki veya yönlendirme davranışı olabilir.",
                 "The application reacts to an undocumented parameter: it may enable debug, privilege or redirect behaviour."),
        "fix": ("Parametrenin ne yaptığını inceleyin; gereksizse kaldırın.", "Review what the parameter does; remove it if unneeded.")},
    "hidden-header": {"sev": "info", "name": ("Gizli header'a tepki", "Hidden request header supported"),
        "desc": ("Uygulama bu header'a göre farklı yanıt veriyor.", "The application responds differently when this header is sent."),
        "fix": ("Header'ın güvenilir kaynaktan geldiğini doğrulamadan kullanmayın.", "Do not trust the header unless it comes from a trusted proxy.")},
    "host-header-reflect": {"sev": "medium", "name": ("Host türü header yansıyor (cache poisoning?)", "Host-type header reflected (cache poisoning?)"),
        "desc": ("X-Forwarded-Host benzeri bir header'ın değeri yanıta yansıyor; cache anahtarında değilse web cache poisoning ya da parola sıfırlama zehirlenmesi mümkün.",
                 "The value of an X-Forwarded-Host-like header is reflected; if it is not part of the cache key this enables web cache poisoning or password-reset poisoning."),
        "fix": ("Bu header'lara güvenmeyin veya cache anahtarına ekleyin.", "Do not trust such headers, or include them in the cache key.")},
    "url-override-header": {"sev": "medium", "name": ("URL override header destekleniyor", "URL override header supported"),
        "desc": ("X-Original-URL / X-Rewrite-URL istenen yolu değiştiriyor; ön uçtaki erişim kontrolleri atlatılabilir.",
                 "X-Original-URL / X-Rewrite-URL changes the requested path: front-end access controls can be bypassed."),
        "fix": ("Bu header'ları ön uçta silin.", "Strip these headers at the front end.")},
    "ip-header-trust": {"sev": "medium", "name": ("IP header'ına güveniliyor", "Client IP header trusted"),
        "desc": ("X-Forwarded-For gibi bir header 127.0.0.1 yapılınca yanıt değişiyor; IP tabanlı kısıtlamalar atlatılabilir.",
                 "Setting a header such as X-Forwarded-For to 127.0.0.1 changes the response: IP-based restrictions may be bypassed."),
        "fix": ("İstemci IP'sini yalnız güvenilir proxy zincirinden alın.", "Take the client IP only from a trusted proxy chain.")},
})

HOST_HEADERS = {"x-forwarded-host", "x-host", "x-forwarded-server", "x-http-host-override", "forwarded",
                "x-original-host", "x-backend-host", "origin", "referer"}
IP_HEADERS = {"x-forwarded-for", "x-real-ip", "x-client-ip", "x-remote-ip", "x-remote-addr", "x-originating-ip",
              "true-client-ip", "cf-connecting-ip", "x-custom-ip-authorization", "x-proxyuser-ip"}
URL_HEADERS = {"x-original-url", "x-rewrite-url", "x-override-url"}


def _bust(url: str) -> str:
    """Add a unique cache-buster query parameter, so a cached response never hides
    a guess (a cache keyed on the URL would otherwise answer every header probe
    with the first response it stored)."""
    sp = urlsplit(url)
    cb = "bwcb=" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
    return urlunsplit((sp.scheme, sp.netloc, sp.path, sp.query + ("&" if sp.query else "") + cb, sp.fragment))


def _canary() -> str:
    return "bw" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(7))


def _with_params(base: active.Base, pairs: list[tuple[str, str]], where: str) -> tuple[str, list, bytes]:
    extra = "&".join(f"{quote(k, safe='')}={quote(v, safe='')}" for k, v in pairs)
    if where == "body":
        body = base.body + (b"&" if base.body else b"") + extra.encode()
        return base.url, base.headers, body
    sp = urlsplit(base.url)
    q = sp.query + ("&" if sp.query else "") + extra
    return urlunsplit((sp.scheme, sp.netloc, sp.path, q, sp.fragment)), base.headers, base.body


async def mine(job: dict, base: active.Base, send: Callable[..., Awaitable[active.Resp]],
               report: Callable[..., None]) -> None:
    b1 = await send(_bust(base.url), base.headers, base.body)
    b2 = await send(_bust(base.url), base.headers, base.body)
    if b1.error:
        job["log"].append(f"baseline failed: {b1.error}")
        return
    stable = active.similar(b1, b2)
    if not stable:
        job["log"].append("response is unstable: only reflection is used")

    def changed(r: active.Resp) -> bool:
        return stable and not r.error and not active.similar(r, b1)

    # -- parameters ------------------------------------------------------------------
    if job["params"]:
        where = "body" if base.method.upper() != "GET" and "x-www-form-urlencoded" in base.ctype else "query"
        existing = {k for k, _ in active.parse_qsl(urlsplit(base.url).query)}
        names = [n for n in target.load_wordlist("params") + job["extra_params"] if n not in existing]
        names = list(dict.fromkeys(names))
        job["total"] += len(names)

        async def probe(group: list[str], depth: int = 0) -> None:
            if job["state"] != "running" or not group:
                return
            vals = {n: _canary() for n in group}
            url, headers, body = _with_params(base, list(vals.items()), where)
            url = _bust(url)
            r = await send(url, headers, body)
            hits = [n for n, v in vals.items() if v in r.text]
            for n in hits:
                report("hidden-param", f"{where}:{n}", f"{n}={vals[n]}", f"value reflected in the response", r)
            rest = [n for n in group if n not in hits]
            if rest and changed(r):
                if len(rest) == 1:
                    report("hidden-param", f"{where}:{rest[0]}", f"{rest[0]}={vals[rest[0]]}",
                           f"response changed: {b1.status}/{len(b1.text)}B → {r.status}/{len(r.text)}B", r)
                elif depth < 8:
                    mid = len(rest) // 2
                    await probe(rest[:mid], depth + 1)
                    await probe(rest[mid:], depth + 1)
            if depth == 0:
                job["done"] += len(group)

        size = job["batch"]
        for i in range(0, len(names), size):
            await probe(names[i:i + size])

    # -- headers ---------------------------------------------------------------------------
    if job["headers"]:
        names = target.load_wordlist("headers")
        job["total"] += len(names)
        present = {k.lower() for k, _ in base.headers}
        for name in names:
            if job["state"] != "running":
                break
            low = name.lower()
            job["done"] += 1
            if low in present and low not in ("referer", "origin"):
                continue
            c = _canary()
            if low == "forwarded":                 # RFC 7239: the host is a host= parameter, not a bare name
                value = f"host={c}.example"
            elif low in HOST_HEADERS:
                value = f"{c}.example" if low not in ("origin", "referer") else f"https://{c}.example"
            elif low in IP_HEADERS:
                value = "127.0.0.1"
            elif low in URL_HEADERS:
                value = "/" + c
            else:
                value = c
            headers = [(k, v) for k, v in base.headers if k.lower() != low] + [(name, value)]
            r = await send(_bust(base.url), headers, base.body)
            if r.error:
                continue
            if c in r.text or c in " ".join(v for _k, v in r.headers):
                kind = ("host-header-reflect" if low in HOST_HEADERS else
                        "url-override-header" if low in URL_HEADERS else "hidden-header")
                report(kind, f"header:{name}", f"{name}: {value}", "header value reflected in the response", r)
            elif changed(r):
                kind = ("url-override-header" if low in URL_HEADERS else
                        "ip-header-trust" if low in IP_HEADERS else "hidden-header")
                report(kind, f"header:{name}", f"{name}: {value}",
                       f"response changed: {b1.status}/{len(b1.text)}B → {r.status}/{len(r.text)}B", r)
