"""Param Miner: find hidden parameters and request headers the application reacts to.

Parameters are guessed in batches (query, or the urlencoded body for POSTs); a
batch that changes the response is split in halves until the responsible names
are isolated. Each guessed value is a unique canary, so reflection pinpoints the
name directly. Every batch also carries a name no application knows: a page that
prints its own URL echoes that one too, and then an echo says nothing. Before a
change is reported the request is sent again without the guess; when that answer
has changed as well (rate limit, block page, dropped connection, ended session),
the run stops.
Headers are tried one by one with a value that suits them (host
names for host-override headers, 127.0.0.1 for IP headers, a path for URL
override headers, a canary otherwise).

Findings become issues: hidden parameter (info), reflected host-type header
(possible cache poisoning / host header injection), URL override header support,
IP header changing the response (possible access-control bypass).
"""
from __future__ import annotations

import dataclasses
import random
import re
import string
from collections import Counter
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
ECHO_NOTE = "the page shows any parameter it gets (its own URL?): a plain echo does not count"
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


_BUST_ECHO = re.compile(r"(?:&amp;|&|%26|\?)?bwcb(?:=|%3[Dd])[a-z0-9]{8}")


def _without_guesses(r: active.Resp, vals: dict[str, str]) -> active.Resp:
    """``r`` as it reads without the cache buster and the guessed ``name=canary`` pairs it echoes."""
    text = _BUST_ECHO.sub("", r.text)
    names = {v: n for n, v in vals.items()}
    out, pos = [], 0
    for m in re.finditer("|".join(names), text) if names else ():
        n = names[m.group()]
        head = text[max(pos, m.start() - len(quote(n)) - 20):m.start()]
        lead = re.search(r"(?:&amp;|&|%26|[?,])?[\"']?(?:" + "|".join({re.escape(n), re.escape(quote(n, safe=''))})
                         + r")[\"']?(?:=|%3[Dd]|: ?)[\"']?$", head)
        out.append(text[pos:m.start() - (len(lead.group()) if lead else 0)])
        pos = m.end()
    return dataclasses.replace(r, text="".join(out) + text[pos:])


def _same_but_names(a: active.Resp, b: active.Resp, names: list[str], size: int) -> bool:
    """Do two answers to equally many parameters differ only in the parameters' names? ``size``: the length of the
    page without them (many echoed names make it long, and a change small beside it)."""
    forms = sorted({re.escape(f) for n in names for f in (n, quote(n, safe=""))}, key=len, reverse=True)
    rx = re.compile(r"(?<!\w)(?:" + "|".join(forms) + r")(?!\w)")
    a, b = (dataclasses.replace(r, text=rx.sub("", r.text)) for r in (a, b))
    return active.similar(a, b) and abs(len(a.text) - len(b.text)) <= 0.05 * size


async def mine(job: dict, base: active.Base, send: Callable[..., Awaitable[active.Resp]],
               report: Callable[..., None]) -> None:
    b1 = await send(_bust(base.url), base.headers, base.body)
    plain_send, tally = send, Counter()
    send = active.count_lost(plain_send, job, tally, lambda: b1.status)
    b2 = await send(_bust(base.url), base.headers, base.body)
    if b1.error:
        job["log"].append(f"baseline failed: {b1.error}")
        return
    stable = active.similar(_without_guesses(b1, {}), _without_guesses(b2, {}))
    if not stable:
        job["log"].append("response is unstable: only reflection is used")

    def stop(why: str, last: str) -> bool:
        job["log"].append(f"stopped at {last}: {why}. Names after it were not tried.")
        return True

    def limited(r: active.Resp) -> bool:
        return r.status == 429 != b1.status

    async def target_changed(send_plain, same, r: active.Resp, last: str) -> bool:
        """Does the target answer differently by now without a guess too? Then the run ends (True)."""
        if limited(r):
            return stop("the target limits the rate (429)", last)
        if job["state"] != "running":          # (a cancelled request is an error too)
            return False
        if r.error:                            # a dropped connection: any answer means the target is still there
            same = lambda a: not a.error       # noqa: E731
        for _ in range(2):                     # one stray answer (a 503) does not end the run
            again = await send_plain()
            if job["state"] != "running" or same(again):
                return False
        return stop(f"the target changed its answer, without a guess as well ({b1.status} → "
                    f"{again.status or again.error})", last)

    stopped = False

    # -- parameters ------------------------------------------------------------------
    if job["params"]:
        where = "body" if base.method.upper() != "GET" and "x-www-form-urlencoded" in base.ctype else "query"
        existing = {k for k, _ in active.parse_qsl(urlsplit(base.url).query, keep_blank_values=True)}
        if where == "body":
            existing |= {k for k, _ in active.parse_qsl(base.body.decode("utf-8", "replace"), keep_blank_values=True)}
        names = [n for n in target.load_wordlist("params") + job["extra_params"] if n not in existing]
        names = list(dict.fromkeys(names))
        job["total"] += len(names)
        unknown = "zq" + "".join(random.choices(string.ascii_lowercase, k=6))      # the control name

        async def ask(group: list[str]) -> tuple[dict[str, str], active.Resp]:
            vals = {n: _canary() for n in [unknown, *group]}       # first: a page that cuts its URL still shows it
            url, headers, body = _with_params(base, list(vals.items()), where)
            return vals, await send(_bust(url), headers, body)

        async def plain() -> active.Resp:
            vals, r = await ask([])
            return _without_guesses(r, vals)

        ref = await plain()
        if ref.error:
            ref = _without_guesses(b1, {})
        if stable and not active.similar(ref, _without_guesses(b1, {})):
            job["log"].append(f"any unknown parameter changes the response ({b1.status} → {ref.status}): "
                              "guesses are compared with that answer")

        async def probe(group: list[str], depth: int = 0) -> None:
            nonlocal stopped
            if stopped or job["state"] != "running" or not group:
                return
            vals, r = await ask(group)
            changed = stable and not r.error and not active.similar(_without_guesses(r, vals), ref)
            if (changed or limited(r) or r.error) and await target_changed(
                    plain, lambda a: active.similar(a, ref), r, ", ".join(group[:5])):
                stopped = True
                return
            if changed and job["state"] == "running" and (unknown in r.text or vals[unknown] in r.text):
                # The page prints its parameters in a form of its own (a table row for each): does it answer the same
                # to as many names no application knows?
                fake = ["zq" + "".join(random.choices(string.ascii_lowercase, k=max(6, len(n) - 2))) for n in group]
                fvals, fr = await ask(fake)
                changed = bool(fr.error) or not _same_but_names(
                    _without_guesses(r, vals), _without_guesses(fr, fvals), [unknown, *group, *fake], len(ref.text))
            if job["state"] != "running":
                return
            echoed = r.text.count(vals[unknown])
            if echoed and ECHO_NOTE not in job["log"]:
                job["log"].append(ECHO_NOTE)
            hits = [n for n in group if r.text.count(vals[n]) > echoed]
            for n in hits:
                report("hidden-param", f"{where}:{n}", f"{n}={vals[n]}", "value reflected in the response", r)
            rest = [n for n in group if n not in hits]
            if rest and changed:
                if len(rest) == 1:
                    report("hidden-param", f"{where}:{rest[0]}", f"{rest[0]}={vals[rest[0]]}",
                           f"response changed: {ref.status}/{len(ref.text)}B → {r.status}/{len(r.text)}B", r)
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
    if job["headers"] and not stopped:
        unknown_header = ("X-Zq" + "".join(random.choices(string.ascii_lowercase, k=6)), _canary())

        async def plain_header() -> active.Resp:
            return await send(_bust(base.url), [*base.headers, unknown_header], base.body)

        def shown(r: active.Resp, value: str) -> int:
            return "\n".join([r.text, *(v for _k, v in r.headers)]).count(value)

        def alike(r: active.Resp, sent: tuple[str, str]) -> bool:
            """Same answer as to the unknown header? On a page that prints the request's headers, without them."""
            echo = [s for k, v in (sent, unknown_header) for s in
                    (v, k, k.lower(), k.upper().replace("-", "_"))] if dumps else []
            return active.similar(_without_guesses(r, {}), _without_guesses(ref_h, {}), echo)

        ref_h = await plain_header()
        if ref_h.error:
            ref_h = b1
        dumps = shown(ref_h, unknown_header[1])
        if dumps:
            job["log"].append("the page shows every request header: a plain echo does not count")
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
                if await target_changed(plain_header, lambda a: not a.error, r, name):
                    break
                continue
            changed = stable and not alike(r, (name, value))
            if (changed or limited(r)) and await target_changed(
                    plain_header, lambda a: alike(a, unknown_header), r, name):
                break
            if job["state"] != "running":
                break
            if shown(r, c) > dumps:
                kind = ("host-header-reflect" if low in HOST_HEADERS else
                        "url-override-header" if low in URL_HEADERS else "hidden-header")
                report(kind, f"header:{name}", f"{name}: {value}", "header value reflected in the response", r)
            elif changed:
                kind = ("url-override-header" if low in URL_HEADERS else
                        "ip-header-trust" if low in IP_HEADERS else "hidden-header")
                report(kind, f"header:{name}", f"{name}: {value}",
                       f"response changed: {ref_h.status}/{len(ref_h.text)}B → {r.status}/{len(r.text)}B", r)

    if text := active.lost_text(tally):
        job["log"].append(text)
