"""Param Miner: find hidden parameters and request headers the application reacts to.

Parameters are guessed in batches (query, or the urlencoded body for POSTs); a
batch that changes the response is split in halves until the responsible names
are isolated, and so is a batch that gets no answer while the target still answers
without it (one name may drop the connection). Each guessed value is a unique canary, so reflection pinpoints the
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
LOST_EXTRA = 150         # requests one run may spend on finding the names behind lost answers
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


# Guess (T) or no guess (F) when a small change is checked again: no page that takes turns, or picks one of two versions
# by chance (1 in 256), fits it.
_SMALL_ORDER = tuple(c == "T" for c in "FTTFTFFT")
VARIES_NOTE = "the page varies a little by itself: only larger changes count from here on"


class _Small:
    """Changes too small for ``active.similar`` (one line on a large page). They count only while the page is the same
    to the byte for the same request; the first time it is not, ``on`` goes off and only larger changes count."""

    def __init__(self, job: dict, on: bool) -> None:
        self.job, self.on = job, on

    def off(self, why: str) -> None:
        self.on = False
        if why not in self.job["log"]:
            self.job["log"].append(why)

    def seen(self, r: active.Resp, ref: active.Resp) -> bool:
        return self.on and not r.error and r.status == ref.status and r.text != ref.text

    async def holds(self, r: active.Resp, ref: active.Resp, plain, guess, order: tuple[bool, ...] = _SMALL_ORDER) -> bool:
        """Is it the guess that makes ``r`` differ from ``ref``? ``plain()`` and ``guess()`` send again; all four answers
        come without the echoed guesses."""
        for guessed in order:
            again = await (guess() if guessed else plain())
            if self.job["state"] != "running" or again.error:
                return False
            if (again.status, again.text) != ((r.status, r.text) if guessed else (ref.status, ref.text)):
                self.off(VARIES_NOTE)
                return False
        return True


def _shown(r: active.Resp, value: str) -> int:
    """How often the answer holds ``value``, in its body and its header values."""
    return "\n".join([r.text, *(v for _k, v in r.headers)]).count(value)


def _where_shown(r: active.Resp, value: str) -> str:
    names = [k for k, v in r.headers if value in v]
    return "value reflected in the response" + (f" header {names[0]}" if names and value not in r.text else "")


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
    same_bytes = stable and _without_guesses(b1, {}).text == _without_guesses(b2, {}).text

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

    async def no_answer_again(itype: str, point: str, payload: str, first: str, r: active.Resp, send_plain) -> bool:
        """``r``: the second try of one name whose first got no answer (``first``). True when it is done with: no answer
        again while the target answers without it (a tentative finding), the target is gone, or the run was cancelled."""
        nonlocal stopped
        name = point.partition(":")[2]
        if job["state"] != "running":
            return True
        if not r.error:
            job["log"].append(f"{point} got no answer at first ({first}), then it did")
            return False
        if await target_changed(send_plain, None, r, name):
            stopped = True
        elif job["state"] == "running":
            tally["no_answer"] -= 1
            job["log"].append(f"{point} got no answer, twice ({r.error}); without it the target answers")
            report(itype, point, payload, f"no answer, twice, when it is sent ({r.error}), while the target answers without "
                   "it: the application may crash on it, or a filter in front of it drops the request", r, "tentative")
        return True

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

        small = _Small(job, same_bytes)

        def fakes(group: list[str]) -> list[str]:
            return ["zq" + "".join(random.choices(string.ascii_lowercase, k=max(6, len(n) - 2))) for n in group]

        async def small_change(group: list[str], vals: dict[str, str], r: active.Resp) -> bool:
            """A small change that comes from one of these names, not from the number of parameters or from an echo."""
            clean = _without_guesses(r, vals)
            if not small.seen(clean, ref) or unknown in r.text.lower() or vals[unknown] in r.text.lower():
                return False

            async def guess() -> active.Resp:
                v, again = await ask(group)
                return _without_guesses(again, v)

            if not await small.holds(clean, ref, plain, guess, (True, False)):
                return False
            fvals, fr = await ask(fakes(group))
            if fr.error or job["state"] != "running":
                return False
            if small.seen(_without_guesses(fr, fvals), ref):
                small.off("made-up parameters change the page a little too: only larger changes count from here on")
                return False
            return len(group) > 1 or await small.holds(clean, ref, plain, guess)

        lost: list[str] = []         # names whose requests got no answer and were not tried again
        room = LOST_EXTRA

        async def halves(group: list[str], depth: int, ceiling: int = 0) -> None:
            mid = len(group) // 2
            await probe(group[:mid], depth + 1, ceiling)
            await probe(group[mid:], depth + 1, ceiling)

        async def probe(group: list[str], depth: int = 0, ceiling: int = 0) -> None:
            """``ceiling``: inside a batch that got no answer, the value of ``tally["sent"]`` at which its search ends."""
            nonlocal stopped, room
            if stopped or job["state"] != "running" or not group:
                return
            if ceiling and tally["sent"] >= ceiling:
                lost.extend(group)
                return
            vals, r = await ask(group)
            if r.error and job["state"] == "running":
                if await target_changed(plain, None, r, ", ".join(group[:5])):
                    stopped = True
                    return
                if job["state"] != "running":
                    return
                tally["no_answer"] -= 1           # not unknown: the names are asked for again or counted in ``lost``
                if len(group) > 1:
                    if ceiling:
                        await halves(group, depth, ceiling)
                    elif room > 0:
                        before = tally["sent"]
                        await halves(group, depth, before + room)
                        room -= tally["sent"] - before
                    else:
                        lost.extend(group)
                    if depth == 0 and job["state"] == "running":
                        job["done"] += len(group)
                    return
                first, (vals, r) = r.error, await ask(group)
                if await no_answer_again("hidden-param", f"{where}:{group[0]}", f"{group[0]}={vals[group[0]]}", first, r, plain):
                    if depth == 0:
                        job["done"] += 1
                    return
            changed = stable and not r.error and not active.similar(_without_guesses(r, vals), ref)
            if (changed or limited(r)) and await target_changed(
                    plain, lambda a: active.similar(a, ref), r, ", ".join(group[:5])):
                stopped = True
                return
            if changed and job["state"] == "running" and (unknown in r.text or vals[unknown] in r.text):
                # The page prints its parameters in a form of its own (a table row for each): does it answer the same
                # to as many names no application knows?
                fake = fakes(group)
                fvals, fr = await ask(fake)
                changed = bool(fr.error) or not _same_but_names(
                    _without_guesses(r, vals), _without_guesses(fr, fvals), [unknown, *group, *fake], len(ref.text))
            echoed = _shown(r, vals[unknown])
            if not changed and not all(_shown(r, vals[n]) > echoed for n in group):       # (an echo is a finding already)
                changed = await small_change(group, vals, r)       # (sends nothing on a page that did not change)
            if job["state"] != "running":
                return
            if echoed and ECHO_NOTE not in job["log"]:
                job["log"].append(ECHO_NOTE)
            hits = [n for n in group if _shown(r, vals[n]) > echoed]
            for n in hits:
                report("hidden-param", f"{where}:{n}", f"{n}={vals[n]}", _where_shown(r, vals[n]), r)
            rest = [n for n in group if n not in hits]
            if rest and changed:
                if len(group) == 1:             # (beside a reflected name the change may be that one's)
                    report("hidden-param", f"{where}:{rest[0]}", f"{rest[0]}={vals[rest[0]]}",
                           f"response changed: {ref.status}/{len(ref.text)}B → {r.status}/{len(r.text)}B", r)
                elif depth < 8:
                    await halves(rest, depth, ceiling)
            if depth == 0 and job["state"] == "running":
                job["done"] += len(group)

        size = job["batch"]
        for i in range(0, len(names), size):
            await probe(names[i:i + size])
        if lost:
            job["log"].append(f"{len(lost)} of {len(names)} parameter names were NOT tested, the requests with them got no "
                              f"answer: {', '.join(lost[:10])}{' ...' if len(lost) > 10 else ''}")

    # -- headers ---------------------------------------------------------------------------
    if job["headers"] and not stopped:
        unknown_header = ("X-Zq" + "".join(random.choices(string.ascii_lowercase, k=6)), _canary())

        async def plain_header() -> active.Resp:
            return await send(_bust(base.url), [*base.headers, unknown_header], base.body)

        def alike(r: active.Resp, sent: tuple[str, str]) -> bool:
            """Same answer as to the unknown header? On a page that prints the request's headers, without them."""
            echo = [s for k, v in (sent, unknown_header) for s in
                    (v, k, k.lower(), k.upper().replace("-", "_"))] if dumps else []
            return active.similar(_without_guesses(r, {}), _without_guesses(ref_h, {}), echo)

        ref_h = await plain_header()
        if ref_h.error:
            ref_h = b1
        dumps = _shown(ref_h, unknown_header[1])
        if dumps:
            job["log"].append("the page shows every request header: a plain echo does not count")
        # (a page that prints the headers it gets: an echo in another form would look like a small change)
        small = _Small(job, same_bytes and not dumps and VARIES_NOTE not in job["log"])

        async def plain_clean() -> active.Resp:
            return _without_guesses(await plain_header(), {})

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
                if await target_changed(plain_header, None, r, name):
                    break
                if job["state"] != "running":
                    job["done"] -= 1
                    break
                tally["no_answer"] -= 1
                first, r = r.error, await send(_bust(base.url), headers, base.body)
                if await no_answer_again("hidden-header", f"header:{name}", f"{name}: {value}", first, r, plain_header):
                    if stopped:
                        break
                    continue
            changed = stable and not alike(r, (name, value))
            if (changed or limited(r)) and await target_changed(
                    plain_header, lambda a: alike(a, unknown_header), r, name):
                break
            if not changed and _shown(r, c) <= dumps:
                async def guess(headers=headers) -> active.Resp:
                    return _without_guesses(await send(_bust(base.url), headers, base.body), {})
                clean, ref_clean = _without_guesses(r, {}), _without_guesses(ref_h, {})
                changed = small.seen(clean, ref_clean) and await small.holds(clean, ref_clean, plain_clean, guess)
            if job["state"] != "running":
                job["done"] -= 1               # cut off by a cancel
                break
            if _shown(r, c) > dumps:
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
