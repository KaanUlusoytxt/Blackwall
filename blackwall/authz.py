"""Authorization tester (like the Autorize extension).

Each original request (made as a privileged user) is replayed twice:

* as a **low-privileged user** — the configured headers (usually ``Cookie`` and/or
  ``Authorization``) replace the originals;
* **unauthenticated** — ``Cookie`` and ``Authorization`` removed.

Each replay is compared with the original response:

* ``enforced``   — status changed to 401/403/404, a redirect to a login page, the
  enforcement regex matched, or the content clearly differs;
* ``bypassed``   — same status and (nearly) the same content as the original;
* ``unknown``    — same status but different content (needs a human look).

A ``bypassed`` result on a non-trivial original response becomes an issue.
"""
from __future__ import annotations

import re
from typing import Awaitable, Callable, Optional

from blackwall import active, passive

passive.CATALOG.update({
    "authz-bypass": {"sev": "high", "name": ("Erişim kontrolü atlatılıyor (düşük yetki)", "Broken access control (low-privileged user)"),
        "desc": ("Düşük yetkili kullanıcının oturumuyla tekrarlanan istek, yetkili kullanıcıyla aynı yanıtı aldı.",
                 "Replayed with the low-privileged session, the request got the same response as the privileged user."),
        "fix": ("Her uç noktada sunucu tarafında yetki kontrolü yapın.", "Enforce authorisation server-side on every endpoint.")},
    "authz-unauth": {"sev": "high", "name": ("Kimlik doğrulamasız erişim", "Access without authentication"),
        "desc": ("Cookie ve Authorization olmadan tekrarlanan istek, yetkili kullanıcıyla aynı yanıtı aldı.",
                 "Replayed without Cookie and Authorization, the request got the same response as the privileged user."),
        "fix": ("Uç noktayı kimlik doğrulaması arkasına alın.", "Put the endpoint behind authentication.")},
})

AUTH_HEADERS = ("cookie", "authorization")
LOGIN_HINT = re.compile(r"(?i)/(login|signin|sign-in|auth|account/login)")


def parse_header_lines(text: str) -> list[tuple[str, str]]:
    out = []
    for line in (text or "").splitlines():
        k, sep, v = line.partition(":")
        if sep and k.strip():
            out.append((k.strip(), v.strip()))
    return out


def verdict(orig: active.Resp, rep: active.Resp, enforce_rx: Optional[re.Pattern]) -> str:
    if rep.error or rep.status is None:
        return "error"
    if rep.status in (401, 403, 404) and orig.status not in (401, 403, 404):
        return "enforced"
    loc = rep.header("location")
    if rep.status in (301, 302, 303, 307, 308) and LOGIN_HINT.search(loc) and not LOGIN_HINT.search(orig.header("location")):
        return "enforced"
    if enforce_rx and enforce_rx.search(rep.text) and not enforce_rx.search(orig.text):
        return "enforced"
    if rep.status != orig.status:
        return "enforced" if rep.status >= 400 else "unknown"
    if active.similar(orig, rep):
        return "bypassed"
    if len(orig.text) and abs(len(rep.text) - len(orig.text)) / max(len(orig.text), 1) > 0.3:
        return "enforced"
    return "unknown"


async def test_request(job: dict, base: active.Base, send: Callable[..., Awaitable[active.Resp]],
                       report: Callable[..., None]) -> dict:
    enforce_rx = re.compile(job["enforce_regex"]) if job["enforce_regex"] else None
    low_headers = job["low_headers"]
    replace = {k.lower() for k, _ in low_headers} or set(AUTH_HEADERS)
    row = {"method": base.method, "url": base.url, "orig_status": None, "orig_len": None,
           "low": None, "unauth": None}
    if not any(k.lower() in AUTH_HEADERS for k, _ in base.headers):
        row["skipped"] = "original request carries no Cookie/Authorization"
        return row
    orig = await send(base.url, base.headers, base.body)
    row.update(orig_status=orig.status, orig_len=len(orig.text))
    if orig.error:
        row["error"] = orig.error
        return row
    trivial = orig.status in (401, 403, 404) or (orig.status in (301, 302, 303) and LOGIN_HINT.search(orig.header("location")))
    if low_headers:
        h = [(k, v) for k, v in base.headers if k.lower() not in replace] + low_headers
        r = await send(base.url, h, base.body)
        v = verdict(orig, r, enforce_rx)
        row["low"] = {"status": r.status, "len": len(r.text), "verdict": v}
        if v == "bypassed" and not trivial:
            report("authz-bypass", base, f"same {r.status} response ({len(r.text)} B) as the privileged user", r)
    if job["unauth"]:
        h = [(k, v) for k, v in base.headers if k.lower() not in AUTH_HEADERS]
        r = await send(base.url, h, base.body)
        v = verdict(orig, r, enforce_rx)
        row["unauth"] = {"status": r.status, "len": len(r.text), "verdict": v}
        if v == "bypassed" and not trivial:
            report("authz-unauth", base, f"same {r.status} response ({len(r.text)} B) without credentials", r)
    return row
