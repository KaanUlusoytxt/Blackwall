"""Helpers of several route modules: the scope gates, what an agent may read, URL and parameter checks."""
from __future__ import annotations

import re
from typing import Optional

import httpx
from fastapi import HTTPException, Request

from blackwall import config, hostguard, intercept, netguard

# Intruder limits
MAX_REQUESTS = 10_000      # max total requests generated per attack
MAX_JOBS = 20              # number of jobs kept in memory


class TwoLanguageError(HTTPException):
    """An error whose text has variable parts in the middle, written in both UI languages by the endpoint. Fixed texts
    and texts with a variable tail stay Turkish ``HTTPException`` details, translated in ``web.app``."""

    def __init__(self, status_code: int, tr: str, en: str) -> None:
        super().__init__(status_code, tr)
        self.detail_en = en


def bad_regex(exc: re.error, tr: str = "Geçersiz regex", en: str = "Invalid regex") -> TwoLanguageError:
    return TwoLanguageError(400, f"{tr}: {getattr(exc, 'tr', exc)}", f"{en}: {exc}")


def refuse_bad_hosts(value) -> None:
    """400 for a host list with an entry that names no host: it would be saved and never match."""
    bad = intercept.bad_hosts(value)
    if bad:
        shown = ", ".join(h[:80] for h in bad[:5])
        raise TwoLanguageError(400, f"Geçerli bir host değil: {shown} (host ya da *.alan; boş liste = hepsi)",
                               f"Not a valid host: {shown} (host or *.domain; an empty list means all)")


def other_project() -> TwoLanguageError:
    """What the caller names belongs to the project that was open before."""
    return TwoLanguageError(409, "Bu arada başka bir proje açıldı; kaydedilmedi", "Another project was opened meanwhile; not saved")


def req_lang(request: Optional[Request], default: str = "tr") -> str:
    """'tr' | 'en': the UI's ``lang`` cookie, else the browser's Accept-Language (Turkish first, else English, as the
    UI itself chooses), else ``default`` (a client that names no language)."""
    if request is None:
        return default
    if request.cookies.get("lang") in ("tr", "en"):
        return request.cookies["lang"]
    best = (0.0, default)
    for part in request.headers.get("accept-language", "").split(","):
        tag, _, q = part.partition(";")
        tag = tag.strip().lower()
        try:
            weight = float(q.strip().removeprefix("q=") or 1)
        except ValueError:
            weight = 0.0
        if tag and tag != "*" and weight > best[0]:
            best = (weight, "tr" if tag.split("-")[0] == "tr" else "en")
    return best[1]


def _in_scope(host: str) -> bool:
    """Scope decision for an engine send. A human call follows the scope settings (scope off = everything);
    an AGENT call is strict: no defined scope means nothing is in scope (fail closed)."""
    if netguard.agent_ctx.get():
        return config.host_in_strict_scope(host)
    return config.host_in_scope(host)


def _enforce_scope(host: str) -> None:
    if not _in_scope(host):
        raise config.OutOfScope(f"{config.BLOCKED_REASON}: {host}{config.out_of_scope_note(host)}"
                                + (" (agent calls need a defined scope containing the host)"
                                   if netguard.agent_ctx.get() and not config.scope_defined() else ""))


def _require_scope(host: str) -> None:
    """HTTP 403 if the host is outside the configured scope (agent: strict, see ``_in_scope``)."""
    if not _in_scope(host):
        raise HTTPException(403, f"Kapsam dışı host: {host}{config.out_of_scope_note(host)}"
                            + (" (agent calls need a defined scope containing the host)"
                               if netguard.agent_ctx.get() and not config.scope_defined() else ""))


def _agent_may_read(host: Optional[str]) -> bool:
    """May the caller read a stored flow (History / WebSocket) of ``host``? A human: always. An AGENT: only
    flows of hosts in the strict scope (the hosts it may send to itself, see ``_in_scope``), so it never reads
    the cookies / tokens of out-of-scope traffic the human browsed through the proxy."""
    return not netguard.agent_ctx.get() or config.host_in_strict_scope(host or "")


def _url_host(url: Optional[str]) -> str:
    try:
        return (httpx.URL(url or "").host or "").lower()
    except Exception:  # noqa: BLE001 - an unparsable stored URL names nothing readable
        return ""


def _agent_may_read_flow(row: Optional[dict]) -> bool:
    """``_agent_may_read`` for a stored row: BOTH the host it was sent to (``host``) and the name it addressed
    (the URL's host: Host header / ``:authority``) must be readable. A human (or a tool) can send ``Host: other``
    to an in-scope address; that row says ``host=in-scope`` but carries the other site's answer."""
    if not netguard.agent_ctx.get():
        return True
    if row is None:
        return False
    host = str(row.get("host") or "")
    url = row.get("url")
    return _agent_may_read(host) and (not url or _agent_may_read(_url_host(str(url))))


def _scope_hook(request: httpx.Request) -> None:
    # httpx calls request hooks for every hop, so redirects are checked too.
    _enforce_scope(request.url.host)


async def _ascope_hook(request: httpx.Request) -> None:
    _enforce_scope(request.url.host)


def _csv(v: Optional[str]) -> Optional[list[str]]:
    items = [x.strip() for x in (v or "").split(",") if x.strip()]
    return items or None


def _agent_names_or_403(names: list, connect: str, port: Optional[int]) -> Optional["hostguard.Verdict"]:
    """An agent request's addressed names (hostguard), judged before anything is sent: HTTP 403 when refused (the
    agent policy audits it as blocked-scope). None for a human."""
    v = hostguard.check(names, connect, port, audit=False)
    if v is not None and v.refused:
        raise HTTPException(403, v.refused)
    return v


def _url_port(url: httpx.URL) -> int:
    return url.port or (443 if url.scheme == "https" else 80)


def _target_url(url: str) -> httpx.URL:
    try:
        u = httpx.URL(url.strip())
    except Exception:  # noqa: BLE001
        raise HTTPException(400, "Geçersiz URL")
    if u.scheme not in ("http", "https") or not u.host:
        raise HTTPException(400, "Geçersiz URL")
    _require_scope(u.host)
    return u


def _proxy_listening(port: int) -> bool:
    import socket as _socket

    from blackwall import launch
    try:
        with _socket.create_connection((launch.proxy_host(), port), timeout=1):
            return True
    except OSError:
        return False
