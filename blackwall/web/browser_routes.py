"""Open Browser and the agent browser."""
from __future__ import annotations

import json
import os
from typing import Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from blackwall import agentbrowser, agentpolicy, browser, cdp, config, db, launch
from blackwall.web.common import TwoLanguageError, _agent_may_read_flow, _proxy_listening, _require_scope, _target_url

router = APIRouter()


# ---------------------------------------------------------------------------
# Browser (equivalent of Burp's "Open Browser")
# ---------------------------------------------------------------------------
class BrowserOpenIn(BaseModel):
    url: Optional[str] = None


@router.post("/api/browser/open")
def api_browser_open(b: Optional[BrowserOpenIn] = None):
    """Open Browser. Optional JSON body ``{"url": "https://..."}`` (http/https only)
    opens that page instead of ``about:blank``; no body keeps the button's behaviour."""
    port = int(os.environ.get("PROXY_PORT", "8080"))
    url = b.url if b else None
    try:
        browser.check_url(url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    host = launch.proxy_host()
    if not _proxy_listening(port):
        raise TwoLanguageError(409, f"Tarayıcı açılmadı: Blackwall'un proxy'si {host}:{port} adresinde dinlemiyor.",
                               f"The browser was not opened: Blackwall's proxy is not listening on {host}:{port}.")
    try:
        return browser.open_browser(proxy_host=host, proxy_port=port, url=url)
    except browser.BrowserNotFound as e:
        raise HTTPException(status_code=404, detail=str(e))
    except browser.BrowserLaunchError as e:
        raise HTTPException(status_code=500, detail=f"Tarayıcı başlatılamadı: {e}")
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Tarayıcı başlatılamadı: {e}")


# ---------------------------------------------------------------------------
# Agent browser: a visible Chromium window shared by the user and an AI agent
# ---------------------------------------------------------------------------
class AgentOpenIn(BaseModel):
    name: str = "A"
    url: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    session_from_flow_id: Optional[int] = None


class AgentNameIn(BaseModel):
    name: str = "A"


class AgentNavIn(AgentNameIn):
    url: str


class AgentEvalIn(AgentNameIn):
    expression: str
    frame: Optional[str] = None     # text in a child frame's URL; None = top frame
    timeout_s: Optional[float] = None   # wait for the result (default the CDP timeout, at most 120 s)


class AgentClickIn(AgentNameIn):
    selector: Optional[str] = None
    text: Optional[str] = None
    x: Optional[float] = None
    y: Optional[float] = None
    double: bool = False


class AgentTypeIn(AgentNameIn):
    text: str
    selector: Optional[str] = None
    clear: bool = False
    submit: bool = False


class AgentKeyIn(AgentNameIn):
    key: str


class AgentShotIn(AgentNameIn):
    width: Optional[int] = None
    height: Optional[int] = None
    full_page: bool = False


class AgentTextIn(AgentNameIn):
    selector: Optional[str] = None
    max_chars: int = 20000
    frame: Optional[str] = None


def _agent(fn):
    """Run an agent-browser action, mapping its failures to HTTP errors."""
    try:
        return fn()
    except browser.BrowserNotFound as e:
        raise HTTPException(404, str(e))
    except agentbrowser.AgentBrowserError as e:
        raise HTTPException(409, str(e))
    except cdp.CDPError as e:
        raise HTTPException(502, f"Browser error: {e}")


def _agent_url(url: str) -> httpx.URL:
    """URL the agent browser may open: http(s), never loopback or Blackwall's own UI/API
    (it would get the UI's auth cookie), and only a host of a DEFINED scope (fail closed).
    The proxy enforces the same for everything the page loads afterwards (addon.py)."""
    u = _target_url(url)
    reason = config.agent_block_reason(u.host)
    if reason:
        raise HTTPException(403, f"Refused: {reason}.")
    return u


@router.get("/api/agent-browser")
def api_agent_browser_list():
    return {"sessions": agentbrowser.manager.list(), "browser": browser.find_browser()}


@router.post("/api/agent-browser/open")
def api_agent_browser_open(b: AgentOpenIn):
    port = config.agent_proxy_port()
    if not _proxy_listening(port):
        raise HTTPException(409, f"The agent browser runs through Blackwall's own agent proxy listener (AGENT_PROXY_PORT, "
                                 f"default proxy port + 1), but nothing listens on {launch.proxy_host()}:{port}.")
    if b.session_from_flow_id is not None and not b.url:
        raise HTTPException(400, "session_from_flow_id needs a url (on the same origin as the flow)")
    u = _agent_url(b.url) if b.url else None    # validates scheme, scope, loopback / own UI
    vp = (b.width, b.height) if b.width or b.height else None
    if b.session_from_flow_id is None:
        return _agent(lambda: agentbrowser.manager.open(b.name, b.url, f"{launch.proxy_host()}:{port}", vp))
    origin, cookies, skipped, insecure = _handoff_cookies(b.session_from_flow_id, u)
    out = _agent(lambda: agentbrowser.manager.open(b.name, b.url, f"{launch.proxy_host()}:{port}", vp, (origin, cookies)))
    out = {**out, "cookies_set": sorted(n for n, _ in cookies), "cookies_skipped_bot_check": skipped}
    if insecure:
        out["cookies_skipped_secure_prefix"] = insecure
        out["cookies_skipped_secure_prefix_reason"] = agentbrowser.SECURE_PREFIX_REASON
    return out


def _origin_of(u: httpx.URL) -> tuple[str, str, Optional[int]]:
    scheme = (u.scheme or "").lower()
    return scheme, (u.host or "").lower(), u.port or {"http": 80, "https": 443}.get(scheme)


def _handoff_cookies(flow_id: int, u: httpx.URL) -> tuple[str, list[tuple[str, str]], list[str], list[str]]:
    """Session hand-over for the agent browser: (origin, cookies, skipped bot-check cookie names, skipped
    __Secure- / __Host- cookie names: an http ``u`` cannot carry them, see ``agentbrowser.split_secure_prefixed``) from the
    ``Cookie`` request header of History flow ``flow_id`` (e.g. a login the human did in Open Browser). Same
    read rule as ``get_flow`` (an agent: out-of-scope flow = absent), the flow on ``u``'s origin (a session is
    never sent to another host; the browser cookies set from it are host-only, so they reach every port of
    that host), and no bot-check cookie (see ``agentbrowser.BOT_CHECK_COOKIES``). Errors name cookies, never
    their values."""
    conn = db.connect()
    try:
        r = db.get_flow_raw(conn, flow_id)
    finally:
        conn.close()
    r = agentpolicy.accounts.session_row(flow_id, r)
    fu = httpx.URL(r["url"]) if r is not None else None
    if fu is None or not _agent_may_read_flow(dict(r)):   # out of an agent's scope: as if absent
        raise HTTPException(404, "Akış bulunamadı")
    _require_scope(fu.host)
    if _origin_of(fu) != _origin_of(u):
        s, h, p = _origin_of(fu)
        raise HTTPException(400, f"session_from_flow_id={flow_id} is on another origin ({s}://{h}:{p}) than the "
                                 f"url: a session is never sent to another host")
    values = [v for k, v in json.loads(r["req_headers"] or "[]") if k.lower() == "cookie"]
    if not values:
        raise HTTPException(400, f"session_from_flow_id={flow_id}: the flow has no Cookie header (only cookies can be "
                                 "put into a browser); if its session is in a header (Authorization / CSRF), use "
                                 "send_request(session_from_flow_id=...) instead")
    # a byte that is not UTF-8 is a private character in History (db.header_text); the browser takes text, sent as UTF-8
    values = [db.wire_bytes(v).decode("utf-8", "replace") for v in values]
    cookies, skipped = agentbrowser.handoff_cookies(values)
    if not cookies:
        raise HTTPException(400, f"session_from_flow_id={flow_id}: the flow carries only bot-check cookies "
                                 f"({', '.join(skipped)}), which are never handed to the agent browser")
    s, h, p = _origin_of(u)
    default = {"http": 80, "https": 443}.get(s)
    origin = f"{s}://{h if ':' not in h else f'[{h}]'}{'' if p == default else f':{p}'}"
    cookies, insecure = agentbrowser.split_secure_prefixed(origin, cookies)
    if not cookies:
        raise HTTPException(400, f"session_from_flow_id={flow_id}: on this http url no cookie of the flow can be put "
                                 f"into the browser: {', '.join(insecure)} need https (__Secure- / __Host- cookies "
                                 f"must be Secure)" + (f", and the bot-check cookies ({', '.join(skipped)}) are never "
                                                       f"handed over" if skipped else "")
                                 + "; hand over a flow of the site's https origin to its https url, or use "
                                   "send_request(session_from_flow_id=...), which sends the flow's session headers as "
                                   "they are")
    return origin, cookies, skipped, insecure


@router.post("/api/agent-browser/nav")
def api_agent_browser_nav(b: AgentNavIn):
    _agent_url(b.url)    # validates scheme, scope, loopback / own UI
    return _agent(lambda: agentbrowser.manager.get(b.name).nav(b.url))


@router.post("/api/agent-browser/eval")
def api_agent_browser_eval(b: AgentEvalIn):
    def run():
        s = agentbrowser.manager.get(b.name)
        out = {"value": s.evaluate(b.expression, b.frame, b.timeout_s)}
        dialogs = s.take_dialogs()
        if dialogs:
            out["dialogs"] = dialogs
        return out
    return _agent(run)


@router.post("/api/agent-browser/click")
def api_agent_browser_click(b: AgentClickIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).click(b.selector, b.text, b.x, b.y, b.double))


@router.post("/api/agent-browser/type")
def api_agent_browser_type(b: AgentTypeIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).type(b.text, b.selector, b.clear, b.submit))


@router.post("/api/agent-browser/key")
def api_agent_browser_key(b: AgentKeyIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).key(b.key))


@router.post("/api/agent-browser/screenshot")
def api_agent_browser_screenshot(b: AgentShotIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).screenshot(b.width, b.height, b.full_page))


@router.post("/api/agent-browser/text")
def api_agent_browser_text(b: AgentTextIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).text(b.selector, b.max_chars, b.frame))


@router.post("/api/agent-browser/forget")
def api_agent_browser_forget(b: AgentNameIn):
    """Close the session AND delete its persistent profile (saved logins/cookies)."""
    return _agent(lambda: agentbrowser.manager.forget(b.name))


@router.post("/api/agent-browser/close")
def api_agent_browser_close(b: AgentNameIn):
    return agentbrowser.manager.close(b.name)
