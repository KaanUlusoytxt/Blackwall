"""FastAPI application: history API, flow detail, and Repeater.

Run:
    uvicorn blackwall.web.app:app --reload
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import re

import httpx
from urllib.parse import urlsplit
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from blackwall import cdp
from blackwall import (active, agentbrowser, authz, browser, collaborator, compare, config, db, httpsend, intercept, matchreplace, oast,
                       paramminer, passive, payloads, raw, security, session, target, tools)
from csv import Error as csv_Error  # noqa: E402
from blackwall import agentpolicy, hostguard, netguard, proof
from blackwall.web import agent_routes
from blackwall import coverage
from blackwall import dommon, domscan, recon, h1report, h1scope, jscrawl, mcpclient, netcfg, plugins, pocgen, project, rawrequest, wsclient

# Intruder limits
MAX_REQUESTS = 10_000      # max total requests generated per attack
MAX_CONCURRENCY = 100
MAX_STORED_BODY = 200_000  # stored response body (characters)
MAX_JOBS = 20              # number of jobs kept in memory

STATIC_DIR = Path(__file__).resolve().parent / "static"

from blackwall import __version__

netguard.install()
# No /docs, /redoc, /openapi.json: they sit outside /api, so they answered without a token, and nothing uses them.
app = FastAPI(title="Blackwall", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(agent_routes.router)


@app.exception_handler(httpx.InvalidURL)
async def _invalid_url(request: Request, exc: httpx.InvalidURL):
    return JSONResponse(status_code=400, content={"detail": f"invalid URL: {exc}"})


@app.exception_handler(OverflowError)
async def _int_out_of_range(request: Request, exc: OverflowError):
    # an id past SQLite's 64-bit INTEGER (/api/flows/99999999999999999999999): a bad request, not a crash
    return JSONResponse(status_code=422, content={"detail": f"integer out of range: {exc}"})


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


_UI_HOSTS = [h.strip() for h in os.environ.get("BLACKWALL_UI_HOSTS", "").split(",") if h.strip()]


@app.on_event("startup")
def _startup() -> None:
    db.init_db()
    security.init_token()   # write blackwall_token now, so local clients (MCP) can authenticate
    security.init_agent_token()   # ... and blackwall_agent_token: what the MCP server (an agent) uses
    proof.fail_stale_verifying()  # a proof "verifying" in a previous process has no thread any more
    conn = db.connect()
    try:
        target.init(conn)
        passive.init(conn)
    finally:
        conn.close()
    app.state.passive_task = asyncio.create_task(_passive_loop())  # keep a reference
    netcfg.apply_env(config.load()["network"])

    def _plugin_sink(pid, level, msg):
        c = db.connect()
        try:
            db.plugin_log(c, "web", pid, level, msg)
        finally:
            c.close()
    plugins.set_sink(_plugin_sink, "web")


def _passive_batch() -> int:
    conn = db.connect()
    try:
        return passive.scan_new(conn)
    finally:
        conn.close()


def _plain_batch() -> int:
    conn = db.connect()
    try:
        return db.backfill_plain(conn)
    finally:
        conn.close()


def _loop_error(last: dict, what: str, exc: BaseException) -> None:
    """Log a background-loop failure once per distinct error (the loop retries every 1.5 s)."""
    msg = f"{type(exc).__name__}: {exc}"
    if last.get(what) != msg:
        last[what] = msg
        logging.getLogger("blackwall.passive").error("background %s failed (retrying): %s", what, msg)


async def _passive_loop() -> None:
    """Passively scan new History flows in the background (off the event loop)."""
    last: dict[str, str] = {}
    while True:
        try:
            # decoded search copies for compressed bodies stored by older versions
            if await asyncio.to_thread(_plain_batch):
                continue
            last.pop("search-copy backfill", None)
        except Exception as exc:  # noqa: BLE001 — keep the loop alive
            _loop_error(last, "search-copy backfill", exc)
        try:
            if config.load()["scanner"]["passive"]:
                n = await asyncio.to_thread(_passive_batch)
                last.pop("passive scan", None)
                if n:
                    continue          # more may be waiting: go again right away
        except Exception as exc:  # noqa: BLE001 — keep the loop alive
            _loop_error(last, "passive scan", exc)
        await asyncio.sleep(1.5)
    security.init_token()


@app.middleware("http")
async def _guard(request: Request, call_next):
    """Host allow-list + CSRF check + API token (see blackwall/security.py)."""
    headers = {k.lower(): v for k, v in request.headers.items()}
    refused = security.check_request(request.method, request.url.path, headers,
                                     dict(request.cookies), _UI_HOSTS)
    who, key, label = ("", "", "") if refused else agentpolicy.classify(headers, dict(request.cookies))
    if not refused and security.is_caged(request.client.host if request.client else None) \
            and request.url.path.startswith("/api") and who != "agent":
        # A peer relayed by `blackwall cage` only ever acts as the agent: the human token (even if it
        # leaked into the cage) and the UI cookie do not work for it.
        refused = (403, "Caged clients may only use the agent token")
    if refused:
        resp = JSONResponse(status_code=refused[0], content={"detail": refused[1]})
    elif who == "agent" and request.url.path.startswith("/api"):
        # Agent calls (agent token / run header) go through budget, approval and audit, and every
        # connection they cause is refused when it would reach an internal address (netguard).
        netguard.agent_ctx.set(True)
        db.flow_owner.set(agentpolicy.owner_key(key, label))   # every flow this call writes: token (+ run) is its owner
        resp = await agentpolicy.handle(request, call_next, key, label)
    else:
        resp = await call_next(request)
    for k, v in security.SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    if request.url.path.startswith("/static/"):
        # Revalidate (ETag) on every load so an upgrade never runs stale JS/CSS.
        resp.headers["cache-control"] = "no-cache"
    return resp


@app.on_event("shutdown")
def _shutdown() -> None:
    # On app shutdown, also close browsers launched via "Open Browser".
    browser.close_all()
    agentbrowser.manager.close_all()


# ---------------------------------------------------------------------------
# Error-message i18n: endpoints raise a Turkish `detail`; if the client cookie
# (lang=en) is set, the response is translated to English. Endpoints are not
# touched and `data.detail` stays a string (the frontend contract is preserved).
# ---------------------------------------------------------------------------
_ERR_EN = {
    "Akış bulunamadı": "Flow not found",
    "Üretilecek istek yok (payload listeleri boş olabilir)":
        "No requests to generate (payload lists may be empty)",
    "İş bulunamadı": "Job not found",
    "Aktif OAST oturumu yok": "No active OAST session",
    "Etkileşim bulunamadı": "Interaction not found",
    "direction c2s veya s2c olmalı": "direction must be c2s or s2c",
    "WebSocket akışı bulunamadı": "WebSocket flow not found",
    "Bağlantı artık açık değil; mesaj gönderilemez":
        "Connection is no longer open; cannot send message",
    "Enjeksiyon kaydı bulunamadı": "Injection record not found",
    "host gerekli": "host is required",
    "port 1-65535 arası olmalı": "port must be between 1 and 65535",
    "smuggle modu için İstek 2 (takip) gerekli":
        "Request 2 (follow-up) is required for smuggle mode",
    "mode crlf | lf | escape olmalı": "mode must be crlf | lf | escape",
    "boş istek gönderilemez": "cannot send an empty request",
    "Yakalanan mesaj bulunamadı": "Intercepted message not found",
    "Makro bulunamadı": "Macro not found",
    "Geçersiz renk": "Invalid highlight colour",
    "Geçersiz URL": "Invalid URL",
    "Bulgu bulunamadı": "Issue not found",
    "Proje bulunamadı": "Project not found",
    "Eklenti bulunamadı": "Plugin not found",
    "kind report | har | json | issues olmalı": "kind must be report | har | json | issues",
    "Dosya çok büyük": "File too large",
    "Geçersiz HAR (JSON değil)": "Invalid HAR (not JSON)",
    "min_sev high | medium | low | info olmalı": "min_sev must be high | medium | low | info",
    "Taranacak istek seçilmedi": "No request selected to scan",
    "Taranacak istek bulunamadı": "No request found to scan",
    "Düşük yetkili header'lar ya da kimliksiz test gerekli": "Low-privileged headers or the unauthenticated test is required",
    "status open | false_positive olmalı": "status must be open | false_positive",
    "Kelime listesi boş": "The wordlist is empty",
    "Makroda en az bir adım olmalı": "A macro needs at least one step",
    "domain ve name gerekli": "domain and name are required",
    "Mesaj artık beklemede değil": "Message is no longer pending",
    "Akışta oturum header'ı (Cookie/Authorization/CSRF) bulunamadı":
        "No session header (Cookie/Authorization/CSRF) found in the flow",
    "priv_from_flow_id: akışta oturum header'ı (Cookie/Authorization/CSRF) bulunamadı":
        "priv_from_flow_id: no session header (Cookie/Authorization/CSRF) found in the flow",
    "swap_with_privileged için replace gerekli": "swap_with_privileged requires replace",
    "Scope metni boş": "The scope text is empty",
    "İçe alınacak web varlığı yok": "No web assets to import",
    "Aktif tarama kapsam ister: Scope sekmesinde kapsamı açıp en az bir host ekleyin.":
        "Active scanning needs a scope: turn the scope on in the Scope tab and add at least one host.",
    "DOM taraması kapsam ister: Scope sekmesinde kapsamı açıp en az bir host ekleyin.":
        "DOM scanning needs a scope: turn the scope on in the Scope tab and add at least one host.",
    "Taranacak URL yok": "No URL to scan",
    "check_url http(s) olmalı": "check_url must be an http(s) URL",
    "check_url için check_regex gerekli": "check_url requires check_regex",
    "stop_on response1 | response2 | any | last olmalı": "stop_on must be response1 | response2 | any | last",
}
# Messages with a dynamic tail: Turkish prefix -> English prefix (tail kept as-is).
_ERR_EN_PREFIX = {
    "Tarayıcı başlatılamadı: ": "Failed to launch browser: ",
    "Kapsam dışı host: ": "Host out of scope: ",
    "Düzenlenen mesaj geçersiz: ": "Edited message is invalid: ",
    "Geçersiz kural: ": "Invalid rule: ",
    "Geçersiz makro: ": "Invalid macro: ",
    "Geçersiz regex: ": "Invalid regex: ",
    "Eklenti hatası: ": "Plugin error: ",
    "Bilinmeyen seçenek: ": "Unknown option: ",
    "JWT çözülemedi: ": "JWT decode failed: ",
    "İmzalama başarısız: ": "Signing failed: ",
    "JWK→PEM dönüşümü başarısız: ": "JWK→PEM conversion failed: ",
    "Modülüs türetme başarısız: ": "Modulus recovery failed: ",
    "Geçersiz CSRF deseni: ": "Invalid CSRF pattern: ",
    "geçersiz regex: ": "invalid regex: ",
    "Geçersiz ya da yasak header adı: ": "Invalid or forbidden header name: ",
    "Bilinmeyen kontrol: ": "Unknown check: ",
    "Scope okunamadı: ": "Could not read the scope: ",
    "http(s) URL olmalı: ": "Must be an http(s) URL: ",
}
_ERR_RE = (
    (re.compile(r"^Toplam istek sayısı (\d+), üst sınır (\d+)\. "
                r"Payload listelerini küçültün\.$"),
     r"Total requests \1, limit \2. Reduce your payload lists."),
    (re.compile(r"^repeat en çok (\d+) olabilir$"), r"repeat can be at most \1"),
)


def _translate_detail(detail: str) -> str:
    if detail in _ERR_EN:
        return _ERR_EN[detail]
    for tr_pre, en_pre in _ERR_EN_PREFIX.items():
        if detail.startswith(tr_pre):
            return en_pre + detail[len(tr_pre):]
    for rx, repl in _ERR_RE:
        if rx.match(detail):
            return rx.sub(repl, detail)
    return detail  # unknown/deep messages are left as-is


@app.exception_handler(HTTPException)
async def _localized_http_exception(request: Request, exc: HTTPException):
    detail = exc.detail
    if isinstance(detail, str) and request.cookies.get("lang") == "en":
        detail = _translate_detail(detail)
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": detail},
        headers=getattr(exc, "headers", None),
    )


# ---------------------------------------------------------------------------
# Browser (equivalent of Burp's "Open Browser")
# ---------------------------------------------------------------------------
class BrowserOpenIn(BaseModel):
    url: Optional[str] = None


@app.post("/api/browser/open")
def api_browser_open(b: Optional[BrowserOpenIn] = None):
    """Open Browser. Optional JSON body ``{"url": "https://..."}`` (http/https only)
    opens that page instead of ``about:blank``; no body keeps the button's behaviour."""
    port = int(os.environ.get("PROXY_PORT", "8080"))
    url = b.url if b else None
    try:
        browser.check_url(url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    try:
        return browser.open_browser(proxy_port=port, url=url)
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


@app.get("/api/agent-browser")
def api_agent_browser_list():
    return {"sessions": agentbrowser.manager.list(), "browser": browser.find_browser()}


@app.post("/api/agent-browser/open")
def api_agent_browser_open(b: AgentOpenIn):
    port = config.agent_proxy_port()
    if not _proxy_listening(port):
        raise HTTPException(409, f"The agent browser runs through Blackwall's own agent proxy listener (AGENT_PROXY_PORT, "
                                 f"default proxy port + 1), but nothing listens on 127.0.0.1:{port}.")
    if b.session_from_flow_id is not None and not b.url:
        raise HTTPException(400, "session_from_flow_id needs a url (on the same origin as the flow)")
    u = _agent_url(b.url) if b.url else None    # validates scheme, scope, loopback / own UI
    vp = (b.width, b.height) if b.width and b.height else None
    if b.session_from_flow_id is None:
        return _agent(lambda: agentbrowser.manager.open(b.name, b.url, f"127.0.0.1:{port}", vp))
    origin, cookies, skipped, insecure = _handoff_cookies(b.session_from_flow_id, u)
    out = _agent(lambda: agentbrowser.manager.open(b.name, b.url, f"127.0.0.1:{port}", vp, (origin, cookies)))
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


@app.post("/api/agent-browser/nav")
def api_agent_browser_nav(b: AgentNavIn):
    _agent_url(b.url)    # validates scheme, scope, loopback / own UI
    return _agent(lambda: agentbrowser.manager.get(b.name).nav(b.url))


@app.post("/api/agent-browser/eval")
def api_agent_browser_eval(b: AgentEvalIn):
    def run():
        s = agentbrowser.manager.get(b.name)
        out = {"value": s.evaluate(b.expression, b.frame, b.timeout_s)}
        dialogs = s.take_dialogs()
        if dialogs:
            out["dialogs"] = dialogs
        return out
    return _agent(run)


@app.post("/api/agent-browser/click")
def api_agent_browser_click(b: AgentClickIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).click(b.selector, b.text, b.x, b.y, b.double))


@app.post("/api/agent-browser/type")
def api_agent_browser_type(b: AgentTypeIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).type(b.text, b.selector, b.clear, b.submit))


@app.post("/api/agent-browser/key")
def api_agent_browser_key(b: AgentKeyIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).key(b.key))


@app.post("/api/agent-browser/screenshot")
def api_agent_browser_screenshot(b: AgentShotIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).screenshot(b.width, b.height, b.full_page))


@app.post("/api/agent-browser/text")
def api_agent_browser_text(b: AgentTextIn):
    return _agent(lambda: agentbrowser.manager.get(b.name).text(b.selector, b.max_chars, b.frame))


@app.post("/api/agent-browser/forget")
def api_agent_browser_forget(b: AgentNameIn):
    """Close the session AND delete its persistent profile (saved logins/cookies)."""
    return _agent(lambda: agentbrowser.manager.forget(b.name))


@app.post("/api/agent-browser/close")
def api_agent_browser_close(b: AgentNameIn):
    return agentbrowser.manager.close(b.name)


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------
def _csv(v: Optional[str]) -> Optional[list[str]]:
    items = [x.strip() for x in (v or "").split(",") if x.strip()]
    return items or None


@app.get("/api/flows")
def api_flows(
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    q: Optional[str] = None,
    body_q: Optional[str] = None,
    methods: Optional[str] = None,
    status: Optional[str] = None,
    sources: Optional[str] = None,
    exclude_sources: Optional[str] = None,
    hide_static: bool = False,
    scope_only: bool = False,
    params_only: bool = False,
    highlighted_only: bool = False,
    host: Optional[str] = None,
    port: Optional[int] = Query(None, ge=1, le=65535),
    path_prefix: Optional[str] = None,
    after_id: Optional[int] = Query(None, ge=0),
    exclude: list[str] = Query(default=[]),
):
    host_filter = None
    if scope_only:
        cfg = config.load()
        if cfg["allowed_hosts"]:
            host_filter = lambda h: config.host_in_scope(h, {**cfg, "scope_enabled": True})  # noqa: E731
    agent = bool(netguard.agent_ctx.get())
    if agent:                          # an agent lists only flows of hosts in its strict scope
        cfg_a, ui_filter = config.load(), host_filter
        host_filter = lambda h: (config.host_in_strict_scope(h, cfg_a)  # noqa: E731
                                 and (ui_filter is None or ui_filter(h)))
    conn = db.connect()
    try:
        # an agent searches what it is shown (password values masked), never the stored value:
        # otherwise body_q / q would be an oracle for a masked password
        flows = db.list_flows(
            conn, limit=limit, offset=offset, q=q, body_q=body_q, methods=_csv(methods),
            status=_csv(status), sources=_csv(sources), exclude_sources=_csv(exclude_sources),
            hide_static=hide_static,
            params_only=params_only, highlighted_only=highlighted_only, host_filter=host_filter,
            host=host, port=port, path_prefix=path_prefix, after_id=after_id, exclude=exclude,
            mask_body=agentpolicy.search_text if agent else None,
            mask_url=agentpolicy.mask_url if agent else None,
            mask_headers=agentpolicy.search_headers if agent else None,
            row_filter=_agent_may_read_flow if agent else None)
    finally:
        conn.close()
    hidden = _oast_hidden_for_caller()
    if hidden:         # a proof replay carrying a fresh OAST label stays out of an agent's History until it is verified
        flows = [f for f in flows if not _oast_is_hidden(hidden, json.dumps(f, default=str))]
    if agent:          # password values in a URL query are masked for an agent (History keeps them)
        flows = [agentpolicy.mask_flow_url(f) for f in flows]
    return {"flows": flows}


@app.get("/api/coverage")
def api_coverage(host: Optional[str] = None, untested_only: bool = False,
                 limit: int = Query(coverage.DEFAULT_LIMIT, ge=1, le=coverage.MAX_LIMIT),
                 include_options: bool = False, offset: int = Query(0, ge=0)):
    """Endpoints seen in History and the kinds of test requests sent to each (see blackwall/coverage.py).
    OPTIONS endpoints (CORS preflights) only with ``include_options``; ``summary.options_excluded`` counts them.
    An agent sees only hosts of its strict scope: rows, counts and the window alike (``_agent_may_read``)."""
    agent = bool(netguard.agent_ctx.get())
    hidden = _oast_hidden_for_caller()
    conn = db.connect()
    try:
        return coverage.build(conn, host=host, untested_only=untested_only, limit=limit,
                              include_options=include_options, offset=offset, host_filter=_agent_may_read if agent else None,
                              row_filter=_agent_may_read_flow if agent else None,
                              hide=(lambda text: _oast_is_hidden(hidden, text)) if hidden else None)
    finally:
        conn.close()


class Annotation(BaseModel):
    highlight: Optional[str] = None   # red | orange | yellow | green | blue | purple | None
    note: Optional[str] = None


HIGHLIGHTS = {"red", "orange", "yellow", "green", "blue", "purple"}


@app.post("/api/flows/{flow_id}/annotate")
def api_flow_annotate(flow_id: int, a: Annotation):
    if a.highlight and a.highlight not in HIGHLIGHTS:
        raise HTTPException(400, "Geçersiz renk")
    conn = db.connect()
    try:
        if not db.annotate_flow(conn, flow_id, a.highlight, (a.note or "")[:2000]):
            raise HTTPException(404, "Akış bulunamadı")
    finally:
        conn.close()
    return {"ok": True}


@app.get("/api/flows/{flow_id}")
def api_flow(flow_id: int):
    conn = db.connect()
    try:
        flow = db.get_flow(conn, flow_id)
    finally:
        conn.close()
    if flow is None or not _agent_may_read_flow(flow):     # out of an agent's scope: as if absent
        raise HTTPException(404, "Akış bulunamadı")
    hidden = _oast_hidden_for_caller()
    if hidden and _oast_is_hidden(hidden, json.dumps(flow, default=str)):
        raise HTTPException(404, "Akış bulunamadı")
    if netguard.agent_ctx.get():       # an agent never reads a password the user typed (body, URL query, Referer /
        # Location; History keeps it)
        flow = agentpolicy.mask_flow(flow)
    return flow


@app.delete("/api/flows")
def api_clear():
    conn = db.connect()
    try:
        db.clear_flows(conn)
    finally:
        conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Scope (bug-bounty allow-list) + global (researcher) headers
# ---------------------------------------------------------------------------
class ScopeConfig(BaseModel):
    scope_enabled: Optional[bool] = None
    allowed_hosts: object = None       # list[str] or a comma/space-separated string
    excluded_hosts: object = None      # same; wins over allowed_hosts
    global_headers: Optional[list] = None
    rate_limit: Optional[dict] = None   # {enabled, rps, exempt_hosts, per_host}


@app.get("/api/scope")
def api_scope_get():
    cfg = config.load()
    if netguard.agent_ctx.get():     # an agent reads scope, not the upstream proxy's credentials
        cfg = dict(cfg, network=dict(cfg.get("network") or {}, upstream_auth="[hidden]"))
    return cfg


@app.post("/api/scope")
def api_scope_set(cfg: ScopeConfig):
    data = dict(config.load())
    if cfg.scope_enabled is not None:
        data["scope_enabled"] = cfg.scope_enabled
    if cfg.allowed_hosts is not None:
        data["allowed_hosts"] = cfg.allowed_hosts
    if cfg.excluded_hosts is not None:
        data["excluded_hosts"] = cfg.excluded_hosts
    if cfg.rate_limit is not None:
        data["rate_limit"] = dict(data["rate_limit"], **cfg.rate_limit)
    if cfg.global_headers is not None:
        data["global_headers"] = cfg.global_headers
    return config.save(data)


class ScopeImport(BaseModel):
    text: str
    apply: bool = False          # False: preview only
    replace: bool = False        # True: replace the lists instead of adding to them


@app.post("/api/scope/import")
def api_scope_import(body: ScopeImport):
    if not body.text.strip():
        raise HTTPException(400, "Scope metni boş")
    try:
        parsed = h1scope.parse(body.text)
    except (ValueError, csv_Error) as exc:
        raise HTTPException(400, f"Scope okunamadı: {exc}")
    if body.apply:
        if not parsed["allowed"] and not parsed["excluded"]:
            raise HTTPException(400, "İçe alınacak web varlığı yok")
        parsed["config"] = config.save(h1scope.merge(config.load(), parsed, body.replace))
    return parsed


# ---------------------------------------------------------------------------
# Repeater
# ---------------------------------------------------------------------------
class RepeaterRequest(BaseModel):
    # Either a raw request (Burp-style editor: request line + headers + body) with a
    # connection target, or the structured method/url/headers form (MCP, old clients).
    raw: Optional[str] = None
    target: Optional[str] = None          # "https://host[:port]"; Host header if empty
    method: str = "GET"
    url: Optional[str] = None
    # Headers as [[name, value], ...]; the same header may appear multiple times.
    headers: list[tuple[str, str]] = Field(default_factory=list)
    body_text: Optional[str] = None
    body_base64: Optional[str] = None
    # Server certificate verification (usually disabled for pentest targets).
    verify_tls: bool = False
    follow_redirects: bool = False
    http2: bool = False                   # negotiate HTTP/2 (ALPN h2) on https targets
    # Burp's "Update Content-Length". Off: the Content-Length header is sent as written.
    update_content_length: bool = True
    # Apply the cookie jar to this request. None: follow the global setting (Session > Cookie jar).
    use_jar: Optional[bool] = None
    timeout: float = 30.0
    # AGENT calls only (ignored for a human): the Host header / absolute-form request line may name a host outside
    # the scope (Host header injection test; audited). Excluded, loopback, Blackwall's own and internal names stay
    # refused whatever this says (hostguard).
    allow_foreign_host: bool = False


def _agent_names_or_403(names: list, connect: str) -> Optional["hostguard.Verdict"]:
    """An agent request's addressed names (hostguard), judged before anything is sent: HTTP 403 when refused (the
    agent policy audits it as blocked-scope). None for a human."""
    v = hostguard.check(names, connect, audit=False)
    if v is not None and v.refused:
        raise HTTPException(403, v.refused)
    return v


def _host_info(pre: Optional["hostguard.Verdict"]) -> dict:
    """The result fields for the names the request (as really sent) addressed: foreign_host / virtual_host."""
    v = hostguard.last() or pre
    return v.info() if v is not None and not v.refused else {}


def _repeater_target(target: Optional[str], headers: list) -> tuple[str, str, int]:
    """(scheme, host, port) to connect to: the target field, else the Host header (https)."""
    tgt = (target or "").strip()
    if tgt:
        scheme = "http" if tgt.lower().startswith("http://") else "https"
        host, port = tools.clean_host(tgt)
    else:
        scheme, (host, port) = "https", tools.clean_host(tools.host_header(headers))
    if not host:
        raise ValueError("no target: fill in the target or a Host header")
    return scheme, host, port or (443 if scheme == "https" else 80)


def _raw_loose_headers(raw_text: str) -> list[tuple[str, str]]:
    """The header lines of an editor text, parsed loosely (name: value), for the connect-target rule."""
    return [(k.strip(), v.strip()) for k, c, v in
            (h.partition(":") for h in raw_text.replace("\r\n", "\n").split("\n\n", 1)[0].split("\n")[1:])
            if c]


def _repeater_send_verbatim(reqdata: "RepeaterRequest", reasons: list[str]) -> dict:
    """Send the editor text byte for byte (rawrequest) and record it in History."""
    line = reqdata.raw.replace("\r\n", "\n").lstrip("\n").split("\n", 1)[0]
    parts = line.split()
    if len(parts) < 2:
        raise HTTPException(400, f"invalid request line: {line!r} (expected 'METHOD target [HTTP/x]')")
    method, target = parts[0], parts[1]
    loose = _raw_loose_headers(reqdata.raw)
    try:
        scheme, host, port = _repeater_target(reqdata.target, loose)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _require_scope(host)
    text = config.inject_into_raw_text(reqdata.raw)           # global (researcher) headers
    wire = rawrequest.build_wire(text, reqdata.update_content_length)
    pre = _agent_names_or_403(hostguard.wire_names(wire), host)
    hostguard.clear_last()
    notes = ["sent verbatim over a socket — " + "; ".join(reasons),
             "this mode does not apply session rules, cookie jar, plugins, upstream proxy or redirects"]
    started = time.time()
    error: Optional[str] = None
    data = b""
    try:
        data = rawrequest.send(host, port, scheme == "https", wire, timeout=reqdata.timeout,
                               head_request=method.upper() == "HEAD", notes=notes)
        if not data:
            error = "no response (connection closed or timed out)"
    except OSError as exc:
        error = f"{type(exc).__name__}: {exc}"
    duration_ms = (time.time() - started) * 1000.0
    version, status, reason, resp_headers, resp_body = rawrequest.parse_response(data)
    head, _, body = wire.partition(b"\r\n\r\n")
    sent_headers = [(k.strip(), v.strip()) for k, c, v in
                    (h.partition(":") for h in head.decode("latin-1").split("\r\n")[1:]) if c]
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    origin = f"{scheme}://{host}" + ("" if default else f":{port}")
    conn = db.connect()
    try:
        flow_id = db.insert_flow(
            conn, source="repeater", method=method.upper(), scheme=scheme, host=host, port=port,
            path=target, url=(origin + target) if target.startswith("/") else target,
            http_version=version, req_headers=sent_headers, req_body=body or None,
            status_code=status, reason=reason, resp_headers=resp_headers if data else None,
            resp_body=resp_body if data else None, duration_ms=duration_ms, error=error,
        )
        detail = db.get_flow(conn, flow_id)
    finally:
        conn.close()
    detail["session_notes"] = notes
    detail["sent_raw"] = wire.decode("latin-1")
    detail["verbatim"] = True
    detail.update(_host_info(pre))
    return detail


def _repeater_from_raw(raw: str, target: Optional[str]) -> tuple[str, str, list, Optional[bytes]]:
    """Parse a raw request + target into (method, url, headers, body)."""
    method, path, headers, body = tools.parse_request(raw)
    scheme, host, port = _repeater_target(target, headers)
    url = tools.resolve_url(scheme, host, port, path)
    body = httpsend.expand_bytes(httpsend.fix_multipart_crlf(headers, body))
    return method, url, headers, (body or None)


def _structured_as_raw(method: str, url: str, headers: list, body: Optional[bytes]) -> Optional[str]:
    """Editor text for a structured Repeater call (None: not representable, e.g. binary body
    or an unusable URL), so rawrequest.raw_reasons can judge it like a hand-typed request."""
    try:
        u = httpx.URL(url)
        text = (body or b"").decode("utf-8")
    except Exception:  # noqa: BLE001
        return None
    if u.scheme not in ("http", "https") or not u.host:
        return None
    target = u.raw_path.decode("ascii") or "/"
    lines = [f"{method.upper()} {target} HTTP/1.1"]
    if not any(k.lower() == "host" for k, _ in headers):
        lines.append(f"Host: {u.netloc.decode('ascii')}")
    lines += [f"{k}: {v}" for k, v in headers]
    return "\n".join(lines) + "\n\n" + text


def _repeater_plan(reqdata: "RepeaterRequest") -> dict:
    """How ``api_repeater_send`` will send this call (one decision, shared with the agent policy):
    ``{"verbatim": True, "reasons": [...], "reqdata": <effective request>}`` for the byte-for-byte path, else
    ``{"verbatim": False, "method", "url", "headers", "body"}``. Raises HTTPException(400) like the endpoint."""
    if reqdata.raw is not None:
        reasons = rawrequest.raw_reasons(reqdata.raw, reqdata.update_content_length)
        if reasons and reqdata.http2:
            raise HTTPException(400, "HTTP/2 cannot carry this request as written ("
                                + "; ".join(reasons) + "). Use the Raw tab (HTTP/2, malformed) instead.")
        if reasons:
            return {"verbatim": True, "reasons": reasons, "reqdata": reqdata}
        try:
            method, url, headers, body = _repeater_from_raw(reqdata.raw, reqdata.target)
        except (ValueError, httpx.InvalidURL) as exc:
            raise HTTPException(400, str(exc))
    else:
        if not reqdata.url:
            raise HTTPException(400, "url or raw is required")
        method, url = reqdata.method, reqdata.url
        if reqdata.body_base64 is not None:
            body = base64.b64decode(reqdata.body_base64)
        elif reqdata.body_text is not None:
            body = reqdata.body_text.encode("utf-8")
        else:
            body = None
        headers = list(reqdata.headers)
        # Same decision as the raw editor: whatever h11 would refuse or rewrite (double Host,
        # absolute-form target, Transfer-Encoding, ...) goes down the byte-for-byte path.
        raw_text = _structured_as_raw(method, url, headers, body)
        if raw_text is not None:
            reasons = rawrequest.raw_reasons(raw_text, reqdata.update_content_length)
            if reasons and reqdata.http2:
                raise HTTPException(400, "HTTP/2 cannot carry this request as written ("
                                    + "; ".join(reasons) + "). Use the Raw tab (HTTP/2, malformed) instead.")
            if reasons:
                pu = httpx.URL(url)
                origin = f"{pu.scheme}://{pu.netloc.decode('ascii')}"
                return {"verbatim": True, "reasons": reasons,
                        "reqdata": reqdata.model_copy(update={"raw": raw_text, "target": origin})}
    return {"verbatim": False, "method": method, "url": url, "headers": headers, "body": body}


@app.post("/api/repeater/send")
def api_repeater_send(reqdata: RepeaterRequest):
    # an agent's allow_foreign_host for this send; else what the caller set (a proof replay: the replayed flow's names)
    tok = hostguard.permit(True) if reqdata.allow_foreign_host and netguard.agent_ctx.get() else None
    try:
        return _repeater_send(reqdata)
    finally:
        if tok is not None:
            hostguard.reset(tok)


def _repeater_send(reqdata: RepeaterRequest):
    plan = _repeater_plan(reqdata)
    if plan["verbatim"]:
        return _repeater_send_verbatim(plan["reqdata"], plan["reasons"])
    method, url, headers, body = plan["method"], plan["url"], plan["headers"], plan["body"]

    try:
        parsed = httpx.URL(url)
    except httpx.InvalidURL as exc:
        raise HTTPException(400, f"invalid URL: {exc}")
    _require_scope(parsed.host or "")
    pre = _agent_names_or_403(hostguard.header_names(method, httpsend.raw_target(url).decode("ascii", "replace"),
                                                     headers), parsed.host or "")
    hostguard.clear_last()

    notes: list[str] = []
    if reqdata.http2:
        headers, dropped = httpsend.strip_h2_headers(headers)
        if dropped:
            notes.append("HTTP/2: dropped connection-specific headers: " + ", ".join(dropped))

    started = time.time()
    error: Optional[str] = None
    resp: Optional[httpx.Response] = None
    sent_raw: Optional[str] = None
    sent_url = url
    try:
        with httpx.Client(
            verify=reqdata.verify_tls,
            follow_redirects=reqdata.follow_redirects,
            max_redirects=netguard.max_redirects(),
            timeout=reqdata.timeout,
            http2=reqdata.http2,
            event_hooks={"request": [_scope_hook]},
        ) as client:
            # Same send path as Intruder (CL recomputed), plus session rules
            # (cookie jar / macros) when configured for Repeater.
            resp, sent_req, sent_raw, send_notes = session.send_sync(
                client, tool="repeater", method=method, url=url,
                headers=headers, body=body, follow_redirects=reqdata.follow_redirects,
                verify_tls=reqdata.verify_tls, jar=reqdata.use_jar,
            )
            notes += send_notes
            if resp.extensions.get("bw_stream_note"):
                notes.append(resp.extensions["bw_stream_note"])
            # Record what was really sent (global headers, session rules, plugins).
            headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in sent_req.headers.raw]
            body = sent_req.content or None
            sent_url = str(sent_req.url)
            parsed = sent_req.url
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    duration_ms = (time.time() - started) * 1000.0

    conn = db.connect()
    try:
        flow_id = db.insert_flow(
            conn,
            source="repeater",
            method=method.upper(),
            scheme=parsed.scheme or "http",
            host=parsed.host or "",
            port=parsed.port or (443 if parsed.scheme == "https" else 80),
            path=httpsend.raw_target(sent_url).decode("ascii"),
            url=sent_url,
            http_version=resp.http_version if resp is not None else None,
            req_headers=headers,
            req_body=body,
            status_code=resp.status_code if resp is not None else None,
            reason=resp.reason_phrase if resp is not None else None,
            # multi_items: keep repeated headers (Set-Cookie) as separate lines.
            resp_headers=list(resp.headers.multi_items()) if resp is not None else None,
            resp_body=resp.content if resp is not None else None,
            duration_ms=duration_ms,
            error=error,
        )
        detail = db.get_flow(conn, flow_id)
    finally:
        conn.close()
    detail["session_notes"] = notes
    detail["sent_raw"] = sent_raw
    detail.update(_host_info(pre))
    return detail


class McpDiscover(BaseModel):
    endpoint: str                          # e.g. https://lab.example/mcp
    headers: list[tuple[str, str]] = Field(default_factory=list)   # e.g. Authorization
    verify_tls: bool = False
    timeout: float = 20.0


@app.post("/api/mcp/discover")
def api_mcp_discover(body: McpDiscover):
    url = httpx.URL(body.endpoint.strip())
    if url.scheme not in ("http", "https") or not url.host:
        raise HTTPException(400, "endpoint must be an http(s) URL, e.g. https://target/mcp")
    _require_scope(url.host)
    return mcpclient.discover(str(url), [(k, v) for k, v in body.headers if k.strip()],
                              verify_tls=body.verify_tls, timeout=body.timeout)


# ---------------------------------------------------------------------------
# PoC generators: CSRF, clickjacking, exploit server
# ---------------------------------------------------------------------------
class CsrfPocIn(BaseModel):
    flow_id: int
    fields: Optional[list[tuple[str, str]]] = None   # None: parsed from the request
    method: str = "auto"
    encoding: str = "auto"
    delivery: str = "form"
    auto_submit: bool = True
    action: str = ""
    prestep_url: str = ""
    referrer: str = ""
    referrer_query: str = ""


@app.post("/api/poc/csrf")
def api_poc_csrf(body: CsrfPocIn):
    conn = db.connect()
    try:
        r = db.get_flow_raw(conn, body.flow_id)
    finally:
        conn.close()
    if r is None:
        raise HTTPException(404, "Akış bulunamadı")
    headers = json.loads(r["req_headers"]) if r["req_headers"] else []
    req = pocgen.parse_request(r["method"], r["url"], [(k, v) for k, v in headers], r["req_body"])
    try:
        out = pocgen.csrf_poc(req, fields=[list(f) for f in body.fields] if body.fields is not None else None,
                              method=body.method, encoding=body.encoding, delivery=body.delivery,
                              auto_submit=body.auto_submit, action=body.action,
                              prestep_url=body.prestep_url.strip(), referrer=body.referrer,
                              referrer_query=body.referrer_query)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    out["url"] = req["url"]
    return out


class ClickjackIn(BaseModel):
    url: str
    decoys: list[dict] = Field(default_factory=lambda: [{"text": "Click me", "top": 300, "left": 60}])
    width: int = 1000
    height: int = 700
    opacity: float = 0.1
    sandbox: bool = False


@app.post("/api/poc/clickjacking")
def api_poc_clickjacking(body: ClickjackIn):
    try:
        return pocgen.clickjacking_poc(body.url.strip(), decoys=body.decoys, width=body.width,
                                       height=body.height, opacity=body.opacity, sandbox=body.sandbox)
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc))


class ExploitIn(BaseModel):
    server: str                       # https://exploit-....exploit-server.net
    html: str
    head: str = pocgen.DEFAULT_HEAD
    path: str = "/exploit"
    action: str = "STORE"
    verify_tls: bool = False


@app.post("/api/poc/exploit-server")
def api_poc_exploit_server(body: ExploitIn):
    try:
        u = httpx.URL(body.server.strip())
    except Exception:  # noqa: BLE001
        raise HTTPException(400, "exploit server must be an http(s) URL")
    if u.scheme not in ("http", "https") or not u.host:
        raise HTTPException(400, "exploit server must be an http(s) URL")
    _require_scope(u.host)
    try:
        return pocgen.send_to_exploit_server(body.server, html_body=body.html, head=body.head,
                                             path=body.path, action=body.action, verify_tls=body.verify_tls)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except config.OutOfScope as exc:
        raise HTTPException(403, str(exc))
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"{type(exc).__name__}: {exc}")


@app.get("/api/payload-lists")
def api_payload_lists():
    return {"lists": payloads.builtin_lists()}


@app.get("/api/payload-lists/{name}")
def api_payload_list(name: str, collab: str = "", domain: str = ""):
    """``collab`` / ``domain`` fill the ``{{collab}}`` / ``{{domain}}`` placeholders of a list."""
    try:
        items = payloads.builtin_list(name)
        if collab or domain:
            items = [i.replace("{{collab}}", collab or "{{collab}}").replace("{{domain}}", domain or "{{domain}}")
                     for i in items]
        return {"name": name, "items": items}
    except ValueError as exc:
        raise HTTPException(404, str(exc))


# ---------------------------------------------------------------------------
# WebSocket Repeater — new connections with an edited handshake
# ---------------------------------------------------------------------------
WS_REPEATER: dict[str, "wsclient.WsSession"] = {}


class WsRepOpen(BaseModel):
    url: str                                      # ws(s):// or http(s)://
    headers: list[tuple[str, str]] = Field(default_factory=list)
    timeout: float = 15.0


class WsRepSend(BaseModel):
    text: Optional[str] = None
    base64: Optional[str] = None


def _wsrep(sid: str) -> "wsclient.WsSession":
    s = WS_REPEATER.get(sid)
    if s is None:
        raise HTTPException(404, "WebSocket session not found")
    return s


@app.post("/api/wsrep/open")
def api_wsrep_open(body: WsRepOpen):
    try:
        host, port, tls, target_ = wsclient.parse_url(body.url)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _require_scope(host)
    headers = config.apply_to_pairs([(k, v) for k, v in body.headers if k.strip()])
    sess = wsclient.WsSession(body.url, headers, timeout=max(1.0, min(body.timeout, 60.0)))
    started = time.time()
    sess.connect()
    # Keep the most recent sessions only.
    for old in sorted(WS_REPEATER.values(), key=lambda x: x.created)[:-19]:
        old.close()
        WS_REPEATER.pop(old.id, None)
    WS_REPEATER[sess.id] = sess
    head = sess.handshake_raw.decode("latin-1").split("\r\n")
    conn = db.connect()
    try:
        db.insert_flow(
            conn, source="ws-repeater", method="GET", scheme="https" if tls else "http", host=host, port=port,
            path=target_, url=("https" if tls else "http") + f"://{host}:{port}{target_}", http_version="HTTP/1.1",
            req_headers=[(k.strip(), v.strip()) for k, c, v in (h.partition(":") for h in head[1:]) if c],
            req_body=None, status_code=sess.status, reason=None,
            resp_headers=sess.response_headers or None, resp_body=None,
            duration_ms=(time.time() - started) * 1000.0, error=sess.error)
    finally:
        conn.close()
    return sess.summary()


@app.post("/api/wsrep/{sid}/send")
def api_wsrep_send(sid: str, body: WsRepSend):
    sess = _wsrep(sid)
    try:
        if body.base64 is not None:
            sess.send(base64.b64decode(body.base64), binary=True)
        else:
            sess.send(body.text or "")
    except (ConnectionError, OSError, binascii.Error, ValueError) as exc:
        raise HTTPException(409, f"{type(exc).__name__}: {exc}")
    return {"ok": True}


@app.get("/api/wsrep/{sid}")
def api_wsrep_get(sid: str, since: int = 0):
    return _wsrep(sid).summary(max(0, since))


@app.post("/api/wsrep/{sid}/close")
def api_wsrep_close(sid: str):
    sess = _wsrep(sid)
    sess.close()
    return sess.summary()


# Repeater tabs are kept in the DB (and so in .bwproj project files), like Burp.
REPEATER_TABS_MAX = 16 * 1024 * 1024     # bytes of JSON


class RepeaterTabs(BaseModel):
    tabs: list[dict] = Field(default_factory=list)
    active_id: Optional[int] = None
    seq: int = 0


@app.get("/api/repeater/tabs")
def api_repeater_tabs_get():
    conn = db.connect()
    try:
        return db.get_ui_state(conn, "repeater") or {"tabs": [], "active_id": None, "seq": 0}
    finally:
        conn.close()


@app.put("/api/repeater/tabs")
def api_repeater_tabs_put(state: RepeaterTabs):
    data = state.model_dump()
    if len(json.dumps(data, ensure_ascii=False).encode("utf-8")) > REPEATER_TABS_MAX:
        raise HTTPException(413, "Repeater tabs are too large to store")
    conn = db.connect()
    try:
        db.set_ui_state(conn, "repeater", data)
    finally:
        conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Match & Replace + session handling (cookie jar, macros, session rules)
# ---------------------------------------------------------------------------
class RuleList(BaseModel):
    rules: list = Field(default_factory=list)


@app.get("/api/match-replace")
def api_mr_get():
    return {"rules": config.load()["match_replace"]}


@app.post("/api/match-replace")
def api_mr_set(body: RuleList):
    try:
        rules = matchreplace.normalize_rules(body.rules, strict=True)
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz kural: {exc}")
    data = dict(config.load())
    data["match_replace"] = rules
    return {"rules": config.save(data)["match_replace"]}


class SessionSettings(BaseModel):
    cookie_jar: Optional[dict] = None
    rules: Optional[list] = None


@app.get("/api/session")
def api_session_get():
    return config.load()["session"]


@app.post("/api/session")
def api_session_set(body: SessionSettings):
    cur = dict(config.load()["session"])
    if body.cookie_jar is not None:
        cur["cookie_jar"] = body.cookie_jar
    if body.rules is not None:
        cur["rules"] = body.rules
    try:
        cur = session.normalize_settings(cur, strict=True)
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz kural: {exc}")
    data = dict(config.load())
    data["session"] = cur
    return config.save(data)["session"]


@app.get("/api/cookies")
def api_cookies():
    conn = db.connect()
    try:
        return {"cookies": db.jar_list(conn)}
    finally:
        conn.close()


class CookieIn(BaseModel):
    domain: str
    name: str
    value: str = ""
    path: str = "/"
    host_only: bool = True


@app.post("/api/cookies")
def api_cookie_set(c: CookieIn):
    if not c.domain.strip() or not c.name.strip():
        raise HTTPException(400, "domain ve name gerekli")
    conn = db.connect()
    try:
        db.jar_upsert(conn, {"domain": c.domain.strip().lower().lstrip("."), "name": c.name.strip(),
                             "value": c.value, "path": c.path or "/", "host_only": c.host_only,
                             "expires": None})
    finally:
        conn.close()
    return {"ok": True}


@app.delete("/api/cookies")
def api_cookies_clear(cookie_id: Optional[int] = None):
    conn = db.connect()
    try:
        return {"deleted": db.jar_delete(conn, cookie_id)}
    finally:
        conn.close()


class MacroIn(BaseModel):
    name: str = "macro"
    steps: list = Field(default_factory=list)


def _macro_clean(m: MacroIn) -> dict:
    try:
        macro = session.normalize_macro(m.model_dump())
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz makro: {exc}")
    if not macro["steps"]:
        raise HTTPException(400, "Makroda en az bir adım olmalı")
    return macro


@app.get("/api/macros")
def api_macros():
    conn = db.connect()
    try:
        return {"macros": db.macro_list(conn)}
    finally:
        conn.close()


@app.post("/api/macros")
def api_macro_create(m: MacroIn):
    macro = _macro_clean(m)
    conn = db.connect()
    try:
        return db.macro_get(conn, db.macro_save(conn, macro))
    finally:
        conn.close()


@app.put("/api/macros/{macro_id}")
def api_macro_update(macro_id: int, m: MacroIn):
    macro = _macro_clean(m)
    conn = db.connect()
    try:
        if db.macro_get(conn, macro_id) is None:
            raise HTTPException(404, "Makro bulunamadı")
        db.macro_save(conn, macro, macro_id)
        return db.macro_get(conn, macro_id)
    finally:
        conn.close()


@app.delete("/api/macros/{macro_id}")
def api_macro_delete(macro_id: int):
    conn = db.connect()
    try:
        if not db.macro_delete(conn, macro_id):
            raise HTTPException(404, "Makro bulunamadı")
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/macros/{macro_id}/run")
async def api_macro_run(macro_id: int, target: Optional[str] = None):
    """Test a macro; ``target`` (host[:port]) stands in for {{host}}."""
    conn = db.connect()
    try:
        macro = db.macro_get(conn, macro_id)
    finally:
        conn.close()
    if macro is None:
        raise HTTPException(404, "Makro bulunamadı")
    target = (target or "").strip() or None
    if target:
        _require_scope(config.bare_host(target))
    return await asyncio.to_thread(session.run_macro, macro, target=target)


@app.get("/api/flows/{flow_id}/as-step")
def api_flow_as_step(flow_id: int):
    """A History flow as a macro step (raw request text + connection target)."""
    conn = db.connect()
    try:
        f = db.get_flow(conn, flow_id)
    finally:
        conn.close()
    if f is None:
        raise HTTPException(404, "Akış bulunamadı")
    lines = [f"{f['method']} {f['path']} HTTP/1.1"] + [f"{k}: {v}" for k, v in f["req_headers"]]
    body = (f.get("req_body") or {}).get("text") or ""
    return {"scheme": f["scheme"], "host": f["host"], "port": f["port"],
            "request_text": "\r\n".join(lines) + "\r\n\r\n" + body,
            "follow_redirects": False, "extracts": []}


# ---------------------------------------------------------------------------
# Target: site map, crawler, content discovery, engagement tools
# ---------------------------------------------------------------------------
TARGET_JOBS: dict[str, dict] = {}


@app.get("/api/sitemap")
def api_sitemap(host: Optional[str] = None):
    agent = bool(netguard.agent_ctx.get())
    conn = db.connect()
    try:
        if not agent:
            return target.sitemap(conn, host)
        # an agent sees only hosts in its strict scope: an out-of-scope host is answered exactly like a host
        # that has no data (its name and paths appear in no field)
        # a flow adds a node only when the agent may read it itself (get_flow / get_history: the host it was sent to
        # AND the name it addressed, Host header / :authority); a discovered link counts only when it was found in
        # such a flow's response
        readable: dict = {}

        def flow_ok(f: Optional[dict]) -> bool:
            # cached per sent-to host and the URL's text up to its path: the authority (where the URL's host is read)
            # ends at the first "/", so the same text names the same host
            key = (f["host"], "/".join(str(f.get("url") or "").split("/", 3)[:3])) if f else None
            if key not in readable:
                readable[key] = bool(f and f.get("host")) and _agent_may_read_flow(f)
            return readable[key]
        out = target.sitemap(conn, host if host and _agent_may_read(host) else None, flow_ok=flow_ok)
    finally:
        conn.close()
    return _agent_sitemap(out, host)


def _agent_sitemap(out: dict, host: Optional[str]) -> dict:
    hidden = _oast_hidden_for_caller()      # a proof's fresh OAST label stays hidden until it is verified
    out["hosts"] = [h for h in out["hosts"] if _agent_may_read(h["host"]) and not _oast_is_hidden(hidden, h["host"])]
    if host:
        nodes = out.get("nodes") if out.get("host") == host else []
        out["host"] = host
        out["nodes"] = [n for n in nodes or [] if not _oast_is_hidden(hidden, n.get("path"), *n.get("params", []))]
    return out


@app.get("/api/target/find")
def api_target_find(host: str, kind: str):
    conn = db.connect()
    try:
        return {"items": target.engagement(conn, host, kind)}
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    finally:
        conn.close()


@app.get("/api/target/wordlists")
def api_wordlists():
    return {"wordlists": target.wordlists()}


class CrawlIn(BaseModel):
    start_url: str
    max_pages: int = 200
    max_depth: int = 5
    concurrency: int = 4
    delay_ms: int = 0
    timeout: float = 15.0
    verify_tls: bool = False
    exclude: str = target.DEFAULT_EXCLUDE
    robots: bool = True                   # also queue the paths robots.txt lists (never at max_depth 0)
    fetch_resources: bool = False
    submit_get_forms: bool = False
    # Browser-powered crawl (headless Chromium through Blackwall's proxy).
    js: bool = False
    submit_post_forms: bool = False
    click: bool = True
    max_clicks: int = 15
    login_url: Optional[str] = None
    username: str = ""
    password: str = ""


class DiscoverIn(BaseModel):
    base_url: str
    wordlist: Optional[str] = "common"
    words: list[str] = Field(default_factory=list)     # custom words (added to the wordlist)
    extensions: list[str] = Field(default_factory=list)
    recursion: int = 0
    concurrency: int = 10
    delay_ms: int = 0
    timeout: float = 15.0
    verify_tls: bool = False
    robots: bool = True                   # fetch robots.txt and probe the paths it lists


def _target_url(url: str) -> httpx.URL:
    try:
        u = httpx.URL(url.strip())
    except Exception:  # noqa: BLE001
        raise HTTPException(400, "Geçersiz URL")
    if u.scheme not in ("http", "https") or not u.host:
        raise HTTPException(400, "Geçersiz URL")
    _require_scope(u.host)
    return u


def _new_job(kind: str, **fields) -> str:
    job_id = uuid.uuid4().hex[:12]
    if len(TARGET_JOBS) > 20:
        # only finished jobs are forgotten: a running job dropped from the table would keep sending while no
        # one could see, count (agent max_concurrent_jobs) or cancel it (token end)
        for jid, j in sorted(TARGET_JOBS.items(), key=lambda kv: kv[1]["created"])[:5]:
            if j["state"] != "running":
                TARGET_JOBS.pop(jid, None)
    TARGET_JOBS[job_id] = {"kind": kind, "created": time.time(), "state": "running", "done": 0,
                           "_next": 0.0, "_busy": 0, **fields}
    return job_id


async def _run_target_job(job: dict, coro) -> None:
    if job.get("agent"):
        # The task already runs with the caller's context (asyncio copies it), so the agent flag is set; it is
        # set again from the job itself, so an agent's job can never run with human rules (netguard: strict
        # scope + internal addresses at connect time; max redirects; History owner stays the caller's).
        netguard.agent_ctx.set(True)
    try:
        await coro
    except Exception as exc:  # noqa: BLE001
        job["state"] = "error"
        job["error"] = f"{type(exc).__name__}: {exc}"


@app.post("/api/target/crawl")
async def api_crawl(c: CrawlIn):
    u = _target_url(c.start_url)
    if c.exclude:
        try:
            re.compile(c.exclude)
        except re.error as exc:
            raise HTTPException(400, f"Geçersiz regex: {exc}")
    agent = bool(netguard.agent_ctx.get())
    exclude = c.exclude
    if agent:    # the agent rules (agentpolicy.crawl_refusal), again here: no browser crawl, no POST forms, page cap
        why = agentpolicy.crawl_refusal(c.model_dump())
        if why:
            raise HTTPException(400, why)
        exclude = agentpolicy.agent_crawl_exclude(c.exclude)     # the default exclusion always applies
    if c.js:
        return _start_js_crawl(c, u)
    job_id = _new_job(
        "crawl", start_url=str(u), max_pages=max(1, min(c.max_pages, 5000)),
        max_depth=max(0, min(c.max_depth, 20)), concurrency=max(1, min(c.concurrency, 20)),
        delay_ms=max(0, c.delay_ms), timeout=c.timeout, verify_tls=c.verify_tls, exclude=exclude,
        robots=c.robots, fetch_resources=c.fetch_resources, submit_get_forms=c.submit_get_forms,
        pages=[], queued=0, skipped=0)
    job = TARGET_JOBS[job_id]
    if agent:
        job["agent"] = True
    asyncio.create_task(_run_target_job(job, target.crawl(job)))
    return {"job_id": job_id}


def _proxy_listening(port: int) -> bool:
    import socket as _socket
    try:
        with _socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def _start_js_crawl(c: "CrawlIn", u: httpx.URL) -> dict:
    port = int(os.environ.get("PROXY_PORT", "8080"))
    if not _proxy_listening(port):
        raise HTTPException(409, f"The browser crawl runs through Blackwall's proxy, but nothing listens on 127.0.0.1:{port}.")
    if not browser.find_browser():
        raise HTTPException(404, "No Chromium/Chrome found on the system (install chromium or google-chrome).")
    if c.login_url:
        _require_scope(_target_url(c.login_url).host)
    job_id = _new_job(
        "crawl", engine="browser", start_url=str(u), max_pages=max(1, min(c.max_pages, 2000)),
        max_depth=max(0, min(c.max_depth, 20)), delay_ms=max(0, c.delay_ms), timeout=max(3.0, min(c.timeout, 60.0)),
        exclude=c.exclude, submit_post_forms=c.submit_post_forms, click=c.click,
        max_clicks=max(0, min(c.max_clicks, 50)), login_url=c.login_url or None,
        username=c.username, _password=c.password, pages=[], queued=0, skipped=0, log=[])
    job = TARGET_JOBS[job_id]
    asyncio.create_task(_run_target_job(job, asyncio.to_thread(jscrawl.crawl, job, f"http://127.0.0.1:{port}")))
    return {"job_id": job_id, "engine": "browser"}


@app.post("/api/target/discover")
async def api_discover(d: DiscoverIn):
    u = _target_url(d.base_url)
    path = u.path or "/"
    if not path.endswith("/"):
        # ".../file.ext" -> its directory; ".../dir" -> ".../dir/"
        path = path.rsplit("/", 1)[0] + "/" if "." in path.rsplit("/", 1)[-1] else path + "/"
    base = str(u.copy_with(path=path, query=None, fragment=None))
    try:
        words, exts = _discover_words(d)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    total = len(words) * len(exts)
    agent = bool(netguard.agent_ctx.get())
    if agent:    # the agent rules (agentpolicy.discover_refusal), again here: built-in lists, no recursion, caps
        why = agentpolicy.discover_refusal(d.model_dump(), words, exts)
        if why:
            raise HTTPException(400, why)
    if not words:
        raise HTTPException(400, "Kelime listesi boş")
    if total > MAX_REQUESTS:
        raise HTTPException(400, f"Toplam istek sayısı {total}, üst sınır {MAX_REQUESTS}. "
                                 "Payload listelerini küçültün.")
    job_id = _new_job(
        "discover", base_url=base, words=words, extensions=exts, recursion=max(0, min(d.recursion, 3)),
        concurrency=max(1, min(d.concurrency, 50)), delay_ms=max(0, d.delay_ms), timeout=d.timeout,
        verify_tls=d.verify_tls, robots=d.robots, total=total, hits=[], errors=[], baselines={})
    job = TARGET_JOBS[job_id]
    if agent:
        job["agent"] = True
    asyncio.create_task(_run_target_job(job, target.discover(job)))
    return {"job_id": job_id, "total": total}


def _discover_words(d: "DiscoverIn") -> tuple[list[str], list[str]]:
    """(words, extensions) a content discovery tries: the wordlist plus the extra words, deduplicated, and ""
    (no extension) first. The agent policy charges ``len(words) * len(exts)`` (+1 baseline) from this."""
    words: list[str] = []
    if d.wordlist:
        words += target.load_wordlist(d.wordlist)
    words += [w.strip().lstrip("/") for w in d.words if w.strip() and not w.startswith("#")]
    words = list(dict.fromkeys(words))
    exts = list(dict.fromkeys([""] + [e.strip().lstrip(".") for e in d.extensions if e.strip()]))
    return words, exts


@app.get("/api/target/job/{job_id}")
def api_target_job(job_id: str):
    job = TARGET_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    out = {k: v for k, v in job.items() if not k.startswith("_") and k != "words"}
    if job["kind"] == "discover":
        out["errors"] = job["errors"][-20:]
        out["error_count"] = len(job["errors"])
    if netguard.agent_ctx.get():     # (the policy lets an agent read only its own jobs) password query values masked
        names: set = set()           # in the page / hit URLs and in a hit's redirect Location
        for k in ("pages", "hits"):
            for col in ("url", "location") if k in out else ():
                out[k], got = agentpolicy.mask_rows_url(out.get(k), col)
                names.update(got)
        if names:
            out["masked_fields"] = sorted(names)
    return out


@app.post("/api/target/job/{job_id}/cancel")
def api_target_cancel(job_id: str):
    job = TARGET_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["state"] = "cancelled"
    return {"state": job["state"]}


# ---------------------------------------------------------------------------
# Issues (passive scanner; the active scanner adds to the same table)
# ---------------------------------------------------------------------------
@app.get("/api/issues")
def api_issues(request: Request, host: Optional[str] = None, include_fp: bool = False):
    lang = "en" if request.cookies.get("lang") == "en" else "tr"
    conn = db.connect()
    try:
        items = passive.list_issues(conn, lang, host, include_fp)
        upto = conn.execute("SELECT value FROM scan_meta WHERE key='passive_upto'").fetchone()
        last = conn.execute("SELECT MAX(id) AS m FROM flows").fetchone()["m"] or 0
    finally:
        conn.close()
    counts = {k: 0 for k in passive.SEV_ORDER}
    for it in items:
        counts[it["severity"]] = counts.get(it["severity"], 0) + 1
    return {"issues": items, "counts": counts, "scanned_upto": int(upto["value"]) if upto else 0,
            "last_flow": last, "passive": config.load()["scanner"]["passive"]}


@app.get("/api/issues/{issue_id}/h1-report")
def api_issue_h1_report(issue_id: int, lang: str = "en", redact: bool = True, download: bool = False):
    if lang not in ("en", "tr"):
        raise HTTPException(400, "lang en | tr")
    conn = db.connect()
    try:
        d = h1report.draft(conn, issue_id, lang=lang, redact=redact)
    finally:
        conn.close()
    if d is None:
        raise HTTPException(404, "Bulgu bulunamadı")
    if download:
        return _RawResponse(f"# {d['title']}\n\n" + d["markdown"], media_type="text/markdown; charset=utf-8",
                            headers={"content-disposition": f'attachment; filename="report-{issue_id}.md"'})
    return d


class IssueStatus(BaseModel):
    status: str   # open | false_positive


@app.post("/api/issues/{issue_id}/status")
def api_issue_status(issue_id: int, body: IssueStatus):
    if body.status not in ("open", "false_positive"):
        raise HTTPException(400, "status open | false_positive olmalı")
    conn = db.connect()
    try:
        n = conn.execute("UPDATE issues SET status=? WHERE id=?", (body.status, issue_id)).rowcount
    finally:
        conn.close()
    if not n:
        raise HTTPException(404, "Bulgu bulunamadı")
    return {"ok": True}


@app.delete("/api/issues")
def api_issues_clear(rescan: bool = False):
    conn = db.connect()
    try:
        passive.init(conn)
        n = conn.execute("DELETE FROM issues").rowcount
        if rescan:
            passive.reset(conn)
    finally:
        conn.close()
    return {"deleted": n}


class ScannerSettings(BaseModel):
    passive: bool


@app.post("/api/scanner/settings")
def api_scanner_settings(body: ScannerSettings):
    data = dict(config.load())
    data["scanner"] = {**data["scanner"], "passive": body.passive}
    return config.save(data)["scanner"]


# ---------------------------------------------------------------------------
# Active scanner
# ---------------------------------------------------------------------------
SCAN_JOBS: dict[str, dict] = {}


class ScanIn(BaseModel):
    flow_ids: list[int] = Field(default_factory=list)
    host: Optional[str] = None             # or: every request under host (+ path_prefix)
    path_prefix: Optional[str] = None
    # sspp changes server state (poisons Object.prototype), so it runs only when asked for by name
    checks: list[str] = Field(default_factory=lambda: [c for c in active.CHECKS if c != "sspp"])
    insertion_points: list[str] = Field(default_factory=lambda: list(active.IP_KINDS))
    headers: list[str] = Field(default_factory=list)   # extra header names to inject into
    concurrency: int = 4
    delay_ms: int = 0
    time_checks: bool = True
    sleep_s: int = 5
    oast_wait: int = 20                     # seconds to wait for late OAST hits at the end
    verify_tls: bool = False
    max_requests: int = 50                  # distinct requests (endpoints) per scan
    points: list[str] = Field(default_factory=list)   # only these insertion points (labels); empty = all


_SCAN_SKIP_SOURCES = ("blocked", "scanner", "intruder", "authz")   # tool traffic is never a scan base
_SCAN_CHUNK_ROWS = 2000      # host mode reads History newest-first in chunks of this many rows
_SCAN_MAX_ROWS = 20000       # ...and examines at most this many (static files and duplicates included)


def _scan_bases(conn, body: ScanIn, info: Optional[dict] = None) -> list[tuple[int, active.Base]]:
    """Distinct, non-static, non-tool requests to scan, newest first.

    Host mode filters tool traffic in SQL and reads in chunks, so a long Intruder run or many static
    files cannot fill the window and hide the real requests. When the row cap is hit before
    max_requests is, older rows stay unexamined: their count goes to info["rows_not_examined"]."""
    out, seen = [], set()

    def take(r) -> bool:          # False once max_requests is reached
        if r["source"] in _SCAN_SKIP_SOURCES or db._ext(r["path"]) in db.STATIC_EXT:
            return True
        headers = json.loads(r["req_headers"]) if r["req_headers"] else []
        b = active.Base(method=r["method"], url=r["url"], headers=[(k, v) for k, v in headers],
                        body=r["req_body"] or b"")
        key = active.request_key(b.method, b.url, b.body, b.ctype)
        if key not in seen:
            seen.add(key)
            out.append((r["id"], b))
        return len(out) < body.max_requests

    if body.flow_ids:
        for fid in body.flow_ids[:500]:
            r = db.get_flow_raw(conn, fid)
            if r is not None and not take(r):
                break
    elif body.host:
        where = f"host = ? AND source NOT IN ({','.join('?' * len(_SCAN_SKIP_SOURCES))})"
        args: list[Any] = [body.host, *_SCAN_SKIP_SOURCES]
        if body.path_prefix and body.path_prefix != "/":
            where += " AND path LIKE ? ESCAPE '\\'"
            args.append(body.path_prefix.replace("%", "\\%").replace("_", "\\_") + "%")
        examined, last_id, full = 0, None, False
        while examined < _SCAN_MAX_ROWS and not full:
            w, a = (where, args) if last_id is None else (where + " AND id < ?", [*args, last_id])
            rows = conn.execute(f"SELECT * FROM flows WHERE {w} ORDER BY id DESC LIMIT ?",
                                [*a, min(_SCAN_CHUNK_ROWS, _SCAN_MAX_ROWS - examined)]).fetchall()
            for r in rows:
                if not take(r):
                    full = True
                    break
            if not rows:
                break
            examined += len(rows)
            last_id = rows[-1]["id"]
            if len(rows) < _SCAN_CHUNK_ROWS:
                break
        if not full and examined >= _SCAN_MAX_ROWS and info is not None:
            left = conn.execute(f"SELECT COUNT(*) FROM flows WHERE {where} AND id < ?",
                                [*args, last_id]).fetchone()[0]
            if left:
                info["rows_not_examined"] = left
    return out


async def _run_scan(job: dict, bases: list) -> None:

    pace = {"next": 0.0}
    lock = asyncio.Lock()

    async def send(url, headers, body_bytes):
        if job["state"] != "running":
            return active.Resp(None, "", [], 0.0, "cancelled")
        if job["delay_ms"]:
            async with lock:
                wait = pace["next"] - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                pace["next"] = time.monotonic() + job["delay_ms"] / 1000.0
        started = time.perf_counter()
        try:
            resp, req, _raw, _n = await session.send_async(
                client, tool="scanner", method=cur["method"], url=url, headers=headers,
                body=body_bytes or None, follow_redirects=False, verify_tls=job["verify_tls"])
            job["requests"] += 1
            # leave the rate-limit wait out: time-based checks compare response times
            took = time.perf_counter() - started - req.extensions.get("bw_rate_wait", 0.0)
            return active.Resp(resp.status_code, resp.text[:400_000], list(resp.headers.multi_items()),
                               took, None, req, resp)
        except config.OutOfScope as exc:
            job["blocked"] += 1
            if job["blocked"] <= 20:
                job["log"].append(str(exc))
            return active.Resp(None, "", [], 0.0, config.BLOCKED_REASON)
        except Exception as exc:  # noqa: BLE001
            job["requests"] += 1
            return active.Resp(None, "", [], time.perf_counter() - started, f"{type(exc).__name__}: {exc}")

    def report(itype, ip, payload, evidence, r, confidence="firm"):
        conn = db.connect()
        try:
            fid = cur["flow_id"]
            if r is not None and r.req is not None and r.raw is not None:
                fid = target._store(conn, "scanner", r.req, r.raw, time.time() - r.elapsed)
            sp = urlsplit(cur["url"])
            issue = {"type": itype, "key": f"{itype}|{passive.key_host(cur['url'])}|{sp.path}|{ip.label}",
                     "evidence": f"payload: {payload}\n{evidence}"[:2000],
                     "detail": f"insertion point: {ip.label}", "path": sp.path or "/",
                     "confidence": confidence}
            passive.init(conn)
            passive.record(conn, issue, {"host": sp.hostname, "url": cur["url"], "id": fid}, origin="active")
        finally:
            conn.close()
        job["found"].append({"type": itype, "name": passive.CATALOG[itype]["name"][0],
                             "url": cur["url"], "point": ip.label})

    def oast_new(note: str) -> Optional[str]:
        client_ = OAST_STATE["client"]
        if client_ is None or not OAST_STATE["polling"]:
            return None
        rec = _oast_url_record(client_, f"scan {job['id']}: {note} @ {cur['url']}")
        OAST_STATE["urls"].append(rec)
        job["oast"].append({"rec": rec, "note": note, "url": cur["url"], "flow_id": cur["flow_id"]})
        return rec["url"].split("://", 1)[-1].strip("/")

    cur: dict = {}

    async def scope_hook(request: httpx.Request) -> None:
        # Fail-closed against the scope captured at start: the URL host and any
        # Host header (which could steer an in-scope address to another vhost).
        for h in [request.url.host] + [v for k, v in request.headers.multi_items() if k.lower() == "host"]:
            if not config.host_in_strict_scope(h, job["scope"]):
                raise config.OutOfScope(f"{config.BLOCKED_REASON}: {config.bare_host(h) or h}")

    try:
        async with httpx.AsyncClient(verify=job["verify_tls"], timeout=job["sleep_s"] + 20,
                                     event_hooks={"request": [scope_hook]}) as client:
            for fid, base in bases:
                if job["state"] != "running":
                    break
                cur.update(flow_id=fid, url=base.url, method=base.method)
                await active.scan_request(job, base, send, report, oast_new)
                job["requests_done"] += 1
        # Late out-of-band hits: wait, then attribute interactions to their payloads.
        if job["oast"] and job["state"] == "running":
            job["current"] = "waiting for OAST interactions"
            deadline = time.time() + job["oast_wait"]
            while time.time() < deadline and job["state"] == "running":
                await asyncio.sleep(1.0)
        for o in job["oast"]:
            if o["rec"]["hits"] > 0:
                label = o["note"].split(" ", 1)
                check, point = label[0], (label[1] if len(label) > 1 else "")
                itype = {"ssrf": "ssrf", "xxe": "xxe", "bxss": "xss-blind"}.get(check, "oob-interaction")
                evidence, confidence = _oast_scan_evidence(o["rec"])
                conn = db.connect()
                try:
                    sp = urlsplit(o["url"])
                    passive.init(conn)
                    passive.record(conn, {
                        "type": itype, "key": f"{itype}|{passive.key_host(o['url'])}|{sp.path}|{point}|{check}|oast",
                        "evidence": evidence,
                        "detail": f"check: {check}; insertion point: {point}", "path": sp.path or "/",
                        "confidence": confidence}, {"host": sp.hostname, "url": o["url"], "id": o["flow_id"]},
                        origin="active")
                finally:
                    conn.close()
                job["found"].append({"type": itype, "name": passive.CATALOG[itype]["name"][0],
                                     "url": o["url"], "point": point})
    except Exception as exc:  # noqa: BLE001
        job["state"] = "error"
        job["log"].append(f"{type(exc).__name__}: {exc}")
    finally:
        job["current"] = ""
        if job["state"] == "running":
            job["state"] = "done"
        job["finished"] = time.time()


@app.post("/api/scan")
async def api_scan_start(body: ScanIn):
    bad = [c for c in body.checks if c not in active.CHECKS]
    bad += [k for k in body.insertion_points if k not in active.IP_KINDS]
    if bad:
        raise HTTPException(400, f"Bilinmeyen seçenek: {', '.join(bad)}")
    if not body.flow_ids and not body.host:
        raise HTTPException(400, "Taranacak istek seçilmedi")
    try:
        header_names = active.normalize_header_names(body.headers)
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz ya da yasak header adı: {exc}") from None
    cfg = config.load()
    if not config.scope_defined(cfg):
        raise HTTPException(400, "Aktif tarama kapsam ister: Scope sekmesinde kapsamı açıp en az bir host ekleyin.")
    scope = {"scope_enabled": True, "allowed_hosts": list(cfg["allowed_hosts"]),
             "excluded_hosts": list(cfg["excluded_hosts"])}   # snapshot for the run
    conn = db.connect()
    try:
        bases = _scan_bases(conn, body)
    finally:
        conn.close()
    if not bases:
        raise HTTPException(400, "Taranacak istek bulunamadı")
    for _fid, b in bases:
        host = httpx.URL(b.url).host
        if not config.host_in_strict_scope(host, scope):
            raise HTTPException(403, f"Kapsam dışı host: {host}{config.out_of_scope_note(host)}")
    job_id = uuid.uuid4().hex[:10]
    if len(SCAN_JOBS) > 20:
        for jid, _ in sorted(SCAN_JOBS.items(), key=lambda kv: kv[1]["created"])[:5]:
            if SCAN_JOBS[jid]["state"] != "running":
                SCAN_JOBS.pop(jid, None)
    job = {"id": job_id, "created": time.time(), "finished": None, "state": "running",
           "checks": body.checks, "insertion_points": body.insertion_points, "points": body.points,
           "headers": header_names, "scope": scope, "blocked": 0, "timing_skipped": 0,
           "concurrency": max(1, min(body.concurrency, 20)), "delay_ms": max(0, body.delay_ms),
           "time_checks": body.time_checks, "sleep_s": max(2, min(body.sleep_s, 20)),
           "oast_wait": max(0, min(body.oast_wait, 120)), "verify_tls": body.verify_tls,
           "requests_total": len(bases), "requests_done": 0, "points_total": 0, "points_done": 0,
           "requests": 0, "current": "", "found": [], "log": [], "oast": [],
           "targets": [b.method + " " + b.url for _f, b in bases]}
    SCAN_JOBS[job_id] = job
    asyncio.create_task(_run_scan(job, bases))
    return {"job_id": job_id, "requests": len(bases),
            "oast": OAST_STATE["client"] is not None and OAST_STATE["polling"]}


def _scan_summary(job: dict) -> dict:
    return {k: v for k, v in job.items() if k != "oast"} | {"oast_payloads": len(job["oast"]),
                                                          "log": job["log"][-30:]}


@app.get("/api/scan")
def api_scan_list():
    return {"jobs": [_scan_summary(j) for j in sorted(SCAN_JOBS.values(), key=lambda j: -j["created"])]}


@app.get("/api/scan/{job_id}")
def api_scan_get(job_id: str):
    job = SCAN_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    return _scan_summary(job)


@app.post("/api/scan/{job_id}/cancel")
def api_scan_cancel(job_id: str):
    job = SCAN_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["state"] = "cancelled"
    return {"state": job["state"]}


# ---------------------------------------------------------------------------
# Tools: Param Miner, authorization tester, DOM monitor
# ---------------------------------------------------------------------------
TOOL_JOBS: dict[str, dict] = {}


def _flow_base(conn, flow_id: int) -> tuple[int, "active.Base"]:
    r = db.get_flow_raw(conn, flow_id)
    if r is None:
        raise HTTPException(404, "Akış bulunamadı")
    headers = json.loads(r["req_headers"]) if r["req_headers"] else []
    b = active.Base(method=r["method"], url=r["url"], headers=[(k, v) for k, v in headers], body=r["req_body"] or b"")
    _require_scope(httpx.URL(b.url).host)
    return r["id"], b


def _new_tool_job(kind: str, **fields) -> dict:
    if len(TOOL_JOBS) > 30:
        for jid, j in sorted(TOOL_JOBS.items(), key=lambda kv: kv[1]["created"])[:10]:
            if j["state"] != "running":
                TOOL_JOBS.pop(jid, None)
    job = {"id": uuid.uuid4().hex[:10], "kind": kind, "created": time.time(), "state": "running",
           "done": 0, "total": 0, "log": [], "found": [], "requests": 0, **fields}
    TOOL_JOBS[job["id"]] = job
    return job


def _sender(job: dict, client: httpx.AsyncClient, tool: str, method: str, history: bool = False):
    pace = {"next": 0.0}
    lock = asyncio.Lock()

    async def send(url, headers, body_bytes):
        if job["state"] != "running":
            return active.Resp(None, "", [], 0.0, "cancelled")
        if job.get("delay_ms"):
            async with lock:
                wait = pace["next"] - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                pace["next"] = time.monotonic() + job["delay_ms"] / 1000.0
        started = time.perf_counter()
        try:
            resp, req, _raw, _n = await session.send_async(
                client, tool=tool, method=method, url=url, headers=headers, body=body_bytes or None,
                follow_redirects=False, verify_tls=False)
            job["requests"] += 1
            hist_id = None
            if history:         # every request the tool really sent is visible in History (source = tool)
                try:
                    conn = db.connect()
                    try:
                        hist_id = target._store(conn, tool, req, resp, time.time() - (time.perf_counter() - started))
                    finally:
                        conn.close()
                except Exception as exc:  # noqa: BLE001 — History is a record, never a reason to fail a replay
                    logging.getLogger("blackwall.authz").warning("request not written to History: %s", exc)
            # leave the rate-limit wait out: time-based checks compare response times
            took = time.perf_counter() - started - req.extensions.get("bw_rate_wait", 0.0)
            return active.Resp(resp.status_code, resp.text[:400_000], list(resp.headers.multi_items()),
                               took, None, req, resp, hist_id)
        except Exception as exc:  # noqa: BLE001
            job["requests"] += 1
            return active.Resp(None, "", [], time.perf_counter() - started, f"{type(exc).__name__}: {exc}")
    return send


def _tool_client(timeout: float = 20.0) -> httpx.AsyncClient:
    async def hook(request: httpx.Request) -> None:
        _enforce_scope(request.url.host)
    return httpx.AsyncClient(verify=False, timeout=timeout, event_hooks={"request": [hook]})


def _oast_scan_evidence(rec: dict) -> "tuple[str, str]":
    """(evidence, confidence) of a scan payload's OAST hits. Any non-DNS hit (HTTP, SMTP, ...) shows
    the target made the request: certain. DNS-only hits may come from a resolver or WAF looking the
    name up: tentative. Hits without protocol information (older records) keep the old certain."""
    protos = [p for p in rec.get("protocols") or [] if p]
    known = [p for p in protos if p != "?"]
    evidence = f"{rec['hits']} interaction(s) with {rec['url']}"
    if protos:
        evidence += f" (protocols: {', '.join(protos)})"
    if known and all(p == "dns" for p in known):
        return (evidence + "\nDNS only: a resolver or WAF may have looked the name up without the target "
                "fetching it; the target making the request is not proven."), "tentative"
    return evidence, "certain"


def _record_tool_issue(job: dict, itype: str, base_url: str, point: str, evidence: str, r, flow_id: int,
                       confidence: str = "firm") -> None:
    conn = db.connect()
    try:
        fid = flow_id
        if r is not None and r.hist_id:      # the sender already put this exchange in History (authz): link it
            fid = r.hist_id
        elif r is not None and r.req is not None and r.raw is not None:
            fid = target._store(conn, "scanner", r.req, r.raw, time.time() - r.elapsed)
        sp = urlsplit(base_url)
        passive.init(conn)
        passive.record(conn, {"type": itype, "key": f"{itype}|{passive.key_host(base_url)}|{sp.path}|{point}",
                              "evidence": evidence[:2000], "detail": point, "path": sp.path or "/",
                              "confidence": confidence}, {"host": sp.hostname, "url": base_url, "id": fid},
                       origin="active")
    finally:
        conn.close()
    job["found"].append({"type": itype, "name": passive.CATALOG[itype]["name"][0], "point": point,
                         "evidence": evidence[:300], "url": base_url,
                         **({"confidence": confidence} if confidence != "firm" else {})})


async def _run_tool(job: dict, coro) -> None:
    try:
        await coro
    except Exception as exc:  # noqa: BLE001
        job["state"] = "error"
        job["log"].append(f"{type(exc).__name__}: {exc}")
    finally:
        if job["state"] == "running":
            job["state"] = "done"


# session values an authz job keeps for its own replays (the low session's Cookie / Authorization / CSRF
# headers, its body CSRF tokens): an agent reading the job gets their names only
_JOB_SESSION_FIELDS = ("low_headers", "low_body_csrf")


@app.get("/api/tools/job/{job_id}")
def api_tool_job(job_id: str):
    job = TOOL_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    out = dict(job)
    out["log"] = job["log"][-30:]
    if netguard.agent_ctx.get():
        for k in _JOB_SESSION_FIELDS:
            if k in out:
                out[k] = list(dict.fromkeys(str(p[0]) for p in out[k] or ()))
        # the tested requests come from History: password query values in their URLs are masked
        names: set = set()
        for k in ("rows", "found"):
            if k in out:
                out[k], got = agentpolicy.mask_rows_url(out[k])
                names.update(got)
        if names:
            out["masked_fields"] = sorted(names)
    return out


@app.post("/api/tools/job/{job_id}/cancel")
def api_tool_cancel(job_id: str):
    job = TOOL_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["state"] = "cancelled"
    return {"state": job["state"]}


# -- Recon: passive subdomain discovery + bulk host probing
class SubdomainsIn(BaseModel):
    domain: str


class ProbeIn(BaseModel):
    hosts: list[str] = Field(default_factory=list)
    domain: Optional[str] = None            # no hosts given: find subdomains first, then probe them
    schemes: list[str] = Field(default_factory=lambda: ["https", "http"])
    follow_redirects: bool = False
    max_hosts: int = 500
    rps: float = recon.DEFAULT_RPS          # probe-wide requests per second (0 = only the global rate limit)
    concurrency: int = 10
    timeout: float = 10.0
    allowed_hosts: Optional[list[str]] = None   # extra allow-list (MCP): every request/redirect hop must match


def _recon_job_out(job: dict) -> dict:
    out = {k: v for k, v in job.items() if k != "entries"}
    out["log"] = job["log"][-30:]
    return out


def _scope_named_domains(cfg: dict) -> set[str]:
    """The domains the scope NAMES: each plain host entry and the root of each ``*.domain`` entry (port
    dropped). Globs (``*api*.example.*``) and IP entries name no domain."""
    out: set[str] = set()
    for e in cfg.get("allowed_hosts") or []:
        host, _, port = e.rpartition(":")
        e = host if port.isdigit() and host else e
        if e.startswith("*."):
            e = e[2:]
        if e and "*" not in e and "/" not in e:
            out.add(config.bare_host(e))
    return out


def _agent_domain_in_scope(domain: str) -> None:
    """An agent may only enumerate a domain that is in a defined scope: the lookup sends the name to
    third-party services (crt.sh, hackertarget) and the found hosts are then probed. And only a domain the
    scope NAMES (a host entry, or the root of a ``*.domain`` entry): any name under a wildcard would let the
    agent put a label of its choice (``<data>.target.com``) into a request to those third parties."""
    if not netguard.agent_ctx.get():
        return
    cfg = config.load()
    if not config.host_in_strict_scope(domain, cfg):
        raise HTTPException(403, f"Kapsam dışı host: {domain} (agent needs the domain in a defined scope)")
    if config.bare_host(domain) not in _scope_named_domains(cfg):
        raise HTTPException(403, f"Kapsam dışı host: {domain} (an agent may look up only a domain the scope names: "
                                 f"a host entry or the root of a *.domain entry, not a name under a wildcard)")


async def _subdomain_lookup(domain: str) -> dict:
    """Passive third-party sources (crt.sh ...): the one agent send that may leave the scope (the domain
    itself was checked by ``_agent_domain_in_scope``); internal addresses stay refused."""
    with netguard.allow_unscoped():
        return await recon.subdomains(domain)


async def _run_subdomains(job: dict) -> None:
    res = await _subdomain_lookup(job["domain"])
    job["hosts"], job["sources"] = res["hosts"], res["sources"]
    job["total"] = job["done"] = len(res["hosts"])
    if not res["hosts"] and all("error" in s for s in res["sources"].values()):
        job["state"] = "error"
        job["log"].append("; ".join(f"{k}: {v['error']}" for k, v in res["sources"].items()))


@app.post("/api/recon/subdomains")
async def api_recon_subdomains(body: SubdomainsIn):
    try:
        domain = recon.clean_domain(body.domain)
    except recon.ReconError as exc:
        raise HTTPException(400, str(exc))
    _agent_domain_in_scope(domain)
    job = _new_tool_job("subdomains", domain=domain, hosts=[], sources={})
    asyncio.create_task(_run_tool(job, _run_subdomains(job)))
    return {"job_id": job["id"]}


@app.get("/api/recon/subdomains/{job_id}")
def api_recon_subdomains_job(job_id: str):
    job = TOOL_JOBS.get(job_id)
    if job is None or job["kind"] != "subdomains":
        raise HTTPException(404, "İş bulunamadı")
    return _recon_job_out(job)


async def _run_probe(job: dict, domain: Optional[str]) -> None:
    if domain:
        job["phase"] = "subdomains"
        res = await _subdomain_lookup(domain)
        hosts = res["hosts"][:job["max_hosts"]]
        job["truncated"] = max(0, len(res["hosts"]) - len(hosts))
        job["entries"], job["found_hosts"] = hosts, res["hosts"]
        if not hosts:
            job["log"].append("no subdomains found: " + "; ".join(f"{k}: {v.get('error', 'none')}" for k, v in res["sources"].items()))
            return
    job["phase"] = "probe"
    await recon.probe(job)


@app.post("/api/recon/probe")
async def api_recon_probe(body: ProbeIn):
    domain = None
    if not body.hosts:
        if not body.domain:
            raise HTTPException(400, "hosts or domain required")
        try:
            domain = recon.clean_domain(body.domain)
        except recon.ReconError as exc:
            raise HTTPException(400, str(exc))
        _agent_domain_in_scope(domain)
    try:
        fields = recon.new_probe_fields(body.hosts, body.schemes, body.follow_redirects, body.max_hosts, body.rps,
                                        body.concurrency, body.timeout, allow_empty=bool(domain))
    except recon.ReconError as exc:
        raise HTTPException(400, str(exc))
    job = _new_tool_job("probe", phase="probe", live=0, allowed_hosts=body.allowed_hosts, **fields)
    job["total"] = len(fields["entries"])
    asyncio.create_task(_run_tool(job, _run_probe(job, domain)))
    return {"job_id": job["id"]}


@app.get("/api/recon/probe/{job_id}")
def api_recon_probe_job(job_id: str):
    job = TOOL_JOBS.get(job_id)
    if job is None or job["kind"] != "probe":
        raise HTTPException(404, "İş bulunamadı")
    return _recon_job_out(job)


@app.post("/api/recon/probe/{job_id}/cancel")
def api_recon_probe_cancel(job_id: str):
    return api_tool_cancel(job_id)


# -- DOM scanner (DOM Invader-like, headless Chromium through the proxy)
DOMSCAN_CHECKS = ("url", "messages", "proto", "clobbering")


class DomScanIn(BaseModel):
    urls: list[str] = Field(default_factory=list)
    checks: list[str] = Field(default_factory=lambda: list(DOMSCAN_CHECKS))
    timeout: float = 15.0


@app.post("/api/tools/domscan")
async def api_domscan(body: DomScanIn):
    bad = [c for c in body.checks if c not in DOMSCAN_CHECKS]
    if bad:
        raise HTTPException(400, f"Bilinmeyen kontrol: {', '.join(bad)}")
    urls = [u.strip() for u in body.urls if u.strip()][:20]
    if not urls:
        raise HTTPException(400, "Taranacak URL yok")
    cfg = config.load()
    if not config.scope_defined(cfg):
        raise HTTPException(400, "DOM taraması kapsam ister: Scope sekmesinde kapsamı açıp en az bir host ekleyin.")
    for u in urls:
        if not u.startswith(("http://", "https://")):
            raise HTTPException(400, f"http(s) URL olmalı: {u[:100]}")
        host = httpx.URL(u).host
        if not config.host_in_strict_scope(host, cfg):
            raise HTTPException(403, f"Kapsam dışı host: {host}{config.out_of_scope_note(host)}")
    port = int(os.environ.get("PROXY_PORT", "8080"))
    if not _proxy_listening(port):
        raise HTTPException(409, f"The DOM scan runs through Blackwall's proxy, but nothing listens on 127.0.0.1:{port}.")
    if not browser.find_browser():
        raise HTTPException(404, "No Chromium/Chrome found on the system (install chromium or google-chrome).")
    job = _new_tool_job("domscan", urls=urls, checks=body.checks, timeout=max(3.0, min(body.timeout, 60.0)),
                        total=len(urls), current="", loads=0)
    asyncio.create_task(_run_domscan(job, f"http://127.0.0.1:{port}"))
    return {"job_id": job["id"]}


async def _run_domscan(job: dict, proxy: str) -> None:
    try:
        await asyncio.to_thread(domscan.run, job, proxy)
    except Exception as exc:  # noqa: BLE001
        job["state"], job["error"] = "error", f"{type(exc).__name__}: {exc}"


# -- Param Miner
class MinerIn(BaseModel):
    flow_id: int
    params: bool = True
    headers: bool = True
    batch: int = 30
    extra_params: list[str] = Field(default_factory=list)
    delay_ms: int = 0


@app.post("/api/paramminer")
async def api_paramminer(body: MinerIn):
    conn = db.connect()
    try:
        fid, base = _flow_base(conn, body.flow_id)
    finally:
        conn.close()
    job = _new_tool_job("paramminer", params=body.params, headers=body.headers,
                        batch=max(1, min(body.batch, 100)), delay_ms=max(0, body.delay_ms),
                        extra_params=[p.strip() for p in body.extra_params if p.strip()], url=base.url)

    def report(itype, point, payload, evidence, r):
        _record_tool_issue(job, itype, base.url, point, f"{payload}\n{evidence}", r, fid)

    async def run():
        async with _tool_client() as client:
            await paramminer.mine(job, base, _sender(job, client, "paramminer", base.method), report)
    asyncio.create_task(_run_tool(job, run()))
    return {"job_id": job["id"]}


# -- Authorization tester
class AuthzReplace(BaseModel):
    model_config = {"populate_by_name": True}
    from_: str = Field(alias="from")
    to: str = ""


class AuthzIn(BaseModel):
    flow_ids: list[int] = Field(default_factory=list)
    host: Optional[str] = None
    path_prefix: Optional[str] = None
    low_headers: str = ""          # "Cookie: session=..." lines for the low-privileged user
    low_from_flow_id: Optional[int] = None   # take the low-privileged session from this History flow
    priv_from_flow_id: Optional[int] = None  # fresh privileged session for re-sent originals (same rule as low)
    low_header_names: list[str] = Field(default_factory=lambda: list(authz.AUTH_HEADERS))
    csrf_patterns: list[str] = Field(default_factory=lambda: list(authz.CSRF_PATTERNS))
    replace: list[AuthzReplace] = Field(default_factory=list)   # literal from -> to in path/query/body
    swap_with_privileged: bool = False   # 3rd replay: privileged session + replaced ids (IDOR)
    resend_original: bool = False   # re-send state-changing originals (POST/PUT/PATCH/DELETE) instead of using History's response
    baseline_unsafe_methods: bool = False   # also send the low-session baseline (original ids) for POST/PUT/PATCH/DELETE
    # leave every state-changing request (not GET/HEAD/OPTIONS) out: no replay, a "skipped" row. The UI never sets it
    # (its default is unchanged); the MCP tool run_authz sets it for a host-wide selection unless replay_writes=True
    skip_writes: bool = False
    unauth: bool = True
    enforce_regex: str = ""
    delay_ms: int = 0
    max_requests: int = 200


def _resp_of_row(r) -> Optional[active.Resp]:
    if r is None or r["status_code"] is None or r["resp_body"] is None:
        return None
    raw = r["resp_plain"] if "resp_plain" in r.keys() and r["resp_plain"] is not None else r["resp_body"]
    hdrs = [(k, v) for k, v in json.loads(r["resp_headers"] or "[]")]
    return active.Resp(r["status_code"], (raw or b"").decode("utf-8", "replace")[:400_000], hdrs, 0.0)


def _authz_history(fid: int, base: active.Base, low: list[tuple[str, str]], names=None):
    """(stored, own) for one authz request: ``stored`` is the response History recorded for the original
    flow; ``own`` the response to the low-privileged session's own request for the same method + path + query
    (a recorded flow whose Cookie/Authorization and ``names`` session headers are the low session's), if any. The query must be equal: with an
    id in it (``/account?id=1`` against the low user's ``/account?id=2``) the two are different objects."""
    conn = db.connect()
    try:
        stored = _resp_of_row(db.get_flow_raw(conn, fid))
        session_names = {*authz.AUTH_HEADERS, *(n.lower() for n in names or ())}
        creds = {k.lower(): v for k, v in low if k.lower() in session_names}
        if not creds:
            return stored, None
        sp = urlsplit(base.url)
        host = (sp.hostname or "").lower()
        rows = conn.execute("SELECT * FROM flows WHERE host = ? AND method = ? AND id != ? AND status_code IS NOT NULL"
                            " AND source NOT IN ('blocked', 'scanner', 'intruder', 'authz') ORDER BY id DESC LIMIT 400",
                            (host, base.method.upper(), fid)).fetchall()
        for r in rows:
            rp = urlsplit(r["url"])
            if (rp.path, rp.query) != (sp.path, sp.query):
                continue
            if authz.same_session(low, json.loads(r["req_headers"] or "[]"), names):
                return stored, _resp_of_row(r)
        return stored, None
    finally:
        conn.close()


def _authz_session_flow(fid: int, body: AuthzIn):
    """(row, host, request headers, session headers) of the History flow an authz session is taken from
    (``low_from_flow_id`` / ``priv_from_flow_id``): Cookie, Authorization and CSRF/XSRF headers by
    ``low_header_names`` / ``csrf_patterns``. Out of an agent's scope it is as absent as an unknown id."""
    conn = db.connect()
    try:
        r = db.get_flow_raw(conn, fid)
    finally:
        conn.close()
    host = (httpx.URL(r["url"]).host or "").lower() if r is not None else ""
    if r is None or not _agent_may_read_flow(dict(r)):   # out of an agent's scope: as if absent
        raise HTTPException(404, "Akış bulunamadı")
    _require_scope(host)
    fh = [(k, v) for k, v in json.loads(r["req_headers"] or "[]")]
    return r, host, fh, authz.extract_session_headers(fh, body.low_header_names, body.csrf_patterns)


def _replay_allow_of(fid: int) -> "hostguard.Allow":
    conn = db.connect()
    try:
        return hostguard.replay_allow(db.get_flow_raw(conn, fid))
    finally:
        conn.close()


def authz_selection(conn, flow_ids, host, path_prefix, skip_writes: bool, max_requests: int, agent: bool) -> dict:
    """The History requests an authz job replays: THE one selection, used by ``/api/authz`` and by the agent policy
    (``agentpolicy._authz_flows``), so the methods the policy judges (``unsafe_methods`` approval) are exactly the
    ones the engine sends. ``bases``: replayed, ``writes``: skipped (``skip_writes``), ``selected``: everything
    matched (before the cap), ``window``: ``rows_not_examined`` when the History row window was hit."""
    # select everything first: requests cut by max_requests are counted and reported, never silently dropped
    sb = ScanIn(flow_ids=list(flow_ids or []), host=host, path_prefix=path_prefix, max_requests=1_000_000)
    # older History rows past the row window are counted too (rows_not_examined): the selection is then a floor
    window: dict = {}
    selected = _scan_bases(conn, sb, window)
    if agent:   # an agent's out-of-scope flows are dropped like unknown ids (no host oracle)
        selected = [(f, b) for f, b in selected if config.host_in_strict_scope(httpx.URL(b.url).host or "")]
    cap = max(1, min(int(max_requests), 1000))
    writes: list = []
    if skip_writes:     # not replayed at all: listed as skipped rows (up to the cap), counted in skipped_writes
        writes = [(f, b) for f, b in selected if authz.is_write(b.method)]
        selected_run = [(f, b) for f, b in selected if not authz.is_write(b.method)]
    else:
        selected_run = selected
    return {"selected": selected, "writes": writes, "run": selected_run, "bases": selected_run[:cap], "window": window,
            "cap": cap}


@app.post("/api/authz")
async def api_authz(body: AuthzIn):
    low = authz.parse_header_lines(body.low_headers)
    low_host = ""
    low_body_csrf: list = []
    try:
        csrf_rx = authz.csrf_regex(body.csrf_patterns)
    except re.error as exc:
        raise HTTPException(400, f"Geçersiz CSRF deseni: {exc}")
    if body.low_from_flow_id is not None:
        r, low_host, fh, got = _authz_session_flow(body.low_from_flow_id, body)
        if not got and not low:
            raise HTTPException(400, "Akışta oturum header'ı (Cookie/Authorization/CSRF) bulunamadı")
        typed = {k.lower() for k, _ in low}      # typed lines win over the flow's
        low = [(k, v) for k, v in got if k.lower() not in typed] + low
        # CSRF token(s) the low session sends in its body ({"_csrf": ...}): they replace the same-named
        # fields of the tested request's body in the low replay
        low_body_csrf = [list(x) for x in authz.body_csrf_fields(r["req_body"], fh, csrf_rx)]
    # a fresh privileged session for re-sent originals: same rule, same checks as the low session's flow.
    # Its header values stay in this request handler (never in the job, which is served as JSON)
    priv: list[tuple[str, str]] = []
    priv_host = ""
    if body.priv_from_flow_id is not None:
        _r, priv_host, _fh, priv = _authz_session_flow(body.priv_from_flow_id, body)
        if not priv:
            raise HTTPException(400, "priv_from_flow_id: akışta oturum header'ı (Cookie/Authorization/CSRF) bulunamadı")
    # Headers removed from every replay before the low session is added (and from the
    # unauthenticated one): the privileged credentials must never leak into either.
    strip = sorted({*authz.AUTH_HEADERS, *(n.lower() for n in body.low_header_names), *(k.lower() for k, _ in low),
                    *(k.lower() for k, _ in priv)})
    # what the fresh privileged session replaces in a re-sent original (names only)
    priv_strip = sorted({*authz.AUTH_HEADERS, *(n.lower() for n in body.low_header_names), *(k.lower() for k, _ in priv)})
    strip_rx = csrf_rx.pattern
    repl = [(x.from_, x.to) for x in body.replace if x.from_]
    if not low and not body.unauth and not (body.swap_with_privileged and repl):
        raise HTTPException(400, "Düşük yetkili header'lar ya da kimliksiz test gerekli")
    if body.swap_with_privileged and not repl:
        raise HTTPException(400, "swap_with_privileged için replace gerekli")
    if body.enforce_regex:
        try:
            re.compile(body.enforce_regex)
        except re.error as exc:
            raise HTTPException(400, f"Geçersiz regex: {exc}")
    conn = db.connect()
    try:
        sel = authz_selection(conn, body.flow_ids, body.host, body.path_prefix, body.skip_writes, body.max_requests,
                              bool(netguard.agent_ctx.get()))
    finally:
        conn.close()
    selected, writes, bases, window, cap = sel["selected"], sel["writes"], sel["bases"], sel["window"], sel["cap"]
    selected_run = sel["run"]
    if not bases and not writes:
        raise HTTPException(400, "Taranacak istek bulunamadı")
    skipped_rows = [{"method": b.method, "url": b.url, "orig_status": None, "orig_len": None, "low": None,
                     "unauth": None, "swap": None, "skipped": authz.SKIP_WRITE_WHY, "skipped_write": True,
                     "flow_id": f} for f, b in writes[:cap]]
    cut = {"window_truncated": True, "rows_not_examined": window["rows_not_examined"]} if window else {}
    for _f, b in bases:
        _require_scope(httpx.URL(b.url).host)
        if low_host and (httpx.URL(b.url).host or "").lower() != low_host:
            raise HTTPException(400, f"low_from_flow_id host '{low_host}' differs from the tested request host "
                                     f"'{httpx.URL(b.url).host}': a session is never sent to another host")
        if priv_host and (httpx.URL(b.url).host or "").lower() != priv_host:
            raise HTTPException(400, f"priv_from_flow_id host '{priv_host}' differs from the tested request host "
                                     f"'{httpx.URL(b.url).host}': a session is never sent to another host")
    job = _new_tool_job("authz", low_headers=low, unauth=body.unauth, enforce_regex=body.enforce_regex,
                        replace=repl, swap=body.swap_with_privileged, baseline_unsafe=body.baseline_unsafe_methods, resend_original=body.resend_original, low_strip=strip, low_strip_rx=strip_rx,
                        low_body_csrf=low_body_csrf, priv_strip=priv_strip,
                        delay_ms=max(0, body.delay_ms), total=len(bases) + len(skipped_rows), rows=skipped_rows,
                        done=len(skipped_rows), selected=len(selected),
                        not_tested=len(selected_run) - len(bases), **cut,
                        **({"skipped_writes": len(writes)} if body.skip_writes else {}))

    async def run():
        async with _tool_client() as client:
            for fid, base in bases:
                if job["state"] != "running":
                    break
                send = _sender(job, client, "authz", base.method, history=True)

                def report(itype, b, evidence, r, confidence="firm", _fid=fid):
                    _record_tool_issue(job, itype, b.url, "authorization", evidence, r, _fid, confidence)
                stored, own = _authz_history(fid, base, low, body.low_header_names)
                # a replay addresses a name outside the scope only when this agent sent the original with
                # allow_foreign_host (hostguard.replay_allow); else the wire guard refuses it
                tok = hostguard.permit(await asyncio.to_thread(_replay_allow_of, fid))
                try:
                    row = await authz.test_request(job, base, send, report, stored, own, priv or None)
                finally:
                    hostguard.reset(tok)
                row["flow_id"] = fid
                job["rows"].append(row)
                job["done"] += 1
    asyncio.create_task(_run_tool(job, run()))
    return {"job_id": job["id"], "requests": len(bases), "selected": len(selected),
            "not_tested": len(selected_run) - len(bases), **cut,
            **({"skipped_writes": len(writes)} if body.skip_writes else {})}


# -- DOM monitor
class DomSettings(BaseModel):
    enabled: Optional[bool] = None
    hosts: object = None
    canary: Optional[str] = None
    strip_csp: Optional[bool] = None
    postmessage: Optional[bool] = None


@app.get("/api/dom/settings")
def api_dom_settings_get():
    return config.load()["dom_monitor"]


@app.post("/api/dom/settings")
def api_dom_settings(body: DomSettings):
    data = dict(config.load())
    cur = dict(data["dom_monitor"])
    for k in ("enabled", "hosts", "canary", "strip_csp", "postmessage"):
        v = getattr(body, k)
        if v is not None:
            cur[k] = v
    data["dom_monitor"] = cur
    return config.save(data)["dom_monitor"]


@app.get("/api/dom/events")
def api_dom_events(host: Optional[str] = None):
    conn = db.connect()
    try:
        return {"events": dommon.list_events(conn, host)}
    finally:
        conn.close()


@app.delete("/api/dom/events")
def api_dom_clear():
    conn = db.connect()
    try:
        dommon.init(conn)
        return {"deleted": conn.execute("DELETE FROM dom_events").rowcount}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Project: save / open / new, export / import, report, network settings
# ---------------------------------------------------------------------------
from fastapi.responses import Response as _RawResponse  # noqa: E402


class ProjectName(BaseModel):
    name: str


@app.get("/api/project")
def api_projects():
    return {"projects": project.list_projects(), "dir": str(project.PROJECT_DIR)}


@app.post("/api/project/save")
def api_project_save(body: ProjectName):
    try:
        return project.save(body.name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/project/open")
def api_project_open(body: ProjectName):
    try:
        out = project.open_project(body.name)
    except FileNotFoundError:
        raise HTTPException(404, "Proje bulunamadı")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    netcfg.apply_env(config.load()["network"])
    return out


class NewProject(BaseModel):
    keep_config: bool = True


@app.post("/api/project/new")
def api_project_new(body: NewProject = NewProject()):
    project.new_project(body.keep_config)
    netcfg.apply_env(config.load()["network"])
    return {"ok": True}


@app.delete("/api/project/{name}")
def api_project_delete(name: str):
    try:
        project.delete(name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


@app.get("/api/project/{name}/download")
def api_project_download(name: str):
    try:
        path = project._path(name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not path.exists():
        raise HTTPException(404, "Proje bulunamadı")
    return FileResponse(path, media_type="application/octet-stream", filename=path.name)


@app.post("/api/project/upload")
async def api_project_upload(request: Request, name: str):
    data = await request.body()
    if len(data) > 2_000_000_000:
        raise HTTPException(400, "Dosya çok büyük")
    try:
        return project.import_file(name, data)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


_MAX_ROWID = 2 ** 63 - 1    # SQLite INTEGER: a larger id names no row


def _export_rows(flow_ids: Optional[str], filters: dict):
    conn = db.connect()
    try:
        if flow_ids:
            ids = [i for i in (int(x) for x in flow_ids.split(",") if x.strip().isdigit()) if i <= _MAX_ROWID][:20000]
            rows = [r for r in (db.get_flow_raw(conn, i) for i in ids) if r is not None]
        else:
            summary = db.list_flows(conn, limit=20000, **filters)
            rows = [db.get_flow_raw(conn, f["id"]) for f in summary]
        return [r for r in rows if r is not None]
    finally:
        conn.close()


@app.get("/api/export/history")
def api_export_history(fmt: str = "har", flow_ids: Optional[str] = None, q: Optional[str] = None,
                       methods: Optional[str] = None, status: Optional[str] = None,
                       sources: Optional[str] = None, host: Optional[str] = None,
                       hide_static: bool = False):
    rows = _export_rows(flow_ids, dict(q=q, methods=_csv(methods), status=_csv(status), sources=_csv(sources),
                                       host=host, hide_static=hide_static))
    stamp = time.strftime("%Y%m%d-%H%M")
    if fmt == "json":
        conn = db.connect()
        try:
            data = [db.get_flow(conn, r["id"]) for r in rows]
        finally:
            conn.close()
        body = json.dumps({"blackwall": project._version(), "flows": data}, ensure_ascii=False, indent=1)
        name = f"blackwall-history-{stamp}.json"
    else:
        body = json.dumps(project.to_har(rows), ensure_ascii=False)
        name = f"blackwall-history-{stamp}.har"
    return _RawResponse(body, media_type="application/json",
                        headers={"content-disposition": f'attachment; filename="{name}"'})


@app.post("/api/import/har")
async def api_import_har(request: Request):
    try:
        har = json.loads(await request.body())
    except ValueError:
        raise HTTPException(400, "Geçersiz HAR (JSON değil)")
    conn = db.connect()
    try:
        n = project.import_har(conn, har)
    finally:
        conn.close()
    return {"imported": n}


@app.get("/api/export/issues")
def api_export_issues(request: Request, host: Optional[str] = None):
    lang = "en" if request.cookies.get("lang") == "en" else "tr"
    conn = db.connect()
    try:
        items = passive.list_issues(conn, lang, host)
    finally:
        conn.close()
    return _RawResponse(json.dumps({"blackwall": project._version(), "issues": items}, ensure_ascii=False, indent=1),
                        media_type="application/json",
                        headers={"content-disposition": 'attachment; filename="blackwall-issues.json"'})


@app.get("/api/report")
def api_report(request: Request, min_sev: str = "info", host: Optional[str] = None, title: str = "",
               requests: bool = True, download: bool = False):
    if min_sev not in passive.SEV_ORDER:
        raise HTTPException(400, "min_sev high | medium | low | info olmalı")
    lang = "en" if request.cookies.get("lang") == "en" else "tr"
    conn = db.connect()
    try:
        doc = project.report_html(conn, lang, min_sev, host, title, requests)
    finally:
        conn.close()
    headers = {"content-security-policy": "default-src 'none'; style-src 'unsafe-inline'"}
    if download:
        headers["content-disposition"] = f'attachment; filename="blackwall-report-{time.strftime("%Y%m%d")}.html"'
    return _RawResponse(doc, media_type="text/html; charset=utf-8", headers=headers)


class ExportSave(BaseModel):
    kind: str                     # report | har | json | issues
    min_sev: str = "info"
    host: Optional[str] = None
    title: str = ""
    requests: bool = True


@app.post("/api/export/save")
def api_export_save(request: Request, body: ExportSave):
    """Write an export to <data dir>/exports/ (works in the desktop window, where
    browser downloads may not)."""
    out_dir = config.CONFIG_PATH.parent / "exports"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if body.kind == "report":
        resp = api_report(request, body.min_sev, body.host, body.title, body.requests)
        path = out_dir / f"blackwall-report-{stamp}.html"
    elif body.kind in ("har", "json"):
        resp = api_export_history(fmt=body.kind, host=body.host)
        path = out_dir / f"blackwall-history-{stamp}.{body.kind}"
    elif body.kind == "issues":
        resp = api_export_issues(request, body.host)
        path = out_dir / f"blackwall-issues-{stamp}.json"
    else:
        raise HTTPException(400, "kind report | har | json | issues olmalı")
    path.write_bytes(resp.body)
    return {"path": str(path), "size": path.stat().st_size}


@app.get("/api/network")
def api_network_get():
    conn = db.connect()
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS proxy_status (key TEXT PRIMARY KEY, value TEXT)")
        r = conn.execute("SELECT value FROM proxy_status WHERE key='network'").fetchone()
    finally:
        conn.close()
    return {"settings": config.load()["network"], "status": json.loads(r["value"]) if r else None}


@app.post("/api/network")
def api_network_set(body: dict):
    try:
        clean = netcfg.normalize_settings(body, strict=True)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    data = dict(config.load())
    data["network"] = clean
    saved = config.save(data)["network"]
    netcfg.apply_env(saved)
    return saved


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------
@app.get("/api/plugins")
def api_plugins():
    files = plugins.discover()
    loaded = []
    for p in plugins.current():
        loaded.append({"id": p.id, "name": p.name, "file": getattr(p, "_file", ""),
                       "fields": [{"name": f.name, "label": f.label or f.name, "type": f.type, "default": f.default}
                                  for f in (p.fields or [])],
                       "hooks": [h for h in plugins.HOOKS if plugins._implements(p, h)]})
    for f in files:
        f["load_error"] = plugins._state["errors"].get(f["file"])
    return {"dir": str(plugins.PLUGIN_DIR), "files": files, "loaded": loaded,
            "examples": sorted(x.stem for x in plugins.EXAMPLES_DIR.glob("*.py"))}


class PluginToggle(BaseModel):
    file: str
    enabled: bool


@app.post("/api/plugins/enable")
def api_plugins_enable(body: PluginToggle):
    if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", body.file) or not (plugins.PLUGIN_DIR / f"{body.file}.py").exists():
        raise HTTPException(404, "Eklenti bulunamadı")
    data = dict(config.load())
    en = set(data["plugins"]["enabled"])
    (en.add if body.enabled else en.discard)(body.file)
    data["plugins"] = {"enabled": sorted(en)}
    config.save(data)
    plugins._state["checked"] = 0.0     # reload now
    plugins.current()
    return {"enabled": sorted(en), "error": plugins._state["errors"].get(body.file)}


@app.post("/api/plugins/install-examples")
def api_plugins_examples():
    return {"copied": plugins.install_examples()}


class PluginRun(BaseModel):
    params: dict = Field(default_factory=dict)


@app.post("/api/plugins/{plugin_id}/run")
async def api_plugin_run(plugin_id: str, body: PluginRun):
    p = plugins.find(plugin_id)
    if p is None:
        raise HTTPException(404, "Eklenti bulunamadı")
    try:
        out = await asyncio.to_thread(p.run, body.params)
    except Exception as exc:  # noqa: BLE001
        plugins._fail(p, "run", exc)
        raise HTTPException(400, f"Eklenti hatası: {type(exc).__name__}: {exc}")
    finally:
        plugins._flush_logs(p)
    try:
        json.dumps(out)
    except (TypeError, ValueError):
        out = str(out)
    return {"result": out}


@app.get("/api/plugins/log")
def api_plugins_log(limit: int = Query(200, ge=1, le=1000)):
    conn = db.connect()
    try:
        rows = conn.execute("SELECT * FROM plugin_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    finally:
        conn.close()
    return {"log": [dict(r) for r in rows]}


@app.delete("/api/plugins/log")
def api_plugins_log_clear():
    conn = db.connect()
    try:
        conn.execute("DELETE FROM plugin_log")
    finally:
        conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Comparer
# ---------------------------------------------------------------------------
class CompareIn(BaseModel):
    a: str = ""
    b: str = ""
    mode: str = "words"


@app.post("/api/compare")
async def api_compare(body: CompareIn):
    try:
        return await asyncio.to_thread(compare.diff, body.a, body.b, body.mode)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


# ---------------------------------------------------------------------------
# Intercept (Burp "Proxy → Intercept")
# ---------------------------------------------------------------------------
class InterceptSettings(BaseModel):
    requests: Optional[bool] = None
    responses: Optional[bool] = None
    hosts: object = None          # list[str] or comma/space separated
    methods: object = None
    skip_ext: object = None


class InterceptDecision(BaseModel):
    edited: Optional[str] = None  # full edited text; None = forward unchanged
    intercept_response: bool = False


def _intercept_item(row: dict) -> dict:
    text = row["head"] + "\r\n\r\n" + intercept.decode_body(row["body"] or b"")[0]
    return {
        "id": row["id"], "phase": row["phase"], "created_at": row["created_at"],
        "method": row["method"], "url": row["url"], "host": row["host"],
        "status_code": row["status_code"], "text": text, "encoding": row["encoding"],
    }


@app.get("/api/intercept")
def api_intercept_state():
    conn = db.connect()
    try:
        pending = [_intercept_item(r) for r in db.intercept_pending(conn)]
    finally:
        conn.close()
    return {"settings": config.load()["intercept"], "pending": pending}


@app.post("/api/intercept/settings")
def api_intercept_settings(body: InterceptSettings):
    data = dict(config.load())
    cur = dict(data["intercept"])
    for key in ("requests", "responses", "hosts", "methods", "skip_ext"):
        val = getattr(body, key)
        if val is not None:
            cur[key] = val
    data["intercept"] = cur
    saved = config.save(data)["intercept"]
    # Turning a phase off releases what is held in it (Burp behaviour).
    conn = db.connect()
    try:
        if not saved["requests"]:
            db.intercept_release(conn, "request")
        if not saved["responses"]:
            db.intercept_release(conn, "response")
    finally:
        conn.close()
    return saved


def _validate_edit(row: dict, edited: str) -> None:
    try:
        new_head, _ = intercept.diff_edit(row["head"], row["body"] or b"", row["encoding"], edited)
        if new_head is not None:
            if row["phase"] == "request":
                intercept.parse_request_line(new_head[0])
            else:
                intercept.parse_status_line(new_head[0])
    except ValueError as exc:
        raise HTTPException(400, f"Düzenlenen mesaj geçersiz: {exc}")


@app.post("/api/intercept/{item_id}/forward")
def api_intercept_forward(item_id: int, body: InterceptDecision = InterceptDecision()):
    conn = db.connect()
    try:
        row = db.intercept_get(conn, item_id)
        if row is None:
            raise HTTPException(404, "Yakalanan mesaj bulunamadı")
        if body.edited is not None:
            _validate_edit(row, body.edited)
        if not db.intercept_decide(conn, item_id, "forward", edited=body.edited,
                                   intercept_response=body.intercept_response):
            raise HTTPException(409, "Mesaj artık beklemede değil")
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/intercept/{item_id}/drop")
def api_intercept_drop(item_id: int):
    conn = db.connect()
    try:
        if db.intercept_get(conn, item_id) is None:
            raise HTTPException(404, "Yakalanan mesaj bulunamadı")
        if not db.intercept_decide(conn, item_id, "drop"):
            raise HTTPException(409, "Mesaj artık beklemede değil")
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/intercept/forward-all")
def api_intercept_forward_all():
    conn = db.connect()
    try:
        n = db.intercept_release(conn)
    finally:
        conn.close()
    return {"released": n}


# ---------------------------------------------------------------------------
# Decoder
# ---------------------------------------------------------------------------
class DecoderRequest(BaseModel):
    input: str = ""
    ops: list[str] = Field(default_factory=list)


@app.post("/api/decoder/run")
def api_decoder_run(reqdata: DecoderRequest):
    steps = tools.run_pipeline(reqdata.input, reqdata.ops)
    result = steps[-1]["output"] if steps and steps[-1]["error"] is None else None
    return {"steps": steps, "result": result}


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------
class JwtDecodeRequest(BaseModel):
    token: str


class JwtSignRequest(BaseModel):
    payload: object
    alg: str = "HS256"           # "none" | "HS256" | "RS256"
    secret: str = ""
    header: Optional[dict] = None   # optional extra header fields
    private_key_pem: str = ""       # RS256: reuse an RSA private key (PEM); empty = generate
    jku: str = ""                   # RS256: if set, use jku header injection (no embedded jwk)


class JwtCrackRequest(BaseModel):
    token: str
    wordlist: list[str] = Field(default_factory=list)   # extra candidates (one per line in the UI)
    builtin: bool = True                                 # also try the built-in weak-secret list


@app.post("/api/jwt/crack")
def api_jwt_crack(reqdata: JwtCrackRequest):
    """Offline HMAC secret search (Burp: hashcat -m 16500). Runs in a worker thread."""
    cands = list(dict.fromkeys(([""] + payloads.builtin_list("jwt-secrets") if reqdata.builtin else [])
                               + [w for w in reqdata.wordlist if w != ""]))
    try:
        return tools.jwt_crack(reqdata.token, cands)
    except (ValueError, binascii.Error, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(400, f"{type(exc).__name__}: {exc}")


class Jwk2PemRequest(BaseModel):
    jwk: str   # a JWK or JWK Set, as pasted (JSON text)


class ModulusRecoverRequest(BaseModel):
    token1: str
    token2: str
    payload: object = None          # payload for the demo HS256 test tokens
    header: Optional[dict] = None   # header for the demo HS256 test tokens


@app.post("/api/jwt/decode")
def api_jwt_decode(reqdata: JwtDecodeRequest):
    try:
        return tools.jwt_decode(reqdata.token)
    except Exception as exc:
        raise HTTPException(400, f"JWT çözülemedi: {exc}")


@app.post("/api/jwt/sign")
def api_jwt_sign(reqdata: JwtSignRequest):
    try:
        return tools.jwt_sign(
            reqdata.payload,
            alg=reqdata.alg,
            secret=reqdata.secret,
            extra_header=reqdata.header,
            private_key_pem=reqdata.private_key_pem,
            jku=reqdata.jku,
        )
    except Exception as exc:
        raise HTTPException(400, f"İmzalama başarısız: {exc}")


@app.post("/api/jwt/jwk2pem")
def api_jwt_jwk2pem(reqdata: Jwk2PemRequest):
    try:
        return tools.jwk_to_pem(reqdata.jwk)
    except Exception as exc:
        raise HTTPException(400, f"JWK→PEM dönüşümü başarısız: {exc}")


@app.post("/api/jwt/recover-modulus")
def api_jwt_recover_modulus(reqdata: ModulusRecoverRequest):
    try:
        return tools.recover_rsa_modulus(
            reqdata.token1,
            reqdata.token2,
            payload=reqdata.payload,
            extra_header=reqdata.header,
        )
    except Exception as exc:
        raise HTTPException(400, f"Modülüs türetme başarısız: {exc}")


# ---------------------------------------------------------------------------
# Intruder
# ---------------------------------------------------------------------------
# Job state is kept in memory (no persistence needed).
INTRUDER_JOBS: dict[str, dict] = {}


def _agent_job_state(kind: str, job_id: str) -> Optional[str]:
    """State of a job an agent started (for the max_concurrent_jobs budget)."""
    job = (INTRUDER_JOBS if kind == "intruder" else TARGET_JOBS if kind == "target" else TOOL_JOBS).get(job_id)
    return job["state"] if job else None


agentpolicy.set_job_lookup(_agent_job_state)


def _agent_job_cancel(kind: str, job_id: str) -> None:
    """Stop a job the agent policy says must end (its token was revoked or expired)."""
    job = (INTRUDER_JOBS if kind == "intruder" else TARGET_JOBS if kind == "target" else TOOL_JOBS).get(job_id)
    if job and job["state"] == "running":
        job["state"] = "cancelled"


agentpolicy.set_job_canceller(_agent_job_cancel)


class IntruderStart(BaseModel):
    request_text: str
    scheme: str = "https"
    host: str = ""                        # connection target (from source flow); else from Host header
    port: int = 0                         # 0 -> default per scheme
    attack: str = "sniper"               # sniper | battering | pitchfork | cluster
    payload_sets: list[list[str]] = Field(default_factory=list)
    # Optional generated payload sets (see blackwall/payloads.py); replace payload_sets.
    payload_specs: Optional[list[dict]] = None
    # Processing rules per plain payload set (index-aligned with payload_sets).
    processing: list[list[dict]] = Field(default_factory=list)
    grep_extract: list[str] = Field(default_factory=list)  # regexes; group 1 shown as a column
    delay_ms: int = 0                     # throttle: minimum gap between request starts
    jitter_ms: int = 0                    # + random 0..jitter
    concurrency: int = 10
    timeout: float = 15.0
    verify_tls: bool = False
    follow_redirects: bool = False
    http2: bool = False                   # negotiate HTTP/2 (ALPN h2) on https targets
    grep: list[str] = Field(default_factory=list)   # strings to search in the response body
    use_jar: Optional[bool] = None        # cookie jar for this attack; None = global setting
    save_history: bool = True             # write every request to History (source "intruder")
    # AGENT calls only: Host header / request line may name hosts outside the scope (hostguard; audited)
    allow_foreign_host: bool = False


INTRUDER_HISTORY_BATCH = 100   # flows per History write (one transaction)


def _intruder_flow(req: httpx.Request, resp: httpx.Response, started: float, duration_ms: float) -> dict:
    """History row (db.insert_flows kwargs) for one Intruder request, as really sent."""
    u = req.url
    body = resp.content
    if len(body) > MAX_STORED_BODY:
        body = body[:MAX_STORED_BODY]
    return dict(
        source="intruder", method=req.method, scheme=u.scheme, host=u.host,
        port=u.port or (443 if u.scheme == "https" else 80),
        path=httpsend.raw_target(str(u)).decode("ascii"), url=str(u), http_version=resp.http_version,
        req_headers=[(k.decode("latin-1"), v.decode("latin-1")) for k, v in req.headers.raw],
        req_body=req.content or None, status_code=resp.status_code, reason=resp.reason_phrase,
        resp_headers=list(resp.headers.multi_items()), resp_body=body, duration_ms=duration_ms,
        created_at=started)


def _intruder_flush(rows: list[dict]) -> Optional[list[int]]:
    """Write one batch; returns the new flow ids in row order, or None when they cannot be told for sure."""
    conn = db.connect()
    try:
        n = db.insert_flows(conn, rows)
        # One transaction holds the write lock for the whole batch, so its AUTOINCREMENT ids are consecutive
        # and end at last_insert_rowid(); checked against the table before they are handed out.
        last = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        if not n or not last:
            return None
        first = last - n + 1
        got = conn.execute("SELECT count(*) FROM flows WHERE id BETWEEN ? AND ? AND source = 'intruder'",
                           (first, last)).fetchone()[0]
        return list(range(first, last + 1)) if got == n else None
    finally:
        conn.close()


def _prune_jobs() -> None:
    """Drop the oldest finished jobs over MAX_JOBS. A running job is never dropped: it must stay cancellable
    and counted against the concurrent-job limit."""
    if len(INTRUDER_JOBS) <= MAX_JOBS:
        return
    oldest = sorted(((k, v) for k, v in INTRUDER_JOBS.items() if v["state"] != "running"),
                    key=lambda kv: kv[1]["created"])
    for jid, _ in oldest[: len(INTRUDER_JOBS) - MAX_JOBS]:
        INTRUDER_JOBS.pop(jid, None)


async def _run_intruder(job_id: str) -> None:
    import random

    job = INTRUDER_JOBS[job_id]
    sem = asyncio.Semaphore(job["concurrency"])
    segments = job["segments"]
    cases: list[list[str]] = job["cases"]
    pace_lock = asyncio.Lock()
    pace = {"next": 0.0}

    async def throttle() -> None:
        """Space request starts by delay_ms (+ jitter), whatever the concurrency."""
        if not job["delay_ms"] and not job["jitter_ms"]:
            return
        async with pace_lock:
            now = time.monotonic()
            if pace["next"] > now:
                await asyncio.sleep(pace["next"] - now)
            gap = job["delay_ms"] + (random.randint(0, job["jitter_ms"]) if job["jitter_ms"] else 0)
            pace["next"] = time.monotonic() + gap / 1000.0

    history: list[tuple[dict, dict]] = []     # (result row, History flow)

    async def flush_history() -> None:
        # swap first: other tasks keep appending while the (threaded) write runs
        batch, history[:] = list(history), []
        if batch:
            try:
                ids = await asyncio.to_thread(_intruder_flush, [flow for _, flow in batch])
                for (res, _), fid in zip(batch, ids or ()):
                    res["flow_id"] = fid
            except Exception as exc:  # noqa: BLE001 — History is a convenience; the attack results stand
                job["history_lost"] = job.get("history_lost", 0) + len(batch)
                logging.getLogger("blackwall.intruder").warning(
                    "intruder %s: %d History rows lost: %s: %s", job_id, len(batch), type(exc).__name__, exc)

    async with httpx.AsyncClient(
        verify=job["verify_tls"],
        follow_redirects=job["follow_redirects"],
        max_redirects=job["max_redirects"],
        timeout=job["timeout"],
        http2=job["http2"],
        event_hooks={"request": [_ascope_hook]},
    ) as client:

        async def one(index: int, values: list[str]) -> None:
            async with sem:
                if job["state"] == "cancelled":
                    return
                concrete = tools.build_request(segments, values)
                grep_terms = job["grep_terms"]
                result: dict[str, Any] = {
                    "index": index,
                    "payloads": values,
                    "status": None,
                    "length": None,
                    "duration_ms": None,
                    "error": None,
                    "grep": [False] * len(grep_terms),
                    "extract": [None] * len(job["extract"]),
                }
                await throttle()
                if job["state"] == "cancelled":
                    return
                started = time.perf_counter()
                sent_raw = concrete  # if parsing fails, at least keep the raw text
                hostguard.clear_last()
                try:
                    # Target is resolved from the source flow (scheme+host+port), NOT the
                    # Host: line; path comes from the request line. Then the same send path as Repeater.
                    method, path, headers, body = tools.parse_request(concrete)
                    if job["agent"] and not job["allow_unsafe"]:
                        # What the agent policy judged and what goes on the wire must not drift (a recursive
                        # grep's later payloads come from the response): no state-changing method unless the
                        # call was granted the category.
                        if agentpolicy.method_is_unsafe(method):
                            raise PermissionError(
                                f"agent policy: {method[:40]!r} is a state-changing method and this call was "
                                f"not approved for one; request not sent")
                        if job["recursive"] and any("\r" in v or "\n" in v for v in values):
                            raise PermissionError("agent policy: a recursive grep payload contains a line break; "
                                                  "request not sent")
                    body = httpsend.fix_multipart_crlf(headers, body)
                    if job["http2"]:
                        headers, _ = httpsend.strip_h2_headers(headers)
                    url = _intruder_url(job["scheme"], job["host"], job["port"], headers, path)
                    resp, _req, sent_raw, notes = await session.send_async(
                        client, tool="intruder", method=method, url=url, headers=headers,
                        body=body, follow_redirects=job["follow_redirects"],
                        verify_tls=job["verify_tls"], jar=job["use_jar"],
                    )
                    if notes:
                        result["session"] = notes
                    dur = (time.perf_counter() - started - _req.extensions.get("bw_rate_wait", 0.0)) * 1000.0
                    text = resp.text
                    # grep-match: search each string in the response BODY (before truncation)
                    if grep_terms:
                        result["grep"] = [(t in text) for t in grep_terms]
                    if job["extract"] or job["recursive"]:
                        full = session.response_text(resp)
                        # off the event loop: a slow pattern is cut by payloads' time limit, not by freezing the engine
                        got = await asyncio.to_thread(lambda: [payloads.extract_ex(rx, full) for rx in job["extract"]])
                        result["extract"] = [v for v, _ in got]
                        if any(t for _, t in got):
                            result["regex_timeout"] = True
                        if job["recursive"]:
                            job["last_extract"], rx_to = await asyncio.to_thread(
                                payloads.extract_ex, job["recursive"]["regex"], full)
                            if rx_to:
                                result["regex_timeout"] = True
                                job["last_extract_timeout"] = True
                    truncated = len(text) > MAX_STORED_BODY
                    if truncated:
                        text = text[:MAX_STORED_BODY]
                    result.update(
                        status=resp.status_code,
                        length=len(resp.content),
                        duration_ms=dur,
                    )
                    hv = hostguard.last()       # this request's addressed names (a payload may sit in the Host header)
                    if hv is not None and not hv.refused:
                        result.update(hv.info())
                    status_line = (
                        f"{resp.http_version} {resp.status_code} {resp.reason_phrase}"
                    )
                    hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers.multi_items())
                    job["responses"][index] = (
                        status_line + "\n" + hdrs + "\n\n" + text
                        + ("\n\n[... truncated ...]" if truncated else "")
                    )
                    job["requests"][index] = sent_raw
                    if job["save_history"]:
                        history.append((result, _intruder_flow(_req, resp, time.time() - dur / 1000.0, dur)))
                        if len(history) >= INTRUDER_HISTORY_BATCH:
                            await flush_history()
                except Exception as exc:
                    result["error"] = f"{type(exc).__name__}: {exc}"
                    result["duration_ms"] = (time.perf_counter() - started) * 1000.0
                    job["responses"][index] = f"ERROR: {result['error']}"
                    job["requests"][index] = sent_raw
                finally:
                    job["results"].append(result)
                    job["done"] += 1

        try:
            if job["recursive"]:
                # Recursive grep: each payload is extracted from the previous response.
                value = job["recursive"].get("initial") or ""
                for i in range(job["total"]):
                    if job["state"] == "cancelled":
                        break
                    job["last_extract"] = None
                    job["last_extract_timeout"] = False
                    vals = [payloads.process_one(value, job["recursive"].get("processing") or []) or ""]
                    await one(i, vals)
                    if job["last_extract"] is None:
                        job["stopped"] = (f"the recursive grep regex timed out after request {i} (not a no-match; "
                                          "simplify the pattern)" if job.get("last_extract_timeout")
                                          else f"no match for the recursive grep regex after request {i}")
                        job["total"] = i + 1
                        break
                    value = job["last_extract"]
            else:
                await asyncio.gather(*(one(i, v) for i, v in enumerate(cases)))
        finally:
            await flush_history()      # also on cancel: the rest of the batch is not lost

    if job["state"] != "cancelled":
        job["state"] = "done"


def _intruder_template_names(cfg: "IntruderStart", segments, defaults) -> None:
    """Agent: HTTP 403 before the job starts when the template's FIXED Host header / request line is refused
    (hostguard). A part that holds a payload position is judged per request on the wire instead."""
    head = cfg.request_text.replace("\r\n", "\n").lstrip("\n").split("\n\n", 1)[0].split("\n")
    line_marked = "\u00a7" in head[0] if head else True
    host_marked = any("\u00a7" in ln for ln in head[1:] if ln.partition(":")[0].strip().lower() == "host")
    try:
        method, path, headers, _body = tools.parse_request(tools.build_request(segments, defaults))
        url = _intruder_url(cfg.scheme, cfg.host, cfg.port, headers, path)
    except (ValueError, httpx.InvalidURL):
        return            # the job reports it per request
    names = [(k, v) for k, v in hostguard.header_names(method, path, headers)
             if not (k == "request line" and line_marked) and not (k == "Host header" and host_marked)]
    _agent_names_or_403(names, httpx.URL(url).host or "")


def _intruder_url(scheme: str, host: str, port: int, headers: list, path: str) -> str:
    """Where one Intruder request goes: the source flow's scheme/host/port (else the Host header), the request
    line's path (an absolute URL in it wins). The one rule for the engine and for the agent policy."""
    return tools.resolve_url(scheme, host or tools.host_header(headers), port, path)


def _intruder_cases(cfg: "IntruderStart") -> tuple[list[str], list[str], Optional[dict], list[list[str]]]:
    """(segments, defaults, recursive spec, cases): the attack's concrete payload combinations. Shared
    with the agent policy, which charges and describes exactly this list. Raises ValueError / re.error."""
    segments, defaults = tools.parse_positions(cfg.request_text)
    recursive = None
    for rx in cfg.grep_extract:
        re.compile(rx)
    sets = cfg.payload_sets
    if cfg.payload_specs is not None:
        rec = [s for s in cfg.payload_specs if s.get("type") == "recursive"]
        if rec:
            if cfg.attack != "sniper" or len(defaults) != 1 or len(cfg.payload_specs) != 1:
                raise ValueError("recursive grep needs a sniper attack with exactly one position")
            recursive = dict(rec[0])
            if not recursive.get("regex"):
                raise ValueError("recursive grep needs a regex")
            re.compile(recursive["regex"])
            recursive["processing"] = payloads.validate_rules(recursive.get("processing"))
            sets = [[""] * min(payloads.count(recursive), MAX_REQUESTS)]
        else:
            sets = []
            for spec in cfg.payload_specs:
                spec = dict(spec)
                spec["processing"] = payloads.validate_rules(spec.get("processing"))
                sets.append(payloads.generate(spec, MAX_REQUESTS))
    elif cfg.processing:
        sets = [payloads.process(lst, payloads.validate_rules(cfg.processing[i]))
                if i < len(cfg.processing) else lst for i, lst in enumerate(sets)]
    cases = tools.build_cases(cfg.attack, defaults, sets, MAX_REQUESTS)
    return segments, defaults, recursive, cases


@app.post("/api/intruder/start")
async def api_intruder_start(cfg: IntruderStart):
    try:
        segments, defaults, recursive, cases = _intruder_cases(cfg)
    except (ValueError, re.error, TypeError, AttributeError) as exc:
        raise HTTPException(400, str(exc))

    if not cases:
        raise HTTPException(400, "Üretilecek istek yok (payload listeleri boş olabilir)")
    if len(cases) > MAX_REQUESTS:
        raise HTTPException(
            400,
            f"Toplam istek sayısı {len(cases)}, üst sınır {MAX_REQUESTS}. "
            "Payload listelerini küçültün.",
        )

    if cfg.host:
        _require_scope(cfg.host)
    is_agent = bool(netguard.agent_ctx.get())
    if is_agent:
        # the job (a task created below) inherits the permission; every request is judged on the wire (a payload
        # may sit in the Host header); a template whose Host lines hold no payload position is judged here first
        hostguard.permit(cfg.allow_foreign_host)
        _intruder_template_names(cfg, segments, defaults)
    allow_unsafe = True
    if is_agent:       # the policy's own plan: unsafe facts there mean the unsafe_method category was decided
        try:
            allow_unsafe = any(f["unsafe"] for f in agentpolicy._plan_intruder(cfg)[1])
        except agentpolicy.BadArgs as exc:
            raise HTTPException(400, str(exc))
    concurrency = 1 if recursive else max(1, min(cfg.concurrency, MAX_CONCURRENCY))
    job_id = uuid.uuid4().hex[:12]
    INTRUDER_JOBS[job_id] = {
        "created": time.time(),
        "state": "running",
        "attack": cfg.attack,
        "scheme": cfg.scheme,
        "host": cfg.host.strip(),
        "port": cfg.port,
        "grep_terms": [t for t in (s.strip() for s in cfg.grep) if t],
        "extract": [rx for rx in cfg.grep_extract if rx],
        "recursive": recursive,
        "agent": is_agent,
        "allow_unsafe": allow_unsafe,
        "last_extract": None,
        "stopped": None,
        "delay_ms": max(0, min(cfg.delay_ms, 600_000)),
        "jitter_ms": max(0, min(cfg.jitter_ms, 600_000)),
        "segments": segments,
        "cases": cases,
        "concurrency": concurrency,
        "timeout": cfg.timeout,
        "verify_tls": cfg.verify_tls,
        "follow_redirects": cfg.follow_redirects,
        "max_redirects": netguard.max_redirects(),
        "http2": cfg.http2,
        "use_jar": cfg.use_jar,
        "save_history": True if netguard.agent_ctx.get() else cfg.save_history,   # an agent cannot hide its traffic
        "total": len(cases),
        "done": 0,
        "results": [],
        "responses": {},
        "requests": {},
    }
    _prune_jobs()
    asyncio.create_task(_run_intruder(job_id))
    return {"job_id": job_id, "total": len(cases), "concurrency": concurrency}


@app.get("/api/intruder/status/{job_id}")
def api_intruder_status(job_id: str):
    job = INTRUDER_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    return {
        "state": job["state"],
        "total": job["total"],
        "done": job["done"],
        "attack": job["attack"],
        "grep_terms": job["grep_terms"],
        "extract": job["extract"],
        "stopped": job["stopped"],
        "results": job["results"],
    }


@app.post("/api/intruder/cancel/{job_id}")
def api_intruder_cancel(job_id: str):
    job = INTRUDER_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["state"] = "cancelled"
    return {"ok": True, "state": job["state"]}


@app.get("/api/intruder/result/{job_id}/{index}")
def api_intruder_result(job_id: str, index: int):
    job = INTRUDER_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    response = job["responses"].get(index, "(no response)")
    masked: list[str] = []
    if netguard.agent_ctx.get():     # password query values in the response's Location / Refresh / ... headers
        response, masked = agentpolicy.mask_raw_head_urls(response)
    return {
        "request": job["requests"].get(index, ""),
        "response": response,
        **({"masked_fields": masked} if masked else {}),
    }


# ---------------------------------------------------------------------------
# OAST (interactsh)
# ---------------------------------------------------------------------------
# Tek, aktif OAST oturumu bellekte tutulur.
OAST_STATE: dict[str, Any] = {
    "client": None,
    "task": None,
    "polling": False,
    "server": None,
    "backend": "interactsh",   # "interactsh" | "collaborator"
    "normalize": None,         # the active backend's normalize_interaction fn
    "interval": 6.0,
    "interactions": [],
    "urls": [],
    "error": None,
    "started_at": None,
    "next_index": 0,           # interaction numbering survives trimming the list
    "hidden": set(),          # labels of proof payloads under verification: not shown to an agent until it is done
}
MAX_OAST_INTERACTIONS = 2000
MAX_OAST_URLS = 200            # payload URLs kept (the last ones); status shows at most this many
MAX_OAST_STATUS_INTERACTIONS = 500


class OastStart(BaseModel):
    backend: str = "interactsh"   # "interactsh" (oast.pro …) or "collaborator" (oastify.com)
    server: str = "oast.pro"
    token: str = ""
    interval: float = 6.0


class OastGenerate(BaseModel):
    # Optional note describing the request this payload is injected into, so an
    # incoming interaction can be attributed back to it (token -> request).
    note: str = ""


def _oast_url_record(client: Any, note: str = "", secret: bool = False) -> dict:
    """Build a generated-URL record carrying the note and a hit counter. ``secret`` (a proof's fresh label): a URL
    no one can derive from the session's other labels (Collaborator: a client of its own, ``new_secret_url``;
    an interactsh label already ends in a random nonce)."""
    url = client.new_secret_url() if secret and hasattr(client, "new_secret_url") else client.new_url()
    label = url.split(".", 1)[0]            # the single DNS label that identifies the payload
    if OAST_STATE["backend"] == "collaborator":
        # Collaborator: the label is the interaction id; use a short head as token.
        nonce = label[:13]
    else:
        # interactsh: label = correlation_id + nonce; the nonce is the per-URL part.
        nonce = label[len(client.correlation_id):]
    return {
        "url": url,
        "label": label,
        "nonce": nonce,
        "note": (note or "").strip(),
        "created_at": time.time(),
        "hits": 0,
    }


def _oast_attribute(full_id: str, unique_id: str = "", protocol: str = "") -> "tuple[str, str, bool]":
    """Match an interaction's full-id to a generated URL -> (token, note, matched).

    interactsh's full-id is everything left of the server domain, so it may carry a
    sub-domain prefix (``abc.<label>``, or glued ``abc<label>``); DNS is case-insensitive and
    resolvers may randomise case (0x20), so both sides are lower-cased. Labels are 26-33
    random characters, hence a containment test cannot collide in practice. The hit's protocol
    is kept per URL (``protocols``): a DNS-only hit does not prove the target fetched it."""
    hay = [x.lower() for x in (full_id, unique_id) if x]
    for u in OAST_STATE["urls"]:
        label = u["label"].lower()
        if label and any(label in h for h in hay):
            u["hits"] += 1
            proto = str(protocol or "").lower()
            if proto and proto not in u.setdefault("protocols", []):
                u["protocols"].append(proto)
            return u["nonce"], u["note"], True
    return "", "", False


async def _oast_loop() -> None:
    client = OAST_STATE["client"]
    normalize = OAST_STATE["normalize"] or oast.normalize_interaction
    while OAST_STATE["polling"]:
        try:
            raws = await asyncio.to_thread(client.poll)
            for item in raws:
                n = normalize(item)
                n["index"] = OAST_STATE["next_index"]
                OAST_STATE["next_index"] += 1
                n["received_at"] = time.time()
                token, note, matched = _oast_attribute(n["full_id"], n.get("unique_id", ""), n.get("protocol", ""))
                n["token"] = token
                n["note"] = note
                n["matched"] = matched
                OAST_STATE["interactions"].append(n)
            if len(OAST_STATE["interactions"]) > MAX_OAST_INTERACTIONS:      # bounded: oldest drop out
                del OAST_STATE["interactions"][:len(OAST_STATE["interactions"]) - MAX_OAST_INTERACTIONS]
            OAST_STATE["error"] = None
            OAST_STATE["last_ok"] = time.time()          # a retest needs a successful poll after its replay
        except (oast.InteractshError, collaborator.CollaboratorError) as exc:
            OAST_STATE["error"] = str(exc)
        except Exception as exc:  # keep the loop alive
            OAST_STATE["error"] = f"{type(exc).__name__}: {exc}"
        await asyncio.sleep(OAST_STATE["interval"])


async def _oast_stop_current() -> None:
    OAST_STATE["polling"] = False
    task = OAST_STATE["task"]
    if task:
        task.cancel()
    client = OAST_STATE["client"]
    if client:
        await asyncio.to_thread(client.deregister)
    OAST_STATE["task"] = None


def _oast_add_url(rec: dict) -> None:
    OAST_STATE["urls"].append(rec)
    del OAST_STATE["urls"][:-MAX_OAST_URLS]


def _oast_hidden_for_caller() -> set:
    """Labels an agent must not see yet (the fresh payload label of a proof being verified)."""
    return set(OAST_STATE.get("hidden") or ()) if netguard.agent_ctx.get() else set()


def _oast_is_hidden(hidden: set, *texts: str) -> bool:
    return bool(hidden) and any(h in str(t or "").lower() for h in hidden for t in texts)


def _oast_status() -> dict:
    client = OAST_STATE["client"]
    hidden = _oast_hidden_for_caller()
    summary = [
        {
            "index": i["index"],
            "protocol": i["protocol"],
            "q_type": i["q_type"],
            "remote_address": i["remote_address"],
            "timestamp": i["timestamp"],
            "full_id": i["full_id"],
            "token": i.get("token", ""),
            "note": i.get("note", ""),
            "matched": i.get("matched", False),
            "received_at": i["received_at"],
        }
        for i in OAST_STATE["interactions"][-MAX_OAST_STATUS_INTERACTIONS:]
        if not _oast_is_hidden(hidden, i.get("full_id"), i.get("unique_id"))
    ]
    urls = [
        {"url": u["url"], "note": u["note"], "hits": u["hits"]}
        for u in OAST_STATE["urls"]
        if not _oast_is_hidden(hidden, u["label"])
    ]
    return {
        "active": client is not None,
        "polling": OAST_STATE["polling"],
        "server": OAST_STATE["server"],
        "backend": OAST_STATE["backend"],
        "correlation_id": client.correlation_id if client else None,
        "urls": urls,
        "interactions": summary,
        "count": len(summary),
        "error": OAST_STATE["error"],
    }


@app.post("/api/oast/start")
async def api_oast_start(cfg: OastStart):
    await _oast_stop_current()
    backend = cfg.backend if cfg.backend in ("interactsh", "collaborator") else "interactsh"
    OAST_STATE.update(
        client=None, interactions=[], urls=[], error=None, next_index=0,
        server=cfg.server, backend=backend, interval=max(2.0, cfg.interval),
    )
    if backend == "collaborator":
        client = collaborator.CollaboratorClient(server=cfg.server, token=cfg.token)
        OAST_STATE["normalize"] = collaborator.normalize_interaction
    else:
        client = oast.InteractshClient(server=cfg.server, token=cfg.token)
        OAST_STATE["normalize"] = oast.normalize_interaction
    try:
        await asyncio.to_thread(client.register)
    except (oast.InteractshError, collaborator.CollaboratorError) as exc:
        raise HTTPException(400, str(exc))
    OAST_STATE["client"] = client
    OAST_STATE["started_at"] = time.time()
    _oast_add_url(_oast_url_record(client))
    OAST_STATE["polling"] = True
    OAST_STATE["task"] = asyncio.create_task(_oast_loop())
    return _oast_status()


@app.post("/api/oast/generate")
def api_oast_generate(cfg: OastGenerate = OastGenerate()):
    client = OAST_STATE["client"]
    if client is None:
        raise HTTPException(400, "Aktif OAST oturumu yok")
    rec = _oast_url_record(client, cfg.note)
    _oast_add_url(rec)
    return {"url": rec["url"], "note": rec["note"]}


@app.post("/api/oast/pause")
def api_oast_pause():
    if OAST_STATE["client"] is None:
        raise HTTPException(400, "Aktif OAST oturumu yok")
    OAST_STATE["polling"] = False
    return _oast_status()


@app.post("/api/oast/resume")
async def api_oast_resume():
    if OAST_STATE["client"] is None:
        raise HTTPException(400, "Aktif OAST oturumu yok")
    if not OAST_STATE["polling"]:
        OAST_STATE["polling"] = True
        OAST_STATE["task"] = asyncio.create_task(_oast_loop())
    return _oast_status()


@app.post("/api/oast/stop")
async def api_oast_stop():
    await _oast_stop_current()
    OAST_STATE.update(client=None, server=None, started_at=None)
    return {"ok": True}


@app.get("/api/oast/status")
def api_oast_status():
    return _oast_status()


@app.get("/api/oast/interaction/{index}")
def api_oast_interaction(index: int):
    hidden = _oast_hidden_for_caller()
    for it in OAST_STATE["interactions"]:
        if it.get("index") == index and not _oast_is_hidden(hidden, it.get("full_id"), it.get("unique_id")):
            return it
    raise HTTPException(404, "Etkileşim bulunamadı")


# ---------------------------------------------------------------------------
# WebSocket (capture viewing + injection queue)
# ---------------------------------------------------------------------------
class WsInjectRequest(BaseModel):
    flow_id: str
    direction: str = "c2s"       # c2s | s2c
    type: str = "text"           # text | binary
    content_text: Optional[str] = None
    content_base64: Optional[str] = None


@app.get("/api/ws/flows")
def api_ws_flows(host: Optional[str] = None, limit: int = Query(0, ge=0, le=1000)):
    conn = db.connect()
    try:
        flows = db.ws_list_flows(conn, host=host or None, limit=None if netguard.agent_ctx.get() else (limit or None))
    finally:
        conn.close()
    if netguard.agent_ctx.get():       # an agent lists only connections to hosts in its strict scope
        flows = [f for f in flows if _agent_may_read_flow(f)][:limit or None]
    hidden = _oast_hidden_for_caller()
    if hidden:
        flows = [f for f in flows if not _oast_is_hidden(hidden, json.dumps(f, default=str))]
    if netguard.agent_ctx.get():       # password values in a URL query are masked for an agent
        flows = [agentpolicy.mask_flow_url(f) for f in flows]
    return {"flows": flows}


@app.get("/api/ws/flows/{flow_id}/messages")
def api_ws_messages(flow_id: str, after_id: int = 0, limit: int = Query(0, ge=0, le=1000),
                    q: Optional[str] = None):
    conn = db.connect()
    try:
        if netguard.agent_ctx.get():   # an agent reads only connections to hosts in its strict scope
            row = conn.execute("SELECT host, url FROM ws_flows WHERE flow_id=?", (flow_id,)).fetchone()
            if row is None or not _agent_may_read_flow(dict(row)):
                return {"messages": []}    # same answer as an unknown connection id
        # an agent's q matches a client message as it is shown masked (no oracle for a password)
        msgs = db.ws_list_messages(conn, flow_id, after_id=after_id, limit=limit or None, q=q or None,
                                   mask_c2s=agentpolicy.search_text if netguard.agent_ctx.get() else None)
    finally:
        conn.close()
    hidden = _oast_hidden_for_caller()
    if hidden:
        msgs = [m for m in msgs if not _oast_is_hidden(hidden, json.dumps(m, default=str))]
    if netguard.agent_ctx.get():       # c2s password values are masked for an agent (History keeps them)
        msgs = [agentpolicy.mask_ws_message(m) for m in msgs]
    return {"messages": msgs}


@app.post("/api/ws/inject")
def api_ws_inject(reqdata: WsInjectRequest):
    if reqdata.direction not in ("c2s", "s2c"):
        raise HTTPException(400, "direction c2s veya s2c olmalı")
    if reqdata.content_base64 is not None:
        content = base64.b64decode(reqdata.content_base64)
    elif reqdata.content_text is not None:
        content = reqdata.content_text.encode("utf-8")
    else:
        content = b""

    conn = db.connect()
    try:
        flow = conn.execute(
            "SELECT state, host FROM ws_flows WHERE flow_id=?", (reqdata.flow_id,)
        ).fetchone()
        if flow is None:
            raise HTTPException(404, "WebSocket akışı bulunamadı")
        _require_scope(flow["host"] or "")
        if flow["state"] != "open":
            raise HTTPException(409, "Bağlantı artık açık değil; mesaj gönderilemez")
        inject_id = db.ws_enqueue_inject(
            conn,
            flow_id=reqdata.flow_id,
            direction=reqdata.direction,
            type=reqdata.type,
            content=content,
            created_at=time.time(),
        )
    finally:
        conn.close()
    # the addon processes the queue within ~0.4s; status is polled from a separate endpoint.
    return {"inject_id": inject_id, "status": "pending"}


@app.get("/api/ws/inject/{inject_id}")
def api_ws_inject_status(inject_id: int):
    conn = db.connect()
    try:
        row = db.ws_get_inject(conn, inject_id)
    finally:
        conn.close()
    if row is None:
        raise HTTPException(404, "Enjeksiyon kaydı bulunamadı")
    return row


# ---------------------------------------------------------------------------
# Raw — raw TCP/TLS request sender (smuggling)
# ---------------------------------------------------------------------------
class RawSendRequest(BaseModel):
    host: str
    port: int = 80
    tls: bool = False
    http_version: str = "1.1"        # 1.1 (raw socket) | 2 (h2)
    h2_malformed: bool = False       # h2: outbound validation/normalization off (smuggling)
    smuggle: bool = False            # h2 smuggle + follow-up request mode
    rounds: int = 1                  # smuggle modunda otomatik tekrar
    mode: str = "crlf"               # crlf | lf | escape (1.1 only)
    request1: str = ""
    request2: Optional[str] = None   # second request on the same socket/connection
    timeout: float = 10.0
    read_idle: float = 1.0
    delay_ms: int = 0
    sni: Optional[str] = None
    # HTTP/1.1: pause request 1 for pause_ms after pause_marker (escape syntax,
    # e.g. "\\r\\n\\r\\n"; empty = end of the header block) — pause-based desync.
    pause_ms: int = 0
    pause_marker: str = ""
    # HTTP/1.1: send request 2 only after reading response 1 (same connection).
    sequential: bool = False
    # HTTP/1.1 repeat (repeat > 1 starts a background job; see /api/raw/jobs/{id}).
    repeat: int = 1                  # 1..RAW_MAX_REPEAT; every round opens a new connection
    repeat_delay_ms: int = 0         # pause between rounds
    stop_regex: str = ""             # searched in the raw response (headers + body, latin-1)
    stop_on: str = "last"            # response1 | response2 | any | last (default: last response)
    stop_ignore_case: bool = False
    stop_negate: bool = False        # stop when the regex does NOT match
    after_match_wait_ms: int = 0     # send nothing for this long after a match
    continue_after_match: bool = False
    max_seconds: float = 0           # total time limit (0 = none)
    check_url: str = ""              # GET this after a match (+ wait); check_regex decides "solved"
    check_regex: str = ""


RAW_MAX_REPEAT = 500
RAW_MAX_MATCHES = 20                 # matched rounds whose full responses are kept
RAW_JOBS: dict[str, dict] = {}


def _raw_prune_jobs() -> None:
    if len(RAW_JOBS) <= MAX_JOBS:
        return
    oldest = sorted(((k, v) for k, v in RAW_JOBS.items() if v["state"] != "running"),
                    key=lambda kv: kv[1]["created"])
    for jid, _ in oldest[: len(RAW_JOBS) - MAX_JOBS]:
        RAW_JOBS.pop(jid, None)


def _raw_response_info(resp: bytes) -> dict:
    head = resp.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    ctype = ""
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        if k.strip().lower() == "content-type":
            ctype = v.strip()
            break
    return {"status_line": lines[0][:200], "size": len(resp), "content_type": ctype[:200]}


async def _raw_sleep(job: dict, seconds: float) -> None:
    """Cancel-aware sleep."""
    end = time.monotonic() + seconds
    while job["state"] == "running":
        left = end - time.monotonic()
        if left <= 0:
            return
        await asyncio.sleep(min(left, 0.2))


async def _raw_check(job: dict) -> None:
    """GET check_url through the shared send path (scope hook, rate limit, plugins)."""
    async with httpx.AsyncClient(
        verify=bool(config.load().get("verify_tls", False)), follow_redirects=True,
        timeout=job["params"]["timeout"], event_hooks={"request": [_ascope_hook]},
    ) as client:
        resp, _req, _raw, _n = await session.send_async(
            client, tool="raw", method="GET", url=job["check_url"], headers=[], body=None,
            follow_redirects=True, verify_tls=False, jar=False)
    text = session.response_text(resp)
    job["check_status"] = resp.status_code
    job["check_matched"] = bool(job["check_rx"].search(text))


async def _run_raw_repeat(job_id: str) -> None:
    job = RAW_JOBS[job_id]
    prm = job["params"]
    started = time.monotonic()
    rx = job["stop_rx"]
    try:
        for rnd in range(1, job["repeat"] + 1):
            if job["state"] != "running":
                break
            if job["max_seconds"] and time.monotonic() - started >= job["max_seconds"]:
                job["stopped"] = "max_seconds"
                break
            job["round"] = rnd
            result = await asyncio.to_thread(raw.send_raw, **prm)
            entries = result.get("requests", [])
            resps = [base64.b64decode(e.get("response_base64") or "") for e in entries]
            info = [_raw_response_info(r) | {"index": i + 1, "duration_ms": round(e.get("duration_ms", 0))}
                    for i, (r, e) in enumerate(zip(resps, entries))]
            row = {"round": rnd, "error": result.get("error"), "responses": info, "matched": False}
            for e in entries:
                if e.get("send_error") or e.get("recv_error"):
                    row["error"] = row["error"] or e.get("send_error") or e.get("recv_error")
            trigger = False
            if rx is not None:
                on = job["stop_on"]
                if on == "response1":
                    pool = resps[:1]
                elif on == "response2":
                    pool = resps[1:2]
                elif on == "any":
                    pool = resps
                else:
                    pool = resps[-1:]
                found = [bool(rx.search(r.decode("latin-1"))) for r in pool]
                hit = (not any(found)) if job["stop_negate"] else any(found)
                # no response to test (error round): a negated pattern must not "match" on nothing
                trigger = hit and bool(pool)
            row["matched"] = trigger
            job["rows"].append(row)
            job["last_responses"] = info
            if trigger:
                job["matches"] += 1
                if len(job["match_results"]) < RAW_MAX_MATCHES:
                    job["match_results"].append({
                        "round": rnd, "responses": info,
                        "responses_base64": [base64.b64encode(r[:raw.RACE_BODY_CAP]).decode("ascii") for r in resps]})
                if job["after_match_wait_ms"]:
                    job["waiting"] = True
                    await _raw_sleep(job, job["after_match_wait_ms"] / 1000.0)
                    job["waiting"] = False
                    if job["state"] != "running":
                        break
                if job["check_url"]:
                    try:
                        await _raw_check(job)
                    except Exception as exc:  # noqa: BLE001 — surfaced in the job, loop decides below
                        job["check_error"] = f"{type(exc).__name__}: {exc}"
                    if job.get("check_matched"):
                        job["solved"] = True
                        job["stopped"] = "solved"
                        break
                if not job["continue_after_match"]:
                    job["stopped"] = "matched"
                    break
            if rnd < job["repeat"] and job["repeat_delay_ms"]:
                await _raw_sleep(job, job["repeat_delay_ms"] / 1000.0)
        else:
            job["stopped"] = job["stopped"] or "repeat_exhausted"
        if job["stopped"] is None and job["state"] == "running":
            job["stopped"] = "repeat_exhausted"
    except Exception as exc:  # noqa: BLE001
        job["error"] = f"{type(exc).__name__}: {exc}"
        job["stopped"] = "error"
    finally:
        job["elapsed"] = time.monotonic() - started
        if job["state"] == "running":
            job["state"] = "error" if job["error"] else "done"
        elif job["state"] == "cancelled":
            job["stopped"] = "cancelled"


def _raw_job_view(job: dict, full: bool = False) -> dict:
    out = {k: job[k] for k in (
        "job_id", "state", "stopped", "repeat", "round", "matches", "solved", "error", "waiting",
        "check_url", "check_matched", "check_status", "check_error")}
    out["elapsed"] = job["elapsed"] if job["elapsed"] is not None else time.monotonic() - job["t0"]
    out["last_responses"] = job["last_responses"]
    out["rows"] = job["rows"] if full else job["rows"][-10:]
    out["match_results"] = job["match_results"]
    return out


@app.get("/api/raw/jobs/{job_id}")
def api_raw_job(job_id: str, full: bool = False):
    job = RAW_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    return _raw_job_view(job, full=full)


@app.post("/api/raw/jobs/{job_id}/cancel")
def api_raw_job_cancel(job_id: str):
    job = RAW_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["stopped"] = "cancelled"
        job["state"] = "cancelled"
    return {"ok": True, "state": job["state"]}


@app.post("/api/raw/send")
async def api_raw_send(reqdata: RawSendRequest):
    host = reqdata.host.strip()
    if not host:
        raise HTTPException(400, "host gerekli")
    if not (1 <= reqdata.port <= 65535):
        raise HTTPException(400, "port 1-65535 arası olmalı")
    _require_scope(host)
    sni = reqdata.sni.strip() if reqdata.sni else None
    # Add the configured global (researcher) headers to the raw request text too.
    reqdata.request1 = config.inject_into_raw_text(reqdata.request1, mode=reqdata.mode)
    if reqdata.request2:
        reqdata.request2 = config.inject_into_raw_text(reqdata.request2, mode=reqdata.mode)

    def _h2_req(text: str) -> dict:
        # Pseudo-header lines (":path: ...") override the request line (HTTP/2 only).
        text, pseudo = raw.split_pseudo(text)
        try:
            method, path, headers, body = tools.parse_request(text)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        authority = tools.host_header(headers) or (
            host if reqdata.port == 443 else f"{host}:{reqdata.port}"
        )
        return {"method": method, "path": path, "headers": headers,
                "body": body, "authority": authority, "pseudo": pseudo}

    if reqdata.smuggle:
        # h2 smuggle (Request 1, malformed) + follow-up (Request 2, normal).
        if not (reqdata.request2 and reqdata.request2.strip()):
            raise HTTPException(400, "smuggle modu için İstek 2 (takip) gerekli")
        result = await asyncio.to_thread(
            raw.h2_smuggle_followup,
            host=host, port=reqdata.port,
            smuggle=_h2_req(reqdata.request1),
            followup=_h2_req(reqdata.request2),
            rounds=reqdata.rounds, delay_ms=reqdata.delay_ms,
            timeout=reqdata.timeout, read_idle=reqdata.read_idle, sni=sni,
        )
        return result

    if reqdata.http_version == "2":
        # HTTP/2: the raw request text is parsed and turned into a valid h2 request.
        req_texts = [reqdata.request1]
        if reqdata.request2 and reqdata.request2.strip():
            req_texts.append(reqdata.request2)
        requests = [_h2_req(text) for text in req_texts]
        result = await asyncio.to_thread(
            raw.h2_send, host=host, port=reqdata.port, requests=requests,
            timeout=reqdata.timeout, read_idle=reqdata.read_idle, sni=sni,
            malformed=reqdata.h2_malformed,
        )
        return result

    # HTTP/1.1 raw socket (existing behavior + two-request pipeline).
    if reqdata.mode not in ("crlf", "lf", "escape"):
        raise HTTPException(400, "mode crlf | lf | escape olmalı")
    try:
        payloads = [raw.encode_payload(reqdata.request1, reqdata.mode)]
        if reqdata.request2 and reqdata.request2.strip():
            payloads.append(raw.encode_payload(reqdata.request2, reqdata.mode))
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    send_args = dict(
        host=host,
        port=reqdata.port,
        use_tls=reqdata.tls,
        payloads=payloads,
        timeout=reqdata.timeout,
        read_idle=reqdata.read_idle,
        delay_ms=reqdata.delay_ms,
        sni=sni,
        pause_after=raw._decode_escapes(reqdata.pause_marker) if reqdata.pause_marker else None,
        pause_ms=max(0, min(reqdata.pause_ms, 600_000)),
        sequential=reqdata.sequential,
    )
    if reqdata.repeat <= 1:
        return await asyncio.to_thread(raw.send_raw, **send_args)

    # repeat > 1: background job (raw bytes are encoded once, so injected headers stay the same).
    if reqdata.repeat > RAW_MAX_REPEAT:
        raise HTTPException(400, f"repeat en çok {RAW_MAX_REPEAT} olabilir")
    if reqdata.stop_on not in ("response1", "response2", "any", "last"):
        raise HTTPException(400, "stop_on response1 | response2 | any | last olmalı")
    flags = re.IGNORECASE if reqdata.stop_ignore_case else 0
    try:
        stop_rx = re.compile(reqdata.stop_regex, flags) if reqdata.stop_regex else None
        check_rx = re.compile(reqdata.check_regex, re.IGNORECASE) if reqdata.check_regex else None
    except re.error as exc:
        raise HTTPException(400, f"geçersiz regex: {exc}")
    check_url = reqdata.check_url.strip()
    if check_url:
        cu = httpx.URL(check_url) if check_url.startswith(("http://", "https://")) else None
        if cu is None or not cu.host:
            raise HTTPException(400, "check_url http(s) olmalı")
        _require_scope(cu.host)
        if check_rx is None:
            raise HTTPException(400, "check_url için check_regex gerekli")
    job_id = uuid.uuid4().hex[:12]
    RAW_JOBS[job_id] = {
        "job_id": job_id, "created": time.time(), "t0": time.monotonic(), "elapsed": None,
        "state": "running", "stopped": None, "error": None, "waiting": False,
        "repeat": reqdata.repeat, "round": 0, "matches": 0, "solved": False,
        "repeat_delay_ms": max(0, min(reqdata.repeat_delay_ms, 600_000)),
        "stop_rx": stop_rx, "stop_on": reqdata.stop_on, "stop_negate": reqdata.stop_negate,
        "after_match_wait_ms": max(0, min(reqdata.after_match_wait_ms, 600_000)),
        "continue_after_match": reqdata.continue_after_match,
        "max_seconds": max(0.0, reqdata.max_seconds),
        "check_url": check_url, "check_rx": check_rx,
        "check_matched": None, "check_status": None, "check_error": None,
        "params": send_args, "rows": [], "last_responses": [], "match_results": [],
    }
    _raw_prune_jobs()
    asyncio.create_task(_run_raw_repeat(job_id))
    return {"job_id": job_id, "state": "running", "repeat": reqdata.repeat}


# ---------------------------------------------------------------------------
# Race — race-condition attack via last-byte synchronization
# ---------------------------------------------------------------------------
class RaceRequest(BaseModel):
    host: str
    port: int = 80
    tls: bool = False
    sync_mode: str = "last-byte"     # last-byte (HTTP/1.1) | single-packet (HTTP/2)
    # One request sent `count` times; or several requests separated by a line that
    # is exactly "---" (a group: each sent once, all in the same burst).
    request: str = ""
    count: int = 20
    # With §markers§ in a single request: one request per payload (Turbo Intruder
    # style; every marker gets the same payload). `count` is then ignored.
    payloads: list[str] = Field(default_factory=list)
    timeout: float = 10.0
    read_idle: float = 1.0
    prefix_delay_ms: int = 100
    sni: Optional[str] = None
    use_jar: Optional[bool] = None      # cookie jar for the burst; None = global setting (Session)
    # AGENT calls only: Host header / request line / :authority / SNI may name hosts outside the scope (hostguard)
    allow_foreign_host: bool = False


_GROUP_SPLIT = re.compile(r"(?m)^---[ \t]*\r?$\n?")


def race_requests(text: str, payloads: list[str]) -> list[str]:
    """The concrete request texts of a race: a "---" separated group, payload
    substitutions of one §marked§ template, or the single request as-is."""
    parts = [p.strip("\r\n") for p in _GROUP_SPLIT.split(text or "") if p.strip()]
    if not parts:
        raise ValueError("empty request")
    marked = [p for p in parts if tools.parse_positions(p)[1]]
    values = [v for v in payloads if v != ""]
    if values:
        if len(parts) != 1 or not marked:
            raise ValueError("a payload list needs exactly one request with §markers§")
        segments, defaults = tools.parse_positions(parts[0])
        parts = [tools.build_request(segments, [v] * len(defaults)) for v in values]
    elif marked:
        # Markers without payloads: send the default values.
        parts = [tools.build_request(*tools.parse_positions(p)) for p in parts]
    if len(parts) > raw.MAX_RACE:
        raise ValueError(f"{len(parts)} requests; the limit is {raw.MAX_RACE}")
    return parts


def _race_plan(reqdata: "RaceRequest") -> tuple[list[str], list, bool, int]:
    """(request texts, parsed requests, single, copies): what a race sends. One request alone (also a
    one-payload list) is sent ``count`` times; a group once each. The agent policy charges exactly
    ``len(texts) * copies``. Raises ValueError."""
    texts = race_requests(reqdata.request, reqdata.payloads)
    parsed = [tools.parse_request(t) for t in texts]
    single = len(parsed) == 1
    copies = max(1, min(reqdata.count, raw.MAX_RACE)) if single else 1   # one request N times
    return texts, parsed, single, copies


@app.post("/api/race/run")
async def api_race_run(reqdata: RaceRequest):
    host, port = tools.clean_host(reqdata.host, reqdata.port)
    if not host:
        raise HTTPException(400, "host gerekli")
    _require_scope(host)
    if not port:
        port = 443 if reqdata.tls else 80
    if not (1 <= port <= 65535):
        raise HTTPException(400, "port 1-65535 arası olmalı")

    try:
        texts, parsed, single, copies = _race_plan(reqdata)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    labels = [f"{m} {p}" for m, p, _, _ in parsed]
    sni = reqdata.sni.strip() if reqdata.sni else None
    if netguard.agent_ctx.get():
        # judged before anything is sent (and again on the wire, after the jar and global headers): the race threads
        # inherit the permission
        hostguard.permit(reqdata.allow_foreign_host)
        pre = hostguard.Verdict(connect=host)          # all requests' addressed names, for the result
        for method, path, headers, _b in parsed:
            names = hostguard.header_names(method, path, config.apply_to_pairs(headers))
            if reqdata.sync_mode == "single-packet":
                names.append((":authority", tools.host_header(headers) or host))
            if sni:
                names.append(("TLS SNI", sni))
            v = _agent_names_or_403(names, host)
            pre.foreign += [n for n in v.foreign if n not in pre.foreign]
            pre.vhost += [n for n in v.vhost if n not in pre.vhost]
    # Cookie jar: same rule as Repeater/Intruder (missing cookies added, typed ones kept).
    # Resolved once per request template, before the burst, so the jar lookup costs no wire time.
    jar_cfg = config.load()
    jar_scheme = "https" if (reqdata.tls or reqdata.sync_mode == "single-packet") else "http"
    jar_notes: list[str] = []
    if session.jar_applies(jar_cfg, "race", reqdata.use_jar):
        applied = []
        for method, path, headers, body in parsed:
            h, n = await asyncio.to_thread(
                session.apply_jar, jar_cfg, "race", tools.resolve_url(jar_scheme, host, port, path), headers, True)
            applied.append((method, path, h, body))
            jar_notes += n
        parsed = applied

    if reqdata.sync_mode == "single-packet":
        # HTTP/2 single-packet attack (ALPN h2 → TLS zorunlu).
        group, shown = [], []
        for method, path, headers, body in parsed:
            headers = config.apply_to_pairs(headers)      # global (researcher) headers
            authority = tools.host_header(headers) or (host if port == 443 else f"{host}:{port}")
            group.append({"method": method, "path": path, "headers": headers,
                          "body": body, "authority": authority})
            shown.append(_render_h2_request(method, path, authority, headers, body))
        result = await asyncio.to_thread(
            raw.race_single_packet,
            host=host, port=port, requests=group * copies,
            timeout=reqdata.timeout, read_idle=reqdata.read_idle,
            prefix_delay_ms=reqdata.prefix_delay_ms, sni=sni,
        )
    else:
        # last-byte (HTTP/1.1): the exact same wire bytes as Repeater.
        scheme = "https" if reqdata.tls else "http"
        wires = []
        with httpx.Client() as client:
            for method, path, headers, body in parsed:
                url = tools.resolve_url(scheme, host, port, path)
                req, _ = httpsend.build_request(
                    client, method=method, url=url, headers=headers,
                    body=httpsend.fix_multipart_crlf(headers, body), tool="race")
                wires.append(httpsend.request_wire_bytes(req))
        result = await asyncio.to_thread(
            raw.race_last_byte,
            host=host, port=port, use_tls=reqdata.tls, payloads=wires * copies,
            timeout=reqdata.timeout, read_idle=reqdata.read_idle,
            prefix_delay_ms=reqdata.prefix_delay_ms, sni=sni,
        )
        shown = [w.decode("latin-1") for w in wires]

    for r in result.get("results", []):
        r["label"] = labels[0] if single else labels[r["index"]]
    sep = "\r\n\r\n--- next request ---\r\n\r\n"
    result["group_size"] = len(texts)
    if netguard.agent_ctx.get():
        if not result.get("error"):
            result.update(pre.info())
    result["session_notes"] = jar_notes
    result["sent_request"] = sep.join(shown)
    result["sent_request_hex"] = raw.hexdump(result["sent_request"].encode("latin-1", "replace"))
    return result


def _render_h2_request(method, path, authority, headers, body: Optional[bytes]) -> str:
    """Render an HTTP/2 request as readable text for display (including pseudo-headers)."""
    forbidden = {"host", "connection", "keep-alive", "proxy-connection",
                 "transfer-encoding", "upgrade", "content-length"}
    lines = [f":method: {method}", f":path: {path}", ":scheme: https",
             f":authority: {authority}"]
    lines += [f"{k.lower()}: {v}" for k, v in headers if k.lower() not in forbidden]
    text = "\r\n".join(lines) + "\r\n\r\n"
    if body:
        try:
            text += body.decode("utf-8")
        except UnicodeDecodeError:
            text += body.decode("latin-1")
    return text


# ---------------------------------------------------------------------------
# Statik UI
# ---------------------------------------------------------------------------
_LOGIN_PAGE = """<!doctype html><meta charset="utf-8"><title>Blackwall</title>
<body style="background:#080103;color:#c9b8bd;font:15px/1.5 monospace;padding:3em">
<h1 style="color:#ff2b4a">Blackwall</h1>
<p>This page needs the one-time login URL that Blackwall printed when it started
(<code>http://127.0.0.1:PORT/login?launch=...</code>). The desktop window opens it by itself.</p>
<p>Lost it? Restart Blackwall, or ask a logged-in session for a new one
(<code>POST /api/auth/launch-url</code>).</p></body>"""


def _is_human_browser(request: Request) -> bool:
    """Never an agent: no token / run header, and not a peer relayed by the cage."""
    return not (security.TOKEN_HEADER in request.headers or agentpolicy.RUN_HEADER in request.headers
                or security.is_caged(request.client.host if request.client else None))


@app.get("/")
def index(request: Request):
    """The UI. The human token is NEVER set here: the cookie is only handed out by ``/login`` against the
    one-time launch secret (a browser that already has the cookie gets the page; anyone else a hint)."""
    if not _is_human_browser(request) or not security.token_ok(request.cookies.get(security.TOKEN_COOKIE, "")):
        return HTMLResponse(_LOGIN_PAGE, status_code=401, headers={"cache-control": "no-store"})
    resp = FileResponse(STATIC_DIR / "index.html")
    resp.headers["cache-control"] = "no-store"
    return resp


@app.get("/login")
def login(request: Request, launch: str = ""):
    """Swap the one-time launch secret for the UI cookie, then show the UI (the secret leaves the URL)."""
    if not _is_human_browser(request) or not security.consume_launch_secret(launch):
        return HTMLResponse(_LOGIN_PAGE, status_code=401, headers={"cache-control": "no-store"})
    resp = RedirectResponse("/", status_code=303)
    resp.headers["cache-control"] = "no-store"
    resp.set_cookie(security.TOKEN_COOKIE, security.token(), httponly=True, samesite="strict", path="/")
    return resp


@app.post("/api/auth/launch-url")
def api_launch_url(request: Request):
    """Human only (the agent route table does not list it): a fresh one-time login URL, e.g. for a second browser."""
    host = request.headers.get("host") or "127.0.0.1:8000"
    return {"url": security.login_url(f"http://{host}")}


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------------------------------------------------------------------
# What the agent policy reads (blackwall/agentpolicy.py): the request model of every agent-callable
# endpoint (it validates the body with the SAME model FastAPI will, so a wrong type is a 400 + audit row
# and the cost / approval text / fingerprint come from what the engine will really see), and a token that
# ends (revoked / expired) takes its jobs and budget with it.
# ---------------------------------------------------------------------------
AGENT_MODELS: dict[str, type] = {
    "send_request": RepeaterRequest, "run_intruder": IntruderStart, "run_authz": AuthzIn,
    "probe_hosts": ProbeIn, "find_subdomains": SubdomainsIn, "exploit_server": ExploitIn,
    "race_run": RaceRequest, "decode": DecoderRequest, "jwt_decode": JwtDecodeRequest,
    "jwt_sign": JwtSignRequest, "browser_open": AgentOpenIn, "browser_nav": AgentNavIn,
    "browser_eval": AgentEvalIn, "browser_click": AgentClickIn, "browser_type": AgentTypeIn,
    "browser_key": AgentKeyIn, "browser_screenshot": AgentShotIn, "browser_text": AgentTextIn,
    "browser_forget": AgentNameIn, "browser_close": AgentNameIn,
    "record_finding": agent_routes.FindingIn, "retest_finding": agent_routes.RetestIn,
}
AGENT_MODELS.update({"crawl": CrawlIn, "discover_content": DiscoverIn})
security.on_token_end(lambda tid: (agentpolicy.cancel_jobs(tid), agentpolicy.drop_run(tid)))
