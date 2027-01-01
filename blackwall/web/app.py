"""The FastAPI application: it includes the routers and holds what is not an endpoint group: startup, the passive
loop, the request guard, error texts in two languages, login and UI, and what the agent policy needs. The endpoints
are in the ``*_routes`` modules.

Run:
    uvicorn blackwall.web.app:app --reload
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import socket
import sqlite3
import ssl
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from blackwall import (
    __version__, agentbrowser, agentpolicy, browser, cdp, config, db, netcfg, netguard, passive, plugins, project, proof, security,
    target, uiprefs,
)
from blackwall.web import (
    agent_routes, authz_routes, browse_routes, browser_routes, intruder_routes, oast_routes, project_routes, raw_routes,
    repeater_routes, scan_routes, settings_routes, target_routes, tool_routes, toolbox_routes, traffic_routes,
)
from blackwall.web.authz_routes import AuthzIn
from blackwall.web.browser_routes import (
    AgentClickIn, AgentEvalIn, AgentKeyIn, AgentNameIn, AgentNavIn, AgentOpenIn, AgentShotIn, AgentTextIn,
    AgentTypeIn,
)
from blackwall.web.intruder_routes import INTRUDER_JOBS, IntruderStart
from blackwall.web.raw_routes import RaceRequest, RawSendRequest
from blackwall.web.repeater_routes import RepeaterRequest
from blackwall.web.target_routes import CrawlIn, DiscoverIn, TARGET_JOBS
from blackwall.web.tool_routes import ProbeIn, SubdomainsIn, TOOL_JOBS
from blackwall.web.toolbox_routes import DecoderRequest, ExploitIn, JwtDecodeRequest, JwtSignRequest, SerialBuild, SerialRead

# Read as ``web.app.<name>`` by agentpolicy, agent_routes, proof and the tests. A test that replaces a name patches the
# module that uses it: a patch here changes nothing there. Not re-exported, so that an old patch fails:
# ``_proxy_listening``, ``_SCAN_CHUNK_ROWS``, ``_SCAN_MAX_ROWS``, ``_intruder_flush``, ``_run_subdomains``.
from blackwall.web.authz_routes import _authz_history, authz_selection  # noqa: F401
from blackwall.web.common import MAX_JOBS, MAX_REQUESTS, _in_scope, req_lang  # noqa: F401
from blackwall.web.intruder_routes import (  # noqa: F401
    MAX_CONCURRENCY, _intruder_cases, _intruder_url, _prune_jobs, api_intruder_result,
)
from blackwall.web.oast_routes import (  # noqa: F401
    MAX_OAST_INTERACTIONS, MAX_OAST_STATUS_INTERACTIONS, MAX_OAST_URLS, OAST_STATE, _oast_add_url, _oast_attribute,
    _oast_scan_evidence, _oast_url_record,
)
from blackwall.web.raw_routes import _race_plan, _race_target, race_requests  # noqa: F401
from blackwall.web.repeater_routes import (  # noqa: F401
    REPEATER_TABS_MAX, _raw_loose_headers, _repeater_plan, _repeater_target, _structured_as_raw, api_repeater_send,
)
from blackwall.web.scan_routes import ScanIn, _run_scan, _scan_bases  # noqa: F401
from blackwall.web.target_routes import _discover_words, _new_job, api_crawl, api_discover, api_target_job  # noqa: F401
from blackwall.web.tool_routes import _new_tool_job, _record_tool_issue, api_tool_job  # noqa: F401

STATIC_DIR = Path(__file__).resolve().parent / "static"

netguard.install()
# No /docs, /redoc, /openapi.json: they sit outside /api, so they answered without a token, and nothing uses them.
app = FastAPI(title="Blackwall", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(agent_routes.router)
app.include_router(authz_routes.router)
app.include_router(browse_routes.router)
app.include_router(browser_routes.router)
app.include_router(intruder_routes.router)
app.include_router(oast_routes.router)
app.include_router(project_routes.router)
app.include_router(raw_routes.router)
app.include_router(repeater_routes.router)
app.include_router(scan_routes.router)
app.include_router(settings_routes.router)
app.include_router(target_routes.router)
app.include_router(tool_routes.router)
app.include_router(toolbox_routes.router)
app.include_router(traffic_routes.router)


@app.exception_handler(httpx.InvalidURL)
async def _invalid_url(request: Request, exc: httpx.InvalidURL):
    return JSONResponse(status_code=400, content={"detail": f"invalid URL: {exc}"})


@app.exception_handler(config.NotSaved)
async def _config_not_saved(request: Request, exc: config.NotSaved):
    return JSONResponse(status_code=409, content={"detail": str(exc)})


def _storage_error(request: Request, exc: Exception) -> JSONResponse:
    """The database or a file could not be read or written (full disk, locked database, no permission): say so."""
    logging.getLogger("uvicorn.error").error("%s %s failed", request.method, request.url.path, exc_info=exc)
    why = str(exc)
    if isinstance(exc, OSError) and netguard.agent_ctx.get():
        why = exc.strerror or type(exc).__name__        # without the path
    en = req_lang(request) == "en"
    if isinstance(exc, (ConnectionError, TimeoutError, socket.gaierror, ssl.SSLError)):      # these are OSErrors too
        return JSONResponse(status_code=500, content={"detail": f"The connection failed ({why})." if en else
                                                      f"Bağlantı kurulamadı ya da koptu ({why})."})
    if isinstance(exc, (sqlite3.OperationalError, OSError)):
        help_ = ("Check the free disk space and that no other program holds Blackwall's database." if en else
                 "Diskte yer olduğuna ve Blackwall'ın veritabanını başka bir programın tutmadığına bak.")
    else:
        help_ = ("Blackwall's database may be damaged; its log has the details." if en else
                 "Blackwall'ın veritabanı hasarlı olabilir; ayrıntı log'da.")
    detail = (f"Data could not be read or written ({why}). {help_} The action may not be complete." if en else
              f"Veri okunamadı ya da yazılamadı ({why}). {help_} İşlem tamamlanmamış olabilir.")
    return JSONResponse(status_code=500, content={"detail": detail})


@app.exception_handler(sqlite3.Error)
async def _database_error(request: Request, exc: sqlite3.Error):
    return _storage_error(request, exc)


@app.exception_handler(OSError)
async def _os_error(request: Request, exc: OSError):
    return _storage_error(request, exc)


@app.exception_handler(OverflowError)
async def _int_out_of_range(request: Request, exc: OverflowError):
    # an id past SQLite's 64-bit INTEGER (/api/flows/99999999999999999999999): a bad request, not a crash
    return JSONResponse(status_code=422, content={"detail": f"integer out of range: {exc}"})


_UI_HOSTS = [h.strip() for h in os.environ.get("BLACKWALL_UI_HOSTS", "").split(",") if h.strip()]
# ("name:8000", an IPv6 address without brackets, a name with letters outside ASCII: as the browser writes the host)
_UI_HOSTS += [f"[{h}]" if ":" in h else h for h in config.ui_hosts() if h]


def _allowed_ui_hosts() -> list[str]:
    """... and the address of ``--listen-host``, read per request: it may be set after this module is imported."""
    h = config.listen_host()
    return _UI_HOSTS + [f"[{h}]" if ":" in h else h] if h else _UI_HOSTS


@app.on_event("startup")
def _startup() -> None:
    db.init_db()
    project.make_files_private()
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
    """The background work: end expired agent tokens, passively scan new History flows (off the event loop)."""
    last: dict[str, str] = {}
    while True:
        try:
            await asyncio.to_thread(security.purge_expired)     # an expired agent token's jobs stop, also when nobody calls
            await asyncio.to_thread(agentpolicy.stop_overdue)   # ... and those of one whose time budget is over
            last.pop("agent token expiry", None)
        except Exception as exc:  # noqa: BLE001 — keep the loop alive
            _loop_error(last, "agent token expiry", exc)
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


@app.middleware("http")
async def _guard(request: Request, call_next):
    """Host allow-list + CSRF check + API token (see blackwall/security.py)."""
    headers = {k.lower(): v for k, v in request.headers.items()}
    refused = security.check_request(request.method, request.url.path, headers,
                                     dict(request.cookies), _allowed_ui_hosts())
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
        try:
            resp = await agentpolicy.accounts.hidden_answer(key, agentpolicy.handle(request, call_next, key, label))
        except sqlite3.Error as exc:            # its audit row could not be written: nothing was sent
            resp = _storage_error(request, exc)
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
    cdp.close_all()


# ---------------------------------------------------------------------------
# Error-message i18n: endpoints raise a Turkish `detail`; for a client that wants
# English (common.req_lang: the lang cookie, else Accept-Language) it is translated. Endpoints are not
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
    "kind report | har | json | issues | draft olmalı": "kind must be report | har | json | issues | draft",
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
    "Geçersiz base64: ": "Invalid base64: ",
    "Eklenti hatası: ": "Plugin error: ",
    "Geçersiz tercih: ": "Invalid preference: ",
    "Tercihler kaydedilemedi: ": "Preferences could not be saved: ",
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
    (re.compile(r"^DOM taraması en çok (\d+) URL alır, (\d+) verildi\. Listeyi bölün\.$"),
     r"A DOM scan takes at most \1 URLs, \2 were given. Split the list."),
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
    if isinstance(detail, str) and req_lang(request) == "en":
        detail = getattr(exc, "detail_en", None) or _translate_detail(detail)
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": detail},
        headers=getattr(exc, "headers", None),
    )


def _agent_job_state(kind: str, job_id: str) -> Optional[str]:
    """State of a job an agent started (for the max_concurrent_jobs budget)."""
    job = (INTRUDER_JOBS if kind == "intruder" else TARGET_JOBS if kind == "target" else TOOL_JOBS).get(job_id)
    return job["state"] if job else None


agentpolicy.set_job_lookup(_agent_job_state)


def _agent_job_cancel(kind: str, job_id: str, why: str = "") -> None:
    """Stop a job the agent policy says must end (its token was revoked or expired, or ``why``)."""
    job = (INTRUDER_JOBS if kind == "intruder" else TARGET_JOBS if kind == "target" else TOOL_JOBS).get(job_id)
    if job and job["state"] == "running":
        if why:
            job["stopped"] = why
        job["state"] = "cancelled"


agentpolicy.set_job_canceller(_agent_job_cancel)


# ---------------------------------------------------------------------------
# Statik UI
# ---------------------------------------------------------------------------
_LOGIN_PAGE = """<!doctype html><html lang="{lang}"><meta charset="utf-8"><title>Blackwall</title>
<body style="{ground};font:15px/1.6 system-ui,sans-serif;padding:3em">
<h1 style="font-size:22px;border-left:3px solid #ee2b3f;padding-left:12px">Blackwall</h1>
{text}</body></html>"""
_GROUND = {"dark": "background:#0a0a0b;color:#ececee", "light": "background:#f4f4f6;color:#18181b"}
_LOGIN_TEXT = {"en": """<p>This page needs the one-time login URL that Blackwall printed when it started
(<code>http://127.0.0.1:PORT/login?launch=...</code>). The desktop window opens it by itself.</p>
<p>Lost it? Restart Blackwall, or ask a logged-in session for a new one
(<code>POST /api/auth/launch-url</code>).</p>""", "tr": """<p>Bu sayfa, Blackwall'ın açılırken yazdırdığı tek kullanımlık giriş adresini ister
(<code>http://127.0.0.1:PORT/login?launch=...</code>). Masaüstü penceresi onu kendisi açar.</p>
<p>Adresi kaybettin mi? Blackwall'ı yeniden başlat ya da oturumu açık bir pencereden yenisini iste
(<code>POST /api/auth/launch-url</code>).</p>"""}


def _login_hint(request: Request) -> HTMLResponse:
    lang = req_lang(request, "en")
    return HTMLResponse(_LOGIN_PAGE.format(lang=lang, ground=_GROUND[uiprefs.theme()], text=_LOGIN_TEXT[lang]), status_code=401,
                        headers={"cache-control": "no-store", "vary": "Cookie, Accept-Language"})


def _is_human_browser(request: Request) -> bool:
    """Never an agent: no token / run header, and not a peer relayed by the cage."""
    return not (security.TOKEN_HEADER in request.headers or agentpolicy.RUN_HEADER in request.headers
                or security.is_caged(request.client.host if request.client else None))


@app.get("/")
def index(request: Request):
    """The UI. The human token is NEVER set here: the cookie is only handed out by ``/login`` against the
    one-time launch secret (a browser that already has the cookie gets the page; anyone else a hint)."""
    if not _is_human_browser(request) or not security.cookie_token_ok(request.cookies.get(security.TOKEN_COOKIE, "")):
        return _login_hint(request)
    if uiprefs.theme() == "light":      # in the page itself: a script would repaint a dark page
        page = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        resp = HTMLResponse(page.replace("<html ", '<html data-theme="light" ', 1))
    else:
        resp = FileResponse(STATIC_DIR / "index.html")
    resp.headers["cache-control"] = "no-store"
    return resp


@app.get("/login")
def login(request: Request, launch: str = ""):
    """Swap the one-time launch secret for the UI cookie, then show the UI (the secret leaves the URL)."""
    if not _is_human_browser(request) or not security.consume_launch_secret(launch):
        return _login_hint(request)
    resp = RedirectResponse("/", status_code=303)
    resp.headers["cache-control"] = "no-store"
    cookie = security.login_cookie(request.cookies.get(security.TOKEN_COOKIE, ""), request.headers.get("host", ""))
    resp.set_cookie(security.TOKEN_COOKIE, cookie, httponly=True, samesite="strict", path="/")
    saved = uiprefs.lang()
    if saved and request.cookies.get("lang") not in ("tr", "en"):      # a window that starts empty: its last language
        resp.set_cookie("lang", saved, max_age=31536000, samesite="lax", path="/")
    return resp


@app.post("/api/auth/launch-url")
def api_launch_url(request: Request):
    """Human only (the agent route table does not list it): a fresh one-time login URL, e.g. for a second browser."""
    host = request.headers.get("host") or "127.0.0.1:8000"
    return {"url": security.login_url(f"http://{host}")}


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------------------------------------------------------------------
# What the agent policy reads (blackwall/agentpolicy/): the request model of every agent-callable
# endpoint (it validates the body with the SAME model FastAPI will, so a wrong type is a 400 + audit row
# and the cost / approval text / fingerprint come from what the engine will really see), and a token that
# ends (revoked / expired) takes its jobs and budget with it.
# ---------------------------------------------------------------------------
AGENT_MODELS: dict[str, type] = {
    "send_request": RepeaterRequest, "run_intruder": IntruderStart, "run_authz": AuthzIn,
    "probe_hosts": ProbeIn, "find_subdomains": SubdomainsIn, "exploit_server": ExploitIn,
    "race_run": RaceRequest, "raw_send": RawSendRequest, "decode": DecoderRequest, "jwt_decode": JwtDecodeRequest,
    "jwt_sign": JwtSignRequest, "serialized_read": SerialRead, "serialized_build": SerialBuild,
    "browser_open": AgentOpenIn, "browser_nav": AgentNavIn,
    "browser_eval": AgentEvalIn, "browser_click": AgentClickIn, "browser_type": AgentTypeIn,
    "browser_key": AgentKeyIn, "browser_screenshot": AgentShotIn, "browser_text": AgentTextIn,
    "browser_forget": AgentNameIn, "browser_close": AgentNameIn,
    "record_finding": agent_routes.FindingIn, "retest_finding": agent_routes.RetestIn,
    "goal_check": agent_routes.GoalIn,
}
AGENT_MODELS.update({"crawl": CrawlIn, "discover_content": DiscoverIn, "browse_page": browse_routes.BrowseIn})
security.on_token_end(lambda tid: (agentpolicy.cancel_jobs(tid), agentpolicy.drop_run(tid), agentpolicy.goals.drop(tid),
                                     agentpolicy.accounts.end(tid)))
