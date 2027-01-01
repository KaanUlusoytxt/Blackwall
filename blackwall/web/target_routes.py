"""Target: site map, crawler, content discovery."""
from __future__ import annotations

import asyncio
import os
import re
import time
import uuid
from typing import Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from blackwall import agentpolicy, browser, db, jscrawl, launch, netguard, regexcost, target
from blackwall.web.common import (
    MAX_REQUESTS, _agent_may_read, _agent_may_read_flow, _proxy_listening, _require_scope, _target_url, bad_regex,
)
from blackwall.web.oast_routes import _oast_hidden_for_caller, _oast_is_hidden

router = APIRouter()


# ---------------------------------------------------------------------------
# Target: site map, crawler, content discovery, engagement tools
# ---------------------------------------------------------------------------
TARGET_JOBS: dict[str, dict] = {}


@router.get("/api/sitemap")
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
        for n in out["nodes"]:                  # a site map path may keep ";password=" or "#password="
            n["path"] = agentpolicy.mask_url(n.get("path"))
    if (view := agentpolicy.accounts.view()) is not None:
        out = view.all_of(out)
    return out


@router.get("/api/target/find")
def api_target_find(host: str, kind: str):
    conn = db.connect()
    try:
        return {"items": target.engagement(conn, host, kind)}
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    finally:
        conn.close()


@router.get("/api/target/wordlists")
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
    session_from_flow_id: Optional[int] = None      # a hunt: crawl with this session (agentpolicy.accounts)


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
    session_from_flow_id: Optional[int] = None      # a hunt: search with this session (agentpolicy.accounts)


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


async def _run_js_crawl(job: dict, proxy: str) -> None:
    await _run_target_job(job, asyncio.to_thread(jscrawl.crawl, job, proxy))


@router.post("/api/target/crawl")
async def api_crawl(c: CrawlIn):
    u = _target_url(c.start_url)
    if c.exclude:
        try:
            regexcost.compile(c.exclude)
        except re.error as exc:
            raise bad_regex(exc)
    agent = bool(netguard.agent_ctx.get())
    exclude = c.exclude
    if agent:    # the agent rules (agentpolicy.crawl_refusal), again here: no browser crawl, no POST forms, page cap
        why = agentpolicy.crawl_refusal(c.model_dump())
        if why:
            raise HTTPException(400, why)
        exclude = agentpolicy.agent_crawl_exclude(c.exclude)     # the default exclusion always applies
    loan = agentpolicy.accounts.lend(c.session_from_flow_id, to=str(u)) if c.session_from_flow_id is not None else None
    if c.js:
        return _start_js_crawl(c, u)
    job_id = _new_job(
        "crawl", start_url=str(u), max_pages=max(1, min(c.max_pages, 5000)),
        max_depth=max(0, min(c.max_depth, 20)), concurrency=max(1, min(c.concurrency, 20)),
        delay_ms=max(0, c.delay_ms), timeout=c.timeout, verify_tls=c.verify_tls, exclude=exclude,
        robots=c.robots, fetch_resources=c.fetch_resources, submit_get_forms=c.submit_get_forms,
        pages=[], queued=0, skipped=0, _loan=loan)
    job = TARGET_JOBS[job_id]
    if agent:
        job["agent"] = True
    asyncio.create_task(_run_target_job(job, target.crawl(job)))
    return {"job_id": job_id}


def _start_js_crawl(c: "CrawlIn", u: httpx.URL) -> dict:
    port = int(os.environ.get("PROXY_PORT", "8080"))
    if not _proxy_listening(port):
        raise HTTPException(409, f"The browser crawl runs through Blackwall's proxy, but nothing listens on {launch.proxy_host()}:{port}.")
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
    asyncio.create_task(_run_js_crawl(job, f"http://{launch.proxy_host()}:{port}"))
    return {"job_id": job_id, "engine": "browser"}


def discover_base(url: str) -> str:
    """The directory a content discovery starts from."""
    u = httpx.URL(url.strip())
    path = u.raw_path.split(b"?", 1)[0].decode("ascii") or "/"      # as sent: %2F is no "/", %23 no fragment
    if not path.endswith("/"):
        # ".../file.ext" -> its directory; ".../dir" -> ".../dir/"
        path = path.rsplit("/", 1)[0] + "/" if "." in path.rsplit("/", 1)[-1] else path + "/"
    return str(u.copy_with(raw_path=path.encode("ascii"), fragment=None))


@router.post("/api/target/discover")
async def api_discover(d: DiscoverIn):
    _target_url(d.base_url)
    base = discover_base(d.base_url)
    try:
        words, exts = _discover_words(d)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    agent, loan, left = bool(netguard.agent_ctx.get()), None, []
    if d.session_from_flow_id is not None:
        loan = agentpolicy.accounts.lend(d.session_from_flow_id, to=base)
        words, left = agentpolicy.discovery.without_account_words(base, words, exts)
    total = len(words) * len(exts)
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
        verify_tls=d.verify_tls, robots=d.robots, total=total, hits=[], errors=[], baselines={}, _loan=loan,
        **({"words_left_out": left} if left else {}))
    job = TARGET_JOBS[job_id]
    if agent:
        job["agent"] = True
    asyncio.create_task(_run_target_job(job, target.discover(job)))
    return {"job_id": job_id, "total": total}


def _discover_words(d: "DiscoverIn") -> tuple[list[str], list[str]]:
    """(words, extensions) a content discovery tries: the wordlist plus the extra words, deduplicated, and ""
    (no extension) first. The agent policy charges ``len(words) * len(exts)`` (+1 baseline per extension) from this."""
    words: list[str] = []
    if d.wordlist:
        words += target.load_wordlist(d.wordlist)
    words += [w.strip().lstrip("/") for w in d.words if w.strip() and not w.startswith("#")]
    words = list(dict.fromkeys(words))
    exts = list(dict.fromkeys([""] + [e.strip().lstrip(".") for e in d.extensions if e.strip()]))
    return words, exts


@router.get("/api/target/job/{job_id}")
def api_target_job(job_id: str):
    job = TARGET_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    out = {k: v for k, v in job.items() if not k.startswith("_") and k != "words"} | (job["_loan"].says if job.get("_loan") else {})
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


@router.post("/api/target/job/{job_id}/cancel")
def api_target_cancel(job_id: str):
    job = TARGET_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["state"] = "cancelled"
    return {"state": job["state"]}
