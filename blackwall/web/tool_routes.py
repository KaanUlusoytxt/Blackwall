"""The job table of the small tools, and those tools: recon, DOM scanner, Param Miner, DOM monitor."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from typing import Optional
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from blackwall import (
    active, agentpolicy, browser, config, db, dommon, domscan, httpsend, launch, netguard, paramminer, passive, recon, session, target,
)
from blackwall.web.common import _enforce_scope, _proxy_listening, _require_scope, refuse_bad_hosts, req_lang

router = APIRouter()


# ---------------------------------------------------------------------------
# Tools: Param Miner, authorization tester, DOM monitor
# ---------------------------------------------------------------------------
TOOL_JOBS: dict[str, dict] = {}


def _flow_base(conn, flow_id: int) -> tuple[int, "active.Base"]:
    r = db.get_flow_raw(conn, flow_id)
    if r is None:
        raise HTTPException(404, "Akış bulunamadı")
    headers = json.loads(r["req_headers"]) if r["req_headers"] else []
    headers, sent = db.resend_decoded(r["source"], headers, r["req_body"])
    b = active.Base(method=r["method"], url=r["url"], headers=[(k, v) for k, v in headers], body=sent)
    _require_scope(httpx.URL(b.url).host)
    return r["id"], b


def _new_tool_job(kind: str, **fields) -> dict:
    if len(TOOL_JOBS) > 30:
        for jid, j in sorted(TOOL_JOBS.items(), key=lambda kv: kv[1]["created"])[:10]:
            if j["state"] != "running":
                TOOL_JOBS.pop(jid, None)
    job = {"id": uuid.uuid4().hex[:10], "kind": kind, "created": time.time(), "state": "running",
           "agent": bool(netguard.agent_ctx.get()),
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
                follow_redirects=False, verify_tls=False, should_send=lambda: job["state"] == "running")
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
            # leave the rate-limit wait and session macros out: time-based checks compare response times
            took = req.extensions.get("bw_elapsed", time.perf_counter() - started)
            if why := httpsend.part_only(resp):
                return active.Resp(None, "", [], took, why, hist_id=hist_id)
            return active.Resp(resp.status_code, resp.text[:400_000], list(resp.headers.multi_items()),
                               took, None, req, resp, hist_id)
        except httpsend.SendCancelled:      # cancelled while it waited for its rate-limit slot: nothing was sent
            return active.Resp(None, "", [], 0.0, "cancelled")
        except Exception as exc:  # noqa: BLE001
            job["requests"] += 1
            return active.Resp(None, "", [], time.perf_counter() - started, f"{type(exc).__name__}: {exc}")
    return send


def _tool_client(timeout: float = 20.0) -> httpx.AsyncClient:
    async def hook(request: httpx.Request) -> None:
        _enforce_scope(request.url.host)
    return session.own_cookies(httpx.AsyncClient(verify=False, timeout=timeout, event_hooks={"request": [hook]}))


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
    job["found"].append({"type": itype, "point": point,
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


@router.get("/api/jobs/running")
def api_jobs_running():
    """The running jobs the human started, newest first: a page loaded again finds them here. An agent's jobs are left
    out (they are not this screen's; the agent policy counts and ends them), and no agent may call this. The scanner
    has its own list."""
    from blackwall.web import intruder_routes, raw_routes, target_routes
    out = []
    for kind, jobs in (("intruder", intruder_routes.INTRUDER_JOBS), ("raw", raw_routes.RAW_JOBS),
                       (None, target_routes.TARGET_JOBS), (None, TOOL_JOBS)):
        out += [(j["created"], {"id": jid, "kind": kind or j["kind"], "state": j["state"]})
                for jid, j in list(jobs.items()) if j["state"] == "running" and not j.get("agent")]
    return {"jobs": [j for _, j in sorted(out, key=lambda x: -x[0])]}


@router.get("/api/tools/job/{job_id}")
def api_tool_job(job_id: str, request: Request = None):
    job = TOOL_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    out = dict(job)
    out["log"] = job["log"][-30:]
    lang = 1 if req_lang(request) == "en" else 0
    out["found"] = [{"name": passive.CATALOG[f["type"]]["name"][lang], **f} if f.get("type") in passive.CATALOG else f
                    for f in job.get("found", ())]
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


@router.post("/api/tools/job/{job_id}/cancel")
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
    if netguard.agent_ctx.get() and job["kind"] == "probe":     # password query values, as in the crawl / discovery jobs
        names: set = set()
        for col in ("url", "location"):
            out["rows"], got = agentpolicy.mask_rows_url(out.get("rows"), col)
            names.update(got)
        if names:
            out["masked_fields"] = sorted(names)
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


@router.post("/api/recon/subdomains")
async def api_recon_subdomains(body: SubdomainsIn):
    try:
        domain = recon.clean_domain(body.domain)
    except recon.ReconError as exc:
        raise HTTPException(400, str(exc))
    _agent_domain_in_scope(domain)
    job = _new_tool_job("subdomains", domain=domain, hosts=[], sources={})
    asyncio.create_task(_run_tool(job, _run_subdomains(job)))
    return {"job_id": job["id"]}


@router.get("/api/recon/subdomains/{job_id}")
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


@router.post("/api/recon/probe")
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


@router.get("/api/recon/probe/{job_id}")
def api_recon_probe_job(job_id: str):
    job = TOOL_JOBS.get(job_id)
    if job is None or job["kind"] != "probe":
        raise HTTPException(404, "İş bulunamadı")
    return _recon_job_out(job)


@router.post("/api/recon/probe/{job_id}/cancel")
def api_recon_probe_cancel(job_id: str):
    return api_tool_cancel(job_id)


# -- DOM scanner (DOM Invader-like, headless Chromium through the proxy)
DOMSCAN_MAX_URLS = 20          # pages of one scan
DOMSCAN_CHECKS = ("url", "messages", "proto", "clobbering")


class DomScanIn(BaseModel):
    urls: list[str] = Field(default_factory=list)
    checks: list[str] = Field(default_factory=lambda: list(DOMSCAN_CHECKS))
    timeout: float = 15.0


@router.post("/api/tools/domscan")
async def api_domscan(body: DomScanIn):
    bad = [c for c in body.checks if c not in DOMSCAN_CHECKS]
    if bad:
        raise HTTPException(400, f"Bilinmeyen kontrol: {', '.join(bad)}")
    urls = [u.strip() for u in body.urls if u.strip()]
    if not urls:
        raise HTTPException(400, "Taranacak URL yok")
    if len(urls) > DOMSCAN_MAX_URLS:
        raise HTTPException(400, f"DOM taraması en çok {DOMSCAN_MAX_URLS} URL alır, {len(urls)} verildi. "
                                 "Listeyi bölün.")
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
        raise HTTPException(409, f"The DOM scan runs through Blackwall's proxy, but nothing listens on {launch.proxy_host()}:{port}.")
    if not browser.find_browser():
        raise HTTPException(404, "No Chromium/Chrome found on the system (install chromium or google-chrome).")
    job = _new_tool_job("domscan", urls=urls, checks=body.checks, timeout=max(3.0, min(body.timeout, 60.0)),
                        total=len(urls), current="", loads=0)
    asyncio.create_task(_run_domscan(job, f"http://{launch.proxy_host()}:{port}"))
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


@router.post("/api/paramminer")
async def api_paramminer(body: MinerIn):
    conn = db.connect()
    try:
        fid, base = _flow_base(conn, body.flow_id)
    finally:
        conn.close()
    job = _new_tool_job("paramminer", params=body.params, headers=body.headers,
                        batch=max(1, min(body.batch, 100)), delay_ms=max(0, body.delay_ms),
                        extra_params=[p.strip() for p in body.extra_params if p.strip()], url=base.url)

    def report(itype, point, payload, evidence, r, confidence="firm"):
        _record_tool_issue(job, itype, base.url, point, f"{payload}\n{evidence}", r, fid, confidence)

    async def run():
        async with _tool_client() as client:
            await paramminer.mine(job, base, _sender(job, client, "paramminer", base.method), report)
    asyncio.create_task(_run_tool(job, run()))
    return {"job_id": job["id"]}


# -- DOM monitor
class DomSettings(BaseModel):
    enabled: Optional[bool] = None
    hosts: object = None
    canary: Optional[str] = None
    strip_csp: Optional[bool] = None
    postmessage: Optional[bool] = None


@router.get("/api/dom/settings")
def api_dom_settings_get():
    return config.load()["dom_monitor"]


@router.post("/api/dom/settings")
def api_dom_settings(body: DomSettings):
    new = {k: v for k in ("enabled", "hosts", "canary", "strip_csp", "postmessage")
           if (v := getattr(body, k)) is not None}
    refuse_bad_hosts(new.get("hosts"))
    return config.update(lambda d: dict(d, dom_monitor={**d["dom_monitor"], **new}))["dom_monitor"]


@router.get("/api/dom/events")
def api_dom_events(host: Optional[str] = None):
    conn = db.connect()
    try:
        return {"events": dommon.list_events(conn, host)}
    finally:
        conn.close()


@router.delete("/api/dom/events")
def api_dom_clear():
    conn = db.connect()
    try:
        dommon.init(conn)
        return {"deleted": conn.execute("DELETE FROM dom_events").rowcount}
    finally:
        conn.close()
