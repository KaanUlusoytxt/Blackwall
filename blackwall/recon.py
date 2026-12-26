"""Recon: passive subdomain discovery and bulk host probing (httpx-like).

* ``subdomains(domain)`` asks PASSIVE third-party sources (crt.sh, HackerTarget) for
  names under a domain. Those requests go to the source, never to the target, and
  never through the proxy / scope check.
* ``resolve(hosts)`` resolves names to IPs concurrently.
* ``probe(job, hosts)`` sends one GET ``/`` per resolved host through Blackwall's normal
  outgoing path (``session.send_async`` -> ``httpsend``): scope is enforced (out-of-scope
  hosts are skipped and reported, never contacted), global headers are added, the per-host
  rate limit applies, a probe-wide requests-per-second pace is kept, and every request is
  stored in History with source ``probe``.
"""
from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import re
import socket
import time
from typing import Optional
from urllib.parse import urlsplit

import httpx

from blackwall import netguard, passive
from blackwall.htmlread import unescape

SOURCE_TAG = "probe"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_NAME_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*$")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title\s*>", re.I | re.S)
MAX_STORED_BODY = 200_000
DEFAULT_RPS = 5.0
MAX_HOSTS = 2000
TRUNCATED_SAMPLE = 20      # hosts over max_hosts named in the job (the count is in "truncated")


class ReconError(ValueError):
    pass


def clean_domain(domain: str) -> str:
    d = (domain or "").strip().lower()
    if "://" in d:
        d = urlsplit(d).hostname or ""
    d = d.strip().strip("/").lstrip("*.").rstrip(".")
    if not DOMAIN_RE.fullmatch(d):
        raise ReconError(f"not a valid domain: {domain!r}")
    try:
        ipaddress.ip_address(d)
    except ValueError:
        return d
    raise ReconError("an IP address is not a domain")


# ---------------------------------------------------------------------------
# Subdomain discovery (passive)
# ---------------------------------------------------------------------------
def normalize_names(names, domain: str) -> list[str]:
    """Lowercase, strip ``*.``, keep only names under ``domain``, dedupe, sort."""
    out: set[str] = set()
    for raw in names:
        for n in str(raw).replace(",", "\n").split():
            n = n.strip().lower().rstrip(".")
            while n.startswith("*."):
                n = n[2:]
            if not n or "@" in n or not _NAME_RE.fullmatch(n):
                continue
            if n == domain or n.endswith("." + domain):
                out.add(n)
    return sorted(out)


async def _get_with_retry(client: httpx.AsyncClient, url: str, retries: int, backoff: float,
                          validate) -> object:
    """GET with retry + exponential backoff; ``validate(resp)`` returns data or raises."""
    last: Exception = RuntimeError("no attempt")
    for attempt in range(max(1, retries)):
        try:
            resp = await client.get(url)
            return validate(resp)
        except (httpx.HTTPError, ValueError, RuntimeError) as exc:
            last = exc
        if attempt + 1 < retries:
            await asyncio.sleep(backoff * (2 ** attempt))
    raise RuntimeError(f"{type(last).__name__}: {last}"[:200])


def _crtsh_names(resp: httpx.Response) -> list[str]:
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    try:
        data = resp.json()          # crt.sh answers with an HTML error page when overloaded
    except ValueError:
        raise RuntimeError("not JSON (crt.sh overloaded?)")
    if not isinstance(data, list):
        raise RuntimeError("unexpected JSON")
    names: list[str] = []
    for row in data:
        if isinstance(row, dict):
            for key in ("name_value", "common_name"):
                if row.get(key):
                    names.append(str(row[key]))
    return names


def _hackertarget_names(resp: httpx.Response) -> list[str]:
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    text = resp.text.strip()
    # (a host may be called error.example: a "name,ip" line is an answer)
    answer = re.match(r"[^\s,]+,\s*[0-9A-Fa-f:.]+\s*(?:\n|$)", text)
    if (not answer and text.lower().startswith(("error", "api count exceeded"))) or "<html" in text[:200].lower():
        raise RuntimeError(text[:80])
    return [ln.split(",", 1)[0] for ln in text.splitlines() if ln.strip()]


async def subdomains(domain: str, *, client: Optional[httpx.AsyncClient] = None, retries: int = 3,
                     backoff: float = 1.0, timeout: float = 25.0, sources=("crtsh", "hackertarget")) -> dict:
    """Passive subdomain lookup. Returns {domain, hosts, sources: {name: {count|error}}}.

    A failing source is reported, not fatal; the call raises only for a bad domain."""
    domain = clean_domain(domain)
    own = client is None
    if own:
        # trust_env=False: never through an environment/Blackwall proxy; no scope hook.
        client = httpx.AsyncClient(timeout=timeout, trust_env=False, follow_redirects=True,
                                   headers={"User-Agent": "Blackwall-recon"})
    urls = {
        "crtsh": (f"https://crt.sh/?q=%25.{domain}&output=json", _crtsh_names),
        "hackertarget": (f"https://api.hackertarget.com/hostsearch/?q={domain}", _hackertarget_names),
    }
    found: set[str] = set()
    report: dict[str, dict] = {}
    try:
        for name in sources:
            url, parse = urls[name]
            try:
                raw = await _get_with_retry(client, url, retries, backoff, parse)
            except RuntimeError as exc:
                report[name] = {"error": str(exc)}
                continue
            names = normalize_names(raw, domain)
            report[name] = {"count": len(names)}
            found.update(names)
    finally:
        if own:
            await client.aclose()
    return {"domain": domain, "hosts": sorted(found), "sources": report}


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
def split_host(entry: str) -> tuple[str, Optional[int]]:
    """'Host', 'host:8443', '[::1]:8443', '::1' or 'https://host/x' -> (bare host, port or None);
    ("", None) when it names no host or an impossible port."""
    e = (entry or "").strip()
    if not e:
        return "", None
    if _is_ip(e):                    # a bare IPv6 address: its colons are no port
        return e.lower(), None
    try:
        if "://" in e:
            u = urlsplit(e)
            return (u.hostname or "").lower(), u.port
        u = urlsplit("//" + e.split("/", 1)[0])
        return (u.hostname or "").lower().rstrip("."), u.port
    except ValueError:
        return "", None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


async def resolve(hosts, *, concurrency: int = 20, timeout: float = 5.0) -> dict[str, list[str]]:
    """host -> sorted IPs ([] when unresolved). IP literals resolve to themselves."""
    loop = asyncio.get_running_loop()
    sem = asyncio.Semaphore(max(1, concurrency))
    out: dict[str, list[str]] = {}

    async def one(h: str) -> None:
        if _is_ip(h):
            out[h] = [h]
            return
        async with sem:
            try:
                infos = await asyncio.wait_for(loop.getaddrinfo(h, None, type=socket.SOCK_STREAM), timeout)
                out[h] = sorted({i[4][0] for i in infos})
            except (OSError, asyncio.TimeoutError, UnicodeError):
                out[h] = []

    await asyncio.gather(*(one(h) for h in set(hosts)))
    return out


# ---------------------------------------------------------------------------
# Probe
# ---------------------------------------------------------------------------
def extract_title(body: bytes, content_type: str = "") -> str:
    if b"<" not in body[:200_000]:
        return ""
    text = passive.shown_text(body, content_type, 200_000)
    m = _TITLE_RE.search(text)
    if not m:
        return ""
    return re.sub(r"\s+", " ", unescape(m.group(1))).strip()[:200]


def _short_error(exc: BaseException) -> str:
    msg = str(exc) or type(exc).__name__
    if isinstance(exc, httpx.TimeoutException):
        msg = f"timeout ({type(exc).__name__})"
    elif "CERTIFICATE" in msg.upper() or "SSL" in msg.upper() or "TLS" in msg.upper():
        msg = f"TLS: {msg}"
    return msg[:200]


def host_allowed(host: str, patterns) -> bool:
    """``host`` matches an allow-list entry: exact, or ``*.suffix`` (same rule as the MCP server)."""
    host = (host or "").lower()
    for entry in (str(p).strip().lower() for p in patterns or ()):
        if host and (entry == host or (entry.startswith("*.") and host.endswith(entry[1:]))):
            return True
    return False


def _store_all(req: httpx.Request, resp: Optional[httpx.Response], started: float, error: Optional[str],
               sent: Optional[list] = None, refused: Optional[httpx.Request] = None,
               since: Optional[int] = None) -> None:
    """Every hop of a followed redirect chain goes to History as its own row (blocking DB work).
    ``sent``: hops that really went out before the chain failed (a later hop refused by the
    allow-list/scope raises, and httpx drops the history with it) - stored ahead of the refused
    request itself (``refused``), which carries the error. Nothing is stored when another project was opened after
    ``since`` (``project.generation``)."""
    from blackwall import project
    with project.recording(since) as (conn, _):
        hops = [(h.request, h) for h in (resp.history if resp is not None else (sent or []))]
        if resp is not None:
            hops.append((resp.request, resp))
        else:
            hops.append((refused or req, None))
        for rq, rs in hops:
            _store(conn, rq, rs, started, error if rs is resp else None)


def _store(conn, req: httpx.Request, resp: Optional[httpx.Response], started: float, error: Optional[str]) -> int:
    from blackwall import db, httpsend
    u = req.url
    body = None
    if resp is not None:
        try:
            body = resp.content[:MAX_STORED_BODY]
        except httpx.ResponseNotRead:
            pass
    return db.insert_flow(
        conn, source=SOURCE_TAG, method=req.method, scheme=u.scheme, host=u.raw_host.decode("ascii"),
        port=u.port or (443 if u.scheme == "https" else 80),
        path=httpsend.raw_target(str(u)).decode("ascii"), url=str(u),
        http_version=resp.http_version if resp is not None else None,
        req_headers=[(db.header_text(k), db.header_text(v)) for k, v in req.headers.raw],
        req_body=None,
        status_code=resp.status_code if resp is not None else None,
        reason=resp.reason_phrase if resp is not None else None,
        resp_headers=list(resp.headers.multi_items()) if resp is not None else None,
        resp_body=body, duration_ms=(time.time() - started) * 1000.0,
        error=error or (resp.extensions.get("bw_cut") if resp is not None else None), created_at=started)


def new_probe_fields(hosts, schemes, follow_redirects: bool, max_hosts: int, rps: float,
                     concurrency: int, timeout: float, allow_empty: bool = False) -> dict:
    """Normalise a probe request into job fields (raises ReconError on bad input)."""
    sch = [s for s in (str(x).lower() for x in schemes) if s in ("https", "http")]
    sch = list(dict.fromkeys(sch)) or ["https", "http"]
    seen: dict[str, None] = {}
    invalid: dict[str, None] = {}
    for h in hosts:
        host, port = split_host(h)
        if host:
            name = f"[{host}]" if ":" in host else host
            seen[f"{name}:{port}" if port else name] = None
        elif (h or "").strip():
            invalid[h.strip()[:200]] = None
    entries = list(seen)
    if not entries and not allow_empty:
        raise ReconError("no hosts to probe")
    max_hosts = max(1, min(int(max_hosts), MAX_HOSTS))
    truncated = max(0, len(entries) - max_hosts)
    return dict(entries=entries[:max_hosts], truncated=truncated,
                truncated_hosts=entries[max_hosts:max_hosts + TRUNCATED_SAMPLE], schemes=sch,
                follow_redirects=bool(follow_redirects), max_hosts=max_hosts,
                rps=max(0.0, min(float(rps), 1000.0)), concurrency=max(1, min(int(concurrency), 50)),
                timeout=max(2.0, min(float(timeout), 60.0)), skipped=[],
                # an entry that names no host is a row too, not silently gone (it is no part of "total")
                rows=[{"host": h, "status": None, "skipped": "", "error": "not a valid host or port", "server": "",
                       "location": "", "title": "", "length": None, "time_ms": None, "scheme": "", "ips": []}
                      for h in list(invalid)[:max_hosts]])


async def probe(job: dict) -> None:
    """Run a probe job built from ``new_probe_fields`` (mutates ``job`` as it goes)."""
    from blackwall import config, httpsend, project, session

    since = project.generation()
    entries: list[str] = job["entries"]
    job["total"] = len(entries)
    cfg = config.load()
    rows: list[dict] = job["rows"]

    # Per probe attempt: the responses that came back and the request the hooks refused. A refused
    # redirect hop raises and httpx drops the earlier hops with it; History must still show them.
    trace: contextvars.ContextVar = contextvars.ContextVar("recon_trace", default=None)

    async def record_hop(response: httpx.Response) -> None:
        t = trace.get()
        if t is not None:             # redirect hops are read by httpx itself before it follows them
            t["hops"].append(response)

    async def scope_hook(request: httpx.Request) -> None:
        t = trace.get()
        try:
            config.enforce_scope(request.url.host)       # also guards every redirect hop
            if job.get("allowed_hosts") is not None and not host_allowed(request.url.host, job["allowed_hosts"]):
                raise httpx.RequestError(f"host '{request.url.host}' is not in the allow-list", request=request)
        except Exception:
            if t is not None:
                t["refused"] = request
            raise

    in_scope: list[str] = []
    for e in entries:
        host, _ = split_host(e)
        if config.host_in_scope(host, cfg):
            in_scope.append(e)
        else:
            job["skipped"].append(e)
            rows.append({"host": e, "status": None, "skipped": "out of scope",
                         "excluded_by": config.excluded_by(host, cfg), "error": "", "server": "",
                         "location": "", "title": "", "length": None, "time_ms": None, "scheme": "", "ips": []})
            job["done"] += 1

    ips = await resolve([split_host(e)[0] for e in in_scope])
    pace = {"next": 0.0}
    pace_lock = asyncio.Lock()
    sem = asyncio.Semaphore(job["concurrency"])

    async def wait_turn() -> None:
        if not job["rps"]:
            return
        async with pace_lock:
            if job["state"] != "running":       # cancelled: nobody waits for a turn any more
                return
            wait = pace["next"] - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            pace["next"] = max(time.monotonic(), pace["next"]) + 1.0 / job["rps"]

    async with session.own_cookies(httpx.AsyncClient(
            verify=False, timeout=job["timeout"], max_redirects=netguard.max_redirects(),
            event_hooks={"request": [scope_hook], "response": [record_hop]})) as client:
        async def one(entry: str) -> None:
            host, port = split_host(entry)
            row = {"host": entry, "status": None, "skipped": "", "error": "", "server": "", "location": "",
                   "title": "", "length": None, "time_ms": None, "scheme": "", "ips": ips.get(host, [])}
            async with sem:
                if job["state"] != "running":
                    return
                if not row["ips"]:
                    row["error"] = "DNS: no address"
                else:
                    errors, cancelled = [], False
                    for scheme in job["schemes"]:
                        await wait_turn()
                        if job["state"] != "running":
                            cancelled = True
                            break
                        url = f"{scheme}://{host if ':' not in host else '[' + host + ']'}{':' + str(port) if port else ''}/"
                        started, t0 = time.time(), time.perf_counter()
                        req = resp = None
                        err = own = None
                        tr = {"hops": [], "refused": None}
                        trace.set(tr)
                        try:
                            resp, req, _raw, _n = await session.send_async(
                                client, tool=SOURCE_TAG, method="GET", url=url, headers=[],
                                body=None, follow_redirects=job["follow_redirects"], verify_tls=False,
                                should_send=lambda: job["state"] == "running")
                        except httpsend.SendCancelled:
                            cancelled = True
                            break
                        except Exception as exc:  # noqa: BLE001 — every failure becomes a row
                            err = _short_error(exc)
                            rq = getattr(exc, "request", None)
                            req = rq if isinstance(rq, httpx.Request) else None
                            own = getattr(exc, "bw_elapsed", None)
                        if resp is not None:        # without the rate-limit wait
                            own = req.extensions.get("bw_elapsed")
                        took = (time.perf_counter() - t0 if own is None else own) * 1000.0
                        if req is None:
                            try:
                                req = client.build_request("GET", url)
                            except Exception:  # noqa: BLE001
                                req = None
                        if req is not None:
                            await asyncio.to_thread(_store_all, req, resp, started, err, tr["hops"], tr["refused"],
                                                    since)
                        job["requests"] += 1
                        if resp is not None:
                            body = resp.content
                            row.update(
                                scheme=scheme, status=resp.status_code, error="",
                                server=resp.headers.get("server", ""), location=resp.headers.get("location", ""),
                                title=extract_title(body, resp.headers.get("content-type", "")), time_ms=round(took, 1),
                                length=int(resp.headers["content-length"]) if resp.headers.get("content-length", "").isdigit() else len(body))
                            if job["follow_redirects"] and resp.history:
                                row["url"] = str(resp.url)
                            break
                        if tr["refused"] is not None and tr["hops"]:
                            # the host answered; only a later redirect hop was refused: its last answer is the row
                            last = tr["hops"][-1]
                            row.update(
                                scheme=scheme, status=last.status_code, error="", server=last.headers.get("server", ""),
                                location=last.headers.get("location", ""), title=extract_title(last.content),
                                time_ms=round(took, 1), length=len(last.content), redirect_refused=err)
                            if len(tr["hops"]) > 1:
                                row["url"] = str(last.url)
                            break
                        errors.append(f"{scheme}: {err}")
                        row["scheme"], row["time_ms"] = scheme, round(took, 1)
                    else:
                        row["error"] = "; ".join(errors)
                    if cancelled:
                        if not errors:           # never contacted: no row that looks like a probed host
                            return
                        row["error"] = "; ".join(errors)
            rows.append(row)
            job["done"] += 1

        await asyncio.gather(*(one(e) for e in in_scope))
    job["live"] = sum(1 for r in rows if r["status"] is not None)
