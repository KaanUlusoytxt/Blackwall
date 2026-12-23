"""Target (Burp "Target" + engagement tools): site map, link discovery, crawler,
content discovery, and find comments / scripts / links / forms / emails.

* **Site map** — built from History. Links found in HTML/JS responses are added
  as *discovered* (not yet requested) nodes, like Burp's grey entries. Parsing is
  incremental: each flow is analysed once (``target_meta.analyzed_upto``).
* **Crawler** — BFS from a start URL over same-host GET links (scope enforced,
  logout-like links skipped); every page is stored in History as ``crawler``.
* **Content discovery** — wordlist × extensions against a directory, with a
  "not found" baseline from a random path per extension so soft-404s are
  filtered; hits are stored as ``discovery`` and can recurse into found directories.
"""
from __future__ import annotations

import asyncio
import json
import random
import re
import string
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx

from blackwall.htmlread import short_refs

WORDLIST_DIR = Path(__file__).resolve().parent / "wordlists"
DEFAULT_EXCLUDE = r"(?i)log-?out|sign-?out|logoff|delete|remove|destroy"
MAX_PARSE = 2_000_000        # bytes of a response body parsed for links
MAX_ROBOTS_CHARS = 500_000   # of a robots.txt read for paths (Google's own limit is 500 KiB)
MAX_ROBOTS_PATHS = 2000      # content discovery requests every one of them

SCHEMA = """
CREATE TABLE IF NOT EXISTS discovered (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    url         TEXT NOT NULL UNIQUE,
    host        TEXT NOT NULL,
    path        TEXT NOT NULL,
    kind        TEXT NOT NULL,          -- link | script | form | resource | js-path
    source_flow INTEGER,
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_discovered_host ON discovered (host);
CREATE TABLE IF NOT EXISTS target_meta (key TEXT PRIMARY KEY, value TEXT);
"""


def init(conn) -> None:
    conn.executescript(SCHEMA)


# -- parsing -------------------------------------------------------------------
class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.base: Optional[str] = None
        self.links: list[tuple[str, str]] = []        # (raw url, kind)
        self.forms: list[dict] = []
        self.comments: list[str] = []
        self.scripts_src: list[str] = []
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._form: Optional[dict] = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = a["href"]
        if tag in ("a", "area") and a.get("href"):
            self.links.append((a["href"], "link"))
        elif tag == "link" and a.get("href"):
            self.links.append((a["href"], "resource"))
        elif tag in ("img", "iframe", "frame", "source", "embed") and a.get("src"):
            self.links.append((a["src"], "resource"))
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.scripts_src.append(a["src"])
                self.links.append((a["src"], "script"))
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(),
                          "inputs": []}
            self.forms.append(self._form)
            self.links.append((a.get("action") or "", "form"))
        elif tag in ("input", "select", "textarea", "button") and self._form is not None and a.get("name"):
            self._form["inputs"].append({"name": a["name"], "type": a.get("type", tag),
                                         "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline_scripts.append(data)

    def handle_comment(self, data):
        if data.strip():
            self.comments.append(data.strip())


_JS_PATH = re.compile(r"""["'`](/[A-Za-z0-9_\-./]{2,200}(?:\?[^"'`\s]{0,200})?)["'`]""")
# Linear time on hostile bodies (``re`` holds the GIL, so a slow match stalls the whole
# process): a match may only start where a run of local-part characters starts, and both
# parts are bounded (RFC 5321: local part <= 64, domain <= 253). Without that, a long
# '@'-less run of letters/digits (hex, base64url) cost quadratic time.
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")


def _block_comments(text: str) -> list[str]:
    """Bodies of /* ... */ comments, like re.findall(r"/\\*(.*?)\\*/", text, re.S) but
    linear: an unclosed "/*" ends the scan instead of being retried at every later "/*"."""
    out, pos = [], 0
    while (start := text.find("/*", pos)) != -1:
        end = text.find("*/", start + 2)
        if end == -1:
            break
        out.append(text[start + 2:end])
        pos = end + 2
    return out


def _is_html(ctype: str, text: str) -> bool:
    return "html" in ctype or text.lstrip()[:15].lower().startswith(("<!doctype", "<html"))


def _is_js(ctype: str, path: str) -> bool:
    return "javascript" in ctype or path.split("?", 1)[0].endswith(".js")


def parse_response(url: str, ctype: str, text: str) -> dict:
    """Links/forms/comments/scripts of one response (HTML, plus paths inside JS)."""
    out: dict[str, Any] = {"links": [], "forms": [], "comments": [], "scripts": [], "emails": []}
    path = _path_of(url)
    text = text[:MAX_PARSE]
    if _is_html(ctype, text):
        p = _Extractor()
        try:
            p.feed(short_refs(text))
            p.close()
        except Exception:  # noqa: BLE001 — broken HTML: keep what was parsed
            pass
        base = (resolve(url, p.base) if p.base else None) or url      # an unusable <base> is ignored
        for raw, kind in p.links:
            u = resolve(base, raw)
            if u:
                out["links"].append((u, kind))
        for f in p.forms:
            f = dict(f)
            f["action"] = resolve(base, f["action"]) or url
            out["forms"].append(f)
        out["comments"] = p.comments
        out["scripts"] = [resolve(base, s) or s for s in p.scripts_src] + \
                         [f"[inline] {s.strip()[:120]}" for s in p.inline_scripts]
        for s in p.inline_scripts:
            out["links"] += [(resolve(base, m), "js-path") for m in _JS_PATH.findall(s) if resolve(base, m)]
    elif _is_js(ctype, path):
        out["links"] = [(resolve(url, m), "js-path") for m in _JS_PATH.findall(text) if resolve(url, m)]
        out["comments"] = [c.strip()[:500] for c in _block_comments(text) if c.strip()]
    out["emails"] = sorted(set(_EMAIL.findall(text))) if "@" in text else []
    return out


def _path_of(url: str) -> str:
    try:
        return urlsplit(url).path
    except ValueError:
        return ""


def resolve(base: str, raw: str) -> Optional[str]:
    """``raw`` as an absolute http(s) URL without its fragment, else None (also for a link that is not a URL,
    e.g. ``http://[domain]/``: one bad link must not cost the page its other links)."""
    raw = (raw or "").strip()
    if not raw or raw.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
        return None
    try:
        u = urldefrag(urljoin(base, raw))[0]
        urlsplit(u)
    except ValueError:
        return None
    return u if u.startswith(("http://", "https://")) else None


# -- site map --------------------------------------------------------------------
def _flow_text(row) -> tuple[str, str]:
    from blackwall import db
    headers = json.loads(row["resp_headers"]) if row["resp_headers"] else []
    ctype = next((str(v).lower() for k, v in headers if str(k).lower() == "content-type"), "")
    body, _ = db.decode_content(row["resp_body"], headers)
    if not body:
        return ctype, ""
    try:
        return ctype, body[:MAX_PARSE].decode("utf-8")
    except UnicodeDecodeError:
        return ctype, body[:MAX_PARSE].decode("latin-1")


def analyze_new(conn, batch: int = 500) -> int:
    """Parse responses not analysed yet; record discovered links. Returns how many."""
    init(conn)
    row = conn.execute("SELECT value FROM target_meta WHERE key='analyzed_upto'").fetchone()
    upto = int(row["value"]) if row else 0
    rows = conn.execute(
        "SELECT id, url, resp_headers, resp_body FROM flows WHERE id > ? AND resp_body IS NOT NULL"
        " AND source<>'intruder' ORDER BY id LIMIT ?", (upto, batch)).fetchall()
    for r in rows:
        # Progress is saved before each flow is parsed, so one bad flow (an error, or a
        # process killed mid-parse) is skipped next time instead of redoing the batch.
        conn.execute("INSERT INTO target_meta (key, value) VALUES ('analyzed_upto', ?)"
                     " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(r["id"]),))
        ctype, text = _flow_text(r)
        if text:
            record_links(conn, parse_response(r["url"], ctype, text)["links"], r["id"])
    return len(rows)


def record_links(conn, links: list[tuple[str, str]], source_flow: Optional[int]) -> None:
    now = time.time()
    for url, kind in links:
        try:
            sp = urlsplit(url)
        except ValueError:          # the browser crawl hands its links over unchecked
            continue
        if not sp.hostname:
            continue
        path = sp.path or "/"
        if sp.query:
            path += "?" + sp.query
        conn.execute("INSERT OR IGNORE INTO discovered (url, host, path, kind, source_flow, created_at)"
                     " VALUES (?,?,?,?,?,?)", (url, sp.hostname.lower(), path, kind, source_flow, now))


def _default_port(scheme: Optional[str]) -> int:
    return 443 if (scheme or "").lower() in ("https", "wss") else 80


def _discovered(conn, flow_ok: Optional[Callable[[Optional[dict]], bool]], host: Optional[str] = None):
    """Rows of ``discovered`` (of ``host``, else all). With ``flow_ok``, only the links whose source flow it
    accepts (it gets ``{"host", "url"}`` of the flow, or None: no source flow known, e.g. the browser crawl, or
    the flow was deleted)."""
    where, args = ("WHERE d.host=?", (host,)) if host else ("", ())
    rows = conn.execute("SELECT d.url, d.host, d.path, d.kind, f.host AS src_host, f.url AS src_url FROM discovered d"
                        f" LEFT JOIN flows f ON f.id = d.source_flow {where} ORDER BY d.id", args)
    if flow_ok is None:
        return list(rows)
    return [r for r in rows
            if flow_ok({"host": r["src_host"], "url": r["src_url"]} if r["src_host"] is not None else None)]


def sitemap(conn, host: Optional[str] = None,
            flow_ok: Optional[Callable[[Optional[dict]], bool]] = None) -> dict:
    """Hosts with counts; with ``host``, its nodes (requested + discovered), one per origin (scheme + port) and
    path: ``/a`` on http:80 and on https:443 are two nodes. ``flow_ok`` (an agent caller) is asked about every
    flow (``{"host", "url"}``): a flow it refuses adds no node, parameter or count, and a link found in its
    response is not shown (e.g. a reset link in an out-of-scope webmail reached with ``Host: other``)."""
    init(conn)
    analyze_new(conn)
    hosts: dict[str, dict] = {}
    if flow_ok is None:
        for r in conn.execute("SELECT host, COUNT(*) AS n FROM flows WHERE source<>'intruder' GROUP BY host"):
            hosts[r["host"]] = {"host": r["host"], "requests": r["n"], "discovered": 0}
        for r in conn.execute("SELECT host, COUNT(*) AS n FROM discovered GROUP BY host"):
            hosts.setdefault(r["host"], {"host": r["host"], "requests": 0, "discovered": 0})["discovered"] = r["n"]
    else:
        for r in conn.execute("SELECT host, url FROM flows WHERE source<>'intruder'"):
            if flow_ok({"host": r["host"], "url": r["url"]}):
                hosts.setdefault(r["host"], {"host": r["host"], "requests": 0, "discovered": 0})["requests"] += 1
        for r in _discovered(conn, flow_ok):
            hosts.setdefault(r["host"], {"host": r["host"], "requests": 0, "discovered": 0})["discovered"] += 1
    out: dict[str, Any] = {"hosts": sorted(hosts.values(), key=lambda h: h["host"])}
    if not host:
        return out
    nodes: dict[tuple, dict] = {}
    for r in conn.execute("SELECT id, method, scheme, port, path, url, status_code FROM flows WHERE host=?"
                          " AND source<>'intruder' ORDER BY id", (host,)):
        if flow_ok is not None and not flow_ok({"host": host, "url": r["url"]}):
            continue
        p, _, query = (r["path"] or "/").partition("?")
        scheme = (r["scheme"] or "").lower()
        port = r["port"] or _default_port(scheme)
        n = nodes.setdefault((scheme, port, p), {
            "path": p, "requested": True, "methods": [], "statuses": [], "params": [], "count": 0,
            "last_id": None, "scheme": scheme, "port": port})
        n["count"] += 1
        n["last_id"] = r["id"]
        if r["method"] not in n["methods"]:
            n["methods"].append(r["method"])
        if r["status_code"] is not None and r["status_code"] not in n["statuses"]:
            n["statuses"].append(r["status_code"])
        for kv in query.split("&"):
            name = kv.split("=", 1)[0]
            if name and name not in n["params"]:
                n["params"].append(name)
    for r in _discovered(conn, flow_ok, host):
        p = (r["path"] or "/").split("?", 1)[0]
        try:
            sp = urlsplit(r["url"])
            scheme = (sp.scheme or "").lower()
            port = sp.port or _default_port(scheme)
        except ValueError:          # a port outside 0-65535 in a page's link, "http://[::1/"
            continue
        if (scheme, port, p) not in nodes:
            nodes[(scheme, port, p)] = {"path": p, "requested": False, "methods": [], "statuses": [], "params": [],
                                        "count": 0, "last_id": None, "scheme": scheme, "port": port,
                                        "kind": r["kind"]}
    out["host"] = host
    out["nodes"] = sorted(nodes.values(), key=lambda n: (n["path"], n["scheme"], n["port"]))
    return out


def engagement(conn, host: str, kind: str, limit: int = 2000) -> list[dict]:
    """Find comments | scripts | links | forms | emails in a host's responses."""
    if kind not in ("comments", "scripts", "links", "forms", "emails"):
        raise ValueError("kind must be comments, scripts, links, forms or emails")
    items: list[dict] = []
    seen: set = set()
    for r in conn.execute("SELECT id, url, resp_headers, resp_body FROM flows WHERE host=?"
                          " AND resp_body IS NOT NULL ORDER BY id", (host,)):
        ctype, text = _flow_text(r)
        if not text:
            continue
        res = parse_response(r["url"], ctype, text)
        if kind == "links":
            vals = [f"{u}" for u, _k in res["links"]]
        elif kind == "forms":
            vals = [f"{f['method']} {f['action']}  [{', '.join(i['name'] for i in f['inputs'])}]"
                    for f in res["forms"]]
        else:
            vals = res[kind]
        for v in vals:
            key = (v,) if kind in ("links", "emails", "scripts") else (v, r["url"])
            if key in seen:
                continue
            seen.add(key)
            items.append({"value": v, "flow_id": r["id"], "url": r["url"]})
            if len(items) >= limit:
                return items
    return items


# -- wordlists -------------------------------------------------------------------
def wordlists() -> list[str]:
    # params/headers lists belong to Param Miner, not content discovery
    return sorted(p.stem for p in WORDLIST_DIR.glob("*.txt") if p.stem not in ("params", "headers"))


def load_wordlist(name: str) -> list[str]:
    if name not in wordlists() and name not in ("params", "headers"):
        raise ValueError(f"unknown wordlist: {name}")
    words = []
    for line in (WORDLIST_DIR / f"{name}.txt").read_text("utf-8").splitlines():
        w = line.strip()
        if w and not w.startswith("#"):
            words.append(w)
    return words


# -- shared request helper ---------------------------------------------------------
def _running(job: dict) -> bool:
    return job["state"] == "running"


async def _fetch(client: httpx.AsyncClient, tool: str, url: str, job: dict):
    """GET for a job. ``httpsend.SendCancelled`` when the job was cancelled before the request went out."""
    from blackwall import httpsend, session
    if not _running(job):           # cancelled while it waited for its turn (semaphore, delay)
        raise httpsend.SendCancelled("cancelled before the request was sent")
    headers = [("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Blackwall"), ("Accept", "*/*")]
    resp, req, _raw, _notes = await session.send_async(
        client, tool=tool, method="GET", url=url, headers=headers, body=None,
        follow_redirects=False, verify_tls=job["verify_tls"], should_send=lambda: _running(job))
    return resp, req


def _text(resp: httpx.Response) -> str:
    """The body as text, whatever charset the target declares. ``resp.text`` raises for a Python codec that is
    not a text encoding (``charset=hex``, ``rot13``), ``idna``, ``undefined`` or ``utf-16`` without a BOM; with
    ``utf-7`` it can hold half a surrogate pair, which no encoder after it takes."""
    try:
        return resp.text.encode("utf-8", "replace").decode("utf-8")
    except Exception:  # noqa: BLE001 — each of these codecs raises something else
        return resp.content.decode("utf-8", "replace")


def _store(conn, source: str, req: httpx.Request, resp: Optional[httpx.Response],
           started: float, error: Optional[str] = None) -> int:
    from blackwall import db
    u = req.url
    path = u.raw_path.decode("ascii", "replace") if u.raw_path else "/"
    return db.insert_flow(
        conn, source=source, method=req.method, scheme=u.scheme, host=u.host,
        port=u.port or (443 if u.scheme == "https" else 80), path=path, url=str(u),
        http_version=resp.http_version if resp is not None else None,
        req_headers=[(db.header_text(k), db.header_text(v)) for k, v in req.headers.raw],
        req_body=req.content or None,
        status_code=resp.status_code if resp is not None else None,
        reason=resp.reason_phrase if resp is not None else None,
        resp_headers=list(resp.headers.multi_items()) if resp is not None else None,
        resp_body=resp.content if resp is not None else None,   # httpx: already decoded
        duration_ms=(time.time() - started) * 1000.0, error=error, created_at=started,
    )


def _client(job: dict) -> httpx.AsyncClient:
    from blackwall import config

    async def hook(request: httpx.Request) -> None:
        if job.get("agent"):
            # an agent's job: the STRICT scope (no defined scope = nothing), re-read for every request, so a
            # host the human takes out of scope mid-job is not contacted any more (netguard checks it again
            # at connect time, with the internal-address rules)
            if not config.host_in_strict_scope(request.url.host):
                raise config.OutOfScope(f"{config.BLOCKED_REASON}: {request.url.host} (agent job: strict scope)")
            return
        config.enforce_scope(request.url.host)

    return httpx.AsyncClient(verify=job["verify_tls"], timeout=job["timeout"],
                             event_hooks={"request": [hook]})


async def _pace(job: dict, lock: asyncio.Lock) -> None:
    if not job["delay_ms"]:
        return
    async with lock:
        if job["state"] != "running":      # cancelled: nothing goes out any more, so nothing has to wait
            return
        wait = job["_next"] - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        job["_next"] = time.monotonic() + job["delay_ms"] / 1000.0


# -- crawler ------------------------------------------------------------------------
# -- robots.txt -----------------------------------------------------------------------
def parse_robots(text: str) -> list[str]:
    """Paths named by Disallow / Allow lines, made fetchable: ``$`` anchors are dropped,
    a wildcard keeps only its literal directory prefix (``/a/*/b`` -> ``/a/``; a leading or
    non-directory wildcard like ``/*.json`` is skipped), bare ``/`` is ignored.
    At most ``MAX_ROBOTS_PATHS`` paths, from the first ``MAX_ROBOTS_CHARS`` characters."""
    out: dict[str, None] = {}
    if len(text) > MAX_ROBOTS_CHARS:
        text = text[:MAX_ROBOTS_CHARS].rpartition("\n")[0]        # no half path at the cut
    for ln in text.splitlines():
        if len(out) >= MAX_ROBOTS_PATHS:
            break
        ln = ln.split("#", 1)[0].strip()
        key, _, val = ln.partition(":")
        if key.strip().lower() not in ("disallow", "allow"):
            continue
        val = val.strip()
        if not val.startswith("/"):
            continue
        if val.endswith("$"):
            val = val[:-1]
        if "*" in val:
            val = val[:val.index("*")]
            val = val[:val.rfind("/") + 1]
        if val in ("", "/") or "$" in val:
            continue
        out[val] = None
    return list(out)


async def robots_urls(client, job: dict, origin: str, tool: str) -> list[str]:
    """Fetch /robots.txt (it lands in History) and return the absolute URLs it lists. Sets
    ``job["robots_truncated"]`` when the file reached a limit of ``parse_robots``."""
    from blackwall import db
    if not job.get("robots", True):
        return []
    url = origin.rstrip("/") + "/robots.txt"
    try:
        started = time.time()
        resp, req = await _fetch(client, tool, url, job)
    except Exception:  # noqa: BLE001
        return []
    conn = db.connect()
    try:
        _store(conn, tool, req, resp, started)
    finally:
        conn.close()
    if resp.status_code != 200 or "html" in resp.headers.get("content-type", "").lower():
        return []
    text = _text(resp)
    paths = parse_robots(text)
    if len(text) > MAX_ROBOTS_CHARS or len(paths) >= MAX_ROBOTS_PATHS:
        job["robots_truncated"] = True
    return [origin.rstrip("/") + p for p in paths]


def _page_links(conn, job: dict, url: str, resp: httpx.Response, fid: int) -> list[tuple[str, str]]:
    """What a crawled page leads to: its redirect, its links (also recorded for the site map) and, when asked
    for, its GET forms."""
    nexts: list[tuple[str, str]] = []
    if resp.is_redirect:
        to = resolve(url, resp.headers.get("location", ""))
        if to:
            nexts.append((to, "link"))
    parsed = parse_response(url, resp.headers.get("content-type", "").lower(), _text(resp))
    record_links(conn, parsed["links"], fid)
    nexts += parsed["links"]
    if job["submit_get_forms"]:
        for f in parsed["forms"]:
            if f["method"] == "GET" and f["inputs"]:
                qs = "&".join(f"{i['name']}={i['value'] or 'test'}" for i in f["inputs"])
                nexts.append((f["action"].split("?", 1)[0] + "?" + qs, "form"))
    return nexts


async def crawl(job: dict) -> None:
    """BFS crawl. ``job`` holds the settings and receives progress/results."""
    from blackwall import db, httpsend
    start = job["start_url"]
    host = urlsplit(start).hostname
    exclude = re.compile(job["exclude"]) if job["exclude"] else None
    seen = {start}
    queue: asyncio.Queue = asyncio.Queue()
    await queue.put((start, 0))
    lock = asyncio.Lock()
    conn = db.connect()
    init(conn)

    async def worker(client):
        while job["state"] == "running":
            try:
                url, depth = await asyncio.wait_for(queue.get(), timeout=0.5)
            except asyncio.TimeoutError:
                if queue.empty() and job["_busy"] == 0:
                    return
                continue
            job["_busy"] += 1
            try:
                if job["done"] >= job["max_pages"] or job.get("_sent", 0) >= job["max_pages"]:
                    continue
                # a slot is taken BEFORE the first await: concurrent workers could otherwise all pass the
                # check above and fetch more than max_pages (the agent budget charges exactly max_pages)
                job["_sent"] = job.get("_sent", 0) + 1
                await _pace(job, lock)
                started = time.time()
                try:
                    resp, req = await _fetch(client, "crawler", url, job)
                except httpsend.SendCancelled:
                    return
                except Exception as exc:  # noqa: BLE001
                    job["done"] += 1
                    job["pages"].append({"url": url, "status": None, "length": None,
                                         "depth": depth, "error": f"{type(exc).__name__}: {exc}"})
                    continue
                fid = _store(conn, "crawler", req, resp, started)
                job["done"] += 1
                page = {"url": url, "status": resp.status_code, "length": len(resp.content),
                        "depth": depth, "flow_id": fid, "error": None}
                job["pages"].append(page)
                try:
                    nexts = _page_links(conn, job, url, resp, fid)
                except Exception as exc:  # noqa: BLE001 — one page the parser cannot take never ends the crawl
                    page["error"] = f"links not read: {type(exc).__name__}: {exc}"
                    continue
                if depth >= job["max_depth"]:
                    continue
                for u, kind in nexts:
                    if kind == "resource" and not job["fetch_resources"]:
                        continue
                    sp = urlsplit(u)
                    if sp.hostname != host or u in seen:
                        continue
                    if exclude and exclude.search(u):
                        job["skipped"] += 1
                        continue
                    seen.add(u)
                    if len(seen) > job["max_pages"] * 20:
                        continue
                    await queue.put((u, depth + 1))
                    job["queued"] = queue.qsize()
            finally:
                job["_busy"] -= 1
                job["queued"] = queue.qsize()

    try:
        async with _client(job) as client:
            sp0 = urlsplit(start)
            # depth 0 = the start page only: robots.txt paths would be depth-1 pages
            for ru in (await robots_urls(client, job, f"{sp0.scheme}://{sp0.netloc}", "crawler")
                       if job["max_depth"] > 0 else []):
                if ru not in seen and not (exclude and exclude.search(ru)):
                    seen.add(ru)
                    await queue.put((ru, 1))
            await asyncio.gather(*(worker(client) for _ in range(job["concurrency"])))
    finally:
        conn.close()
        if job["state"] == "running":
            job["state"] = "done"


# -- content discovery ----------------------------------------------------------------
def _rand(n: int = 12) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


async def discover(job: dict) -> None:
    from blackwall import db, httpsend
    lock = asyncio.Lock()
    conn = db.connect()
    init(conn)
    sem = asyncio.Semaphore(job["concurrency"])
    exts = job["extensions"] or [""]

    scanned: set[str] = set()

    async def baseline(client, base: str, ext: str) -> tuple[int, bytes]:
        """(status, body without the requested name) of a random path with this extension."""
        token = _rand()
        name = token + (("." + ext) if ext else "")
        await _pace(job, lock)
        resp, _ = await _fetch(client, "discovery", base + name, job)
        body = resp.content.replace(name.encode(), b"")
        job["baselines"][base + (("*." + ext) if ext else "")] = {
            "status": resp.status_code, "length": len(body), "token": token}
        return resp.status_code, b"" if resp.status_code == 404 else body      # is_hit never reads a 404's body

    def is_hit(resp: httpx.Response, base_fp: tuple[int, bytes], word: str) -> bool:
        status, body = base_fp
        if resp.status_code == 404:
            return False
        if resp.status_code != status or status == 404:
            return True
        # Same status as a random path: a soft-404 unless the body differs. Pages that echo the requested
        # path are normalised by removing it before comparing; it is removed from the baseline too, because
        # the page may hold the word itself (a link to /login on every page).
        name = word.encode()
        return abs(len(resp.content.replace(name, b"")) - len(body.replace(name, b""))) > 2

    async def scan_dir(client, base: str, depth: int) -> None:
        scanned.add(base)
        # One baseline per extension: a site can answer 200 for any unknown path and 404 for an unknown *.php.
        fps: dict[str, tuple[int, bytes]] = {}
        for ext in exts:
            if job["state"] != "running":
                return
            try:
                fps[ext] = await baseline(client, base, ext)
            except httpsend.SendCancelled:
                return
            except Exception as exc:  # noqa: BLE001 — without a baseline this extension is not tried
                job["errors"].append(f"baseline {base}{'*.' + ext if ext else ''}: {type(exc).__name__}: {exc}")
        if not fps:
            return
        found_dirs: list[str] = []

        async def one(word: str, ext: str) -> None:
            if job["state"] != "running":
                return
            url = base + word + (("." + ext) if ext else "")
            async with sem:
                if not _running(job):
                    return
                await _pace(job, lock)
                started = time.time()
                try:
                    resp, req = await _fetch(client, "discovery", url, job)
                except httpsend.SendCancelled:
                    return
                except Exception as exc:  # noqa: BLE001
                    job["done"] += 1
                    job["errors"].append(f"{url}: {type(exc).__name__}")
                    return
                job["done"] += 1
                if not is_hit(resp, fps[ext], word + (("." + ext) if ext else "")):
                    return
                fid = _store(conn, "discovery", req, resp, started)
                loc = resp.headers.get("location", "")
                job["hits"].append({"url": url, "status": resp.status_code, "length": len(resp.content),
                                    "location": loc, "flow_id": fid, "depth": depth})
                is_dir = not ext and (resp.is_redirect and loc.rstrip("/").endswith(word) and loc.endswith("/")
                                      or url.endswith("/"))
                if is_dir:
                    found_dirs.append(url.rstrip("/") + "/")

        await asyncio.gather(*(one(w, e) for w in job["words"] for e in fps))
        if depth == 0:
            sp = urlsplit(base)
            for ru in await robots_urls(client, job, f"{sp.scheme}://{sp.netloc}", "discovery"):
                if job["state"] != "running":
                    break
                await _pace(job, lock)
                started = time.time()
                try:
                    resp, req = await _fetch(client, "discovery", ru, job)
                except httpsend.SendCancelled:
                    break
                except Exception as exc:  # noqa: BLE001
                    job["errors"].append(f"{ru}: {type(exc).__name__}")
                    continue
                if resp.status_code == 404 or any(h["url"] == ru for h in job["hits"]):
                    continue
                fid = _store(conn, "discovery", req, resp, started)
                job["hits"].append({"url": ru, "status": resp.status_code, "length": len(resp.content),
                                    "location": resp.headers.get("location", ""), "flow_id": fid,
                                    "depth": 0, "via": "robots.txt"})
                if ru.endswith("/") and resp.status_code < 400:
                    found_dirs.append(ru)
        if depth < job["recursion"]:
            for d in found_dirs:
                if job["state"] != "running":
                    break
                if d in scanned:            # found by the wordlist and listed in robots.txt
                    continue
                job["total"] += len(job["words"]) * len(exts)
                await scan_dir(client, d, depth + 1)

    try:
        async with _client(job) as client:
            await scan_dir(client, job["base_url"], 0)
    finally:
        conn.close()
        if job["state"] == "running":
            job["state"] = "done"
