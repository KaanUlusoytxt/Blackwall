"""Coverage: which endpoints were seen, and which kinds of test requests were sent to each.

Derived from History (the ``flows`` table) on every call: no table, no bookkeeping of its own. A flow's
``source`` says who sent it, so an endpoint is

* *seen* when a flow of a discovery / browsing source reached it (proxy, agent-proxy = the agent browser,
  crawler, discovery, ...), and
* *tested* (per kind) when a flow of a testing tool did (scanner -> scan, authz, intruder, Repeater /
  ``send_request`` / MCP client -> manual, proof replays -> proof).

What this record says, and what it does not: "requests of these kinds were SENT to this endpoint".
It never says an endpoint is free of a vulnerability class, that a test was complete, or that every
parameter was covered. An endpoint marked tested by ``manual`` may have had one request. A request that got no
connection (refused, no such host) was not sent: its endpoint is listed, but it counts as neither.

Endpoint key: METHOD + scheme://host[:port] + normalised path. The query string is not part of the
key; path segments that look like ids (all digits, UUID, long hex, long base64url-like token) become
``{id}``. Static files (``db.STATIC_EXT``) are left out. OPTIONS endpoints (mostly CORS preflights the
browser sent on its own) are left out of rows and counts unless asked for; ``summary.options_excluded``
says how many were left out.

Bounds: one call reads at most ``WINDOW`` of the newest relevant flows (``window_truncated`` says when
older ones were left out). Request bodies are read only for parameter names, only when small
(``MAX_BODY``) and only for a few flows per endpoint; response bodies are never read.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, urlsplit

from blackwall import config, db

# -- source classes (the single place that decides what a History source means here) -----------------
SEEN_SOURCES = ("proxy", "agent-proxy", "agent-page", "crawler", "crawler-js", "discovery", "probe", "import", "dom-scan")
TEST_KINDS = {
    "scanner": "scan",
    "authz": "authz",
    "intruder": "intruder",
    "repeater": "manual",       # Repeater, and the agent's send_request (it goes through /api/repeater/send)
    "race": "manual",           # an agent's race (a person's is not stored)
    "raw": "manual",            # an agent's raw send (a person's is not stored)
    "mcp": "manual",            # MCP client calls (mcpclient.py)
    "ws-repeater": "manual",
    "proof": "proof",           # replays of a finding's proof (proof/)
}
KINDS = ("scan", "authz", "intruder", "manual", "proof")
IGNORED_SOURCES = ("blocked", "exploit")   # refused by scope / exploit-server traffic: neither seen nor tested

WINDOW = 20000            # newest flows read per call (same cap as the scanner's host mode, scan_routes._SCAN_MAX_ROWS)
MAX_BODY = 64 * 1024      # request bodies larger than this are not parsed for parameter names
BODY_SAMPLES = 20         # bodies parsed per endpoint (newest first)
MAX_PARAMS = 30
MAX_PARAM_CHARS = 100
MAX_STATUSES = 6
DEFAULT_LIMIT, MAX_LIMIT = 200, 1000

# ``flows.error`` of a request that never left: no connection (Errno 101 / 113: no route). Not a read timeout or a
# closed connection: there the request may have arrived.
_NOT_CONNECTED = re.compile(r"(?:ConnectError|ConnectTimeout|ConnectionRefusedError|gaierror)\b|"
                            r"OSError: \[Errno (?:101|113)\]")
_DEFAULT_PORT = {"http": 80, "https": 443}
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX = re.compile(r"[0-9a-fA-F]{16,}")
_B64URL = re.compile(r"[A-Za-z0-9_-]{20,}={0,2}")
_WORDISH = re.compile(r"[A-Za-z]+|[0-9]+")


def _id_like(seg: str) -> bool:
    if not seg:
        return False
    if seg.isdigit() or _UUID.fullmatch(seg) or _HEX.fullmatch(seg):
        return True
    if _B64URL.fullmatch(seg) and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg):
        # a slug ("release-notes-2024-final") is made of plain words / numbers; a token mixes them inside a part
        parts = [p for p in re.split(r"[-_=]", seg) if p]
        return not all(_WORDISH.fullmatch(p) for p in parts)
    return False


def normalize_path(path: str) -> str:
    """The path part of a stored request target (query and fragment dropped), id-like segments -> ``{id}``."""
    p = path or "/"
    if not p.startswith("/"):
        if "://" in p:                       # absolute-form target
            try:
                p = urlsplit(p).path or "/"
            except ValueError:               # "http://[::1/": sent on purpose, kept as it is
                pass
        else:
            p = "/" + p
    p = p.split("?", 1)[0].split("#", 1)[0]
    return "/".join("{id}" if _id_like(s) else s for s in p.split("/")) or "/"


def _host_label(host: str, port: int, scheme: str) -> str:
    h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return h if port == _DEFAULT_PORT.get(scheme) else f"{h}:{port}"


def _split_host_arg(host: str) -> tuple[str, Optional[int]]:
    """``host`` or ``host:port`` (as rows show it) -> (bare host, port or None)."""
    h = host.strip()
    if h.startswith("[") and "]" in h:                  # [v6] or [v6]:port
        inner, _, rest = h[1:].partition("]")
        return inner, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
    if h.count(":") == 1:
        name, _, port = h.partition(":")
        if port.isdigit():
            return name, int(port)
    return h, None


def _same_host(a: str, b: str) -> bool:
    """Host names compare without case (and in their IDNA form), like every scope decision."""
    return (config.canon_host(a) or a.lower()) == (config.canon_host(b) or b.lower())


def _names(pairs) -> list[str]:
    return [k[:MAX_PARAM_CHARS] for k, _ in pairs if k]


def _query_names(path: str) -> list[str]:
    if "?" not in (path or ""):
        return []
    return _names(parse_qsl(path.split("?", 1)[1].split("#", 1)[0], keep_blank_values=True))


def _body_names(body: Optional[bytes], ctype: str) -> list[str]:
    if not body or len(body) > MAX_BODY:
        return []
    text = body.decode("utf-8", errors="replace")
    if "x-www-form-urlencoded" in ctype:
        return _names(parse_qsl(text, keep_blank_values=True))
    if "json" in ctype:
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return []
        return [str(k)[:MAX_PARAM_CHARS] for k in data if str(k)] if isinstance(data, dict) else []
    return []


def _parseable(ctype: str) -> bool:
    return "x-www-form-urlencoded" in ctype or "json" in ctype


class _Ep:
    __slots__ = ("method", "scheme", "host", "port", "path", "seen", "tested", "statuses", "params", "auth",
                 "last", "bodies")

    def __init__(self, method, scheme, host, port, path):
        self.method, self.scheme, self.host, self.port, self.path = method, scheme, host, port, path
        self.seen, self.tested, self.statuses = 0, Counter(), Counter()
        self.params: dict[str, None] = {}        # ordered set
        self.auth, self.last, self.bodies = False, 0, []

    def add_params(self, names):
        for n in names:
            if len(self.params) >= MAX_PARAMS:
                return
            self.params.setdefault(n, None)

    def row(self) -> dict:
        r = {"method": self.method, "host": _host_label(self.host, self.port, self.scheme)}
        if self.scheme != "https":
            r["scheme"] = self.scheme
        r.update(path=self.path, seen=self.seen, tested=dict(sorted(self.tested.items())),
                 statuses=sorted(s for s, _ in self.statuses.most_common(MAX_STATUSES)),
                 params=list(self.params), auth=self.auth, last_flow_id=self.last)
        return r


def _empty() -> dict:
    return {"summary": {"endpoints": 0, "tested": 0, "untested": 0, "by_kind": dict.fromkeys(KINDS, 0),
                        "options_excluded": 0, "rows": 0, "window_truncated": False, "rows_truncated": False},
            "endpoints": []}


def build(conn: sqlite3.Connection, *, host: Optional[str] = None, untested_only: bool = False,
          limit: int = DEFAULT_LIMIT, host_filter: Optional[Callable[[str], bool]] = None,
          row_filter: Optional[Callable[[dict], bool]] = None,
          hide: Optional[Callable[[str], bool]] = None, include_options: bool = False,
          offset: int = 0, view: Any = None) -> dict:
    """Coverage of History: ``{"summary": {...}, "endpoints": [rows]}``.

    ``host``: only this host (``name`` or ``name:port``). ``host_filter`` (agent callers): only hosts for
    which it returns True are read at all, so nothing of another host (rows, counts, the window) shows;
    a host it refuses gives the same answer as a host with no flows. ``hide(url)``: flows to leave out
    (an agent's hidden OAST labels). Rows: untested first, then by ``seen`` (most first); the summary
    always counts every endpoint, also past ``limit`` and with ``untested_only``. ``offset`` skips that many
    rows (paging); ``summary.rows`` is the number of rows the filter gives, ``rows_truncated`` says more rows
    follow this page. OPTIONS endpoints are
    left out of rows and counts unless ``include_options``; ``summary.options_excluded`` counts them. ``view``: a hunt's
    (``agentpolicy.accounts.View``); of a request that it may not read as a whole only the outline is counted."""
    limit = max(1, min(int(limit), MAX_LIMIT))
    offset = max(0, int(offset))
    where, args = [], []
    port = None
    if host:
        bare, port = _split_host_arg(host)
        if host_filter is not None and not host_filter(bare):
            return _empty()
        if port is not None:
            where.append("port = ?")
            args.append(port)
    if host or host_filter is not None:
        hosts = [r[0] for r in conn.execute("SELECT DISTINCT host FROM flows")
                 if r[0] and (host_filter is None or host_filter(r[0])) and (not host or _same_host(r[0], bare))]
        if not hosts:
            return _empty()
        where.append(f"host IN ({','.join('?' * len(hosts))})")
        args += hosts
    sources = list(SEEN_SOURCES) + list(TEST_KINDS)
    where.append(f"source IN ({','.join('?' * len(sources))})")
    args += sources
    sql = ("SELECT id, source, method, scheme, host, port, path, url, status_code, error, req_headers,"
           " LENGTH(req_body) AS body_len FROM flows WHERE " + " AND ".join(where)
           + " ORDER BY id DESC LIMIT ?")
    rows = conn.execute(sql, [*args, WINDOW + 1]).fetchall()
    window_truncated = len(rows) > WINDOW
    eps: dict[tuple, _Ep] = {}
    for r in rows[:WINDOW]:
        path = r["path"] or "/"
        if db._ext(path) in db.STATIC_EXT:
            continue
        if hide is not None and hide(r["url"] or path):
            continue
        if row_filter is not None and not row_filter({"host": r["host"], "url": r["url"]}):
            continue
        outline = view is not None and not view.open(r["id"])
        if outline:
            path = view.address(path, r["id"])
        scheme = (r["scheme"] or "https").lower()
        key = (str(r["method"]).upper(), scheme, r["host"].lower(), int(r["port"] or 0), normalize_path(path))
        ep = eps.get(key)
        if ep is None:
            ep = eps[key] = _Ep(*key)
        src = r["source"]
        if r["status_code"] is None and _NOT_CONNECTED.match(r["error"] or ""):
            pass                                 # nothing was sent: the endpoint is listed, but neither seen nor tested
        elif src in TEST_KINDS:
            ep.tested[TEST_KINDS[src]] += 1
        else:
            ep.seen += 1
        if r["status_code"] is not None:
            ep.statuses[int(r["status_code"])] += 1
        ep.last = max(ep.last, int(r["id"]))
        try:
            headers = json.loads(r["req_headers"]) if r["req_headers"] else []
        except ValueError:
            headers = []
        ctype = ""
        for h in headers:
            name = str(h[0]).lower() if h else ""
            if name in ("cookie", "authorization"):
                ep.auth = ep.auth or not outline
            elif name == "content-type":
                ctype = str(h[1]).lower()
        ep.add_params(_query_names(path))
        if r["body_len"] and r["body_len"] <= MAX_BODY and _parseable(ctype) and len(ep.bodies) < BODY_SAMPLES:
            ep.bodies.append((int(r["id"]), ctype))
    # second pass: the few small bodies that can name parameters, read in batches
    wanted = {fid: (ep, ct) for ep in eps.values() for fid, ct in ep.bodies}
    ids = sorted(wanted, reverse=True)
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        for fid, body in conn.execute(f"SELECT id, req_body FROM flows WHERE id IN ({','.join('?' * len(chunk))})",
                                      chunk):
            ep, ct = wanted[fid]
            if len(ep.params) < MAX_PARAMS:
                ep.add_params(_body_names(body if isinstance(body, bytes) else (body or "").encode(), ct) if view is None or view.open(fid)
                              else view.more(fid)["body_parameters"])
    all_eps = list(eps.values())
    options_excluded = 0
    if not include_options:
        kept = [ep for ep in all_eps if ep.method != "OPTIONS"]
        options_excluded = len(all_eps) - len(kept)
        all_eps = kept
    by_kind = dict.fromkeys(KINDS, 0)
    for ep in all_eps:
        for k in ep.tested:
            by_kind[k] += 1
    n_tested = sum(1 for ep in all_eps if ep.tested)
    chosen = [ep for ep in all_eps if not (untested_only and ep.tested)]
    chosen.sort(key=lambda e: (bool(e.tested), -e.seen, e.host, e.port, e.path, e.method))
    return {"summary": {"endpoints": len(all_eps), "tested": n_tested, "untested": len(all_eps) - n_tested,
                        "by_kind": by_kind, "options_excluded": options_excluded, "rows": len(chosen),
                        "window_truncated": window_truncated,
                        "rows_truncated": len(chosen) > offset + limit},
            "endpoints": [ep.row() for ep in chosen[offset:offset + limit]]}
