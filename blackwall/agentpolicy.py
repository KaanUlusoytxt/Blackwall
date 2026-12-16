"""Agent policy: budget, approval and audit for AI agents driving Blackwall (MCP).

Control lives in the ENGINE (the FastAPI app), not in the MCP process or the model's
obedience. Every ``/api`` call made by an agent passes ``handle()`` (called from the
app's HTTP middleware) which

* allows only the endpoints an agent needs (anything else — scope, policy, approvals,
  project, plugins, network ... — is refused: an agent cannot widen its own limits),
* enforces the budget of its run (target requests, wall-clock time, concurrent jobs),
* applies the approval policy (``allow`` / ``ask`` / ``deny`` per category; ``ask``
  creates a pending approval a human decides in the UI/API, the call is NOT executed),
* writes an audit row for the action (secrets redacted).

Who is an agent (see ``security.principal``): a call authenticated with the per-launch
AGENT token (file ``blackwall_agent_token``, env ``BLACKWALL_AGENT_TOKEN``), which the MCP
server uses; a per-run agent token minted by a human (``POST /api/agent/tokens``); or a call
that carries the run header ``X-Blackwall-Agent-Run``.

Budget and approvals belong to the TOKEN (``security.agent_identity``), never to the run id the
client sends: that header is only a label shown in the audit log. A human mints one token per
run (e.g. per ``blackwall cage``) to give it a budget of its own.

SCOPE OF THE POLICY: it covers calls to the engine API (MCP tools, curl against /api). Traffic a
caged agent sends through the proxy listener gets scope enforcement in the addon, but no budget,
approval or audit row from here.

LIMITATION: the policy binds whoever holds the agent token / sends the run header. A client
that holds the human token (file ``blackwall_token``) and omits the run header is a human UI
call and is not limited. Making the agent unable to read the human token or reach the engine
by any other route is the job of the sandbox around the agent (the "cage"). Hook for it:
``classify()`` is the single place that decides agent vs human.

Budgets and approvals live in memory (they reset when the engine restarts); the audit log is
a SQLite table in the current project database.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sqlite3
import threading
import time
import uuid
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, urlsplit

from blackwall import config, db   # (fastapi is imported lazily: config loads this module in the proxy too)

RUN_HEADER = "x-blackwall-agent-run"
DEFAULT_RUN = "default"
MODES = ("allow", "ask", "deny")
MAX_RUNS = 64                 # budget states kept (one per token: bounded by the token count anyway)
MAX_PENDING_PER_TOKEN = 25    # open approvals one token may leave for the human
MAX_APPROVALS = 500           # approvals kept in memory (finished ones are dropped first; denied stay sticky)
MAX_INTRUDER_REQUESTS = 10_000   # the engine's own cap, used when a cost cannot be worked out

# category -> (policy key, human description)
CATEGORIES = {
    "large_job": ("large_job", "large Intruder / probe / authz job"),
    "unsafe_method": ("unsafe_methods", "state-changing method (DELETE/PUT/PATCH)"),
    "race": ("race", "race / turbo attack"),
    "exploit_write": ("exploit_write", "exploit server write"),
}
UNSAFE_METHODS = {"DELETE", "PUT", "PATCH"}

DEFAULT_POLICY: dict = {
    "budget": {"max_requests": 5000, "max_duration_s": 7200, "max_concurrent_jobs": 4},   # 0 = unlimited
    "approval": {"large_job": "ask", "large_job_threshold": 1000, "unsafe_methods": "allow",
                 "race": "ask", "exploit_write": "allow"},
}


# -- config ---------------------------------------------------------------------------
def _nonneg(v: Any, default: int) -> int:
    try:
        return max(0, int(float(v)))
    except (TypeError, ValueError):
        return default


def normalize(value: Any) -> dict:
    """The ``agent_policy`` config key: defaults filled in, bad values replaced."""
    value = value if isinstance(value, dict) else {}
    b = value.get("budget") if isinstance(value.get("budget"), dict) else {}
    a = value.get("approval") if isinstance(value.get("approval"), dict) else {}
    d = DEFAULT_POLICY
    out = {"budget": {k: _nonneg(b.get(k, d["budget"][k]), d["budget"][k]) for k in d["budget"]},
           "approval": {}}
    for k, default in d["approval"].items():
        if k == "large_job_threshold":
            out["approval"][k] = max(1, _nonneg(a.get(k, default), default))
        else:
            mode = str(a.get(k, default)).lower()
            out["approval"][k] = mode if mode in MODES else default
    return out


def policy() -> dict:
    return config.load().get("agent_policy") or normalize(None)


# -- redaction ------------------------------------------------------------------------
_SECRET_HEADERS = ("cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key",
                   "x-auth-token", "x-csrf-token", "x-xsrf-token")
_SECRET_LINE = re.compile(r"(?im)\b(" + "|".join(re.escape(h) for h in _SECRET_HEADERS) + r")\s*:[^\r\n]*")
_SECRET_QS = re.compile(r"(?i)\b(token|access_token|api[_-]?key|apikey|password|passwd|secret|session|sessionid|auth|jwt)=[^&\s\"']+")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")


def redact(text: Any, limit: int = 300) -> str:
    """Text safe for the audit log: credential header lines, bearer tokens and secret-looking
    query parameters are replaced; clipped to ``limit``."""
    s = str(text if text is not None else "")
    s = _SECRET_LINE.sub(lambda m: f"{m.group(1)}: [redacted]", s)
    s = _BEARER.sub(lambda m: f"{m.group(1)} [redacted]", s)
    s = _SECRET_QS.sub(lambda m: f"{m.group(1)}=[redacted]", s)
    return s if len(s) <= limit else s[:limit] + "..."


def _url_summary(url: str) -> str:
    """scheme://host/path?names — query VALUES are dropped (they often carry tokens)."""
    try:
        u = urlsplit(url or "")
    except ValueError:
        return redact(url, 120)
    names = ",".join(k for k, _ in parse_qsl(u.query, keep_blank_values=True))
    return f"{u.scheme}://{u.netloc.rsplit('@', 1)[-1]}{u.path}" + (f"?{names}=*" if names else "")


# -- route table ----------------------------------------------------------------------
# (method, path regex, tool name, quiet). Anything not listed is refused for agents.
# "quiet" calls (polling, health checks) are audited only when they are blocked.
_ROUTES: list[tuple[str, "re.Pattern[str]", str, bool]] = [
    (m, re.compile("^" + p + "$"), tool, quiet) for m, p, tool, quiet in [
        ("GET", r"/api/flows", "get_history", False),
        ("GET", r"/api/flows/\d+", "get_flow", False),
        ("GET", r"/api/scope", "scope_read", True),
        ("POST", r"/api/repeater/send", "send_request", False),
        ("POST", r"/api/intruder/start", "run_intruder", False),
        ("GET", r"/api/intruder/status/[\w-]+", "intruder_status", True),
        ("GET", r"/api/intruder/result/[\w-]+/\d+", "intruder_result", True),
        ("POST", r"/api/intruder/cancel/[\w-]+", "intruder_cancel", False),
        ("POST", r"/api/authz", "run_authz", False),
        ("GET", r"/api/tools/job/[\w-]+", "job_status", True),
        ("POST", r"/api/tools/job/[\w-]+/cancel", "job_cancel", False),
        ("POST", r"/api/decoder/run", "decode", False),
        ("POST", r"/api/jwt/decode", "jwt_decode", False),
        ("POST", r"/api/jwt/sign", "jwt_sign", False),
        ("POST", r"/api/poc/exploit-server", "exploit_server", False),
        ("GET", r"/api/oast/status", "check_oast", False),
        ("GET", r"/api/agent-browser", "browser_list", False),
        ("POST", r"/api/agent-browser/(open|nav|eval|click|type|key|screenshot|text|forget|close)", "browser", False),
        ("POST", r"/api/recon/subdomains", "find_subdomains", False),
        ("GET", r"/api/recon/subdomains/[\w-]+", "job_status", True),
        ("POST", r"/api/recon/probe", "probe_hosts", False),
        ("GET", r"/api/recon/probe/[\w-]+", "job_status", True),
        ("POST", r"/api/recon/probe/[\w-]+/cancel", "job_cancel", False),
        ("POST", r"/api/race/run", "race_run", False),
        ("GET", r"/api/agent/status", "get_agent_status", True),
    ]
]
# Which routes start a background job (for max_concurrent_jobs) and where its id is returned.
_JOB_TOOLS = {"run_intruder": "intruder", "run_authz": "tool", "probe_hosts": "tool"}


def route(method: str, path: str) -> Optional[tuple[str, bool]]:
    """(tool name, quiet) for an endpoint agents may call, else None."""
    path = path.rstrip("/") or "/"
    for m, rx, tool, quiet in _ROUTES:
        if m == method.upper() and rx.match(path):
            if tool == "browser":
                tool = "browser_" + path.rsplit("/", 1)[-1]
            return tool, quiet
    return None


# -- who is calling -------------------------------------------------------------------
def classify(headers: dict, cookies: dict) -> tuple[str, str, str]:
    """('human' | 'agent' | '', budget key, label). The single decision point agent-vs-human.

    The budget key comes from the TOKEN (``security.agent_identity``); the run header is only
    the label (a minted token carries its own label)."""
    from blackwall import security
    who = security.principal(headers, cookies)
    if who != "agent":
        return who, "", ""
    key, label = security.agent_identity(headers)
    if label in (security.MAIN_AGENT_KEY, security.HUMAN_AS_AGENT_KEY):
        label = clean_run_id(headers.get(RUN_HEADER, ""))
    return who, key, label


def clean_run_id(raw: str) -> str:
    raw = (raw or "").strip()
    return raw if re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", raw) else DEFAULT_RUN


# -- run state ------------------------------------------------------------------------
class Run:
    def __init__(self, key: str, label: str = "") -> None:
        self.id = key                           # the budget key (token identity)
        self.label = label or key               # last label the client sent (display only)
        self.started = time.time()
        self.requests = 0
        self.starting = 0                       # job-starting calls admitted, id not known yet
        self.jobs: list[tuple[str, str]] = []   # (kind, job_id)
        self.blocked = 0


_lock = threading.RLock()
_runs: dict[str, Run] = {}
_approvals: dict[str, dict] = {}
_job_state: Callable[[str, str], Optional[str]] = lambda kind, job_id: None


def set_job_lookup(fn: Callable[[str, str], Optional[str]]) -> None:
    """The app registers how to read a job's state ('running', ...) by (kind, id)."""
    global _job_state
    _job_state = fn


def get_run(key: str, label: str = "") -> Run:
    with _lock:
        run = _runs.get(key)
        if run is None:
            if len(_runs) >= MAX_RUNS:          # keep the table bounded: drop the idlest run
                idle = min(_runs.values(), key=lambda r: (_running_jobs(r) > 0, r.requests, r.started))
                _runs.pop(idle.id, None)
            run = _runs[key] = Run(key, label)
        if label:
            run.label = label
        return run


def reset_run(key: str) -> bool:
    with _lock:
        return _runs.pop(key, None) is not None


def _running_jobs(run: Run) -> int:
    run.jobs = [(k, j) for k, j in run.jobs if _job_state(k, j) == "running"]
    return len(run.jobs) + run.starting


def status(key: str) -> dict:
    p = policy()["budget"]
    run = get_run(key)
    with _lock:
        elapsed = int(time.time() - run.started)
        out = {
            "run_id": run.id,
            "label": run.label,
            "requests": {"used": run.requests, "limit": p["max_requests"] or None},
            "duration_s": {"used": elapsed, "limit": p["max_duration_s"] or None},
            "concurrent_jobs": {"used": _running_jobs(run), "limit": p["max_concurrent_jobs"] or None},
            "note": "limit null = unlimited. A human raises limits in Blackwall's Agent tab.",
        }
        out["approvals"] = [_public(a) for a in _approvals.values() if a["key"] == key]
    return out


def all_runs() -> list[dict]:
    with _lock:
        ids = list(_runs)
    return [status(r) | {"blocked": _runs[r].blocked} for r in ids if r in _runs]


# -- cost / category estimation -------------------------------------------------------
class BadArgs(ValueError):
    """A numeric / structural argument that cannot be read: the call is refused with HTTP 400."""


def _json(body: bytes) -> dict:
    try:
        d = json.loads(body or b"{}")
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def _int(b: dict, key: str, default: int, lo: int = 0, hi: int = 10**9) -> int:
    """An integer argument, clamped like the engine does; anything unreadable is BadArgs (HTTP 400)."""
    v = b.get(key)
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        raise BadArgs(f"'{key}' must be a number")
    try:
        n = int(float(v))
    except (ValueError, OverflowError):
        raise BadArgs(f"'{key}' must be a number")
    return max(lo, min(hi, n))


def _list(b: dict, key: str) -> list:
    v = b.get(key)
    if v is None:
        return []
    if not isinstance(v, list):
        raise BadArgs(f"'{key}' must be a list")
    return v


_METHOD_TOKEN = re.compile(r"[A-Za-z]+")
_GROUP_SPLIT = re.compile(r"(?m)^---[ \t]*\r?$\n?")      # the engine's race group separator
_MAX_SHOWN = 40                                           # request lines listed in one approval


def _classify_request_text(text: str, markers: bool = False) -> tuple[str, bool, str]:
    """(method, unsafe, request line) of a raw request, read with the SAME parser the engine
    sends with (``tools.parse_request``: any whitespace separates the tokens). ``unsafe`` is True when
    the method is DELETE/PUT/PATCH, is not a plain token, or (``markers``: Intruder / Race positions)
    a position overlaps the method so a payload can turn it into one."""
    from blackwall import tools
    norm = (text or "").replace("\r\n", "\n").lstrip("\n")
    line = norm.split("\n", 1)[0]
    overlap = False
    concrete = norm
    if markers:
        segments, defaults = tools.parse_positions(norm)
        concrete = tools.build_request(segments, defaults)
        masked = list(norm)
        for m in tools._MARKER_RE.finditer(norm):
            for i in range(m.start(), m.end()):
                masked[i] = "\x00"
        i = 0
        while i < len(masked) and masked[i].isspace():
            i += 1
        j = i
        while j < len(masked) and not masked[j].isspace():
            j += 1
        overlap = "\x00" in masked[i:j]
    try:
        method = tools.parse_request(concrete)[0]
    except ValueError:
        method = ""                                           # the engine refuses it itself
    pref = _METHOD_TOKEN.match(method)
    odd = bool(method) and (pref is None or pref.group() != method)
    unsafe = overlap or odd or method.upper() in UNSAFE_METHODS
    return method.upper(), unsafe, redact(line, 200)


def _target_of_text(target: Optional[str], headers: list, default_scheme: str = "https") -> str:
    """Where the engine connects for a raw request (same rule as Repeater / Intruder): the target
    field, else the Host header. Shown to the human in an approval."""
    from blackwall import tools
    tgt = (target or "").strip()
    try:
        if tgt:
            scheme = "http" if tgt.lower().startswith("http://") else "https"
            host, port = tools.clean_host(tgt)
        else:
            scheme = default_scheme
            host, port = tools.clean_host(tools.host_header(headers))
    except Exception:  # noqa: BLE001
        return "?"
    if not host:
        return "?"
    return f"{scheme}://{host}:{port or (443 if scheme == 'https' else 80)}"


def _url_target(url: str) -> str:
    import httpx
    try:
        u = httpx.URL(url or "")
        if not u.host:
            return "?"
        return f"{u.scheme}://{u.host}:{u.port or (443 if u.scheme == 'https' else 80)}"
    except Exception:  # noqa: BLE001
        return "?"


def _headers_of(text: str) -> list:
    from blackwall import tools
    try:
        return tools.parse_request(text)[2]
    except ValueError:
        return []


def _intruder_cost(b: dict) -> int:
    """Requests the attack will send. Anything that cannot be worked out is charged at the engine's
    cap (the engine itself refuses bad input with a 400, which refunds the charge)."""
    from blackwall import payloads, tools
    try:
        n = len(tools.parse_positions(b.get("request_text") or "")[1])
        if b.get("payload_specs") is not None:
            sizes = [payloads.count(dict(s)) for s in b["payload_specs"]]
        else:
            sizes = [len(x) for x in b.get("payload_sets") or []]
        attack = b.get("attack", "sniper")
        if not n or not sizes:
            return 0
        if attack == "sniper":
            return n * sizes[0]
        if attack == "battering":
            return sizes[0]
        if attack == "pitchfork":
            return min(sizes[:n]) if len(sizes) >= n else 0
        if attack == "cluster":
            tot = 1
            for s in sizes[:n]:
                tot *= s
            return tot if len(sizes) >= n else 0
    except Exception:  # noqa: BLE001
        return MAX_INTRUDER_REQUESTS
    return 0


def _authz_flows(b: dict, cap: int) -> tuple[int, set]:
    """(how many History flows the job will test at most, their methods), selected the way the
    engine selects them (flow ids, else host + path prefix)."""
    ids = _list(b, "flow_ids")
    conn = db.connect()
    try:
        if ids:
            try:
                ids = [int(i) for i in ids[:500]]
            except (TypeError, ValueError):
                raise BadArgs("'flow_ids' must be a list of numbers")
            rows = conn.execute(f"SELECT method FROM flows WHERE id IN ({','.join('?' * len(ids))})", ids).fetchall()
            return len(ids), {str(r[0]).upper() for r in rows}
        host = b.get("host")
        if host:
            sql, args = "SELECT method FROM flows WHERE host = ?", [str(host)]
            prefix = b.get("path_prefix")
            if prefix and prefix != "/":
                sql += " AND path LIKE ? ESCAPE '\\'"
                args.append(str(prefix).replace("%", "\\%").replace("_", "\\_") + "%")
            rows = conn.execute(sql + " ORDER BY id DESC LIMIT 2000", args).fetchall()
            return cap, {str(r[0]).upper() for r in rows}
    finally:
        conn.close()
    return cap, set()


def describe(tool: str, method: str, path: str, query: str, body: bytes) -> dict:
    """What the call would do: {"cost": target requests, "categories": [...], "summary": {...}, "job": bool}.
    The summary is safe to store (no header/cookie/body values). Raises BadArgs on unreadable numbers."""
    b = _json(body) if method != "GET" else {}
    cost, cats, summ = 0, [], {}
    if tool == "send_request":
        cost = 1
        if b.get("raw") is not None:
            m, unsafe, line = _classify_request_text(str(b["raw"]))
            summ = {"connect": _target_of_text(b.get("target"), _headers_of(str(b["raw"]))), "request_line": line,
                    "method": m}
        else:
            raw_m = str(b.get("method") or "GET").strip()
            pref = _METHOD_TOKEN.match(raw_m)
            m = raw_m.upper()
            unsafe = pref is None or pref.group() != raw_m or m in UNSAFE_METHODS
            summ = {"connect": _url_target(b.get("url") or ""), "method": m,
                    "url": _url_summary(b.get("url") or b.get("target") or "")}
        summ["headers"] = sorted({str(h[0]) for h in b.get("headers") or [] if isinstance(h, (list, tuple)) and h})[:20]
        summ["body_bytes"] = len(b.get("body_text") or "") or len(b.get("body_base64") or "")
        if unsafe:
            cats.append("unsafe_method")
    elif tool == "run_intruder":
        text = str(b.get("request_text") or "")
        cost = _intruder_cost(b)
        m, unsafe, line = _classify_request_text(text, markers=True)
        if b.get("host"):
            scheme = str(b.get("scheme") or "https")
            host = f"{scheme}://{str(b['host']).strip()}" + (f":{b['port']}" if b.get("port") else "")
            connect = _target_of_text(host, [])
        else:
            connect = _target_of_text("", _headers_of(text), str(b.get("scheme") or "https"))
            if any("§" in ln for ln in text.splitlines() if ln.lower().lstrip().startswith("host")):
                connect += " (Host header is a payload position: the host varies)"
        sizes = ([len(x) for x in b.get("payload_sets") or []] if b.get("payload_specs") is None
                 else ["spec"] * len(b.get("payload_specs") or []))
        summ = {"connect": connect, "request_line": line, "method": m, "attack": b.get("attack", "sniper"),
                "payload_count": cost, "payload_sets": sizes[:10], "requests": cost,
                "concurrency": _int(b, "concurrency", 10, 1, 100)}
        if unsafe:
            cats.append("unsafe_method")
    elif tool == "run_authz":
        cap = _int(b, "max_requests", 200, 1, 1000)
        nflows, methods = _authz_flows(b, cap)
        flows = max(1, nflows)
        cost = flows * 5       # worst case per flow: original re-send + baseline + low + unauth + swapped replay
        summ = {"host": b.get("host"), "flows": flows, "max_requests_est": cost,
                "methods": sorted(methods)[:10], "resend_original": bool(b.get("resend_original"))}
        if b.get("resend_original") or methods & UNSAFE_METHODS:
            cats.append("unsafe_method")        # replays of DELETE/PUT/PATCH flows (low / no / privileged session)
    elif tool == "probe_hosts":
        from blackwall import recon
        max_hosts = _int(b, "max_hosts", 500, 1, recon.MAX_HOSTS)
        try:
            f = recon.new_probe_fields(_list(b, "hosts"), _list(b, "schemes") or ["https", "http"],
                                       bool(b.get("follow_redirects")), max_hosts, recon.DEFAULT_RPS, 10, 10.0,
                                       allow_empty=True)
        except (TypeError, ValueError, AttributeError):
            raise BadArgs("'hosts' / 'schemes' must be lists of strings")
        hosts = len(f["entries"]) or max_hosts
        hops = 5 if b.get("follow_redirects") else 1          # a redirect hop is a request too (estimate)
        cost = hosts * len(f["schemes"]) * hops
        summ = {"hosts": hosts, "domain": b.get("domain"), "schemes": f["schemes"], "max_requests_est": cost}
    elif tool == "exploit_server":
        action = str(b.get("action", "STORE")).upper()
        cost = 2 if action == "DELIVER_TO_VICTIM" else 1
        summ = {"server": _url_summary(b.get("server") or ""), "action": action, "path": b.get("path"),
                "html_bytes": len(b.get("html") or "")}
        if action in ("STORE", "DELIVER_TO_VICTIM"):
            cats.append("exploit_write")
    elif tool == "race_run":
        from blackwall import raw, tools
        values = [v for v in _list(b, "payloads") if v != ""]
        parts = [p.strip("\r\n") for p in _GROUP_SPLIT.split(str(b.get("request") or "")) if p.strip()]
        groups = len(parts) or 1
        count = _int(b, "count", 20, 1, raw.MAX_RACE)
        cost = len(values) if values else (count if groups == 1 else groups)
        lines, unsafe = [], False
        for p in parts:                                          # every group is judged; the list shown is capped
            m, u, line = _classify_request_text(p, markers=True)
            unsafe = unsafe or u
            if len(lines) < _MAX_SHOWN:
                lines.append(line)
        port = _int(b, "port", 80, 0, 65535)
        host, p2 = tools.clean_host(str(b.get("host") or ""), port or None)
        scheme = "https" if (b.get("tls") or b.get("sync_mode") == "single-packet") else "http"
        summ = {"connect": f"{scheme}://{host}:{p2 or (443 if scheme == 'https' else 80)}", "groups": groups,
                "request_lines": lines + ([f"(+{len(parts) - _MAX_SHOWN} more)"] if len(parts) > _MAX_SHOWN else []),
                "payload_count": len(values), "sync_mode": b.get("sync_mode"), "requests": cost}
        cats.append("race")
        if unsafe:
            cats.append("unsafe_method")
    elif tool in ("browser_open", "browser_nav"):
        cost = 1 if b.get("url") else 0           # the page navigation; sub-resources are not counted
        summ = {"url": _url_summary(b.get("url") or ""), "session": b.get("name")}
    elif tool.startswith("browser_"):
        summ = {"session": b.get("name")}
        if tool == "browser_eval":
            summ["expression_chars"] = len(b.get("expression") or "")
        elif tool == "browser_type":
            summ["text_chars"] = len(b.get("text") or "")   # never the text (may be a password)
    elif tool in ("decode", "jwt_decode", "jwt_sign"):
        summ = {"chars": len(body or b"")}
    elif tool == "find_subdomains":
        summ = {"domain": b.get("domain")}          # third-party lookups only: not target requests
    elif tool in ("get_history", "get_flow", "check_oast", "job_status", "scope_read", "get_agent_status"):
        summ = {"query": redact(query, 120)} if query else {}
    else:
        summ = {}
    thr = policy()["approval"]["large_job_threshold"]
    if tool in ("run_intruder", "run_authz", "probe_hosts") and cost > thr:
        cats.append("large_job")
    return {"cost": cost, "categories": cats, "summary": summ, "job": tool in _JOB_TOOLS}


# -- approvals ------------------------------------------------------------------------
def fingerprint(method: str, path: str, body: bytes) -> str:
    try:
        canon = json.dumps(json.loads(body), sort_keys=True, separators=(",", ":")).encode() if body else b""
    except ValueError:
        canon = body or b""
    return hashlib.sha256(method.encode() + b" " + path.encode() + b"\n" + canon).hexdigest()


def _public(a: dict) -> dict:
    return {k: a[k] for k in ("id", "key", "run_id", "tool", "what", "why", "status", "created", "decided") if k in a}


def list_approvals(status_filter: Optional[str] = None) -> list[dict]:
    with _lock:
        rows = [_public(a) for a in _approvals.values() if not status_filter or a["status"] == status_filter]
    return sorted(rows, key=lambda r: r["created"], reverse=True)


def decide(approval_id: str, approve: bool) -> Optional[dict]:
    """Human decision on a pending approval. None = unknown id; ValueError = not pending."""
    with _lock:
        a = _approvals.get(approval_id)
        if a is None:
            return None
        if a["status"] != "pending":
            raise ValueError(f"approval {approval_id} is already {a['status']}")
        a["status"] = "approved" if approve else "denied"
        a["decided"] = time.time()
        return _public(a)


def _approval_for(key: str, fp: str) -> Optional[dict]:
    """The approval of this TOKEN for this exact call (denied is sticky per token + fingerprint)."""
    with _lock:
        mine = [a for a in _approvals.values() if a["key"] == key and a["fp"] == fp]
    for want in ("denied", "approved", "pending"):          # denied wins, then a usable approval
        for a in mine:
            if a["status"] == want:
                return a
    return None


def _prune_approvals() -> None:
    """Keep the table bounded: finished approvals go first (oldest first), then approved-but-unused,
    then the oldest denied; a pending one is never dropped here (it is capped per token instead)."""
    with _lock:
        extra = len(_approvals) - MAX_APPROVALS
        if extra <= 0:
            return
        for want in ("used", "approved", "denied"):
            for a in sorted((a for a in _approvals.values() if a["status"] == want), key=lambda a: a["created"]):
                if extra <= 0:
                    return
                del _approvals[a["id"]]
                extra -= 1


# -- audit ----------------------------------------------------------------------------
AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    run_id      TEXT NOT NULL,
    tool        TEXT NOT NULL,
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    summary     TEXT NOT NULL,       -- JSON, redacted
    decision    TEXT NOT NULL,       -- allowed | blocked-scope | blocked-budget | pending | denied
    reason      TEXT,
    requests    INTEGER NOT NULL DEFAULT 0,   -- target requests charged to the budget
    approval_id TEXT,
    status      INTEGER              -- HTTP status the engine answered
);
CREATE INDEX IF NOT EXISTS idx_agent_audit_run ON agent_audit (run_id, id);
"""


_schema_ready: set[str] = set()


def _ensure_schema(conn, force: bool = False) -> None:
    """Create the audit table once per database file (not on every insert)."""
    key = str(db.DB_PATH)
    if force or key not in _schema_ready:
        conn.executescript(AUDIT_SCHEMA)
        _schema_ready.add(key)


def _audit_insert(row: dict) -> int:
    conn = db.connect()
    try:
        try:
            _ensure_schema(conn)
            return _insert_row(conn, row)
        except sqlite3.OperationalError:          # the table vanished (new / replaced database): create and retry
            _ensure_schema(conn, force=True)
            return _insert_row(conn, row)
    finally:
        conn.close()


def _insert_row(conn, row: dict) -> int:
    cur = conn.execute(
        "INSERT INTO agent_audit (ts, run_id, tool, method, path, summary, decision, reason, requests,"
        " approval_id, status) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (row["ts"], row["run_id"], row["tool"], row["method"], row["path"],
         json.dumps(row["summary"], ensure_ascii=False), row["decision"], row.get("reason"),
         row.get("requests", 0), row.get("approval_id"), row.get("status")))
    return cur.lastrowid


def _audit_update(row_id: int, decision: str, reason: Optional[str], status_code: int) -> None:
    conn = db.connect()
    try:
        conn.execute("UPDATE agent_audit SET decision=?, reason=?, status=? WHERE id=?",
                     (decision, reason, status_code, row_id))
    finally:
        conn.close()


def audit_rows(limit: int = 200, run_id: Optional[str] = None, decision: Optional[str] = None,
               after_id: int = 0) -> list[dict]:
    conn = db.connect()
    try:
        _ensure_schema(conn)
        q, args = "SELECT * FROM agent_audit WHERE id > ?", [after_id]
        if run_id:
            q += " AND run_id = ?"
            args.append(run_id)
        if decision:
            q += " AND decision = ?"
            args.append(decision)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(limit, 10000)))
        rows = [dict(r) for r in conn.execute(q, args)]
    finally:
        conn.close()
    for r in rows:
        try:
            r["summary"] = json.loads(r["summary"])
        except ValueError:
            pass
    return rows


# -- the gate -------------------------------------------------------------------------
def _refuse(status_code: int, detail: str, **extra):
    from fastapi.responses import JSONResponse
    return JSONResponse(status_code=status_code, content={"detail": detail, **extra})


def _limit_text(n: int) -> str:
    return str(n) if n else "unlimited"


def _decide(run: Run, tool: str, d: dict, fp: str) -> tuple[str, Any, Optional[str], Optional[str]]:
    """(decision, refusal response or None, reason, approval id). Charges the budget when allowed."""
    pol = policy()
    bud, appr = pol["budget"], pol["approval"]
    with _lock:
        # 1. wall clock: a finished run can only look at its status
        elapsed = time.time() - run.started
        if bud["max_duration_s"] and elapsed > bud["max_duration_s"] and tool not in ("get_agent_status",) \
                and not tool.endswith("_cancel"):
            run.blocked += 1
            msg = (f"Agent budget exceeded: max_duration_s={bud['max_duration_s']} (run {run.id} is "
                   f"{int(elapsed)} s old). Raise agent_policy.budget.max_duration_s in Blackwall's Agent "
                   f"tab (0 = unlimited) or start a new agent run.")
            return "blocked-budget", _refuse(429, msg, limit="max_duration_s"), msg, None
        # 2. request budget
        cost = d["cost"]
        if cost and bud["max_requests"] and run.requests + cost > bud["max_requests"]:
            run.blocked += 1
            msg = (f"Agent budget exceeded: max_requests={bud['max_requests']} (used {run.requests}, this call "
                   f"needs {cost}). Raise agent_policy.budget.max_requests in Blackwall's Agent tab "
                   f"(0 = unlimited).")
            return "blocked-budget", _refuse(429, msg, limit="max_requests", used=run.requests, needed=cost), msg, None
        # 3. concurrent jobs
        if d["job"] and bud["max_concurrent_jobs"] and _running_jobs(run) >= bud["max_concurrent_jobs"]:
            run.blocked += 1
            msg = (f"Agent budget exceeded: max_concurrent_jobs={bud['max_concurrent_jobs']} jobs are already "
                   f"running for run {run.id}. Wait for one to finish (or cancel it), or raise "
                   f"agent_policy.budget.max_concurrent_jobs in Blackwall's Agent tab (0 = unlimited).")
            return "blocked-budget", _refuse(429, msg, limit="max_concurrent_jobs"), msg, None
        # 4. approval policy
        modes = {c: appr[CATEGORIES[c][0]] for c in d["categories"]}
        worst = "deny" if "deny" in modes.values() else "ask" if "ask" in modes.values() else "allow"
        if worst == "deny":
            run.blocked += 1
            cats = [c for c, m in modes.items() if m == "deny"]
            msg = (f"Denied by agent policy: {', '.join(CATEGORIES[c][1] for c in cats)}. "
                   f"A human can change agent_policy.approval in Blackwall's Agent tab.")
            return "denied", _refuse(403, msg, categories=cats), msg, None
        approval_id = None
        if worst == "ask":
            existing = _approval_for(run.id, fp)       # run.id is the token's budget key
            cats = [c for c, m in modes.items() if m == "ask"]
            if existing and existing["status"] == "denied":
                run.blocked += 1
                msg = f"Approval {existing['id']} was denied by a human; this action stays denied."
                return "denied", _refuse(403, msg, approval_id=existing["id"]), msg, existing["id"]
            if existing and existing["status"] == "approved":
                existing["status"] = "used"              # one execution per approval
                approval_id = existing["id"]
            elif existing and existing["status"] == "pending":
                msg = (f"pending approval {existing['id']}: {existing['what']}. A human must approve it in "
                       f"Blackwall's Agent tab; then call the same tool again with the same arguments.")
                return "pending", _refuse(428, msg, approval_id=existing["id"], status="pending"), msg, existing["id"]
            else:
                if sum(1 for a in _approvals.values() if a["key"] == run.id and a["status"] == "pending") \
                        >= MAX_PENDING_PER_TOKEN:
                    run.blocked += 1
                    msg = (f"Too many open approvals ({MAX_PENDING_PER_TOKEN}) for this agent token: a human must "
                           f"decide some of them in Blackwall's Agent tab first. Nothing was sent.")
                    return "denied", _refuse(429, msg, limit="pending_approvals"), msg, None
                why = "; ".join(CATEGORIES[c][1] for c in cats)
                aid = uuid.uuid4().hex[:8]
                _prune_approvals()
                # what the human sees: request line(s), the real connect target, payload count ...
                _approvals[aid] = {"id": aid, "key": run.id, "run_id": run.label, "tool": tool, "fp": fp,
                                   "status": "pending",
                                   "what": f"{tool} {json.dumps(d['summary'], ensure_ascii=False)}"[:2000],
                                   "why": why, "created": time.time(), "decided": None}
                msg = (f"pending approval {aid}: {tool} needs human approval ({why}). Ask the user to approve it "
                       f"in Blackwall's Agent tab; then call the same tool again with the same arguments. "
                       f"Nothing was sent.")
                return "pending", _refuse(428, msg, approval_id=aid, status="pending"), msg, aid
        # allowed: charge
        run.requests += cost
        if d["job"]:
            run.starting += 1
        return "allowed", None, None, approval_id


async def handle(request, call_next, key: str, label: str = ""):
    """Policy gate for one agent call; the app's middleware calls this instead of ``call_next``.
    ``key`` is the token's budget key; ``label`` (the run header) only names the call in the audit log."""
    from fastapi.responses import Response
    method, path = request.method.upper(), request.url.path
    t0 = time.time()
    label = label or key
    run = get_run(key, label)
    r = route(method, path) if path.startswith("/api") else None
    if r is None:
        run.blocked += 1
        msg = f"The agent token may not call {method} {path} (agents cannot change scope, policy or approvals)."
        row = {"ts": t0, "run_id": label, "tool": "forbidden", "method": method, "path": path,
               "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 403}
        await asyncio.to_thread(_audit_insert, row)
        return _refuse(403, msg)
    tool, quiet = r
    quiet = quiet or (tool == "get_history" and request.url.query == "limit=1")   # MCP health check
    body = await request.body() if method not in ("GET", "HEAD") else b""
    try:
        d = describe(tool, method, path, request.url.query, body)
    except BadArgs as exc:
        run.blocked += 1
        msg = f"Invalid argument: {exc}. Nothing was sent."
        row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
               "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 400}
        await asyncio.to_thread(_audit_insert, row)
        return _refuse(400, msg)
    fp = fingerprint(method, path, body)
    decision, refusal, reason, approval_id = _decide(run, tool, d, fp)
    row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
           "summary": {**d["summary"], "token": key, **({"categories": d["categories"]} if d["categories"] else {})},
           "decision": decision, "reason": reason, "approval_id": approval_id,
           "requests": d["cost"] if decision == "allowed" else 0}
    if refusal is not None:
        row["status"] = refusal.status_code
        await asyncio.to_thread(_audit_insert, row)
        return refusal
    row_id = await asyncio.to_thread(_audit_insert, row) if not quiet else None
    try:
        resp = await call_next(request)
        if resp.status_code >= 400 or d["job"]:
            chunks = [c async for c in resp.body_iterator]          # small JSON; needed to read job id / reason
            data = b"".join(c if isinstance(c, bytes) else c.encode() for c in chunks)
            resp = Response(content=data, status_code=resp.status_code, headers=dict(resp.headers),
                            media_type=resp.media_type)
            resp.headers["content-length"] = str(len(data))
        else:
            data = b""
    except BaseException:
        with _lock:
            run.requests -= d["cost"]
            if d["job"]:
                run.starting -= 1
        raise
    final, why = "allowed", None
    with _lock:
        if d["job"]:
            run.starting -= 1
            if resp.status_code < 400:
                jid = _json(data).get("job_id")
                if jid:
                    run.jobs.append((_JOB_TOOLS[tool], str(jid)))
        if resp.status_code in (400, 403, 404, 422):       # rejected before anything was sent: refund
            run.requests -= d["cost"]
    if resp.status_code == 403:
        final = "blocked-scope"
        why = redact(_json(data).get("detail", "forbidden by engine (scope)"), 300)
    elif resp.status_code >= 400:
        why = redact(_json(data).get("detail", f"HTTP {resp.status_code}"), 300)
    if row_id is None and final != "allowed":
        row_id = await asyncio.to_thread(_audit_insert, row)
    if row_id is not None:
        await asyncio.to_thread(_audit_update, row_id, final, why, resp.status_code)
    return resp
