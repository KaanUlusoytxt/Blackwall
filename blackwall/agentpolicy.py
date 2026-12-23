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

COST AND APPROVAL TEXT come from the engine, not from a second implementation: the body is validated with
the engine's own request model (``web.app.AGENT_MODELS``; a wrong type is a 400 + audit row), then the
policy asks the engine for the concrete requests it will send (Repeater plan, Intruder cases, Race request
list and copies, ``resolve_url`` for the connect target) and charges / shows exactly those.

SCOPE OF THE POLICY: it covers calls to the engine API (MCP tools, curl against /api). Traffic a
caged agent sends through the proxy listener gets scope enforcement in the addon, but no budget,
approval or audit row from here. The one rule the addon also enforces there is ``unsafe_methods``: with
``deny`` or ``ask`` it refuses DELETE/PUT/PATCH (``method_is_unsafe``; the listener cannot wait for an approval).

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
import base64
import contextvars
import hashlib
import json
import logging
import re
import sqlite3
import threading
import time
import unicodedata
import uuid
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from blackwall import config, db, netguard   # (fastapi is imported lazily: config loads this module in the proxy too)

RUN_HEADER = "x-blackwall-agent-run"
DEFAULT_RUN = "default"
MODES = ("allow", "ask", "deny")
MAX_RUNS = 64                 # budget states kept (one per token: bounded by the token count anyway)
MAX_PENDING_PER_TOKEN = 25    # open approvals one token may leave for the human
MAX_APPROVALS = 500           # approvals kept in memory (finished ones are dropped first; denied stay sticky)
APPROVAL_TTL = 30 * 60        # an approval (pending or granted) is good for this long, then it must be asked again

# category -> (policy key, human description)
CATEGORIES = {
    "large_job": ("large_job", "large Intruder / probe / authz job"),
    "unsafe_method": ("unsafe_methods", "request that changes data (DELETE/PUT/PATCH) or can carry more than it shows"),
    "race": ("race", "race / turbo attack"),
    "exploit_write": ("exploit_write", "exploit server write"),
    "foreign_host": ("foreign_host", "Host header / request line / SNI naming a host outside the scope "
                                     "(allow_foreign_host)"),
}
UNSAFE_METHODS = {"DELETE", "PUT", "PATCH"}

DEFAULT_POLICY: dict = {
    "budget": {"max_requests": 5000, "max_duration_s": 7200, "max_concurrent_jobs": 4},   # 0 = unlimited
    "approval": {"large_job": "ask", "large_job_threshold": 1000, "unsafe_methods": "ask",
                 "race": "ask", "exploit_write": "allow", "foreign_host": "allow"},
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


# -- password masking (what an agent reads) -------------------------------------------
# Passwords the user typed (e.g. into the agent browser) are stored in History as sent, but an
# agent is not handed them: the engine (flow / WebSocket read endpoints, agent callers only) and the
# MCP tools mask them. In request bodies (and client-to-server WebSocket
# messages) the VALUE of a field with one of these names is replaced by MASK. Names compare
# case-insensitively with "_", "-", "." and spaces ignored (newPassword = new_password); for a
# form name like user[password] the last bracket part counts. Response bodies, cookies and
# tokens are NOT masked: the agent needs session material to test authorization.
MASK = "«masked»"
PASSWORD_FIELDS = frozenset({
    "password", "passwd", "pwd", "pass", "passphrase", "passcode",
    "currentpassword", "oldpassword", "newpassword", "userpassword", "loginpassword",
    "password1", "password2", "passwordconfirmation", "passwordconfirm", "confirmpassword",
    "repeatpassword", "passwordrepeat", "retypepassword", "verifypassword",
})
_JSON_PAIR_RE = re.compile(r'"((?:[^"\\]|\\.){1,64})"(\s*:\s*)"((?:[^"\\]|\\.)*)"')
_JSON_KEY_RE = re.compile(r'"((?:[^"\\]|\\.){1,200})"\s*:')
_FORM_PAIR_RE = re.compile(r'(?<![^\s&?;])([^=&\s]{1,64})=([^&\s]*)')
_PART_NAME_RE = re.compile(r'\bname="([^"\r\n]{1,64})"')


def is_password_field(name: str) -> bool:
    parts = [p for p in re.split(r"[\[\]]", str(name)) if p]      # user[password] -> password
    name = parts[-1] if parts else ""
    return re.sub(r"[\s_.\-]", "", name).lower() in PASSWORD_FIELDS


def _mask_multipart(text: str, masked: list[str]) -> str:
    """The value line of every multipart part named like a password replaced by MASK (names added to ``masked``).
    One pass over the lines: the text is the target's choice, and a regex over whole parts can take minutes."""
    if "form-data;" not in text:
        return text
    lines = text.split("\n")
    in_head, field = False, None        # inside the header lines of a part; the password name seen there
    value_next = False
    for i, line in enumerate(lines):
        bare = line[:-1] if line.endswith("\r") else line
        if value_next:
            value_next = False
            if bare:
                masked.append(field)
                lines[i] = MASK + line[len(bare):]
                field = None
                continue
            field = None
        _, disposition, rest = bare.partition("form-data;")
        if disposition:
            in_head = True
            field = field or next((n for n in _PART_NAME_RE.findall(rest) if is_password_field(n)), None)
        elif in_head and not bare:
            in_head, value_next = False, field is not None
    return "\n".join(lines)


def _too_deep(text: str) -> tuple[str, list[str]]:
    """JSON nested deeper than the parser goes: its password values cannot be found one by one, so a body with a
    password key anywhere is masked whole. Without one there is nothing to mask."""
    names = set()
    for m in _JSON_KEY_RE.finditer(text):
        try:
            name = json.loads(f'"{m.group(1)}"')            # "pass\\u0077ord" is a password key too
        except ValueError:
            name = m.group(1)
        if is_password_field(name):
            names.add(name)
    return (MASK, sorted(names)) if names else (text, [])


def mask_passwords(text: Optional[str]) -> tuple[Optional[str], list[str]]:
    """Mask password field values in a request body shown to an agent (``_mask_passwords``). JSON nested too deeply
    to parse never raises: see ``_too_deep``."""
    try:
        return _mask_passwords(text)
    except RecursionError:
        return _too_deep(text or "")


def _mask_passwords(text: Optional[str]) -> tuple[Optional[str], list[str]]:
    """Mask password field values in a request body shown to an agent.

    Returns ``(text, masked_field_names)``. A JSON body is parsed and masked at any depth (a
    container under a password key is masked entirely) and re-serialized; anything else
    (form-urlencoded included) gets a conservative regex pass over key=value pairs (keys
    URL-decoded), "key": "value" pairs and multipart parts (name="password"). With no password
    field the text is returned unchanged, so the output stays byte-identical."""
    if not text:
        return text, []
    masked: list[str] = []
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            data = json.loads(stripped)
        except ValueError:
            data = None
        if isinstance(data, (dict, list)):
            def walk(node, field: Optional[str]):
                """``field``: the password field this node sits under (everything below it is masked)."""
                if isinstance(node, dict):
                    return {k: walk(v, field or (k if is_password_field(k) else None)) for k, v in node.items()}
                if isinstance(node, list):
                    return [walk(v, field) for v in node]
                if field is not None and isinstance(node, (str, int, float)) and not isinstance(node, bool) \
                        and node != "":
                    masked.append(field)
                    return MASK
                return node

            out = walk(data, None)
            if not masked:
                return text, []
            compact = '": ' not in text and '", ' not in text
            return (json.dumps(out, ensure_ascii=False, separators=(",", ":") if compact else None),
                    sorted(set(masked)))
    # not JSON: form-urlencoded pairs (key=value split on &, keys URL-decoded), plus JSON-looking
    # "key": "value" pairs (e.g. inside a socket.io frame) and multipart parts named like a password
    def json_pair(m: re.Match) -> str:
        if is_password_field(m.group(1)) and m.group(3):
            masked.append(m.group(1))
            return f'"{m.group(1)}"{m.group(2)}"{MASK}"'
        return m.group(0)

    def form_pair(m: re.Match) -> str:
        if is_password_field(unquote_plus(m.group(1))) and m.group(2):
            masked.append(unquote_plus(m.group(1)))
            return f"{m.group(1)}={MASK}"
        return m.group(0)
    out_text = _FORM_PAIR_RE.sub(form_pair, _mask_multipart(_JSON_PAIR_RE.sub(json_pair, text), masked))
    return (out_text, sorted(set(masked))) if masked else (text, [])


def mask_url(url: Optional[str]) -> Optional[str]:
    """A URL (or a path with a query) as an agent may read it: password values in the query string
    are replaced by MASK (same field names as ``mask_passwords``). Unchanged when there is none."""
    return mask_url_fields(url)[0]


def mask_url_fields(url: Optional[str]) -> tuple[Optional[str], list[str]]:
    """``mask_url`` plus the names of the query fields it masked (URL-decoded). Idempotent: an already
    masked value stays MASK and keeps its name, so a second pass (MCP over the engine) lists it too."""
    if not url or "?" not in url:
        return url, []
    head, _, query = url.partition("?")
    masked: list[str] = []

    def form_pair(m: re.Match) -> str:
        name = unquote_plus(m.group(1))
        if is_password_field(name) and m.group(2):
            masked.append(name)
            return f"{m.group(1)}={MASK}"
        return m.group(0)
    out = head + "?" + _FORM_PAIR_RE.sub(form_pair, query)
    return (out, sorted(set(masked))) if masked else (url, [])


# Headers whose value is a URL: a password in its query is the same password as in the flow's own URL (the
# next request's Referer, a redirect's Location / Content-Location, a Refresh "5; url=..."), so it is masked
# the same way.
URL_HEADERS = frozenset({"referer", "location", "content-location", "refresh"})


def mask_header_urls(headers) -> tuple[Any, list[str]]:
    """Header pairs (``[[name, value], ...]``) with password query values masked in the URL-valued headers
    (``URL_HEADERS``), as ``mask_url_fields`` does; plus the masked field names. Unchanged when there is none."""
    if not headers:
        return headers, []
    out, masked = [], []
    for pair in headers:
        if len(pair) == 2 and str(pair[0]).lower() in URL_HEADERS and isinstance(pair[1], str):
            value, names = mask_url_fields(pair[1])
            if names:
                masked += names
                pair = [pair[0], value]
        out.append(pair)
    return (out, sorted(set(masked))) if masked else (headers, [])


def mask_raw_head_urls(text: Optional[str]) -> tuple[Optional[str], list[str]]:
    """A raw HTTP message as text (status / request line, ``Name: value`` lines, a blank line, the body) with
    ``mask_header_urls`` applied to its header lines; the body is left as is. Unchanged when there is none."""
    if not text:
        return text, []
    cut = min((i for i in (text.find("\r\n\r\n"), text.find("\n\n")) if i >= 0), default=len(text))
    head, rest = text[:cut], text[cut:]
    lines = head.split("\n")
    masked: list[str] = []
    for i, line in enumerate(lines[1:], 1):
        name, colon, value = line.partition(":")
        if colon and name.strip().lower() in URL_HEADERS:
            end = "\r" if value.endswith("\r") else ""
            out, names = mask_url_fields(value[:-1] if end else value)
            if names:
                masked += names
                lines[i] = name + colon + out + end
    return ("\n".join(lines) + rest, sorted(set(masked))) if masked else (text, [])


def mask_rows_url(rows: Any, key: str = "url") -> tuple[Any, list[str]]:
    """Rows (dicts) with password query values masked in ``row[key]`` (a URL or a path), as ``mask_url_fields``
    does; plus the masked field names. Unchanged (the same list) when there is none."""
    if not isinstance(rows, list):
        return rows, []
    out, masked = [], []
    for r in rows:
        if isinstance(r, dict) and isinstance(r.get(key), str):
            value, names = mask_url_fields(r[key])
            if names:
                masked += names
                r = {**r, key: value}
        out.append(r)
    return (out, sorted(set(masked))) if masked else (rows, [])


def search_headers(value: Any) -> Optional[str]:
    """Stored request / response headers (JSON text) as the text an agent may search: ``mask_header_urls``
    applied, so a History search never matches a value the agent is shown masked."""
    if value is None:
        return None
    try:
        headers = json.loads(value)
    except (TypeError, ValueError):
        return value
    out, masked = mask_header_urls(headers if isinstance(headers, list) else None)
    return json.dumps(out, ensure_ascii=False) if masked else value


def search_text(value: Any) -> Optional[str]:
    """A stored request body / client message (bytes or text) as the text an agent may search:
    ``mask_passwords`` applied, so a search never matches a value the agent is shown masked.
    Used as a SQLite function by ``db.list_flows`` / ``db.ws_list_messages`` for agent callers."""
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return mask_passwords(str(value))[0]


def _mask_body(body: dict) -> tuple[dict, list[str]]:
    """A stored body (``db._decode_body`` shape) with its password values masked, and their field names. A body that
    is not UTF-8 (a form with a file upload) is in ``base64``: masked too, its other bytes unchanged."""
    if body.get("text") is None and body.get("base64"):
        out, masked = mask_passwords(base64.b64decode(body["base64"]).decode("latin-1"))
        if not masked:
            return body, []
        raw = (out or "").replace(MASK, MASK.encode().decode("latin-1")).encode("latin-1", "backslashreplace")
        return {**body, "base64": base64.b64encode(raw).decode("ascii")}, masked
    text, masked = mask_passwords(body.get("text"))
    return ({**body, "text": text}, masked) if masked else (body, [])


def mask_flow(flow: dict) -> dict:
    """A History flow (``db.get_flow`` shape) as an agent may read it: password values in the request
    body, the URL query and the URL-valued headers (``URL_HEADERS``) masked, their field names in
    ``masked_fields``. The stored flow is not changed (a copy is returned)."""
    flow = mask_flow_url(flow)
    body, masked = _mask_body(flow.get("req_body") or {})
    req_headers, req_names = mask_header_urls(flow.get("req_headers"))
    resp_headers, resp_names = mask_header_urls(flow.get("resp_headers"))
    if not (masked or req_names or resp_names):
        return flow
    flow = {**flow, "req_headers": req_headers, "resp_headers": resp_headers,
            "masked_fields": sorted(set(masked) | set(req_names) | set(resp_names)
                                    | set(flow.get("masked_fields") or ()))}
    if masked:
        flow["req_body"] = body
    return flow


def mask_flow_url(flow: dict) -> dict:
    """``url`` and ``path`` of a flow / History row with password query values masked (a copy if changed);
    the masked query field names go into ``masked_fields``."""
    url, url_names = mask_url_fields(flow.get("url"))
    path, path_names = mask_url_fields(flow.get("path"))
    if not url_names and not path_names:
        return flow
    names = sorted(set(url_names) | set(path_names) | set(flow.get("masked_fields") or ()))
    return {**flow, "url": url, "path": path, "masked_fields": names}


def mask_ws_message(msg: dict) -> dict:
    """A WebSocket message (``db.ws_list_messages`` shape) as an agent may read it: in what the client
    sent (c2s) password values are masked and named in ``masked_fields``."""
    content = msg.get("content") or {}
    if msg.get("direction") != "c2s":
        return msg
    content, masked = _mask_body(content)
    return {**msg, "content": content, "masked_fields": masked} if masked else msg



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
        ("GET", r"/api/coverage", "get_coverage", False),
        ("GET", r"/api/ws/flows", "get_ws_messages", False),
        ("GET", r"/api/ws/flows/[\w-]+/messages", "get_ws_messages", False),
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
        ("POST", r"/api/agent/findings", "record_finding", False),
        ("GET", r"/api/agent/findings", "list_findings", True),
        ("POST", r"/api/agent/findings/\d+/verify", "verify_finding", False),
        ("POST", r"/api/agent/findings/\d+/retest", "retest_finding", False),
        ("GET", r"/api/sitemap", "get_sitemap", False),
        ("GET", r"/api/target/wordlists", "target_wordlists", True),
        ("POST", r"/api/target/crawl", "crawl", False),
        ("POST", r"/api/target/discover", "discover_content", False),
        ("GET", r"/api/target/job/[\w-]+", "target_job", True),
        ("POST", r"/api/target/job/[\w-]+/cancel", "target_job_cancel", False),
    ]
]
_CANCEL_ID = re.compile(r"^/api/(?:intruder/cancel/([\w-]+)|tools/job/([\w-]+)/cancel|recon/probe/([\w-]+)/cancel"
                        r"|target/job/([\w-]+)/cancel)$")
# Which routes start a background job (for max_concurrent_jobs) and where its id is returned.
_JOB_TOOLS = {"run_intruder": "intruder", "run_authz": "tool", "probe_hosts": "tool"}
_JOB_TOOLS.update({"crawl": "target", "discover_content": "target"})
# Crawl / content discovery jobs (``/api/target/job/<id>``): an agent reads and cancels only its own.
_TARGET_JOB_ID = re.compile(r"^/api/target/job/([\w-]+)(?:/cancel)?$")
# The other job reads (Intruder status / results, tool jobs: authz, probe, subdomains): only its own, too.
_READ_JOB_ID = re.compile(r"^/api/(?:intruder/(?:status|result)/([\w-]+)(?:/\d+)?|tools/job/([\w-]+)"
                          r"|recon/(?:subdomains|probe)/([\w-]+))$")
_READ_JOB_TOOLS = ("job_status", "intruder_status", "intruder_result")


def route(method: str, path: str) -> Optional[tuple[str, bool]]:
    """(tool name, quiet) for an endpoint agents may call, else None."""
    path = path.rstrip("/") or "/"
    for m, rx, tool, quiet in _ROUTES:
        if m == method.upper() and rx.fullmatch(path):     # fullmatch: "$" alone also accepts a trailing "\n"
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
        # The run header is chosen by the agent: it is shown only behind a prefix of ours, so it can never
        # pass for a minted token's own label / id (``run-1a2b3c4d``).
        label = f"{'main' if label == security.MAIN_AGENT_KEY else 'human-token'}:{clean_run_id(headers.get(RUN_HEADER, ''))}"
    return who, key, label


def owner_key(key: str, label: str) -> str:
    """Who owns what an agent call writes (flows) and what counts against it (finding cap, verification slot):
    the token; for the SHARED tokens (every run uses the same id) the token plus the run label."""
    from blackwall import security
    return f"{key}|{label}" if key in (security.MAIN_AGENT_KEY, security.HUMAN_AS_AGENT_KEY) else key


def _tighter(a: int, b: int) -> int:
    """The stricter of two limits; 0 means unlimited, so tighter(0, x) = x."""
    return max(a, b) if not (a and b) else min(a, b)


def effective_budget(key: str, pol: Optional[dict] = None) -> dict:
    """The budget that applies to a token: the global policy, tightened by the limits stored with a
    minted token (``security.mint_agent_token(budget=...)``). A token budget can never loosen the policy."""
    from blackwall import security      # (lazy: security loads first in some processes)
    base = dict((pol or policy())["budget"])
    for k, v in security.minted_budget(key).items():
        if k in base:
            base[k] = _tighter(base[k], _nonneg(v, 0))
    return base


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
        self.jobs: list[tuple[str, str]] = []   # (kind, job_id) of the jobs still running
        self.owned: dict[str, str] = {}         # every job id this token started -> kind (an agent may cancel only these)
        self.blocked = 0


_lock = threading.RLock()
_runs: dict[str, Run] = {}
# The token of the agent call in progress, (budget key, audit label): ``handle`` sets it; like ``netguard.agent_ctx``
# it follows tasks and ``to_thread``, so a request the engine sends for the call beyond its planned cost (a session
# rule's login macro) is charged to the same budget (``charge_extra``).
current: contextvars.ContextVar[Optional[tuple[str, str]]] = contextvars.ContextVar("blackwall_agent_budget",
                                                                                     default=None)
# The run_authz call in progress: the state-changing History requests the policy judged (``authz_write_key``) and how
# many flows it charged. The engine selects again when the job starts, replays no other state-changing request (a
# DELETE recorded in between was never approved) and no more flows than were charged.
authz_judged: contextvars.ContextVar[Optional[tuple[frozenset, int]]] = contextvars.ContextVar("blackwall_authz_judged", default=None)
_approvals: dict[str, dict] = {}
_ended: dict[str, None] = {}        # minted tokens that ended (revoked / expired), oldest first: a call still in
MAX_ENDED = 4096                    # progress may start nothing more. Token ids are random and never used again.
_job_state: Callable[[str, str], Optional[str]] = lambda kind, job_id: None
_job_cancel: Callable[[str, str], None] = lambda kind, job_id: None
MAX_OWNED = 2000


def set_job_lookup(fn: Callable[[str, str], Optional[str]]) -> None:
    """The app registers how to read a job's state ('running', ...) by (kind, id)."""
    global _job_state
    _job_state = fn


def set_job_canceller(fn: Callable[[str, str], None]) -> None:
    """The app registers how to stop a running job by (kind, id)."""
    global _job_cancel
    _job_cancel = fn


def _mark_ended(key: str) -> None:
    """The token ended: ``_decide`` admits nothing more for it (caller holds ``_lock``). The shared tokens never end."""
    from blackwall import security
    if key not in (security.MAIN_AGENT_KEY, security.HUMAN_AS_AGENT_KEY):
        _ended[key] = None
        while len(_ended) > MAX_ENDED:
            _ended.pop(next(iter(_ended)))


def cancel_jobs(key: str) -> int:
    """Stop every job the token started (its token was revoked or expired). Returns how many were running. A job that
    is just being started is not known here yet: ``handle`` cancels it as soon as it is (``_ended``)."""
    with _lock:
        _mark_ended(key)
        run = _runs.get(key)
        owned = dict(run.owned) if run else {}
    return _cancel(key, owned)


def _cancel(key: str, owned: dict[str, str]) -> int:
    n = 0
    for jid, kind in owned.items():
        try:        # one job that cannot be stopped must not leave the token's OTHER jobs running
            if _job_state(kind, jid) == "running":
                _job_cancel(kind, jid)
                n += 1
        except Exception as exc:  # noqa: BLE001 - logged; the remaining jobs are still cancelled
            logging.getLogger("blackwall.agentpolicy").error(
                "token %s ended but its %s job %s could not be cancelled: %s: %s", key, kind, jid,
                type(exc).__name__, exc)
    return n


def get_run(key: str, label: str = "") -> Run:
    with _lock:
        run = _runs.get(key)
        if run is None and key in _ended:       # a call that outlived its token: it is refused, not given a new budget
            return Run(key, label)
        if run is None:
            if len(_runs) >= MAX_RUNS:          # keep the table bounded: drop the idlest run
                idle = min(_runs.values(), key=lambda r: (_running_jobs(r) > 0, r.requests, r.started))
                _runs.pop(idle.id, None)
            run = _runs[key] = Run(key, label)
        if label:
            run.label = label
        return run


def reset_run(key: str) -> bool:
    """Start the token's budget (requests, clock) from zero. The jobs it started stay its own."""
    with _lock:
        run = _runs.get(key)
        if run is None:
            return False
        run.requests, run.started, run.blocked = 0, time.time(), 0
        return True


def drop_run(key: str) -> bool:
    """Forget the token's run altogether (the token ended)."""
    with _lock:
        _mark_ended(key)
        return _runs.pop(key, None) is not None


def _running_jobs(run: Run) -> int:
    run.jobs = [(k, j) for k, j in run.jobs if _job_state(k, j) == "running"]
    return len(run.jobs) + run.starting


def status(key: str) -> dict:
    _sweep()
    p = effective_budget(key)
    run = get_run(key)
    with _lock:
        elapsed = int(time.time() - run.started)
        out = {
            "run_id": run.id,
            "label": run.label,
            "requests": {"used": run.requests, "limit": p["max_requests"] or None},
            "duration_s": {"used": elapsed, "limit": p["max_duration_s"] or None},
            "concurrent_jobs": {"used": _running_jobs(run), "limit": p["max_concurrent_jobs"] or None},
            "note": "limit null = unlimited. A human raises limits in Blackwall's Agent tab (a token's own "
                    "budget can only be tighter than the policy).",
        }
        out["approvals"] = [_public(a) for a in _approvals.values() if a["key"] == key]
    return out


def all_runs() -> list[dict]:
    with _lock:
        ids = list(_runs)
    return [status(r) | {"blocked": _runs[r].blocked} for r in ids if r in _runs]


# -- cost / category estimation -------------------------------------------------------
# The policy does NOT re-derive what a call will send. Every cost and every line of the approval text
# comes from the same objects the engine builds from the same validated request model: the Repeater plan,
# Intruder's case list (payload generation included), Race's request list and copies, ``resolve_url`` for
# the connect target. So a charge can only drift from the wire if the engine itself changes.
class BadArgs(ValueError):
    """An argument that cannot be read (wrong type, bad number, a request the engine refuses): HTTP 400, audited."""


def _engine():
    from blackwall.web import app as eng            # lazy: the web app imports this module
    return eng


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


def _read_model(tool: str, body: bytes):
    """(validated model or None, canonical dict). The body goes through the engine's own request model: a wrong
    type is BadArgs here (400 + audit row), never a 500, and the canonical dict is what the engine will see
    (defaults filled in, unknown keys gone)."""
    raw = _json(body)
    model = _engine().AGENT_MODELS.get(tool)
    if model is None:
        return None, raw
    try:
        m = model.model_validate(raw)
    except Exception as exc:  # noqa: BLE001 — pydantic.ValidationError; never echo the values back
        errs = getattr(exc, "errors", None)
        if callable(errs):
            msg = "; ".join(f"{'.'.join(str(x) for x in e.get('loc', ()))}: {e.get('msg', 'invalid')}" for e in errs()[:5])
        else:
            msg = type(exc).__name__
        raise BadArgs(msg or "invalid request")
    return m, m.model_dump(mode="json")


_METHOD_TOKEN = re.compile(r"[A-Za-z]+")
_BAD_CHARS = ("Cc", "Cf", "Zl", "Zp", "Cs")      # Cs: a lone surrogate, which no JSON answer can carry


def clean_text(s: Any, limit: int = 0) -> str:
    """Text for a human to read in an approval: control characters, bidi overrides / isolates and other
    format characters removed (they could reorder or hide what is shown), lone surrogates too; optionally clipped."""
    out = "".join(c for c in str(s if s is not None else "") if unicodedata.category(c) not in _BAD_CHARS)
    return out if not limit or len(out) <= limit else out[:limit] + "..."


def method_is_unsafe(method: str) -> bool:
    """DELETE / PUT / PATCH, or a method that is not a plain token (it can hide one). The single rule used
    by the engine's policy and by the proxy addon."""
    m = (method or "").strip()
    return bool(m) and (m.upper() in UNSAFE_METHODS or _METHOD_TOKEN.fullmatch(m) is None)


_FRAMING = ("content-length", "transfer-encoding")
OVERRIDE_HEADERS = ("x-http-method-override", "x-method-override", "x-http-method")


def override_unsafe(headers) -> Optional[str]:
    """First method-override header (any value of it, comma lists included) that asks for a state-changing
    method, as "name: value"; None when there is none. ``headers``: (name, value) pairs. The one rule for the
    engine's policy and the proxy addon. Form-field overrides (``_method=DELETE``) are not covered."""
    for k, v in headers or ():
        name = str(k).strip().lower()
        if name in OVERRIDE_HEADERS:
            for part in str(v).split(","):
                if method_is_unsafe(part):
                    return f"{name}: {part.strip()[:20]}"
    return None


def _fact(method: str, line: str, connect: str, body_len: int, headers, why=(), raw=None) -> dict:
    """One concrete request as the human will read it. ``unsafe``: a state-changing method, OR something that
    can put more on the wire than its first line says (the verbatim path, Transfer-Encoding). ``raw``: its
    (url, headers, body), unmasked, for ``approvalview`` only: never copied into a text or a summary."""
    why = list(why)
    framing = []
    for k, v in headers or ():
        n = str(k).strip().lower()
        if n in _FRAMING:
            framing.append(f"{clean_text(str(k).strip(), 40)}: {clean_text(str(v).strip(), 60)}")
            if n == "transfer-encoding":
                why.append("Transfer-Encoding header (the body can carry another request)")
    ov = override_unsafe(headers)
    if ov:
        why.append(f"method override header ({clean_text(ov, 60)})")
    m = (method or "").strip()
    return {"method": clean_text(m.upper(), 40), "line": clean_text(redact(line, 300)), "connect": connect,
            "body": body_len, "framing": tuple(framing[:4]), "why": tuple(dict.fromkeys(why)),
            "unsafe": method_is_unsafe(m) or bool(why), "raw": raw}


def _fact_from_text(text: str, connect: str, why=()) -> dict:
    """A concrete request text (Intruder / Race): read with the parser the engine sends with."""
    from blackwall import httpsend, tools
    norm = (text or "").replace("\r\n", "\n").lstrip("\n")
    line = norm.split("\n", 1)[0]
    try:
        method, path, headers, body = tools.parse_request(text)
    except ValueError:
        return _fact(line.split(None, 1)[0] if line.split() else "", line, connect, 0, [],
                     list(why) + ["unparseable request (the engine refuses it)"], (connect, [], norm.encode("utf-8", "replace")))
    body = httpsend.expand_bytes(httpsend.fix_multipart_crlf(headers, body)) or b""      # as Intruder / Race send it
    return _fact(method, line, connect, len(body), headers, why, (_full_url(connect, path), headers, body))


def _full_url(connect: str, target: str) -> str:
    """The URL of a request line's target sent to ``connect``; an absolute-form target is one already."""
    return connect + target if target.startswith("/") else target


def _connect(scheme: str, host: str, port) -> str:
    """The real connect target as text; an IPv6 address in brackets, so that the port can be told from it."""
    return f"{scheme}://[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{scheme}://{host}:{port}"


def _url_target(url: str) -> str:
    import httpx
    try:
        u = httpx.URL(url or "")
        if not u.host:
            return "?"
        return _connect(u.scheme, u.host, u.port or (443 if u.scheme == 'https' else 80))
    except Exception:  # noqa: BLE001
        return "?"


_MAX_SAFE_GROUPS = 40           # distinct harmless requests listed; the state-changing ones are always all listed
_MAX_UNSAFE_GROUPS = 300        # (identical lines are folded into "[Nx]"; the per-method counts are never cut)


def _render(facts: list[dict]) -> tuple[list[str], dict]:
    """(approval text lines, summary counts). State-changing / non-standard requests come FIRST and are
    never dropped silently; identical requests are folded into one line with a count."""
    groups: dict[tuple, int] = {}
    for f in facts:
        k = (f["unsafe"], f["method"], f["line"], f["connect"], f["body"], f["framing"], f["why"], f.get("varies"))
        groups[k] = groups.get(k, 0) + 1

    def row(k, n):
        _u, _m, line, connect, body, framing, why, varies = k
        extra = [f"body {body} B"] + list(framing) + [f"!! {w}" for w in (*why, varies) if w]
        return f"  [{n}x] {line}  ->  {connect}  | " + "; ".join(extra)

    unsafe = [(k, n) for k, n in groups.items() if k[0]]
    safe = [(k, n) for k, n in groups.items() if not k[0]]
    lines: list[str] = []
    if unsafe:
        total = sum(n for _k, n in unsafe)
        lines.append(f"STATE-CHANGING OR NON-STANDARD REQUESTS ({total}):")
        lines += [row(k, n) for k, n in unsafe[:_MAX_UNSAFE_GROUPS]]
        if len(unsafe) > _MAX_UNSAFE_GROUPS:
            rest = sum(n for _k, n in unsafe[_MAX_UNSAFE_GROUPS:])
            lines.append(f"  ... and {rest} more state-changing request(s) in {len(unsafe) - _MAX_UNSAFE_GROUPS} "
                         f"further distinct forms (approve only if you accept all of them)")
    if safe:
        lines.append(f"OTHER REQUESTS ({sum(n for _k, n in safe)}):")
        lines += [row(k, n) for k, n in safe[:_MAX_SAFE_GROUPS]]
        if len(safe) > _MAX_SAFE_GROUPS:
            lines.append(f"  ... and {sum(n for _k, n in safe[_MAX_SAFE_GROUPS:])} more harmless request(s)")
    methods: dict[str, int] = {}
    for f in facts:
        methods[f["method"] or "?"] = methods.get(f["method"] or "?", 0) + 1
    return lines, {"requests": len(facts), "methods": dict(sorted(methods.items())),
                   "unsafe_requests": sum(1 for f in facts if f["unsafe"])}


def _hops(follow: bool) -> int:
    """Requests one send can cost: itself plus the redirect hops the agent clients are limited to
    (``netguard.max_redirects``, which the engine applies to every agent client)."""
    return 1 + (netguard.AGENT_MAX_REDIRECTS if follow else 0)


def _authz_flows(b: dict, cap: int) -> tuple[int, list]:
    """(how many History flows are charged, the ``(flow id, request)`` pairs it will REPLAY). The
    selection is the engine's own (``web.app.authz_selection``: same source filter, row window, dedup, agent
    scope filter, ``skip_writes`` and cap), so old requests cannot be pushed out of a shorter window here while
    the engine still replays them."""
    ids = [int(i) for i in list(b.get("flow_ids") or [])[:500]]
    if not ids and not b.get("host"):
        return 0, []
    conn = db.connect()
    try:
        sel = _engine().authz_selection(conn, ids, b.get("host"), b.get("path_prefix"), bool(b.get("skip_writes")),
                                        cap, True)
    finally:
        conn.close()
    return (len(ids) if ids else len(sel["bases"])), sel["bases"]


def _authz_fact(base) -> dict:
    """One recorded request as ``_fact``. It is the human's traffic and the agent reads the approval text too, so
    password values in the URL are masked."""
    try:
        u = urlsplit(base.url)
        target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    except ValueError:
        target = "?"
    return _fact(base.method, f"{base.method} {mask_url(target)} HTTP/1.1", _url_target(base.url), len(base.body or b""),
                 base.headers, raw=(base.url, base.headers, base.body or b""))


def authz_write_key(_flow_id: int, base) -> Optional[str]:
    """Identity of a recorded request that may change state (any method but GET / HEAD / OPTIONS, or what ``_fact``
    calls unsafe); None for a harmless one. An authz approval covers exactly the requests with these keys; harmless
    ones are left out, or every page recorded meanwhile would void it. The flow id is not part of it: a byte-identical
    request the open page sent again (a polling POST) is still the one that was approved."""
    from blackwall import authz
    if not (authz.is_write(base.method, base.headers) or _authz_fact(base)["unsafe"]):
        return None
    whole = repr((base.method, base.url, list(base.headers), base.body or b""))
    return hashlib.sha256(whole.encode("utf-8", "surrogatepass")).hexdigest()


def _authz_sessions(b: dict) -> tuple[list, list]:
    """(low, fresh privileged) header lines the engine puts on the replays of a run_authz call, by its own rule
    (typed lines win over those of ``low_from_flow_id``). A flow the engine will refuse gives none."""
    from types import SimpleNamespace
    from fastapi import HTTPException
    from blackwall import authz
    from blackwall.web import authz_routes
    names = SimpleNamespace(low_header_names=b["low_header_names"], csrf_patterns=b["csrf_patterns"])

    def of_flow(key: str) -> list:
        if b.get(key) is None:
            return []
        try:
            return authz_routes._authz_session_flow(b[key], names)[3]
        except (HTTPException, re.error):       # the engine answers it before anything is sent
            return []
    typed = authz.parse_header_lines(b.get("low_headers") or "")
    have = {k.lower() for k, _ in typed}
    return [h for h in of_flow("low_from_flow_id") if h[0].lower() not in have] + typed, of_flow("priv_from_flow_id")


def _with_headers(base, headers: list):
    """``base`` as a replay sends it: ``headers`` in place of its own of the same names."""
    from blackwall import active
    names = {k.lower() for k, _ in headers}
    return active.Base(base.method, base.url, [h for h in base.headers if h[0].lower() not in names] + headers, base.body)


def _plan_authz(b: dict) -> tuple[int, list[str], dict, bool, frozenset, list[dict]]:
    """(cost, approval text lines, summary, needs the unsafe_method category, ``authz_write_key`` of every
    state-changing request, the ``_fact`` of every replay) of a run_authz call: the requests ``authz.test_request``
    sends for each selected flow."""
    from blackwall import authz
    cap = max(1, min(int(b["max_requests"]), 1000))
    nflows, bases = _authz_flows(b, cap)
    flows = max(1, nflows)
    repl = [(x["from_"], x["to"]) for x in b.get("replace") or [] if x["from_"]]
    # worst case per flow: original re-send + low baseline + low + unauth + swapped replay, and with swapped ids the
    # original once more (is a small difference stable?)
    cost = flows * (6 if repl else 5)
    low_h, priv_h = _authz_sessions(b)
    low = b.get("low_from_flow_id") is not None or bool(low_h)
    # A method override (or Transfer-Encoding) among the session headers makes every replay state-changing, a recorded
    # GET too. The approval and skip_writes go by the recorded requests, so such a call must name its requests.
    session = _fact("", "", "", 0, low_h + priv_h)
    if session["unsafe"] and (not b.get("flow_ids") or b.get("skip_writes")):
        raise BadArgs(f"the session headers carry a {'; '.join(session['why'])}: every replay may change state. Name the "
                      "requests in flow_ids, without skip_writes")
    facts, unsafe = [], bool(b.get("resend_original")) or session["unsafe"]
    for _fid, base in bases:
        write = authz.is_write(base.method, base.headers)
        swapped, changed = authz.apply_replacements(base, repl)
        plain = _authz_fact(base)
        unsafe = unsafe or plain["unsafe"]
        resent = not write or bool(b.get("resend_original"))
        facts += [_authz_fact(_with_headers(base, priv_h))] * int(resent) + [plain] * int(bool(b.get("unauth")))
        if low and changed and (not write and base.method.upper() in authz.SAFE_METHODS or b.get("baseline_unsafe_methods")):
            facts.append(_authz_fact(_with_headers(base, low_h)))
        if low:
            facts.append(_authz_fact(_with_headers(swapped, low_h)))
        if b.get("swap_with_privileged") and changed:
            facts.append(_authz_fact(_with_headers(swapped, priv_h if resent else [])))
    facts.sort(key=lambda f: not authz.is_write(f["method"]))       # a POST is listed before the reads
    lines: list[str] = []
    if facts:
        who = (["the low-privileged session"] if low else []) + (["no credentials"] if b.get("unauth") else []) \
            + (["the privileged session with swapped ids"] if b.get("swap_with_privileged") else [])
        lines = [f"{len(bases)} recorded request(s) will be replayed with: {', '.join(who) or '-'}. A read is also sent "
                 "again as recorded; a state-changing request only with resend_original."] + _render(facts)[0]
    summ = {"host": b.get("host"), "flows": flows, "max_requests_est": cost,
            "methods": sorted({clean_text(str(base.method or "").upper(), 40) for _f, base in bases})[:10],
            "resend_original": bool(b.get("resend_original"))}
    return cost, lines, summ, unsafe, frozenset(k for f, base in bases if (k := authz_write_key(f, base))), facts


_FOLDED = re.compile(r"""^header line kept as written: ['"](?: |\\t).*""", re.S)


def _reason(text: str) -> str:
    """A reason of ``rawrequest.raw_reasons`` for the approval text. It quotes the header line: a folded one can be the
    value of the ``Authorization`` line above it, so it is not quoted; any other follows ``redact``."""
    return redact(_FOLDED.sub("folded header line kept as written", text))


def _plan_send_request(m) -> tuple[int, list[dict], dict]:
    """(cost, facts, summary) of a Repeater call, from the engine's own plan (verbatim path or httpx)."""
    from fastapi import HTTPException
    from blackwall import rawrequest
    eng = _engine()
    try:
        plan = eng._repeater_plan(m)
    except HTTPException as exc:
        raise BadArgs(str(exc.detail))
    cost = _hops(m.follow_redirects)
    if plan["verbatim"]:
        rq = plan["reqdata"]
        norm = rq.raw.replace("\r\n", "\n").lstrip("\n")
        line = norm.split("\n", 1)[0]
        head = norm.partition("\n\n")[0]
        # the bytes that go out: {{hex:}} / {{b64:}} markers in the body are expanded there
        wire = rawrequest.build_wire(rq.raw, rq.update_content_length, plan.get("body"))
        loose = eng._raw_loose_headers(rq.raw)
        try:
            scheme, host, port = eng._repeater_target(rq.target, loose)
            connect = _connect(scheme, host, port)
        except ValueError as exc:
            raise BadArgs(str(exc))
        parts = line.split()
        if len(parts) < 2:
            raise BadArgs(f"invalid request line: {clean_text(line, 100)!r} (expected 'METHOD target [HTTP/x]')")
        why = ["sent byte for byte (verbatim path): " + "; ".join(list(dict.fromkeys(map(_reason, plan["reasons"])))[:4])]
        sent_body = wire.partition(b"\r\n\r\n")[2]
        fact = _fact(parts[0] if parts else "", line, connect, len(sent_body),
                     [(k, v) for k, c, v in (h.partition(":") for h in head.split("\n")[1:]) if c], why,
                     # every line as it is, one without a colon too
                     (_full_url(connect, parts[1]), [h.partition(":")[::2] for h in head.split("\n")[1:]], sent_body))
        fact["unsafe"] = True                          # whatever the method says: the wire may carry more
        facts = [fact]
        # the verbatim path never follows redirects, but the text can carry more than one request (pipelined
        # in the body or after a zero Content-Length): charge every request line found in it
        cost = max(1, len(_REQUEST_LINE.findall(wire.decode("latin-1").replace("\r\n", "\n"))))
    else:
        headers = plan["headers"]
        import httpx
        try:
            httpx.URL(plan["url"])
        except (httpx.InvalidURL, TypeError):
            cost = 0                    # the engine's own first check: it answers 400 and sends nothing
        try:
            u = urlsplit(plan["url"])
            line = f"{plan['method']} {u.path or '/'}" + (f"?{u.query}" if u.query else "") + " HTTP/1.1"
        except ValueError:
            line = f"{plan['method']} ?"
        facts = [_fact(plan["method"], line, _url_target(plan["url"]), len(plan["body"] or b""), headers,
                       raw=(plan["url"], headers, plan["body"] or b""))]
    f0 = facts[0]
    summ = {"connect": f0["connect"], "method": f0["method"], "url": _url_summary(m.url or m.target or ""),
            "headers": sorted({str(h[0]) for h in (m.headers or []) if h})[:20], "body_bytes": f0["body"],
            "verbatim": bool(plan["verbatim"]), "follow_redirects": m.follow_redirects}
    return cost, facts, summ


_REQUEST_LINE = re.compile(r"^[ \t]*[A-Za-z!#$%&'*+.^_`|~-]+[ \t]+[^ \t\r\n]+[ \t]+HTTP/\d(?:\.\d)?[ \t]*$", re.M)
_BODY_START = re.compile(r"\r?\n\r?\n")      # the blank line that ends the headers


AGENT_MAX_RANGE = 2000        # most values one numeric payload spec may produce for an agent (MCP caps it too)


def _plan_intruder(m) -> tuple[int, list[dict], dict]:
    from blackwall import payloads, tools
    eng = _engine()
    for name, ms in (("delay_ms", m.delay_ms), ("jitter_ms", m.jitter_ms)):
        if ms > AGENT_MAX_DELAY_MS:
            raise BadArgs(f"{name}={ms}: an agent attack may wait at most {AGENT_MAX_DELAY_MS} ms between requests")
    for spec in (m.payload_specs or []):          # before anything is generated or multiplied
        try:
            if isinstance(spec, dict) and spec.get("type") == "numbers" and payloads.count(spec) > AGENT_MAX_RANGE:
                raise BadArgs(f"a numeric range may have at most {AGENT_MAX_RANGE} values for an agent")
        except (ValueError, TypeError) as exc:
            raise BadArgs(str(exc))
    try:
        segments, defaults, rec, cases = eng._intruder_cases(m)
    except (ValueError, TypeError, AttributeError, re.error) as exc:
        raise BadArgs(str(exc))
    if not cases:
        raise BadArgs("no requests to generate (the payload lists may be empty)")
    if len(cases) > eng.MAX_REQUESTS:
        raise BadArgs(f"{len(cases)} requests; the limit is {eng.MAX_REQUESTS}")
    rec_why: tuple = ()
    varies = None
    if rec:
        # Recursive grep: the engine sends the (processed) ``initial`` first and whatever the regex takes from
        # the previous response after it. Judge the first request as it will really go out, and treat the
        # rest as unknown unless the position lies wholly inside the body (then method and target are fixed).
        from blackwall import payloads
        try:
            first = payloads.process_one(rec.get("initial") or "", rec.get("processing") or []) or ""
        except (ValueError, TypeError, re.error) as exc:
            raise BadArgs(str(exc))
        cases = [[first] for _ in cases]
        if not _BODY_START.search((segments[0] if segments else "").lstrip("\r\n")):
            rec_why = ("recursive grep: later payloads come from the response",)
        if len(cases) > 1:          # wherever the position is, the first request says nothing about the others
            varies = (f"recursive grep: only the first of {len(cases)} requests is known; the target's answers decide "
                      f"what the others carry at the marked position")
    from blackwall import approvalview
    facts = []
    shown: dict = {True: set(), False: set()}
    for values in cases:
        concrete = tools.build_request(segments, values)
        connect = "?"
        try:
            _method, path, headers, _body = tools.parse_request(concrete)
            connect = _url_target(eng._intruder_url(m.scheme, m.host.strip(), m.port, headers, path))
        except ValueError:
            pass
        fact = _fact_from_text(concrete, connect, rec_why)
        # thousands of requests: only those a human will be shown keep their body, the others just their identity
        fact["same"] = approvalview.digest(fact)
        fact["varies"] = varies
        kept = shown[fact["unsafe"]]
        if fact["same"] in kept or len(kept) >= approvalview.MAX_REQUESTS:
            fact["raw"] = None
        else:
            kept.add(fact["same"])
        facts.append(fact)
    per = _hops(m.follow_redirects)
    cost = len(cases) * per
    sizes = ([len(x) for x in m.payload_sets] if m.payload_specs is None else ["spec"] * len(m.payload_specs))
    summ = {"attack": m.attack, "payload_count": len(cases), "payload_sets": sizes[:10], "concurrency":
            max(1, min(m.concurrency, eng.MAX_CONCURRENCY)), "follow_redirects": m.follow_redirects}
    return cost, facts, summ


def _plan_race(m) -> tuple[int, list[dict], dict]:
    from blackwall import tools
    eng = _engine()
    try:
        texts, _parsed, single, copies = eng._race_plan(m)
    except (ValueError, TypeError, AttributeError) as exc:
        raise BadArgs(str(exc))
    host, port = tools.clean_host(m.host, m.port)
    scheme = "https" if (m.tls or m.sync_mode == "single-packet") else "http"
    connect = _connect(scheme, host or "?", port or (443 if scheme == "https" else 80))
    facts = [_fact_from_text(t, connect) for t in texts]
    cost = len(texts) * copies
    if copies > 1:                                      # the single request is sent ``copies`` times
        facts = [dict(f) for f in facts for _ in range(copies)]
    summ = {"connect": connect, "groups": len(texts), "copies": copies, "sync_mode": m.sync_mode,
            "payload_count": len([v for v in m.payloads if v != ""])}
    return cost, facts, summ


# -- crawler / content discovery (Target) ------------------------------------------------
# The rules below hold for AGENT callers only (a human's crawl / discovery is unchanged). They are checked
# twice: here, before anything is charged or sent (400 + audit row), and again by the engine endpoint
# (``web.app.api_crawl`` / ``api_discover``, agent context), which also applies the exclude pattern.
AGENT_MAX_CRAWL_PAGES = 300       # most pages one agent crawl may fetch (more is refused, never clipped)
AGENT_MAX_DISCOVERY = 2000        # most tries (words x extensions) one agent content discovery may send
AGENT_MAX_EXTRA_WORDS = 200       # most words an agent may add to a built-in wordlist
AGENT_MAX_WORD_LEN = 100          # longest extra word / extension an agent may give
AGENT_MAX_EXCLUDE_TERMS = 20
AGENT_MAX_DELAY_MS = 5000         # longest pause an agent crawl / discovery / intruder may ask between requests (more is refused)
_EXCLUDE_TERM = re.compile(r"[A-Za-z0-9_\-./%=~]{1,64}")


def agent_crawl_exclude(value: Any) -> str:
    """The exclude pattern of an AGENT crawl: the default one (logout / sign-out / delete ...) ALWAYS, plus the
    literal terms the agent gave ('|'-separated, matched case-insensitively anywhere in the URL). An agent can
    add exclusions but never remove the default; its terms are escaped, so no regex of its own runs in the engine
    (no catastrophic backtracking). Empty / missing / the default itself: the default only. ValueError if a term
    is not a plain word."""
    from blackwall import target
    raw = "" if value is None else str(value)
    if raw.strip() in ("", target.DEFAULT_EXCLUDE):
        return target.DEFAULT_EXCLUDE
    terms = [t for t in raw.split("|")]
    if len(terms) > AGENT_MAX_EXCLUDE_TERMS or not all(_EXCLUDE_TERM.fullmatch(t) for t in terms):
        raise ValueError(f"exclude: an agent gives at most {AGENT_MAX_EXCLUDE_TERMS} literal terms separated by '|' "
                         "(letters, digits and - _ . / % = ~ only; no regex). They are added to the default "
                         "exclusion (logout, sign-out, delete ...), which always applies.")
    return target.DEFAULT_EXCLUDE + "|" + "|".join(re.escape(t) for t in dict.fromkeys(terms))


def _delay_refusal(b: dict) -> Optional[str]:
    """An agent's background job may not be stretched without end by a huge ``delay_ms`` (it would keep a
    max_concurrent_jobs slot and keep sending long after the agent stopped looking)."""
    if int(b.get("delay_ms") or 0) > AGENT_MAX_DELAY_MS:
        return f"delay_ms={b.get('delay_ms')}: an agent crawl / discovery may wait at most {AGENT_MAX_DELAY_MS} ms between requests"
    return None


def crawl_refusal(b: dict) -> Optional[str]:
    """Why an AGENT may not start this crawl (``b``: the validated CrawlIn as a dict), or None."""
    if b.get("js"):
        return ("the browser crawler (js=true) is not available to an agent: its Chromium sends through the "
                "proxy listener, outside the agent's send limits. Use the plain crawler (js=false).")
    if b.get("submit_post_forms"):
        return "an agent crawl never submits POST forms (submit_post_forms must be false)"
    if b.get("login_url") or b.get("username") or b.get("password"):
        return "login_url / username / password belong to the browser crawler, which an agent cannot use"
    if int(b.get("max_pages") or 0) > AGENT_MAX_CRAWL_PAGES:
        return f"max_pages={b.get('max_pages')}: an agent crawl may fetch at most {AGENT_MAX_CRAWL_PAGES} pages"
    why = _delay_refusal(b)
    if why:
        return why
    try:
        exclude = agent_crawl_exclude(b.get("exclude"))
    except ValueError as exc:
        return str(exc)
    if re.search(exclude, str(b.get("start_url") or "").strip()):   # the start page too, not only queued links
        return ("start_url matches the crawl exclusion (logout / sign-out / delete ... or one of your terms): an "
                "agent crawl never fetches such a URL. Start from another page.")
    return None


def crawl_cost(b: dict) -> int:
    """Requests one crawl can send: ``max_pages`` (the engine never fetches more) plus robots.txt itself (its
    paths are pages and count against ``max_pages``; it is not fetched at max_depth 0)."""
    pages = max(1, min(int(b.get("max_pages") or 0), 5000))
    return pages + (1 if b.get("robots") and max(0, min(int(b.get("max_depth") or 0), 20)) > 0 else 0)


def discover_refusal(b: dict, words: list, exts: list) -> Optional[str]:
    """Why an AGENT may not start this content discovery (``b``: the validated DiscoverIn as a dict; ``words`` /
    ``exts``: what the engine will try, from ``web.app._discover_words``), or None."""
    from blackwall import target
    if b.get("wordlist") and b["wordlist"] not in target.wordlists():
        return f"wordlist: an agent may use only the built-in wordlists ({', '.join(target.wordlists())})"
    extra = b.get("words") or []
    if len(extra) > AGENT_MAX_EXTRA_WORDS:
        return f"an agent may add at most {AGENT_MAX_EXTRA_WORDS} extra words (got {len(extra)})"
    if any(len(str(w)) > AGENT_MAX_WORD_LEN for w in extra) or \
            any(len(str(e)) > AGENT_MAX_WORD_LEN for e in (b.get("extensions") or [])):
        return f"extra words and extensions may be at most {AGENT_MAX_WORD_LEN} characters long"
    why = _delay_refusal(b)
    if why:
        return why
    if int(b.get("recursion") or 0) != 0:
        return "recursion is not available to an agent (its request count is not known in advance): use 0"
    if b.get("robots"):
        return ("robots=true is not available to an agent (robots.txt decides how many paths are fetched): "
                "use robots=false")
    total = len(words) * len(exts)
    if total > AGENT_MAX_DISCOVERY:
        return (f"{len(words)} words x {len(exts)} extension(s) = {total} tries; an agent content discovery may "
                f"send at most {AGENT_MAX_DISCOVERY}")
    return None


def _plan_target(tool: str, m, b: dict) -> tuple[int, dict]:
    """(cost, summary) of an agent crawl / content discovery; BadArgs if the agent rules refuse it."""
    if tool == "crawl":
        why = crawl_refusal(b)
        if why:
            raise BadArgs(why)
        cost = crawl_cost(b)
        return cost, {"start_url": _url_summary(b.get("start_url") or ""), "max_pages": b.get("max_pages"),
                      "max_depth": b.get("max_depth"), "robots": bool(b.get("robots")),
                      "submit_get_forms": bool(b.get("submit_get_forms")), "max_requests_est": cost}
    try:
        words, exts = _engine()._discover_words(m)
    except ValueError as exc:
        raise BadArgs(str(exc))
    why = discover_refusal(b, words, exts)
    if why:
        raise BadArgs(why)
    cost = len(words) * len(exts) + len(exts)       # + one "not found" baseline per extension
    return cost, {"base_url": _url_summary(b.get("base_url") or ""), "wordlist": b.get("wordlist"),
                  "words": len(words), "extensions": exts[:10], "max_requests_est": cost}


def _check_exploit(b: dict, action: str) -> None:
    """What the engine refuses about an exploit-server call before it sends anything, as BadArgs: a 400 it answers
    after this check may come after the POST (``_nothing_sent``)."""
    import httpx
    from blackwall import pocgen
    path = str(b.get("path") or "")
    try:
        u = httpx.URL(str(b.get("server") or "").strip())
        if action == "VIEW_EXPLOIT" and not str(b.get("html") or "").strip():       # else the path is only a form field
            u.copy_with(path=path if path.startswith("/") else "/" + path)
    except (httpx.InvalidURL, ValueError, TypeError) as exc:
        raise BadArgs(f"exploit server URL / path: {exc}")
    if u.scheme not in ("http", "https") or not u.host:
        raise BadArgs("exploit server must be an http(s) URL")
    if action not in pocgen.ACTIONS:
        raise BadArgs(f"unknown action: {clean_text(action, 40)}")
    if action in ("STORE", "DELIVER_TO_VICTIM") and not str(b.get("html") or "").strip():
        raise BadArgs(f"{action} needs a non-empty html body")


def _exploit_fact(m, action: str) -> dict:
    """The first request ``pocgen.send_to_exploit_server`` makes for a call that writes: the form POST, or the GET of
    the stored page (VIEW_EXPLOIT without html)."""
    import httpx
    from blackwall import pocgen
    u = httpx.URL(m.server.strip())
    path = m.path if m.path.startswith("/") else "/" + m.path
    if action == "VIEW_EXPLOIT" and not m.html.strip():
        method, url, headers, body = "GET", str(u.copy_with(path=path, query=None, fragment=None)), [], b""
    else:
        method, url = "POST", str(u.copy_with(path="/", query=None, fragment=None))
        headers = [("Content-Type", "application/x-www-form-urlencoded")]
        body = pocgen.exploit_form(path, m.head, m.html, action, u.scheme == "https")
    why = []
    if method == "POST":
        why.append(f"exploit server write ({action})")
        if action != "STORE":
            why.append("then up to 3 redirects on the same host are followed (GET)")
        if action in pocgen._ACTION_PATH:
            why.append(f"the page is delivered to the victim: GET {pocgen._ACTION_PATH[action]}")
    return _fact(method, "", _url_target(url), len(body), headers, why, (url, headers, body))


def _describe(tool: str, method: str, path: str, query: str, body: bytes) -> dict:
    m, b = (None, {}) if method == "GET" else _read_model(tool, body)
    cost, cats, summ, facts = 0, [], {}, None
    shown: Optional[list[dict]] = None          # concrete requests of a call without ``facts``, for the human's view
    detail: list[str] = []
    judged: Optional[tuple[frozenset, int]] = None
    if tool == "send_request":
        cost, facts, summ = _plan_send_request(m)
    elif tool == "run_intruder":
        cost, facts, summ = _plan_intruder(m)
    elif tool == "race_run":
        cost, facts, summ = _plan_race(m)
        cats.append("race")
    elif tool == "run_authz":
        cost, detail, summ, unsafe, writes, shown = _plan_authz(b)
        if unsafe:
            cats.append("unsafe_method")        # replays of state-changing flows (low / no / privileged session)
        judged = (writes, summ["flows"])
        b = {**b, "state_changing_flows": sorted(writes)}       # part of the fingerprint: another selection asks again
    elif tool == "probe_hosts":
        from blackwall import recon
        max_hosts = max(1, min(int(b["max_hosts"]), recon.MAX_HOSTS))
        try:
            f = recon.new_probe_fields(b["hosts"], b["schemes"] or ["https", "http"], bool(b["follow_redirects"]),
                                       max_hosts, recon.DEFAULT_RPS, 10, 10.0, allow_empty=True)
        except (TypeError, ValueError, AttributeError):
            raise BadArgs("'hosts' / 'schemes' must be lists of strings")
        hosts = len(f["entries"]) or max_hosts
        cost = hosts * len(f["schemes"]) * _hops(bool(b["follow_redirects"]))   # a redirect hop is a request too
        summ = {"hosts": hosts, "domain": b.get("domain"), "schemes": f["schemes"], "max_requests_est": cost}
        shown = [_fact("GET", "", _url_target(u), 0, (), raw=(u, [], b""))
                 for u in (f"{s}://{h}/" for h in f["entries"][:20] for s in f["schemes"])]
    elif tool in ("crawl", "discover_content"):
        cost, summ = _plan_target(tool, m, b)
    elif tool == "exploit_server":
        action = str(b.get("action", "STORE"))
        _check_exploit(b, action)
        # STORE / ACCESS_LOG: one request. VIEW_EXPLOIT / DELIVER_TO_VICTIM: the POST, up to 3 redirect hops
        # (pocgen.send_to_exploit_server) and the action's own GET.
        cost = 5 if action in ("DELIVER_TO_VICTIM", "VIEW_EXPLOIT") else 1
        summ = {"server": _url_summary(b.get("server") or ""), "action": action, "path": b.get("path"),
                "html_bytes": len(b.get("html") or "")}
        if action in ("STORE", "DELIVER_TO_VICTIM", "VIEW_EXPLOIT"):     # VIEW_EXPLOIT posts the form too
            cats.append("exploit_write")
            shown = [_exploit_fact(m, action)]
    elif tool in ("browser_open", "browser_nav"):
        cost = 1 if b.get("url") else 0           # the page navigation; sub-resources are not counted
        summ = {"url": _url_summary(b.get("url") or ""), "session": b.get("name")}
        if b.get("session_from_flow_id") is not None:     # the flow id only, never its cookies
            summ["session_from_flow_id"] = b["session_from_flow_id"]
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
    elif tool == "record_finding":
        pr = b.get("proof") if isinstance(b.get("proof"), dict) else {}
        summ = {"title": clean_text(b.get("title"), 100), "vuln_class": clean_text(b.get("vuln_class"), 40),
                "url": _url_summary(b.get("url") or ""), "proof_kind": clean_text(pr.get("kind") or "none", 20)}
    elif tool in ("get_history", "get_flow", "get_ws_messages", "check_oast", "job_status", "scope_read", "get_agent_status",
                  "list_findings", "verify_finding"):
        summ = {"query": redact(query, 120)} if query else {}
    elif tool == "retest_finding":
        summ = {"session_from_flow_id": b.get("session_from_flow_id")} if b.get("session_from_flow_id") else {}
    elif tool in ("get_coverage", "get_sitemap", "target_job", "target_wordlists"):   # reads: nothing charged
        summ = {"query": redact(query, 120)} if query else {}
    else:
        summ = {}
    if facts is not None:
        detail, counts = _render(facts)
        lines_ = list(dict.fromkeys(f"{f['line']} -> {f['connect']}" for f in sorted(facts, key=lambda f: not f["unsafe"])))
        summ = {**summ, **counts, "request_lines": lines_[:5]}
        if counts["unsafe_requests"]:
            cats.append("unsafe_method")
    if tool in ("send_request", "run_intruder", "race_run") and isinstance(b, dict) and b.get("allow_foreign_host"):
        # the call asks to address names outside the scope (Host header injection test): its own category
        cats.append("foreign_host")
        summ = {**summ, "allow_foreign_host": True}
    thr = policy()["approval"]["large_job_threshold"]
    if tool in ("run_intruder", "run_authz", "probe_hosts") and cost > thr:
        cats.append("large_job")
    if tool in ("crawl", "discover_content") and cost > thr:
        cats.append("large_job")
    return {"cost": cost, "categories": cats, "summary": summ, "job": tool in _JOB_TOOLS, "detail": detail,
            "canon": b if m is not None else None, "authz_judged": judged,
            "shown": facts if facts is not None else shown or [],
            "count": len(facts) if facts is not None else len(shown or ()) if tool == "run_authz" else cost}


def describe(tool: str, method: str, path: str, query: str, body: bytes) -> dict:
    """What the call would do: {"cost": target requests, "categories": [...], "summary": {...}, "job": bool,
    "detail": approval text lines}. The summary is safe to store (no header/cookie/body values). The cost and the
    text come from the concrete requests the engine will build. Raises BadArgs for anything unreadable (never
    another exception: the caller answers HTTP 400)."""
    try:
        return _describe(tool, method, path, query, body)
    except BadArgs:
        raise
    except Exception as exc:  # noqa: BLE001 — a malformed argument must be a 400 + audit row, never a 500
        raise BadArgs(f"the arguments could not be read ({type(exc).__name__}: {clean_text(exc, 120)})")


# -- proof verification (blackwall/proof/) -------------------------------------------
def charge_verification(key: str, label: str, finding_id: int, proof: dict, flow_ids: list[int], cost: int,
                        facts: list[dict], notes: Optional[list[str]] = None, tool: str = "verify_finding",
                        extra: Optional[dict] = None) -> tuple[str, Optional[str], Optional[str]]:
    """Charge the replays of a proof to the token's budget and apply the approval policy when a replayed
    request is state-changing / non-standard. ``facts``: one ``_fact`` per request the verification will send,
    from ``_plan_send_request`` (the send_request gate's own plan), so the cost, the unsafe decision and the
    approval text (method + full target + framing of every request) come from the same rule as a direct call.
    Returns (decision, reason, approval id): decision 'allowed' (``cost`` charged), 'pending' (needs approval),
    'denied' or 'blocked-budget'. The same ``_decide`` as every other call, so the budget, the pending-approval
    table and the audit see one rule. An audit row is written for a refusal. ``tool`` is ``retest_finding`` for a
    retest (its own approvals); ``extra`` (ids only, e.g. the session flow) joins the summary and the fingerprint."""
    action = "retest" if tool == "retest_finding" else "verify"
    lines, summ = _render(facts)
    unsafe = summ["unsafe_requests"]
    detail = [f"{tool} {finding_id}: the engine will send these {len(facts)} request(s) "
              f"({proof.get('kind')} proof, {cost} counted against the budget):"] + lines
    if proof.get("kind") == "state_change":
        # one entry per state-changing request, in the order they are sent (exploit and control hit the same URL
        # with different bodies: both are listed, never folded)
        changes = [f"{f['method']} {f['connect']}{(str(f['line']).split() + ['', ''])[1]} \u00d71"
                   for f in facts if f["unsafe"]]
        detail.insert(0, "this proof will change state on the target: " + ", ".join(changes))
        for n, line in enumerate(notes or ()):          # what changes (parameter, control vs exploit value), the reset
            detail.insert(1 + n, clean_text(line, 300))
    else:                                               # e.g. the requests the engine builds itself (differential)
        detail[1:1] = [clean_text(line, 300) for line in notes or ()]
    d = {"cost": cost, "categories": ["unsafe_method"] if unsafe else [], "job": False, "detail": detail,
         "shown": facts, "count": len(facts),
         "summary": {"finding": finding_id, "proof_kind": proof.get("kind"), "flows": flow_ids[:10],
                     "requests": cost, "unsafe_requests": unsafe, "methods": summ["methods"], **(extra or {})}}
    # the ids alone do not name the requests: another project gives them to other flows
    from blackwall import approvalview
    fp = fingerprint("POST", f"/api/agent/findings/{finding_id}/{action}", b"",
                     {"proof": proof, "flows": flow_ids, "plan": lines,
                      "wire": [approvalview.digest(f) for f in facts], **(extra or {})})
    run = get_run(key, label)
    decision, refusal, reason, approval_id = _decide(run, tool, d, fp)
    if decision != "allowed":
        _audit_insert({"ts": time.time(), "run_id": label or key, "tool": tool, "method": "POST",
                       "path": f"/api/agent/findings/{finding_id}/{action}",
                       "summary": {**d["summary"], "token": key}, "decision": decision, "reason": reason,
                       "approval_id": approval_id, "status": refusal.status_code if refusal is not None else None})
    return decision, reason, approval_id


class BudgetExceeded(RuntimeError):
    """An extra request of an agent call (``charge_extra``) did not fit the budget: it was not sent."""


def charge_extra(tool: str) -> None:
    """Charge ONE request the engine is about to send for the current agent call outside the call's own plan (a
    session rule's macro step, each redirect hop included). The same ``_decide`` as every call (wall clock, request
    budget), so these requests count like the agent's own. Raises ``BudgetExceeded`` when the request does not fit
    or no agent call is known (an agent request that cannot be counted is not sent)."""
    cur = current.get()
    if cur is None:
        raise BudgetExceeded(f"{tool}: no agent budget to charge this request to; it was not sent")
    key = cur[0]
    d = {"cost": 1, "categories": [], "job": False, "summary": {}}
    decision, _refusal, reason, _aid = _decide(get_run(key), tool, d, "")
    if decision != "allowed":
        raise BudgetExceeded(f"{reason} This {tool} request was not sent.")


def refund_unsent() -> None:
    """Give back ONE request of the current agent call: a tool request that the call's up-front cost already
    covered and that is not sent after all (a session rule's login macro before it was refused by the budget,
    ``session.send_sync``). Only for a request that is certainly not sent; when in doubt nothing is given back,
    so the counter may count high, never low."""
    cur = current.get()
    if cur is not None:
        refund(cur[0], 1)


def audit_extra(tool: str, what: str, sent: int, refused: Optional[str] = None) -> None:
    """One audit row for the extra requests ``charge_extra`` charged for one piece of work (one macro run)."""
    cur = current.get()
    if cur is None or not (sent or refused):
        return
    key, label = cur
    _audit_insert({"ts": time.time(), "run_id": label or key, "tool": tool, "method": "-", "path": "-",
                   "summary": {"macro": clean_text(what, 80), "token": key},
                   "decision": "blocked-budget" if refused else "allowed", "reason": refused,
                   "requests": sent, "status": None})


def audit_host(connect: str, foreign: Optional[str], refused: Optional[str],
               pieces: Optional[list] = None) -> None:
    """One audit row for a name an agent request addressed beyond its dialled host (``hostguard``): a foreign name
    sent under allow_foreign_host (decision ``allowed``, ``summary.foreign_host``), or a refusal at send time
    (``blocked-scope``). Called once per (connect host, name) per agent call. ``pieces``: for a malformed value,
    the name-like pieces in it."""
    cur = current.get()
    if cur is None:
        return
    key, label = cur
    summ = {"connect": clean_text(connect, 120), "token": key}
    if foreign is not None:
        summ["foreign_host"] = clean_text(foreign, 300)     # hostguard.value_key: whole value or prefix + digest
    if pieces:
        summ["pieces"] = [clean_text(p, 80) for p in pieces[:20]]     # the names a server could read out of it
    _audit_insert({"ts": time.time(), "run_id": label or key, "tool": "host_header", "method": "-", "path": "-",
                   "summary": summ, "decision": "blocked-scope" if refused else "allowed",
                   "reason": redact(refused, 300) if refused else None, "requests": 0, "status": None})


def refund(key: str, n: int, charged_at: Optional[float] = None) -> None:
    """Give back requests that were charged but certainly never sent. ``charged_at``: when they were charged; if a
    human reset the run since then, that charge is already gone and nothing is given back."""
    if n > 0:
        with _lock:
            run = _runs.get(key)
            if run and (charged_at is None or run.started <= charged_at):
                run.requests = max(0, run.requests - n)


def audit_replays(key: str, label: str, finding_id: int, kind: str, passed: bool, sent: int, approval_id=None,
                  verdict: Optional[str] = None) -> None:
    """One audit row for the replays a verification (or, with ``verdict``, a retest) actually sent."""
    _audit_insert({"ts": time.time(), "run_id": label or key, "tool": "proof_replay", "method": "POST",
                   "path": f"/api/agent/findings/{finding_id}/{'retest' if verdict else 'verify'}",
                   "summary": {"finding": finding_id, "proof_kind": kind, "passed": passed, "token": key,
                               **({"retest": verdict} if verdict else {})},
                   "decision": "allowed", "requests": sent, "approval_id": approval_id, "status": 200})


# -- approvals ------------------------------------------------------------------------
def fingerprint(method: str, path: str, body: bytes, canon: Any = None) -> str:
    """Identity of a call for approvals. ``canon`` is the VALIDATED request model (defaults filled in, unknown
    keys dropped), so two bodies that are identical on the wire are the same call; without a model, the raw JSON."""
    try:
        data = canon if canon is not None else (json.loads(body) if body else None)
        canon_b = b"" if data is None else json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    except ValueError:
        canon_b = body or b""
    return hashlib.sha256(method.encode() + b" " + path.encode() + b"\n" + canon_b).hexdigest()


def _public(a: dict) -> dict:
    return {k: a[k] for k in ("id", "key", "run_id", "tool", "what", "why", "status", "created", "decided",
                              "expires", "categories") if k in a}


def _sweep(now: Optional[float] = None) -> None:
    """Pending and granted approvals older than ``APPROVAL_TTL`` become 'expired'."""
    now = now or time.time()
    with _lock:
        for a in _approvals.values():
            if a["status"] in ("pending", "approved") and now > a.get("expires", now + 1):
                a["status"] = "expired"
                a["decided"] = a["decided"] or now
                a.pop("view", None)


def list_approvals(status_filter: Optional[str] = None, details: bool = False) -> list[dict]:
    """``details``: a pending row gets ``request_details`` (``approvalview.view``: header values and body). For the
    human's endpoint only; ``status`` (what an agent reads), the audit log and the messages never carry it."""
    _sweep()
    with _lock:
        rows = [_public(a) | ({"request_details": a["view"]} if details and a.get("view") else {})
                for a in _approvals.values() if not status_filter or a["status"] == status_filter]
    return sorted(rows, key=lambda r: r["created"], reverse=True)


def decide(approval_id: str, approve: bool) -> Optional[dict]:
    """Human decision on a pending approval. None = unknown id; ValueError = not pending."""
    _sweep()
    with _lock:
        a = _approvals.get(approval_id)
        if a is None:
            return None
        if a["status"] != "pending":
            raise ValueError(f"approval {approval_id} is already {a['status']}")
        a["status"] = "approved" if approve else "denied"
        a["decided"] = time.time()
        a.pop("view", None)             # only a pending request keeps its bytes in memory
        if approve:
            a["expires"] = a["decided"] + APPROVAL_TTL      # the grant is good for 30 minutes, once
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
        for want in ("used", "expired", "approved", "denied"):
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


def _audit_update(row_id: int, decision: str, reason: Optional[str], status_code: int, requests: int) -> None:
    conn = db.connect()
    try:
        conn.execute("UPDATE agent_audit SET decision=?, reason=?, status=?, requests=? WHERE id=?",
                     (decision, reason, status_code, requests, row_id))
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


def _short(text: str, n: int = 1200) -> str:
    """The message an agent gets back is short; the human sees the whole text in the approvals table."""
    return text if len(text) <= n else text[:n] + " ... (full text in the Agent tab)"


def _out_of_scope(facts) -> Optional[str]:
    """The scope refusal for a call none of whose requests goes to a host in the agent's strict scope; None when one
    does or no target is known (the send paths check every request again)."""
    hosts = set()
    for connect in {f["connect"] for f in facts}:
        try:
            hosts.add(urlsplit(connect).hostname or "")
        except ValueError:
            return None
    if not hosts or hosts & {"", "?"} or any(config.host_in_strict_scope(h) for h in hosts):
        return None
    host = clean_text(sorted(hosts)[0], 200)
    return (f"{config.BLOCKED_REASON}: {host}{config.out_of_scope_note(host)}"
            + ("" if config.scope_defined() else " (agent calls need a defined scope containing the host)"))


def _decide(run: Run, tool: str, d: dict, fp: str) -> tuple[str, Any, Optional[str], Optional[str]]:
    """(decision, refusal response or None, reason, approval id). Charges the budget when allowed."""
    pol = policy()
    bud, appr = effective_budget(run.id, pol), pol["approval"]
    with _lock:
        # 0. the token was revoked / expired while this call was in progress
        if run.id in _ended:
            run.blocked += 1
            msg = "This agent token has ended (revoked or expired). Nothing was sent."
            return "denied", _refuse(401, msg), msg, None
        # 1. wall clock: a finished run can only look at its status
        elapsed = time.time() - run.started
        if bud["max_duration_s"] and elapsed > bud["max_duration_s"] and tool not in ("get_agent_status", "list_findings") \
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
            _sweep()
            existing = _approval_for(run.id, fp)       # run.id is the token's budget key
            cats = [c for c, m in modes.items() if m == "ask"]
            # (probe_hosts shows only its first hosts, and the engine skips the ones out of scope one by one)
            out = _out_of_scope(d.get("shown") or ()) if tool != "probe_hosts" else None
            if out:                     # the engine would refuse it anyway: do not have a human approve it first
                run.blocked += 1
                return "blocked-scope", _refuse(403, out), out, None
            if existing and existing["status"] == "approved" and not set(cats) <= set(existing.get("categories", ())):
                # granted for a call that needed fewer approvals (e.g. host-mode authz, History has since gained
                # DELETE flows): it does not cover this one
                existing["status"] = "expired"
                existing = _approval_for(run.id, fp)
            if existing and existing["status"] == "denied":
                run.blocked += 1
                msg = f"Approval {existing['id']} was denied by a human; this action stays denied."
                return "denied", _refuse(403, msg, approval_id=existing["id"]), msg, existing["id"]
            if existing and existing["status"] == "approved":
                existing["status"] = "used"              # one execution per approval
                approval_id = existing["id"]
            elif existing and existing["status"] == "pending":
                msg = (f"pending approval {existing['id']}: {_short(existing['what'])}. A human must approve it in "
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
                # what the human sees: built from the concrete requests the engine will send (state-changing ones
                # first, never cut), the real connect target, payload count ...
                now = time.time()
                what = f"{tool} {clean_text(json.dumps(d['summary'], ensure_ascii=False))}"
                if d.get("detail"):
                    what += "\n" + "\n".join(d["detail"])
                from blackwall import approvalview
                _approvals[aid] = {"id": aid, "key": run.id, "run_id": run.label, "tool": tool, "fp": fp,
                                   "view": approvalview.view(d["shown"], d["count"], cost),
                                   "status": "pending", "what": what, "why": why, "categories": cats,
                                   "created": now, "decided": None, "expires": now + APPROVAL_TTL}
                msg = (f"pending approval {aid}: {tool} needs human approval ({why}). Ask the user to approve it "
                       f"in Blackwall's Agent tab; then call the same tool again with the same arguments. "
                       f"Nothing was sent.")
                return "pending", _refuse(428, msg, approval_id=aid, status="pending"), msg, aid
        # allowed: charge
        run.requests += cost
        if d["job"]:
            run.starting += 1
        return "allowed", None, None, approval_id


def _nothing_sent(tool: str, status_code: int, detail: Any) -> bool:
    """Did the engine refuse the call before any request went out, so its charge is given back? Certain only: 403 /
    404 (scope, an unknown id) and a job's 400 always come first. ``send_request`` / ``exploit_server`` had their
    arguments checked in ``describe``, so their 400 can follow a sent request (an answer the engine could not read),
    like the app-wide "invalid URL" 400 and "integer out of range" 422. When in doubt the charge stays."""
    if status_code == 400:
        return tool not in ("send_request", "exploit_server") and not str(detail or "").startswith("invalid URL")
    return status_code in (403, 404)


async def handle(request, call_next, key: str, label: str = ""):
    """Policy gate for one agent call; the app's middleware calls this instead of ``call_next``.
    ``key`` is the token's budget key; ``label`` (the run header) only names the call in the audit log."""
    from fastapi.responses import Response
    method, path = request.method.upper(), request.url.path
    t0 = time.time()
    label = label or key
    run = get_run(key, label)
    current.set((key, label))
    from blackwall import hostguard
    hostguard.begin_call()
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
    if tool.endswith("_cancel"):
        m = _CANCEL_ID.fullmatch(path.rstrip("/"))
        jid = next((g for g in (m.groups() if m else ()) if g), "")
        if jid not in run.owned:                    # an agent stops only the jobs its own token started
            run.blocked += 1
            msg = "An agent token may cancel only the jobs it started itself. Nothing was cancelled."
            row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
                   "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 403}
            await asyncio.to_thread(_audit_insert, row)
            return _refuse(403, msg)
    if tool in ("target_job", "target_job_cancel"):
        m = _TARGET_JOB_ID.fullmatch(path.rstrip("/"))
        if not m or run.owned.get(m.group(1)) != "target":    # someone else's job and an unknown id: same answer
            run.blocked += 1
            msg = "An agent token may read or cancel only the crawl / discovery jobs it started itself."
            row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
                   "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 403}
            await asyncio.to_thread(_audit_insert, row)
            return _refuse(403, msg)
    if tool in _READ_JOB_TOOLS:
        m = _READ_JOB_ID.fullmatch(path.rstrip("/"))
        jid = next((g for g in (m.groups() if m else ()) if g), "")
        if jid not in run.owned:                    # someone else's job and an unknown id: same answer
            run.blocked += 1
            msg = "An agent token may read only the jobs it started itself."
            row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
                   "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 403}
            await asyncio.to_thread(_audit_insert, row)
            return _refuse(403, msg)
    try:
        d = await asyncio.to_thread(describe, tool, method, path, request.url.query, body)
    except BadArgs as exc:
        run.blocked += 1
        msg = f"Invalid argument: {exc}. Nothing was sent."
        row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
               "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 400}
        await asyncio.to_thread(_audit_insert, row)
        return _refuse(400, msg)
    fp = fingerprint(method, path, body, d.get("canon"))
    charged_at = time.time()
    decision, refusal, reason, approval_id = _decide(run, tool, d, fp)
    row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
           "summary": {**d["summary"], "token": key, **({"categories": d["categories"]} if d["categories"] else {})},
           "decision": decision, "reason": reason, "approval_id": approval_id,
           "requests": d["cost"] if decision == "allowed" else 0}
    if refusal is not None:
        row["status"] = refusal.status_code
        await asyncio.to_thread(_audit_insert, row)
        return refusal
    try:
        row_id = await asyncio.to_thread(_audit_insert, row) if not quiet else None
    except BaseException:           # no audit row: nothing is sent, so the charge, the job slot and the approval go back
        refund(key, d["cost"], charged_at)
        with _lock:
            if d["job"]:
                run.starting -= 1
            used = _approvals.get(approval_id or "")
            if used and used["status"] == "used":
                used["status"] = "approved"
        raise
    authz_judged.set(d.get("authz_judged"))
    try:
        resp = await call_next(request)
        if resp.status_code >= 400 or d["job"] or tool == "find_subdomains":
            chunks = [c async for c in resp.body_iterator]          # small JSON; needed to read job id / reason
            data = b"".join(c if isinstance(c, bytes) else c.encode() for c in chunks)
            resp = Response(content=data, status_code=resp.status_code, headers=dict(resp.headers),
                            media_type=resp.media_type)
            resp.headers["content-length"] = str(len(data))
        else:
            data = b""
    except BaseException:           # requests may have gone out: the charge stays
        with _lock:
            if d["job"]:
                run.starting -= 1
        raise
    final, why = "allowed", None
    late: dict[str, str] = {}       # a job that started although its token ended meanwhile
    with _lock:
        if d["job"]:
            run.starting -= 1
        # find_subdomains is not a target job, but only its owner reads it
        kind = _JOB_TOOLS[tool] if d["job"] else "tool" if tool == "find_subdomains" else None
        jid = str(_json(data).get("job_id") or "") if kind and resp.status_code < 400 else ""
        if jid and run.id in _ended:
            late[jid] = kind
        elif jid:
            if d["job"]:
                run.jobs.append((kind, jid))
            run.owned[jid] = kind
            while len(run.owned) > MAX_OWNED:
                run.owned.pop(next(iter(run.owned)))
    if late:
        _cancel(key, late)
        why = "the agent token ended while this job was starting: the job was cancelled"
    if resp.status_code >= 400 and _nothing_sent(tool, resp.status_code, _json(data).get("detail")):
        refund(key, d["cost"], charged_at)
        row["requests"] = 0
    if resp.status_code == 403:
        final = "blocked-scope"
        why = redact(_json(data).get("detail", "forbidden by engine (scope)"), 300)
    elif resp.status_code >= 400:
        why = redact(_json(data).get("detail", f"HTTP {resp.status_code}"), 300)
    if row_id is None and final != "allowed":
        row_id = await asyncio.to_thread(_audit_insert, row)
    if row_id is not None:
        await asyncio.to_thread(_audit_update, row_id, final, why, resp.status_code, row["requests"])
    return resp
