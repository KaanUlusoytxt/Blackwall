"""Protection for Blackwall's local HTTP API.

The API binds to 127.0.0.1, but a web page in any browser on the same machine
can still reach it (DNS rebinding, cross-site form posts). Three layers stop that:

* Host allow-list — a rebinding page sends its own name in ``Host`` and is refused.
* Origin / Sec-Fetch-Site check on state-changing requests (CSRF).
* Per-launch API token — required on every ``/api`` call, sent either as the
  ``bw_token`` cookie (HttpOnly, SameSite=Strict; set only by ``GET /login?launch=<one-time
  secret>``, never by a plain ``GET /``) or the ``X-Blackwall-Token`` header (MCP and other
  local clients).

The token is regenerated at every launch and written next to the DB in
``blackwall_token`` (mode 0600) so local clients like the MCP server can read it;
``BLACKWALL_API_TOKEN`` overrides it.

A second, per-launch AGENT token (``blackwall_agent_token``, 0600; ``BLACKWALL_AGENT_TOKEN``
overrides) is what the MCP server uses. Calls made with it are always subject to the agent
policy (blackwall/agentpolicy.py) and may only reach the endpoints an agent needs: it can
neither change scope/policy nor approve anything. It is accepted in the header only, never as
the UI cookie. A human can mint further agent tokens (``mint_agent_token``), each with its own
budget: the budget key is the token's identity (``agent_identity``), never a client-chosen run id.
"""
from __future__ import annotations

import hmac
import os
import hashlib
import secrets
import threading
import time
from pathlib import Path
from typing import Iterable, Optional

from blackwall import config

TOKEN_COOKIE = "bw_token"
TOKEN_HEADER = "x-blackwall-token"
TOKEN_PATH = Path(os.environ.get("BLACKWALL_TOKEN_FILE", config.CONFIG_PATH.parent / "blackwall_token"))

AGENT_TOKEN_PATH = Path(os.environ.get("BLACKWALL_AGENT_TOKEN_FILE", config.CONFIG_PATH.parent / "blackwall_agent_token"))

# The cage relays the caged process's engine connections from this source address (Linux loopback is
# 127.0.0.0/8). The engine treats such a peer as caged: agent token only, never the UI token cookie.
CAGE_SOURCE_IP = "127.0.0.2"

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}

_token: Optional[str] = None
_agent_token: Optional[str] = None

# Budget keys (what agentpolicy meters): the agent token IS the identity, a run id is only a label.
MAIN_AGENT_KEY = "agent-token"        # the launch's own agent token (blackwall_agent_token)
HUMAN_AS_AGENT_KEY = "human-token"    # the human token + run header (a tool acting for the human, but policed)
MAX_MINTED = 32                       # per-run agent tokens alive at once
_minted: dict[str, dict] = {}         # sha256(token) -> {id, label, created}
_minted_lock = threading.Lock()


def init_token() -> str:
    """Create this launch's token (or take it from the environment) and publish it."""
    global _token
    _token = os.environ.get("BLACKWALL_API_TOKEN") or secrets.token_urlsafe(32)
    try:
        TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(_token)
        os.chmod(TOKEN_PATH, 0o600)
    except OSError:
        pass  # env-provided token still works
    return _token


def token() -> str:
    return _token or init_token()


def init_agent_token() -> str:
    """Create this launch's agent token (or take it from the environment) and publish it."""
    global _agent_token
    _agent_token = os.environ.get("BLACKWALL_AGENT_TOKEN") or secrets.token_urlsafe(32)
    try:
        AGENT_TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(AGENT_TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(_agent_token)
        os.chmod(AGENT_TOKEN_PATH, 0o600)
    except OSError:
        pass
    return _agent_token


def agent_token() -> str:
    return _agent_token or init_agent_token()


def read_agent_token_file() -> str:
    """For the MCP server: the running instance's agent token ('' when there is none)."""
    env = os.environ.get("BLACKWALL_AGENT_TOKEN")
    if env:
        return env
    try:
        return AGENT_TOKEN_PATH.read_text().strip()
    except OSError:
        return ""


def read_token_file() -> str:
    """For local clients (MCP): the running instance's token."""
    env = os.environ.get("BLACKWALL_API_TOKEN")
    if env:
        return env
    try:
        return TOKEN_PATH.read_text().strip()
    except OSError:
        return ""


# -- launch secret: how a browser / the desktop window obtains the UI cookie ----------------------
# The human token is never served to an unauthenticated ``GET /``. The launcher gets a one-time
# secret (printed as a login URL, or loaded by the desktop window) and the engine swaps it for the
# cookie once: ``GET /login?launch=<secret>``. In memory only; a used or unknown secret is refused.
MAX_LAUNCH_SECRETS = 8
_launch: dict[str, float] = {}
_launch_lock = threading.Lock()
_LAUNCH_TTL = 24 * 3600


def new_launch_secret() -> str:
    with _launch_lock:
        now = time.time()
        for k in [k for k, t in _launch.items() if now - t > _LAUNCH_TTL]:
            del _launch[k]
        while len(_launch) >= MAX_LAUNCH_SECRETS:
            del _launch[min(_launch, key=_launch.get)]
        sec = secrets.token_urlsafe(24)
        _launch[sec] = now
        return sec


def consume_launch_secret(supplied: str) -> bool:
    """True once for a live secret (constant-time compare against all of them), then never again."""
    if not supplied:
        return False
    with _launch_lock:
        found = None
        for k, t in _launch.items():
            if hmac.compare_digest(supplied.encode(), k.encode()) and time.time() - t <= _LAUNCH_TTL:
                found = k
        if found is None:
            return False
        del _launch[found]
        return True


def login_url(base: str) -> str:
    return f"{base.rstrip('/')}/login?launch={new_launch_secret()}"


def hostname(host_header: str) -> str:
    h = (host_header or "").strip().lower()
    if h.startswith("["):
        return h[: h.find("]") + 1] if "]" in h else h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def host_allowed(host_header: str, extra: Iterable[str] = ()) -> bool:
    name = hostname(host_header)
    return bool(name) and (name in LOCAL_HOSTS or name in {e.lower() for e in extra})


def origin_allowed(origin: str, extra: Iterable[str] = ()) -> bool:
    if not origin or origin == "null":
        return False
    rest = origin.split("://", 1)
    if len(rest) != 2 or rest[0] not in ("http", "https"):
        return False
    return host_allowed(rest[1].split("/", 1)[0], extra)


def token_ok(supplied: str) -> bool:
    return bool(supplied) and hmac.compare_digest(supplied.encode(), token().encode())


def _digest(supplied: str) -> str:
    return hashlib.sha256(supplied.encode()).hexdigest()


def agent_token_ok(supplied: str) -> bool:
    """The launch's agent token or a per-run token minted by a human (``mint_agent_token``)."""
    if not supplied:
        return False
    if hmac.compare_digest(supplied.encode(), agent_token().encode()):
        return True
    return _digest(supplied) in _minted


def mint_agent_token(label: str = "") -> dict:
    """A fresh agent token with its OWN budget / approvals (human-only API). Returns
    {id, label, token, created}; the token is shown once and never stored in clear."""
    label = (label or "").strip()[:64]
    with _minted_lock:
        if len(_minted) >= MAX_MINTED:
            raise ValueError(f"at most {MAX_MINTED} per-run agent tokens at once; revoke one first")
        tok = secrets.token_urlsafe(32)
        tid = "run-" + secrets.token_hex(4)
        _minted[_digest(tok)] = {"id": tid, "label": label or tid, "created": time.time()}
    return {"id": tid, "label": label or tid, "token": tok, "created": _minted[_digest(tok)]["created"]}


def list_minted() -> list[dict]:
    with _minted_lock:
        return sorted((dict(v) for v in _minted.values()), key=lambda v: v["created"])


def revoke_minted(token_id: str) -> bool:
    with _minted_lock:
        for h, v in list(_minted.items()):
            if v["id"] == token_id:
                del _minted[h]
                return True
    return False


def agent_identity(headers: dict) -> tuple[str, str]:
    """(budget key, label) of an agent call: derived from the TOKEN, never from a client-chosen
    header. Minted token -> its own key and label; the launch agent token -> one shared key; the
    human token + run header -> one key of its own."""
    supplied = headers.get(TOKEN_HEADER) or ""
    if supplied and not hmac.compare_digest(supplied.encode(), agent_token().encode()):
        with _minted_lock:
            m = _minted.get(_digest(supplied))
        if m:
            return m["id"], m["label"]
        if token_ok(supplied):
            return HUMAN_AS_AGENT_KEY, HUMAN_AS_AGENT_KEY
    return MAIN_AGENT_KEY, MAIN_AGENT_KEY


def is_caged(client_host: Optional[str]) -> bool:
    return client_host == CAGE_SOURCE_IP


def principal(headers: dict, cookies: dict) -> str:
    """'agent' | 'human' | '' (unauthenticated). ``headers`` keys lower-case.

    Agent = the agent token, or any token plus the ``X-Blackwall-Agent-Run`` header (the run id
    marks a call as made by an agent). A human token without that header is a human (UI) call.
    """
    supplied = headers.get(TOKEN_HEADER)
    if supplied:
        if agent_token_ok(supplied):
            return "agent"
        if token_ok(supplied):
            return "agent" if headers.get("x-blackwall-agent-run") else "human"
        return ""
    return "human" if token_ok(cookies.get(TOKEN_COOKIE, "")) else ""


def check_request(method: str, path: str, headers: dict, cookies: dict,
                  extra_hosts: Iterable[str] = (), require_token_prefix: str = "/api") -> Optional[tuple[int, str]]:
    """Return (status, reason) when the request must be refused, else None.

    ``headers`` keys must be lower-case.
    """
    if not host_allowed(headers.get("host", ""), extra_hosts):
        return 421, "Host not allowed"
    if method.upper() not in SAFE_METHODS:
        if headers.get("sec-fetch-site") == "cross-site":
            return 403, "Cross-site request refused"
        origin = headers.get("origin")
        if origin is not None and not origin_allowed(origin, extra_hosts):
            return 403, "Origin not allowed"
    if require_token_prefix and path.startswith(require_token_prefix):
        if not principal(headers, cookies):
            return 401, "Missing or invalid Blackwall API token"
    return None
