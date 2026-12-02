"""Protection for Blackwall's local HTTP API.

The API binds to 127.0.0.1, but a web page in any browser on the same machine
can still reach it (DNS rebinding, cross-site form posts). Three layers stop that:

* Host allow-list — a rebinding page sends its own name in ``Host`` and is refused.
* Origin / Sec-Fetch-Site check on state-changing requests (CSRF).
* Per-launch API token — required on every ``/api`` call, sent either as the
  ``bw_token`` cookie (set when the UI page loads; HttpOnly, SameSite=Strict) or
  the ``X-Blackwall-Token`` header (MCP and other local clients).

The token is regenerated at every launch and written next to the DB in
``blackwall_token`` (mode 0600) so local clients like the MCP server can read it;
``BLACKWALL_API_TOKEN`` overrides it.
"""
from __future__ import annotations

import hmac
import os
import secrets
from pathlib import Path
from typing import Iterable, Optional

from blackwall import config

TOKEN_COOKIE = "bw_token"
TOKEN_HEADER = "x-blackwall-token"
TOKEN_PATH = Path(os.environ.get("BLACKWALL_TOKEN_FILE", config.CONFIG_PATH.parent / "blackwall_token"))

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


def read_token_file() -> str:
    """For local clients (MCP): the running instance's token."""
    env = os.environ.get("BLACKWALL_API_TOKEN")
    if env:
        return env
    try:
        return TOKEN_PATH.read_text().strip()
    except OSError:
        return ""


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
        supplied = headers.get(TOKEN_HEADER) or cookies.get(TOKEN_COOKIE, "")
        if not token_ok(supplied):
            return 401, "Missing or invalid Blackwall API token"
    return None
