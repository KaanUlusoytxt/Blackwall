"""Talking to the running engine, and which targets a tool may name: the HTTP client, error texts, the static allow-list
and ``@scope``, jobs.

The tool modules call ``_client``, ``_raise_for``, ``_check_blackwall_running`` and ``_require_allowed`` as
``engine.<name>``, never through a from-import: tests replace these four here, and an imported copy would not follow."""
from __future__ import annotations

import os
import secrets
from typing import Any, Optional

import httpx

from blackwall import security
from blackwall.mcp_tools.app import _RefusedValue

BASE_URL = os.environ.get("BLACKWALL_URL", "http://127.0.0.1:8000").rstrip("/")
HTTP_TIMEOUT = float(os.environ.get("BLACKWALL_MCP_TIMEOUT", "150"))
# Label of this agent run (audit log; on the shared token also the owner of flows and findings). Budget and approvals
# belong to the agent token.
RUN_ID = os.environ.get("BLACKWALL_AGENT_RUN", "").strip() or f"mcp-{secrets.token_hex(4)}"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
SCOPE_MODE = "@scope"
NO_HOST = "The target is not a valid URL with a host (check the host name and the port); nothing was sent."


def _allowed_hosts() -> list[str]:
    from blackwall import config
    raw = os.environ.get("BLACKWALL_ALLOWED_HOSTS", "")
    return [config.canon_entry(h) for h in raw.replace(",", " ").split() if h.strip()]


def _scope_mode() -> bool:
    """BLACKWALL_ALLOWED_HOSTS is exactly ``@scope``: the engine's scope is the allow-list."""
    return os.environ.get("BLACKWALL_ALLOWED_HOSTS", "").strip() == SCOPE_MODE


def _engine_scope() -> Optional[dict]:
    """The running engine's scope config (GET /api/scope), or None when it cannot be read. RuntimeError with the
    engine's own reason when it refuses the agent (token revoked, time or request budget used up)."""
    try:
        with _client() as c:
            r = c.get("/api/scope")
        d = r.json() if r.is_success else None
    except Exception:  # noqa: BLE001 — unreachable / bad answer: the caller fails closed
        return None
    if r.status_code in (401, 429):
        _raise_for(r)
    return d if isinstance(d, dict) else None


def _scope_refusal(host: str, scope: Optional[dict]) -> Optional[str]:
    """Why @scope mode refuses ``host`` (None = allowed). Fail closed on every doubt."""
    from blackwall import config
    if scope is None:
        return ("BLACKWALL_ALLOWED_HOSTS=@scope but the engine's scope could not be read from "
                f"{BASE_URL}/api/scope — refusing (fail closed).")
    if not scope.get("scope_enabled") or not scope.get("allowed_hosts"):
        return ("BLACKWALL_ALLOWED_HOSTS=@scope but the engine's scope is off or empty — refusing. "
                "Define the program's scope in Blackwall's Scope tab first.")
    host = (host or "").lower()
    if not host:
        return NO_HOST
    if not config.host_in_scope(host, scope):
        return f"'{host}' is out of the engine's scope{config.out_of_scope_note(host, scope)}."
    return None


def _host_allowed(host: str, scope: Optional[dict] = None) -> bool:
    from blackwall import config
    host = config.canon_host(host)          # one spelling (IDNA) for the allow-list too; "" = refused
    if not host:
        return False
    if _scope_mode():
        return _scope_refusal(host, scope if scope is not None else _engine_scope()) is None
    for entry in _allowed_hosts():
        if entry == host:
            return True
        if entry.startswith("*.") and host.endswith(entry[1:]):
            return True
    return False


class _OutOfScope(ValueError):
    """The host is outside the allow-list or the engine's scope (not: a scope that is off or could not be read)."""


def _require_allowed(host: str) -> None:
    """Raise if the allow-list is empty or the host is not in it."""
    if _scope_mode():
        scope = _engine_scope()
        reason = _scope_refusal(host, scope)
        if reason:
            raise (_OutOfScope if _scope_excludes(host, scope) else ValueError)(reason)
        return
    allowed = _allowed_hosts()
    if not allowed:
        raise ValueError(
            "BLACKWALL_ALLOWED_HOSTS is not set — for safety no target is "
            "contacted. Set an allowed host first, e.g. "
            "BLACKWALL_ALLOWED_HOSTS=\"0a12.web-security-academy.net\"."
        )
    if not host:
        raise ValueError(NO_HOST)
    if not _host_allowed(host):
        raise _OutOfScope(
            f"'{host}' is not in the allow-list. Allowed: {', '.join(allowed)}. "
            f"Add the target to BLACKWALL_ALLOWED_HOSTS to prevent accidental attacks."
        )
    from blackwall import config
    if not config.host_in_scope(host):
        raise _OutOfScope(f"'{host}' is out of scope in Blackwall's Scope tab (excluded or not allowed)"
                          f"{config.out_of_scope_note(host)}.")


def _scope_excludes(host: str, scope: Optional[dict]) -> bool:
    from blackwall import config
    return bool(host and scope and scope.get("scope_enabled") and scope.get("allowed_hosts")
                and not config.host_in_scope(host.lower(), scope))


def _report_out_of_scope(method: str, url: str) -> None:
    """Let the engine refuse the same address too, so that its audit log and the agent's map show the attempt. Only
    when the engine's own scope refuses it as well (it would send the request otherwise); no header, body or stored
    cookie goes along. Never raises: the caller's own error, or the response it already has, must stay."""
    try:
        if _scope_excludes(_url_host(url), _engine_scope()):
            with _client() as c:
                c.post("/api/repeater/send", json={"method": method, "url": url, "use_jar": False})
    except (httpx.HTTPError, RuntimeError, ValueError):
        pass


def _url_host(url: str) -> str:
    """Host as httpx (the sender) will see it — one parser for check and use."""
    try:
        return httpx.URL(url).host or ""
    except Exception:  # noqa: BLE001
        return ""


def _origin(url: str) -> tuple[str, str, Optional[int]]:
    """(scheme, host, port) of a URL, default port filled in; ("", "", None) if it does not parse."""
    try:
        u = httpx.URL(url)
        scheme = (u.scheme or "").lower()
        return scheme, (u.host or "").lower(), u.port or {"http": 80, "https": 443}.get(scheme)
    except Exception:  # noqa: BLE001 - reading the host of http://xn--/ raises too
        return "", "", None


_accounts_told: set[str] = set()        # a hunt's accounts that the agent knows to be logged out


def _with_account_state(out: dict, data: Any) -> dict:
    """``out``, the result of a tool, with the ``account_state`` of the engine's answer ``data``: once for each account, as every
    later use of it is refused with the same words."""
    new = {k: v for k, v in (data.get("account_state") or {}).items() if k not in _accounts_told} if isinstance(data, dict) else {}
    _accounts_told.update(new)
    return {"account_state": new, **out} if new else out


def _client() -> httpx.Client:
    # lang=en cookie -> Blackwall returns English error messages (for the MCP client).
    # The per-launch AGENT token (blackwall_agent_token / BLACKWALL_AGENT_TOKEN) is used: the engine
    # applies the agent policy (budget, approval, audit) to it and refuses scope/policy/approval
    # endpoints. Only an engine without agent tokens (older version) falls back to the API token.
    token = security.read_agent_token_file() or security.read_token_file()
    # trust_env=False: HTTP_PROXY / ALL_PROXY are for the internet; httpx would send the calls to the local
    # engine, token included, through that proxy too (it has no built-in exception for localhost).
    return httpx.Client(base_url=BASE_URL, timeout=HTTP_TIMEOUT, trust_env=False, cookies={"lang": "en"},
                        headers={"X-Blackwall-Token": token, "X-Blackwall-Agent-Run": RUN_ID})


def _raise_for(resp: httpx.Response) -> None:
    if resp.is_success:
        return
    detail = resp.text
    try:
        body = resp.json()
        detail = body.get("detail", detail)
        if body.get("status") == "pending" and body.get("approval_id"):
            # engine agent policy: a human must approve; nothing was sent
            raise RuntimeError(f"{detail} (approval_id={body['approval_id']})")
    except RuntimeError:
        raise
    except Exception:
        pass
    raise RuntimeError(f"Blackwall API {resp.status_code}: {detail}")


def _check_blackwall_running() -> None:
    try:
        with _client() as c:
            c.get("/api/flows", params={"limit": 1})
    except httpx.ConnectError:
        raise RuntimeError(
            f"Cannot reach the Blackwall API at {BASE_URL}. Start Blackwall first "
            f"(python app.py or ./run.sh)."
        )


def _poll_job(c: httpx.Client, path: str, timeout: float) -> dict:
    """Poll a Blackwall background job until it stops running or ``timeout`` passes."""
    import time
    end = time.monotonic() + max(1.0, timeout)
    while True:
        r = c.get(path)
        _raise_for(r)
        job = r.json()
        if job.get("state") != "running" or time.monotonic() >= end:
            return job
        time.sleep(0.7)


def _job_id_ok(job_id: str, what: str) -> str:
    if not job_id or len(job_id) > 64 or not all(ch.isalnum() or ch in "-_" for ch in job_id):
        raise _RefusedValue(f"job_id must be the job_id {what} returned")    # it goes into the URL path
    return job_id
