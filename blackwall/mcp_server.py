#!/usr/bin/env python3
"""Blackwall MCP server.

Lets MCP clients such as Claude Code / Claude Desktop use Blackwall's tools as
tool calls. This server works by making requests to a RUNNING Blackwall instance's
HTTP API (default http://127.0.0.1:8000); it does not modify Blackwall's own code.

Run (usually started by the MCP client):
    blackwall-mcp                 (installed)   or   .venv/bin/python mcp_server.py (checkout)

Environment variables:
    BLACKWALL_URL            Blackwall HTTP API root (default http://127.0.0.1:8000)
    BLACKWALL_AGENT_RUN      label of this agent run (default: random per MCP process), shown in
                             the audit log; on the shared agent token it also keeps the runs' flows
                             and findings apart. The budget (requests, time, concurrent jobs) and the
                             approvals belong to the agent token, not to this id.
    BLACKWALL_AGENT_TOKEN    agent token (default: the engine's blackwall_agent_token file). With
                             it every call goes through the engine's agent policy and cannot touch
                             scope, policy or approvals.
    BLACKWALL_ALLOWED_HOSTS  allowed target hosts for every tool that sends to a target
                             (comma/space separated). If empty, they are refused.
                             Wildcards like "*.example.com" are supported.
                             Special value ``@scope`` (exactly, opt-in): follow the RUNNING engine's
                             scope instead of a static list, for a globally registered server that
                             serves programs with different scopes. At every call the engine's
                             scope is read (GET /api/scope); a host is allowed only if scope is
                             enabled, its allow-list is non-empty and the host is in scope by the
                             engine's own rules (excluded_hosts win). Engine unreachable or scope
                             off/empty -> everything is refused (fail closed).
    BLACKWALL_WATCH_TARGET   the one target URL of an unattended run (set by ``blackwall hunt``): the
                             tools say when it stopped answering. Empty: nothing is watched.
"""
from __future__ import annotations

import hmac
import os
from typing import Optional

from mcp.server.transport_security import TransportSecuritySettings

from blackwall.mcp_tools.app import mcp

# The tools and their helpers live in blackwall/mcp_tools/; importing it registers every tool. The names below stay
# readable as ``mcp_server.<name>``. A test that replaces a name patches the module that uses it: a patch here changes
# nothing there. Not re-exported, so that an old patch fails: ``_client``, ``_raise_for``, ``_check_blackwall_running``,
# ``_require_allowed`` (mcp_tools/engine.py), ``_ab``, ``_ab_guard`` (mcp_tools/browser.py).
from blackwall.mcp_tools.app import (  # noqa: F401
    _BlackwallMCP, _KeepStrings, _RefusedRuntime, _RefusedValue, _admits_str,
)
from blackwall.mcp_tools.engine import (  # noqa: F401
    BASE_URL, HTTP_TIMEOUT, RUN_ID, SCOPE_MODE, _allowed_hosts, _engine_scope, _host_allowed, _job_id_ok, _origin,
    _poll_job, _scope_mode, _scope_refusal, _url_host,
)
from blackwall.mcp_tools.render import (  # noqa: F401
    FILE_PREVIEW_BYTES, MASK, MAX_BODY_CHARS, PASSWORD_FIELDS, SET_COOKIE_HEADERS, _BINARY_CT, _BINARY_MAGIC,
    _COOKIE_SPLIT, _TEXT_CT, _agent_body, _binary_label, _bytes_preview, _clip, _codec, _ct_param, _decode_text,
    _is_password_field, _looks_binary, _mask_cookie_value, _mask_header_urls, _mask_passwords, _mask_rows_url,
    _mask_set_cookies, _mask_url_fields, _multipart_text,
)
from blackwall.mcp_tools.history import (  # noqa: F401
    FLOW_PARTS, get_agent_status, get_coverage, get_flow, get_history, get_ws_messages,
)
from blackwall.mcp_tools.send import (  # noqa: F401
    _header, _header_pairs, _response_header_filter, _session_from_flow, send_request,
)
from blackwall.mcp_tools.intruder import (  # noqa: F401
    INTRUDER_MAX_CHARS, INTRUDER_MAX_ROWS, _host_from_request_text, _intruder_rows, _parse_target, _payload_sources,
    run_intruder,
)
from blackwall.mcp_tools.race import run_race  # noqa: F401
from blackwall.mcp_tools.raw import send_raw  # noqa: F401
from blackwall.mcp_tools.authz import _authz_compact, get_authz_job, run_authz  # noqa: F401
from blackwall.mcp_tools.crafting import (  # noqa: F401
    check_oast, decode, exploit_server, jwt_decode, jwt_sign, serialized_build, serialized_read,
)
from blackwall.mcp_tools.findings import (  # noqa: F401
    _FINDING_LIST_KEYS, _finding_row, list_findings, record_finding, retest_finding, verify_finding,
)
from blackwall.mcp_tools.browser import (  # noqa: F401
    _AB_NOTE, browse_page, browser_click, browser_close, browser_eval, browser_forget, browser_key, browser_list, browser_nav,
    browser_open, browser_screenshot, browser_text, browser_type,
)
from blackwall.mcp_tools.discovery import (  # noqa: F401
    MAX_SITEMAP_NODES, MAX_TARGET_ROWS, _probe_compact, _source_errors, _start_target_job, _target_compact,
    cancel_target_job, crawl, discover_content, find_subdomains, get_probe_job, get_sitemap, get_target_job,
    probe_hosts,
)


def _parse_args(argv: list[str]) -> dict:
    """Resolve the transport selection from arguments + environment variables.

    Precedence: command-line argument > environment variable > default.
      transport: stdio (default) | http | streamable-http | sse
      --host / BLACKWALL_MCP_HOST  (default 127.0.0.1)
      --port / BLACKWALL_MCP_PORT  (default 9000)
      --path / BLACKWALL_MCP_PATH  (default /mcp)
    Shortcut: `mcp_server.py http` or `mcp_server.py sse`.
    """
    import argparse

    p = argparse.ArgumentParser(description="Blackwall MCP server")
    p.add_argument(
        "transport", nargs="?",
        default=os.environ.get("BLACKWALL_MCP_TRANSPORT", "stdio"),
        help="stdio | http | streamable-http | sse (default: stdio)",
    )
    p.add_argument("--transport", dest="transport_opt", default=None)
    p.add_argument("--host", default=os.environ.get("BLACKWALL_MCP_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("BLACKWALL_MCP_PORT", "9000")))
    p.add_argument("--path", default=os.environ.get("BLACKWALL_MCP_PATH", "/mcp"))
    ns = p.parse_args(argv)
    transport = (ns.transport_opt or ns.transport or "stdio").lower()
    if transport == "http":           # convenience: http -> streamable-http
        transport = "streamable-http"
    return {"transport": transport, "host": ns.host, "port": ns.port, "path": ns.path}


def main(argv: Optional[list[str]] = None) -> None:
    import sys

    cfg = _parse_args(sys.argv[1:] if argv is None else argv)
    transport = cfg["transport"]

    if transport == "stdio":
        # Classic mode started by command (MCP Inspector and Claude Desktop).
        mcp.run(transport="stdio")
        return
    if transport not in ("streamable-http", "sse"):
        raise SystemExit(f"Unknown transport: {transport} (stdio | http | streamable-http | sse)")
    _run_http(transport, cfg)


def _run_http(transport: str, cfg: dict) -> None:
    """HTTP/SSE transport with DNS-rebinding protection and an optional bearer token.

    Binding to a non-loopback address needs BLACKWALL_MCP_ALLOW_REMOTE=1 *and*
    BLACKWALL_MCP_TOKEN (clients send ``Authorization: Bearer <token>``). Clients may only name loopback, the
    bound address or a host in BLACKWALL_MCP_EXTRA_HOSTS (comma-separated; an IPv6 address in brackets).
    """
    import sys

    import uvicorn

    host = cfg["host"]
    bearer = os.environ.get("BLACKWALL_MCP_TOKEN", "")
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if not loopback and (os.environ.get("BLACKWALL_MCP_ALLOW_REMOTE") != "1" or not bearer):
        raise SystemExit("Refusing to bind MCP to a non-loopback address without "
                         "BLACKWALL_MCP_ALLOW_REMOTE=1 and BLACKWALL_MCP_TOKEN.")
    extra = [h.strip() for h in os.environ.get("BLACKWALL_MCP_EXTRA_HOSTS", "").split(",") if h.strip()]
    names = ["127.0.0.1", "localhost", "[::1]"] + ([host] if not loopback else []) + extra
    if host in ("0.0.0.0", "::", "") and not extra:
        print("Blackwall MCP: listening on every address, but only requests for 127.0.0.1 / localhost pass the Host "
              "check. Set BLACKWALL_MCP_EXTRA_HOSTS to the name or address clients use (e.g. 192.168.1.20), or give "
              "that address as --host.", file=sys.stderr, flush=True)
    sec = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[f"{n}:*" for n in names] + names,
        allowed_origins=[f"{sch}://{n}:*" for n in names for sch in ("http", "https")],
    )
    if transport == "streamable-http":
        app = mcp.streamable_http_app(streamable_http_path=cfg["path"], transport_security=sec, host=host)
    else:
        app = mcp.sse_app(sse_path=cfg["path"], transport_security=sec, host=host)
    if bearer:
        app = _BearerGuard(app, bearer)
    print(f"Blackwall MCP ({transport}) → http://{host}:{cfg['port']}{cfg['path']}"
          f"{' [bearer token required]' if bearer else ''}", file=sys.stderr, flush=True)
    uvicorn.run(app, host=host, port=cfg["port"], log_level="warning")


class _BearerGuard:
    """Tiny ASGI wrapper: every HTTP request must carry the bearer token."""

    def __init__(self, app, token: str) -> None:
        self.app, self.token = app, token

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            auth = dict(scope.get("headers") or []).get(b"authorization", b"").decode("latin-1")
            if not (auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], self.token)):
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": b"unauthorized"})
                return
        await self.app(scope, receive, send)

if __name__ == "__main__":
    main()
