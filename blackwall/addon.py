"""mitmproxy addon: writes HTTP(S) flows and WebSocket messages to SQLite.

Usage:
    mitmdump -s blackwall/addon.py

- HTTP requests/responses go to the `flows` table (response/error hooks).
- WebSocket connections go to `ws_flows`, messages to `ws_messages`.
- The `ws_inject` queue: the web process enqueues an injection request; this
  addon actually sends it to the live connection via the `inject.websocket` command.
- Intercept: matching requests/responses are held (mitmproxy intercept/resume),
  queued in `intercepts`, and released when the web UI forwards (optionally
  edited) or drops them.

HTTP/2 proxy capture is out of scope.
"""
from __future__ import annotations

import asyncio
import os
from collections import OrderedDict
import sqlite3
import time
from typing import Optional

from mitmproxy import ctx, http
from mitmproxy.connection import ConnectionState
from mitmproxy.http import Headers
from mitmproxy.addons.next_layer import NeedsMoreData, NextLayer
from mitmproxy.net import encoding
from mitmproxy.proxy.layer import NextLayer as NextLayer_
from mitmproxy.net.tls import starts_like_tls_record
from mitmproxy.proxy import layers
from mitmproxy.proxy.layers.http import HTTPMode
from mitmproxy.proxy.mode_specs import ReverseMode

import json
import re
from urllib.parse import urlsplit

from blackwall import agentpolicy, config, db, dommon, hostguard, intercept, matchreplace, mitmfix, netcfg, netguard, plugins, session
from blackwall.plugin_api import Request as PRequest, Response as PResponse

mitmfix.apply()

DROPPED_REASON = "DROPPED (intercept)"
# Blackwall's own browser (JS crawler) marks its requests with this header so they are
# stored under their tool's name; the header is removed before the request goes out.
SOURCE_HEADER = "x-blackwall-source"
TOOL_SOURCES = {"crawler-js", "dom-scan", "scanner"}
# Answers that are streams by their type. Without a length they may never end: passed on as they arrive.
STREAM_TYPES = ("multipart/x-mixed-replace", "application/x-ndjson", "application/ndjson", "application/stream+json",
                "application/grpc")
# The agent browser (the AI-driven window) has its own proxy listener (AGENT_PROXY_PORT). Every
# flow that arrives on it is contained: never loopback or Blackwall's own UI, and only hosts of
# a defined strict scope (fail closed). No header is involved, so nothing can be missed.
# Its flows are stored with this source (never "proxy", never a tool tag a page could send), so History
# tells them from the human's traffic. No owner is written: the listener has no agent token.
AGENT_SOURCE = "agent-proxy"
# Blackwall's own UI cookie (security.TOKEN_COOKIE; not imported: security writes the token file on first use).
# A browser sends a host's cookies to EVERY port of that host, so a human who opened the UI at 127.0.0.1 and then
# browses another 127.0.0.1 service through the proxy would carry the human API token to that service and into
# History, where an agent with 127.0.0.1 in scope could read it. It is cut from every proxied request except one
# to Blackwall's own UI (which needs it; that flow is not stored either).
UI_COOKIE = "bw_token"


def strip_cookie(headers, name: str = UI_COOKIE) -> bool:
    """Remove every ``name=...`` piece from the Cookie header(s); the other pieces stay byte for byte. True if
    anything was removed (a Cookie header left empty is dropped)."""
    values = headers.get_all("cookie")
    if not any(name in v for v in values):
        return False
    kept, removed = [], False
    for v in values:
        pieces = v.split(";")
        rest = [p for p in pieces if p.split("=", 1)[0].strip() != name]
        removed |= len(rest) != len(pieces)
        joined = ";".join(rest).lstrip()
        if joined.strip():
            kept.append(joined)
    if removed:
        headers.set_all("cookie", kept)
    return removed


def _raw_headers(pairs) -> Headers:
    """Header text as mitmproxy gave it (or a rule / plugin wrote it) -> Headers; bytes that are not UTF-8 survive."""
    return Headers([(str(k).encode("utf-8", "surrogateescape"), str(v).encode("utf-8", "surrogateescape"))
                    for k, v in pairs])


def _shown_host(msg) -> Optional[bytes]:
    """HTTP/2 and HTTP/3 name the host in ``:authority``, not in a header. Intercept, rules and plugins get it as a
    Host line; ``_put_headers`` takes it back. None: nothing to add."""
    if isinstance(msg, http.Request) and (msg.is_http2 or msg.is_http3) and "host" not in msg.headers:
        return msg.data.authority or None
    return None


def _put_headers(msg, headers: Headers, shown: Optional[bytes]) -> None:
    """Set edited headers. ``shown``: what ``_shown_host`` gave before the edit. A changed or added Host becomes the
    ``:authority`` (both together are refused by servers); with the line deleted the old one stays."""
    if shown is not None:
        if msg.is_http2 or msg.is_http3:
            hosts = [v.strip() for k, v in headers.fields if k.lower() == b"host"]
            new = next((v for v in reversed(hosts) if v and v != shown), None)
            if new is not None:
                msg.data.authority = new
            headers = Headers([(k, v) for k, v in headers.fields if k.lower() != b"host"])
        else:
            msg.data.authority = b""        # the first line was changed to HTTP/1, where Host is a header
    msg.headers = headers


def _encode_body(msg, body: bytes) -> bytes:
    """``body`` in the Content-Encoding the message names; as it is when that is not one we can apply."""
    try:
        return encoding.encode(body, msg.headers.get("content-encoding", "").strip().lower() or "identity")
    except Exception:  # noqa: BLE001
        return body


def _set_body(msg, body: bytes, decoded_ok: bool) -> None:
    """An edited body, in the form ``_body_for_edit`` gave it."""
    msg.raw_content = _encode_body(msg, body) if decoded_ok else body
    if "transfer-encoding" not in msg.headers:
        msg.headers["content-length"] = str(len(msg.raw_content))


def _bodyless(flow: http.HTTPFlow) -> bool:
    """An answer that ends with its headers: bytes after them would be read as the next answer."""
    status = flow.response.status_code
    return flow.request.method.upper() == "HEAD" or status < 200 or status in (204, 304)


def _note(flow: http.HTTPFlow, text: str) -> None:
    """Told on the flow's History row: the proxy's own output is seen by nobody."""
    flow.metadata.setdefault("bw_notes", []).append(text)


class _StreamCopy:
    """``response.stream`` of a stream (server-sent events, camera pictures): every chunk goes to the client as it
    arrives, a bounded copy stays for History."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.cut = False
        self.project: Optional[str] = None  # the project open when the stream began (db.project_load)
        self.skipped: list[str] = []        # what could not act on the body because it was not held back
        self.bodyless = False               # a rule changed the status to one without a body: nothing is passed on

    def __call__(self, chunk: bytes) -> bytes | list:
        room = db.MAX_DECODED_BODY - len(self.data)
        self.data += chunk[:room]
        self.cut = self.cut or len(chunk) > room
        return [] if self.bodyless else chunk

    def note(self) -> Optional[str]:
        out = []
        if self.skipped:
            out.append("stream passed on as it arrived; not applied to its body: " + ", ".join(self.skipped))
        if self.cut:
            out.append(f"stream: only the first {db.MAX_DECODED_BODY} bytes are kept")
        return "; ".join(out) or None


class _MoreData(NextLayer_):
    """Holds a tunnel decision until more of the ClientHello is here. Leaving ``nextlayer.layer`` unset would not:
    mitmproxy's own addon then decides on the part that has arrived (a raw relay for one byte, interception for a
    ClientHello in two segments)."""
    MAX_PARTS = 50

    def __init__(self, before) -> None:
        super().__init__(before.context)
        self.parts = getattr(before, "parts", 0) + 1
        self.seen = len(before.data_client())

    def _ask(self):
        if len(self.data_client()) > self.seen:
            yield from super()._ask()


class BlackwallAddon:
    def __init__(self) -> None:
        db.init_db()
        # The addon runs on a single thread (mitmproxy event loop); one connection is enough.
        self.conn: sqlite3.Connection = db.connect()
        # Live WebSocket flows: flow.id -> flow (needed for injection)
        self.live_ws: dict[str, http.HTTPFlow] = {}
        self._running = False
        self._task: asyncio.Task | None = None
        self._started = time.time()     # WebSocket rows created before this belong to a previous run
        # Intercepted client connections seen so far: client conn id -> "host:port" (for dropping the
        # ones whose host is added to the pass-through list while they are open, see _drop_tunnels)
        self.tunnels: dict[str, str] = {}
        # Held intercepts: row id -> (flow, phase, original head, original body, encoding, decoded_ok)
        self.held: dict[int, tuple] = {}
        self._itask: asyncio.Task | None = None
        def sink(pid, level, msg, _conn=self.conn):
            db.plugin_log(_conn, "proxy", pid, level, msg)
        plugins.set_sink(sink, "proxy")
        try:
            db.intercept_expire_stale(self.conn)
        except Exception as exc:  # noqa: BLE001
            ctx.log.warn(f"Blackwall: intercept cleanup failed: {exc}")

    # -- HTTP ---------------------------------------------------------------
    @staticmethod
    def is_agent_flow(flow: http.HTTPFlow) -> bool:
        """Did the request come in on the agent browser's listener? (mode spec or local port)"""
        return BlackwallAddon._is_agent_conn(flow.client_conn)

    @staticmethod
    def _is_agent_conn(conn) -> bool:
        port = config.agent_listener_port()
        if port is None:
            return False
        if getattr(getattr(conn, "proxy_mode", None), "custom_listen_port", None) == port:
            return True
        sockname = getattr(conn, "sockname", None)
        return bool(sockname) and len(sockname) > 1 and sockname[1] == port

    @staticmethod
    def _agent_tunnel_source(host: str, port: int, cfg: Optional[dict] = None) -> Optional[str]:
        """Why the agent listener may open an uninspected tunnel to host:port: ``cage_allow_hosts``,
        ``network.passthrough`` (captcha / SSO / CDN), or None. Never to the model API: both refuse it."""
        cfg = cfg if cfg is not None else config.load()
        if config.cage_tunnel_allowed(host, port, cfg):
            return "cage_allow_hosts"
        if netcfg.passthrough_tunnel_allowed(host, port, cfg.get("network") or {}):
            return "network.passthrough"
        return None

    _refused_seen: "OrderedDict[str, float]" = OrderedDict()
    REFUSED_WINDOW = 30.0   # seconds: one History row per refused host:port in this window
    REFUSED_MEMORY = 256    # distinct host:port kept for that

    def _log_refused(self, host: str, port: int, error: str) -> None:
        """History row (source ``blocked``, method CONNECT) for a CONNECT / tunnel the agent listener
        refused, so a blank page in the agent browser has a visible cause. Repeats for the same
        host:port inside ``REFUSED_WINDOW`` are not written again."""
        key, now = f"{host}:{port}", time.monotonic()
        seen = self._refused_seen
        if now - seen.get(key, -1e9) < self.REFUSED_WINDOW:
            return
        seen[key] = now
        seen.move_to_end(key)
        while len(seen) > self.REFUSED_MEMORY:
            seen.popitem(last=False)
        try:
            db.insert_flow(self.conn, source="blocked", method="CONNECT", scheme="https", host=host, port=port,
                           path="", url=f"{host}:{port}", http_version="HTTP/1.1", req_headers=[], req_body=None,
                           error=error)
        except Exception as exc:  # noqa: BLE001
            ctx.log.warn(f"Blackwall: failed to store refused CONNECT: {exc}")

    def http_connect(self, flow: http.HTTPFlow) -> None:
        """Agent listener: decide at CONNECT time. Only a strict-scope host that passes the agent
        block rules, or a ``cage_allow_hosts`` / ``network.passthrough`` tunnel (checked again in
        ``next_layer``), gets its ``200 Connection established``.
        Everything else is answered 403 before any byte can follow (otherwise non-HTTP bytes after
        the CONNECT fall back to a raw TCP relay that never meets the scope check)."""
        if not self.is_agent_flow(flow):
            return
        host, port = flow.request.host, flow.request.port
        cfg = config.load()
        if self._agent_tunnel_source(host, port, cfg):
            return
        reason = config.agent_block_reason(host, cfg)
        if reason is None:      # in scope: intercepted and recorded like any target, the model API too
            return
        if config.is_model_api_host(host):
            reason = config.MODEL_GATE_HINT
        flow.metadata["blackwall_blocked"] = True
        flow.response = http.Response.make(
            403, f"Blocked by Blackwall: {reason}.\n".encode(),
            {"Content-Type": "text/plain", "X-Blackwall": "blocked-out-of-scope"})
        ctx.log.warn(f"Blackwall: agent CONNECT to {host}:{port} refused: {reason}")
        self._log_refused(host, port, f"{config.BLOCKED_REASON}: {reason}")

    def tcp_start(self, flow) -> None:
        """Backstop: a raw TCP flow on the agent listener is killed. (``kill`` alone does not stop
        mitmproxy from dialling, so ``next_layer`` below makes sure none is created.)"""
        if self._is_agent_conn(flow.client_conn):
            ctx.log.warn("Blackwall: raw TCP flow on the agent listener killed")
            flow.kill()

    def next_layer(self, nextlayer) -> None:
        """Agent listener, the layer right after a CONNECT:

        * ``cage_allow_hosts`` entry or ``network.passthrough`` host (captcha / SSO /
          CDN): a plain TCP tunnel - no TLS interception, no History, not in scope - but only when
          the TLS ClientHello names that same host (SNI), so the tunnel cannot reach other sites
          behind the same address. Otherwise refused (a ``cage_allow_hosts`` IP literal listed by
          hand has no name and is tunnelled as is, unless the ClientHello names the model API; a
          pass-through IP literal is never tunnelled).
          This hook runs before mitmproxy's own ``ignore_hosts`` check, so that option never opens
          an unchecked tunnel on this listener.
        * anything else: never a raw TCP relay (``rawtcp`` is a global mitmproxy option, so the
          fallback is cut here, per listener). Bytes that are not TLS get the HTTP layer, which
          rejects non-HTTP and sends real requests through the strict-scope check in ``request``.
        """
        context = nextlayer.context
        addr = context.server.address
        if nextlayer.layer or not addr or not self._is_agent_conn(context.client):
            return
        if not any(isinstance(layer_, layers.HttpLayer) for layer_ in context.layers):
            return   # only the layer right after a CONNECT
        data = nextlayer.data_client()
        if not data:
            return
        via = self._agent_tunnel_source(addr[0], addr[1])
        if not via:
            if starts_like_tls_record(data):
                # The intercepting path, judged by ``request``. Set up here (the same two layers as
                # mitmproxy's own TLS branch) so its ``ignore_hosts`` check, which would also match
                # an SNI naming a pass-through host, never gets to open an unchecked tunnel.
                server_tls = layers.ServerTLSLayer(context)
                server_tls.child_layer = layers.ClientTLSLayer(context)
                nextlayer.layer = server_tls
            else:
                nextlayer.layer = layers.HttpLayer(context, HTTPMode.transparent)
            return
        label = "cage" if via == "cage_allow_hosts" else "agent"
        by_ip = netguard.parse_ip(addr[0]) is not None
        try:
            if len(data) < 3 and b"\x16\x03".startswith(data):     # may become a ClientHello
                raise NeedsMoreData
            hello = NextLayer._get_client_hello(context, data)
        except NeedsMoreData:
            if getattr(nextlayer, "parts", 0) >= _MoreData.MAX_PARTS:
                nextlayer.layer = layers.HttpLayer(context, HTTPMode.transparent)       # never a tunnel
            else:
                nextlayer.layer = _MoreData(nextlayer)      # decided again when more of it has arrived
            return
        sni = ((hello.sni if hello else None) or "").lower().rstrip(".")
        if by_ip and not config.is_model_api_host(sni):
            # an IP the user listed by hand: no name to confuse (a client sends no SNI for an IP)
            ctx.log.info(f"Blackwall cage: tunnel to {addr[0]}:{addr[1]} (cage_allow_hosts, IP literal)")
            nextlayer.layer = layers.TCPLayer(context, ignore=True)
            return
        if sni != config.bare_host(addr[0]).lower():
            self._log_refused(addr[0], addr[1], "BLOCKED (tunnel refused: " + (
                "SNI mismatch)" if starts_like_tls_record(data) else "not TLS)"))
            ctx.log.warn(f"Blackwall {label}: tunnel to {addr[0]}:{addr[1]} ({via}) refused, "
                         f"SNI {sni or '(none)'!r} does not match")
            nextlayer.layer = layers.HttpLayer(context, HTTPMode.transparent)
            return
        ctx.log.info(f"Blackwall {label}: tunnel to {addr[0]}:{addr[1]} ({via}, TLS not inspected)")
        nextlayer.layer = layers.TCPLayer(context, ignore=True)

    def server_connect(self, data) -> None:
        """Internal-address guard (blackwall/netguard.py) for the agent listener: runs in the task that
        is about to dial, so the flag it sets makes the event loop's resolver drop loopback / private /
        link-local / metadata answers for THIS connection (the address actually used, so DNS rebinding
        cannot slip past a name check). IP literals and spellings of them are judged here, because
        asyncio does not resolve those."""
        agent = self._is_agent_conn(data.client)
        netguard.agent_ctx.set(agent)
        if not agent or not data.server.address:
            return
        host, port = data.server.address[0], data.server.address[1]
        if netguard._exempt(host, port) or (netguard.parse_ip(host) is not None
                                            and config.cage_tunnel_allowed(host, port)):
            # the configured upstream proxy (it resolves the target itself), or an IP the user
            # listed in cage_allow_hosts by hand
            netguard.agent_ctx.set(False)
            return
        try:
            netguard.check_literal(host, port=port)
        except netguard.AgentBlocked as exc:
            data.server.error = str(exc)
            ctx.log.warn(f"Blackwall: {exc}")

    @staticmethod
    def _agent_unsafe_denied(req, cfg: dict) -> Optional[str]:
        """The one agent-policy rule that needs no engine state: with ``unsafe_methods: deny`` or ``ask`` an
        agent-listener request (the agent browser, a caged agent's curl) may not use DELETE/PUT/PATCH, nor ask
        for one with a method-override header. The listener cannot hold a request for a human's approval, so
        ``ask`` is enforced here as a refusal: the agent sends the request with ``send_request`` instead, where
        the approval is asked. The request budget is engine state and covers MCP tool calls only."""
        mode = ((cfg.get("agent_policy") or {}).get("approval") or {}).get("unsafe_methods")
        if mode not in ("deny", "ask"):
            return None
        hint = ("" if mode == "deny" else
                "; send it with the send_request tool, which asks a human to approve state-changing requests")
        if agentpolicy.method_is_unsafe(req.method):
            return f"agent policy {mode}: state-changing method ({req.method}) refused on the agent listener{hint}"
        ov = agentpolicy.override_unsafe(req.headers.items(multi=True))
        if ov:
            return f"agent policy {mode}: state-changing method ({ov}) refused on the agent listener{hint}"
        return None


    @classmethod
    def _agent_name_reason(cls, flow: http.HTTPFlow, cfg: dict) -> Optional[str]:
        """Agent listener: the names a request ADDRESSES, not only the host it is dialled to. A shared front
        (CDN, virtual hosts) picks the site by the Host header (HTTP/1), ``:authority`` (HTTP/2) and the TLS
        SNI (and an absolute-form request line inside a tunnel), so ``GET http://in-scope/`` with ``Host: other`` - or
        ``CONNECT in-scope:443`` then SNI / Host / ``GET http://other/`` - reached an out-of-scope site through an in-scope address (domain fronting). Each of those
        names must pass the same rules as the dialled host (strict scope, exclusions, loopback / own UI,
        internal IP literals). Two different in-scope names are allowed (virtual-host testing). A missing name
        is fine (HTTP/1.0, no SNI); an empty or malformed one is refused. None = allowed."""
        req = flow.request
        names = [("Host header", v) for v in req.headers.get_all("host")]
        if req.http_version.startswith("HTTP/2") or req.http_version.startswith("HTTP/3"):
            names.append((":authority", req.authority))
        elif req.authority:
            # HTTP/1 absolute-form target inside a CONNECT tunnel: mitmproxy dials the tunnel target and
            # forwards the request line as it came, and a server picks the site from it (RFC 9112 3.2.2).
            # (On a plain proxy request mitmproxy has already made it origin-form: the dialled host.)
            names.append(("request line", req.authority))
        sni = getattr(flow.client_conn, "sni", None)
        if sni:
            names.append(("TLS SNI", sni))
        for label, value in names:
            value = (value or "").strip()
            if not value and label == ":authority":
                continue
            # the engine's rule for a name (hostguard): a value that is not strictly host[:port] is malformed -
            # refused here (this listener has no allow_foreign_host) - and no reading of it may be a hard name
            hard = hostguard.hard_reason(value, cfg) if value else None
            if hard:
                return f"agent browser may not address {hard[0][:80]} ({label}: {hard[1]})"
            if hostguard.formed(value) is None:
                return f"agent browser: malformed {label} {value[:80]!r} (not host[:port])"
            reason = config.agent_block_reason(value, cfg)
            if reason:
                return f"{reason} ({label} {config.bare_host(value)[:80]})"
        return None

    @staticmethod
    def _block(flow: http.HTTPFlow, text: str) -> None:
        """Answer 403 here (nothing goes upstream) and store the flow as BLOCKED."""
        flow.metadata["blackwall_blocked"] = True
        flow.response = http.Response.make(
            403, text.encode(), {"Content-Type": "text/plain", "X-Blackwall": "blocked-out-of-scope"})

    @staticmethod
    def _onboarding_answered(flow: http.HTTPFlow) -> bool:
        """Did mitmproxy's onboarding app (the CA download page) already answer this flow locally?"""
        try:
            on, host = ctx.options.onboarding, ctx.options.onboarding_host
        except (AttributeError, KeyError):
            return False
        return bool(on) and flow.response is not None and flow.request.pretty_host == host

    @staticmethod
    def _to_own_ui(flow: http.HTTPFlow) -> bool:
        """Is this request addressed to Blackwall's own web UI / API (loopback or own address, the WEB_PORT)?"""
        req = flow.request
        try:
            web = int(os.environ.get("WEB_PORT", "") or 8000)
        except ValueError:
            web = 8000
        if int(req.port) != web:
            return False
        host = config.bare_host(req.host)
        if config.is_loopback_host(host) or host in config.ui_hosts():
            return True
        ip = netguard.parse_ip(host)
        return ip is not None and netguard.is_own_endpoint(ip, web)

    async def request(self, flow: http.HTTPFlow) -> None:
        """Enforce bug-bounty scope, add the global (researcher) headers, intercept."""
        tag = flow.request.headers.pop(SOURCE_HEADER, None)
        agent = self.is_agent_flow(flow)
        if self._to_own_ui(flow):
            flow.metadata["bw_nostore"] = True      # the human's own UI traffic (token cookie, API answers)
        elif strip_cookie(flow.request.headers):
            ctx.log.info("Blackwall: removed the UI token cookie from a proxied request")
        if isinstance(getattr(flow.client_conn, "proxy_mode", None), ReverseMode) and not flow.server_conn.connected:
            flow.server_conn.via = mitmfix.upstream_of(ctx.options)     # as it is set now, not when the client came
        self.__dict__.setdefault("tunnels", {})[flow.client_conn.id] = f"{flow.request.host}:{flow.request.port}"
        try:
            flow.metadata["bw_project"] = db.project_load(self.conn)
        except Exception:  # noqa: BLE001 - unknown: treated as the project that is open when the answer comes
            pass
        if tag in TOOL_SOURCES:
            flow.metadata["bw_source"] = tag
        if flow.request.host == dommon.REPORT_HOST:
            # DOM monitor reports (sendBeacon from injected pages): answered here, never forwarded.
            flow.metadata["bw_nostore"] = True
            # Only while the monitor is on, never from the agent listener, and only the raw
            # (still encoded) body up to a small size: this host is answered before any scope check.
            if (flow.request.path.startswith(dommon.REPORT_PATH) and flow.request.method == "POST"
                    and not agent):
                try:
                    dommon.store(self.conn, flow.request.raw_content, config.load()["dom_monitor"])
                except Exception as exc:  # noqa: BLE001
                    ctx.log.warn(f"Blackwall: DOM event not stored: {exc}")
            flow.response = http.Response.make(204, b"", {"Access-Control-Allow-Origin": "*"})
            return
        if not agent and self._onboarding_answered(flow):
            # mitmproxy's own CA page (http://mitm.it) was answered inside the proxy by its onboarding
            # addon, which runs before this one; nothing goes out, so the scope 403 would only hide the
            # certificate the user needs before any HTTPS works.
            flow.metadata["bw_nostore"] = True
            return
        cfg = config.load()
        agent_reason = config.agent_block_reason(flow.request.host, cfg) if agent else None
        if agent and not agent_reason:
            agent_reason = self._agent_name_reason(flow, cfg)
        block = "blocked-out-of-scope"
        if agent and not agent_reason:
            agent_reason = self._agent_unsafe_denied(flow.request, cfg)
            if agent_reason:
                block = "blocked-by-agent-policy"           # the host is in scope: agentbrowser.blocked_hosts
        if agent_reason or not config.host_in_scope(flow.request.host, cfg):
            # Out of scope: short-circuit so the request never reaches the target,
            # and mark it so it is stored visibly as BLOCKED (not silently dropped).
            flow.metadata["blackwall_blocked"] = True
            flow.response = http.Response.make(
                403,
                (f"Blocked by Blackwall: {agent_reason}.\n" if agent_reason
                 else f"Blocked by Blackwall: host is out of scope"
                      f"{config.out_of_scope_note(flow.request.host, cfg)}.\n").encode(),
                {"Content-Type": "text/plain", "X-Blackwall": block},
            )
            return
        if not agent and flow.metadata.get("bw_nostore"):
            # Blackwall's own UI in the proxied browser: passed on as it is. Held, it could not even show the held
            # message or turn Intercept off.
            flow.metadata["bw_own_ui"] = True
            return
        self._dom_fresh_page(flow, cfg)
        # In scope: apply the configured global headers (overwrite same-named).
        for name, value in config.active_headers(cfg):
            if name.lower() == "host":
                flow.request.host_header = value        # (HTTP/2: the :authority)
            else:
                flow.request.headers[name] = value
        self._match_replace(flow, "req", cfg)
        self._plugins_request(flow)
        if agent:
            # the global headers, Match & Replace or a plugin may have set the Host header: judged again
            late = config.agent_block_reason(flow.request.host, cfg) or self._agent_name_reason(flow, cfg)
            if late:
                self._block(flow, f"Blocked by Blackwall: {late}.\n")
                return
        elif not config.host_in_scope(flow.request.host, cfg):      # a plugin sent it to another host
            self._block(flow, f"Blocked by Blackwall: host is out of scope"
                              f"{config.out_of_scope_note(flow.request.host, cfg)}.\n")
            return
        ic = cfg["intercept"]
        req = flow.request
        if ic["requests"] and intercept.matches(ic, req.host, req.method, req.path):
            await self._hold(flow, "request")
            if flow.metadata.get("bw_dropped"):
                self._store(flow)

    @staticmethod
    def _is_stream(resp) -> bool:
        kind = resp.headers.get("content-type", "").strip().lower()
        return "text/event-stream" in kind or (kind.startswith(STREAM_TYPES) and "content-length" not in resp.headers)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """A server-sent event stream (or another of STREAM_TYPES) may stay open for hours: pass it on as it arrives
        instead of holding it until the server closes. Header rules act here; what needs the whole body does not act (noted on the row). A
        response the user wants to intercept is held in full, as any other."""
        resp = flow.response
        if resp is None or flow.metadata.get("blackwall_blocked"):
            return
        for text in resp.__dict__.pop("_bw_notes", ()):     # what mitmfix changed in the head
            _note(flow, text)
        if not self._is_stream(resp):
            return
        if flow.metadata.get("bw_own_ui"):
            resp.stream = True
            return
        cfg = config.load()
        if self._hold_response(flow, cfg):
            return
        copy = _StreamCopy()
        try:
            copy.project = db.project_load(self.conn)
        except Exception as exc:  # noqa: BLE001 - the stream still goes to the client
            ctx.log.warn(f"Blackwall: project of a stream not read: {exc}")
        self._match_replace(flow, "resp", cfg)      # (no body yet: only the first line and the headers)
        copy.bodyless = _bodyless(flow)
        if any(r.get("enabled") and r["type"] == "resp_body" for r in cfg.get("match_replace") or []):
            copy.skipped.append("match & replace")
        if plugins.has("on_response"):
            copy.skipped.append("plugins (on_response)")
        self._update_cookie_jar(flow, cfg)
        resp.stream = copy

    @staticmethod
    def _hold_response(flow: http.HTTPFlow, cfg: dict) -> bool:
        ic, req = cfg["intercept"], flow.request
        return bool(flow.metadata.get("bw_intercept_response") or (
            ic["responses"] and intercept.matches(ic, req.host, req.method, req.path)))

    async def response(self, flow: http.HTTPFlow) -> None:
        if isinstance(flow.response.stream, _StreamCopy):       # already with the client
            self._store(flow)
            return
        if flow.metadata.get("bw_own_ui"):
            return
        if not flow.metadata.get("blackwall_blocked"):
            cfg = config.load()
            self._match_replace(flow, "resp", cfg)
            self._plugins_response(flow)
            self._update_cookie_jar(flow, cfg)
            if self._hold_response(flow, cfg) and self._same_project(flow):
                await self._hold(flow, "response")
        self._store(flow)
        self._dom_inject(flow)

    @staticmethod
    def _dom_fresh_page(flow: http.HTTPFlow, cfg: dict) -> None:
        """A page of a monitored host is asked for in full: after a 304 the browser shows its own copy, which has no
        monitor script. Other resources keep their conditions."""
        h = flow.request.headers
        if not dommon.host_enabled(cfg["dom_monitor"], flow.request.host):
            return
        if BlackwallAddon._page_load(h):
            h.pop("if-none-match", None)
            h.pop("if-modified-since", None)

    @staticmethod
    def _page_load(h) -> bool:
        """Do the request headers ask for a page (or a frame), not for the answer to a script or a resource? Browsers
        send Sec-Fetch-Dest only over HTTPS and to loopback."""
        if dest := h.get("sec-fetch-dest"):
            return dest in ("document", "iframe", "frame")
        return "text/html" in h.get("accept", "").lower() and h.get("x-requested-with", "").lower() != "xmlhttprequest"

    @staticmethod
    def _dom_inject(flow: http.HTTPFlow) -> None:
        """Add the DOM monitor script to HTML pages of enabled hosts (after storing)."""
        resp = flow.response
        if resp is None or flow.metadata.get("blackwall_blocked") or flow.metadata.get("bw_dropped"):
            return
        st = config.load()["dom_monitor"]
        if not dommon.host_enabled(st, flow.request.host):
            return
        if "text/html" not in resp.headers.get("content-type", "").lower() or flow.request.method == "HEAD":
            return
        # The answer to a fetch keeps its text: JSON sent as text/html must stay JSON. (Neither header: no browser asked.)
        h = flow.request.headers
        if ("accept" in h or "sec-fetch-dest" in h) and not BlackwallAddon._page_load(h):
            return
        ok, body, decoded_ok = BlackwallAddon._body_for_edit(flow, resp, "DOM monitor injection")
        if not ok or not decoded_ok:
            return
        try:
            if "content-encoding" in resp.headers:      # (get_text takes the compressed bytes of a cut-off body)
                resp.content = body or b""
            html = resp.get_text(strict=False)
            if not html or "__bwdom" in html:
                return
            resp.text = dommon.inject(dommon.drop_meta_csp(html) if st["strip_csp"] else html, st)
            resp.headers["cache-control"] = "no-store"      # the copy with the script is for this visit only
            if st["strip_csp"]:
                for h in ("content-security-policy", "content-security-policy-report-only"):
                    resp.headers.pop(h, None)
        except Exception as exc:  # noqa: BLE001
            ctx.log.warn(f"Blackwall: DOM monitor injection failed: {exc}")

    def error(self, flow: http.HTTPFlow) -> None:
        """The flow ended early: no answer at all, or one that broke off (target or client closed the connection)
        after its headers. The request reached the target either way, so it is stored, with the part that arrived
        (see mitmfix); the client gets that part too, unless the user wants to see responses before the client does."""
        resp = flow.response
        if resp is not None and resp.raw_content and not isinstance(resp.stream, _StreamCopy) and not (
                flow.metadata.get("blackwall_blocked") or flow.metadata.get("bw_dropped")):
            cfg = config.load()
            if flow.metadata.get("bw_own_ui") or not self._hold_response(flow, cfg):
                flow.metadata["bw_pass_part"] = True
                if any(r.get("enabled") and r["type"].startswith("resp") for r in cfg.get("match_replace") or []):
                    _note(flow, "the answer broke off: match & replace not applied to it")
                if plugins.has("on_response"):
                    _note(flow, "the answer broke off: plugins (on_response) not applied to it")
        self._store(flow)

    def _same_project(self, flow: http.HTTPFlow) -> bool:
        """Is the project the request was made in still open? (Not known counts as yes.)"""
        began = flow.metadata.get("bw_project")
        try:
            return began is None or began == db.project_load(self.conn)
        except Exception:  # noqa: BLE001
            return True

    def _store(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("bw_stored") or flow.metadata.get("bw_nostore"):
            return
        flow.metadata["bw_stored"] = True
        req = flow.request
        resp = flow.response
        blocked = bool(flow.metadata.get("blackwall_blocked"))
        if not self._same_project(flow):
            ctx.log.warn(f"Blackwall: flow not stored, another project was opened meanwhile: {req.pretty_url}")
            return
        notes = list(flow.metadata.get("bw_notes") or [])
        if big := flow.metadata.get("bw_body_too_large"):
            notes.append(f"body larger than {db.MAX_DECODED_BODY} bytes (on the wire or decoded); not applied to it: "
                         + ", ".join(dict.fromkeys(big)))
        if resp is not None and isinstance(resp.stream, _StreamCopy):
            resp.raw_content = bytes(resp.stream.data)
            if text := resp.stream.note():
                notes.insert(0, text)
            # What came before New project / Open project belongs to the project that was closed (as a held message)
            try:
                same = resp.stream.project == db.project_load(self.conn)
            except Exception:  # noqa: BLE001
                same = False
            if not same:
                ctx.log.warn(f"Blackwall: stream not stored, another project was opened meanwhile: {req.pretty_url}")
                return
        duration_ms = None
        if resp is not None and req.timestamp_start and resp.timestamp_end:
            duration_ms = (resp.timestamp_end - req.timestamp_start) * 1000.0
        if blocked:
            error = config.BLOCKED_REASON
        elif flow.metadata.get("bw_dropped"):
            error = DROPPED_REASON
        else:
            error = str(flow.error) if flow.error else None
            if error and resp is not None:
                error = f"response incomplete: {error}"
        try:
            # (asked again under the write lock: a project may be opened right now)
            with db.write_if(self.conn, lambda: self._same_project(flow)):
                flow_id = db.insert_flow(
                    self.conn,
                    source="blocked" if blocked else (AGENT_SOURCE if self.is_agent_flow(flow)
                                                      else flow.metadata.get("bw_source", "proxy")),
                    method=req.method,
                    scheme=req.scheme,
                    host=req.host,
                    port=req.port,
                    path=req.path,
                    url=req.pretty_url,
                    http_version=req.http_version,
                    req_headers=self._stored_request_headers(req),
                    req_body=req.raw_content,
                    status_code=resp.status_code if resp else None,
                    reason=db.header_text(resp.data.reason) if resp else None,
                    resp_headers=self._header_text(resp) if resp else None,
                    resp_body=resp.raw_content if resp else None,
                    duration_ms=duration_ms,
                    error=error,
                    created_at=req.timestamp_start,
                )
                if notes:
                    db.annotate_flow(self.conn, flow_id, None, db.wire_text("; ".join(dict.fromkeys(notes)))[:2000])
        except Exception as exc:
            ctx.log.warn(f"Blackwall: failed to store HTTP flow: {exc}")
            self._not_stored(exc)

    _lost: Optional[dict] = None        # what could not be stored since this proxy started
    _lost_told = True

    def _not_stored(self, exc: Exception) -> None:
        """Nobody reads the proxy's log: History would only stop growing. ``_network_loop`` puts this into the database
        once it can be written again; until then the engine tells by itself that the disk is full."""
        now = time.time()
        try:
            load = db.project_load(self.conn)
        except Exception:  # noqa: BLE001
            load = None
        if self._lost is None or self._lost["project"] != load:
            self._lost = {"count": 0, "since": now, "project": load}
        self._lost = {**self._lost, "count": self._lost["count"] + 1, "error": f"{type(exc).__name__}: {exc}", "until": now}
        self._lost_told = False

    def _tell_lost(self) -> None:
        if self._lost_told:
            return
        try:
            self.conn.execute("PRAGMA busy_timeout=0")      # tried again in a second: the proxy must not wait for it
            try:
                self.conn.execute("CREATE TABLE IF NOT EXISTS proxy_status (key TEXT PRIMARY KEY, value TEXT)")
                self.conn.execute("INSERT OR REPLACE INTO proxy_status (key, value) VALUES ('storage', ?)",
                                  (json.dumps(self._lost),))
            finally:
                self.conn.execute("PRAGMA busy_timeout=15000")
            self._lost_told = True
        except sqlite3.Error:
            pass

    @staticmethod
    def _header_text(msg) -> list[tuple[str, str]]:
        return [(db.header_text(k), db.header_text(v)) for k, v in msg.headers.fields]

    @classmethod
    def _stored_request_headers(cls, req) -> list[tuple[str, str]]:
        """HTTP/2 and 3 split Cookie into one header per cookie. The tools send a stored row over HTTP/1.1, where there
        is one Cookie header (a server joins several with a comma, and the session is lost)."""
        out = cls._header_text(req)
        cookies = [v for k, v in out if k.lower() == "cookie"]
        if len(cookies) < 2 or not (req.is_http2 or req.is_http3):
            return out
        first = next(i for i, (k, _) in enumerate(out) if k.lower() == "cookie")
        out[first] = (out[first][0], "; ".join(cookies))
        return [h for i, h in enumerate(out) if i <= first or h[0].lower() != "cookie"]

    # -- WebSocket ----------------------------------------------------------
    def _ws_row(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        db.ws_flow_start(self.conn, flow_id=flow.id, created_at=time.time(), host=req.host, port=req.port,
                         path=req.path, url=req.pretty_url)

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        try:
            self._ws_row(flow)
            self.live_ws[flow.id] = flow
        except Exception as exc:
            ctx.log.warn(f"Blackwall: failed to store ws_start: {exc}")
            self._not_stored(exc)

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        if flow.websocket is None or not flow.websocket.messages:
            return
        msg = flow.websocket.messages[-1]
        # The scope may have changed since the handshake: judged for every message, as the WebSocket Repeater does.
        cfg = config.load()
        refused = (config.agent_block_reason(flow.request.host, cfg) or self._agent_name_reason(flow, cfg)
                   if self.is_agent_flow(flow) else not config.host_in_scope(flow.request.host, cfg))
        if refused:
            msg.drop()
            flow.metadata["bw_ws_close"] = "out of scope (closed by Blackwall)"     # see mitmfix
            ctx.log.warn(f"Blackwall: WebSocket to {flow.request.host} closed: the host is out of scope now")
            return
        try:
            if not db.ws_flow_known(self.conn, flow.id):
                self._ws_row(flow)      # another project was opened while the connection stayed open
            db.ws_insert_message(
                self.conn,
                flow_id=flow.id,
                created_at=msg.timestamp or time.time(),
                direction="c2s" if msg.from_client else "s2c",
                type="text" if msg.is_text else "binary",
                content=bytes(msg.content),
                injected=bool(msg.injected),
            )
        except Exception as exc:
            ctx.log.warn(f"Blackwall: failed to store ws message: {exc}")
            self._not_stored(exc)

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        ws = flow.websocket
        try:
            db.ws_flow_end(
                self.conn,
                flow_id=flow.id,
                closed_at=time.time(),
                state="closed",
                close_code=ws.close_code if ws else None,
                close_reason=ws.close_reason if ws else None,
            )
        except Exception as exc:
            ctx.log.warn(f"Blackwall: failed to store ws_end: {exc}")
        finally:
            self.live_ws.pop(flow.id, None)

    # -- Match & Replace / cookie jar -------------------------------------------
    @staticmethod
    def _body_for_edit(flow: http.HTTPFlow, msg, what: str) -> tuple[bool, Optional[bytes], bool]:
        """The message body as match & replace, plugins and intercept see it, decoded with a cap.

        Returns (ok, body, decoded_ok). ``ok`` is False when the body (on the wire or once its
        Content-Encoding is undone) is larger than db.MAX_DECODED_BODY: the caller then leaves
        the message alone, so it passes unchanged, and a warning is logged. ``decoded_ok`` is
        False when the Content-Encoding could not be undone (``body`` is then the raw bytes)."""
        raw = msg.raw_content
        if raw is None:
            return True, None, True
        limit = db.MAX_DECODED_BODY
        too_large = len(raw) > limit
        body, decoded_ok = raw, True
        enc = msg.headers.get("content-encoding", "").strip()
        if not too_large and raw and enc and enc.lower() not in ("identity", "none"):
            if "," in enc:   # mitmproxy cannot re-encode a list of encodings: edit the raw bytes
                return True, raw, False
            try:
                body, too_large = db.decode_bounded(raw, enc, limit)
            except Exception:  # noqa: BLE001 — unknown/invalid encoding: raw bytes, as get_content(strict=False)
                body, decoded_ok = raw, False
        if too_large:
            flow.metadata.setdefault("bw_body_too_large", []).append(what)
            ctx.log.warn(f"Blackwall: {what} skipped for {flow.request.pretty_url}: body larger than "
                         f"{limit} bytes (on the wire or decoded); message passed unchanged")
            return False, None, decoded_ok
        return True, body, decoded_ok

    @staticmethod
    def _reframe(flow: http.HTTPFlow, msg, before: Headers, what: str) -> None:
        """The headers were rewritten (``before``: the old ones), the body was not. Whoever did it saw the body decoded
        and in one piece, so it is put into the new Content-Encoding, and gets a length when the header that told it
        is gone. A Content-Length written on purpose stays."""
        def label(headers) -> str:
            return headers.get("content-encoding", "").strip().lower()
        raw, recoded = msg.raw_content, False
        if label(before) != label(msg.headers) and raw != b"":
            after, msg.headers = msg.headers, before
            ok, body, decoded_ok = BlackwallAddon._body_for_edit(flow, msg, f"change of Content-Encoding ({what})")
            msg.headers = after
            if raw is None or not ok:       # an event stream, or too large: the body stays, so its label does too
                msg.headers.set_all("content-encoding", before.get_all("content-encoding"))
            elif decoded_ok:
                msg.raw_content = _encode_body(msg, body or b"")
                recoded = True
        if not msg.raw_content or "transfer-encoding" in msg.headers:
            return
        length = msg.headers.get("content-length")
        if (length is None and ("content-length" in before or "transfer-encoding" in before)) or (
                recoded and length is not None and length == before.get("content-length")):
            msg.headers["content-length"] = str(len(msg.raw_content))

    @staticmethod
    def _end_at_headers(flow: http.HTTPFlow) -> None:
        """The status was changed to one without a body (200 -> 204)."""
        resp = flow.response
        if not _bodyless(flow):
            return
        if resp.raw_content:
            resp.raw_content = b""
        resp.trailers = None
        no_length = resp.status_code < 200 or resp.status_code == 204
        if no_length or flow.request.method.upper() != "HEAD":
            resp.headers.pop("transfer-encoding", None)     # else the last chunk is still written
        if no_length:       # (HEAD and 304 may name the length the body would have)
            resp.headers.pop("content-length", None)        # HTTP/2 clients refuse the answer

    @staticmethod
    def _match_replace(flow: http.HTTPFlow, kind: str, cfg: dict) -> None:
        rules = [r for r in cfg.get("match_replace") or [] if r.get("enabled") and r["type"].startswith(kind)]
        if not rules:
            return
        msg = flow.request if kind == "req" else flow.response
        if msg is None:
            return
        if kind == "req":
            start = f"{msg.method} {msg.path} {msg.http_version}"
        else:
            start = f"{msg.http_version} {msg.status_code} {db.header_text(msg.data.reason)}"
        body, decoded_ok = None, True       # None: body rules do not act
        if any(r["type"].endswith("_body") for r in rules) and not (kind == "resp" and flow.request.method == "HEAD"):
            _ok, body, decoded_ok = BlackwallAddon._body_for_edit(flow, msg, f"match & replace ({kind})")
        try:
            shown, before = _shown_host(msg), msg.headers
            headers = list(before.items(multi=True))
            if shown is not None:
                headers.insert(0, ("Host", shown.decode("utf-8", "surrogateescape")))
            skipped: list[str] = []
            new_start, headers, new_body, changed = matchreplace.apply(rules, kind, start, headers, body, skipped)
            for text in skipped:
                _note(flow, text)
            if not changed:
                return
            if new_start != start:
                try:
                    if kind == "req":
                        m, p, v = intercept.parse_request_line(new_start)
                        msg.method, msg.path = m, p
                        if v:
                            msg.http_version = v
                    else:
                        v, code, reason = intercept.parse_status_line(new_start)
                        msg.status_code, msg.data.reason = code, db.wire_bytes(reason)
                except ValueError as exc:       # the other rules still act
                    _note(flow, f"match & replace first-line rule not applied: {exc}")
            _put_headers(msg, _raw_headers(headers), shown)
            if new_body is not body and not (kind == "resp" and _bodyless(flow)):
                _set_body(msg, new_body, decoded_ok)
            else:
                BlackwallAddon._reframe(flow, msg, before, "match & replace")
            if kind == "resp":
                BlackwallAddon._end_at_headers(flow)
            flow.metadata["bw_match_replace"] = True
        except Exception as exc:  # noqa: BLE001 — a bad rule must not break traffic
            ctx.log.warn(f"Blackwall: match & replace failed: {exc}")

    @staticmethod
    def _plugins_request(flow: http.HTTPFlow) -> None:
        if not plugins.has("on_request"):
            return
        r = flow.request
        ok, before, decoded_ok = BlackwallAddon._body_for_edit(flow, r, "plugin on_request")
        if not ok:
            return
        try:
            shown, old_headers, old_url = _shown_host(r), r.headers, r.pretty_url
            pairs = list(old_headers.items(multi=True))
            if shown is not None:
                pairs.insert(0, ("Host", shown.decode("utf-8", "surrogateescape")))
            method, url, headers, body, changed = plugins.run_request("proxy", r.method, old_url, pairs, before)
            if changed:
                if url != old_url:
                    BlackwallAddon._plugin_url(r, old_url, url)
                r.method = method
                _put_headers(r, _raw_headers(headers), shown)
                if (body or b"") != (before or b""):
                    _set_body(r, body or b"", decoded_ok)
                else:
                    BlackwallAddon._reframe(flow, r, old_headers, "plugin")
        except Exception as exc:  # noqa: BLE001
            ctx.log.warn(f"Blackwall: plugin on_request failed: {exc}")

    @staticmethod
    def _plugin_url(r: http.Request, old: str, new: str) -> None:
        """The URL a plugin sees names the Host header, which need not be the address the request is dialled to. Only
        a plugin that changed the host, port or scheme moves the request to another server."""
        def server(url: str) -> tuple:
            u = urlsplit(url)
            return u.scheme, u.hostname, u.port or {"https": 443, "http": 80}.get(u.scheme)
        prefix = old[:-len(r.path)] if old.endswith(r.path) else old
        if new.startswith(prefix) and new[len(prefix):][:1] in ("/", "?", "#", ""):
            path = new[len(prefix):]        # (whatever the Host header holds, also what is no host at all)
        elif server(old) == server(new):
            path = re.sub(r"^[^:/?#]+://[^/?#]*", "", new)
        else:
            r.url = new
            return
        path = path if path.startswith("/") else "/" + path
        r.path = re.sub(r"\s", lambda c: f"%{ord(c.group()):02X}", path, flags=re.ASCII)

    @staticmethod
    def _plugins_response(flow: http.HTTPFlow) -> None:
        if flow.response is None or not plugins.has("on_response"):
            return
        r, s = flow.request, flow.response
        ok_req, req_body, _ = BlackwallAddon._body_for_edit(flow, r, "plugin on_response (request body)")
        ok_resp, resp_body, decoded_ok = BlackwallAddon._body_for_edit(flow, s, "plugin on_response")
        if not (ok_req and ok_resp):
            return
        try:
            req = PRequest(r.method, r.pretty_url, [[k, v] for k, v in r.headers.items(multi=True)],
                           req_body or b"")
            resp = PResponse(s.status_code, db.header_text(s.data.reason), [[k, v] for k, v in s.headers.items(multi=True)],
                             resp_body or b"")
            before_body = resp.body
            if plugins.run_response("proxy", req, resp):
                old_headers = s.headers
                s.status_code, s.data.reason = resp.status, db.wire_bytes(resp.reason)
                s.headers = _raw_headers(resp.headers)
                if resp.body != before_body and not _bodyless(flow):
                    _set_body(s, resp.body, decoded_ok)
                else:
                    BlackwallAddon._reframe(flow, s, old_headers, "plugin")
                if resp.body != before_body and _bodyless(flow):
                    _note(flow, "plugin on_response: the body was not sent, an answer to HEAD and a 1xx, 204 or 304 has none")
                BlackwallAddon._end_at_headers(flow)
        except Exception as exc:  # noqa: BLE001
            ctx.log.warn(f"Blackwall: plugin on_response failed: {exc}")

    def _update_cookie_jar(self, flow: http.HTTPFlow, cfg: dict) -> None:
        jar = cfg.get("session", {}).get("cookie_jar", {})
        if not (jar.get("enabled") and jar.get("from_proxy")) or flow.response is None:
            return
        if self.is_agent_flow(flow) or flow.metadata.get("bw_source") in TOOL_SOURCES:
            # Agent browser profiles keep their own cookies; several personas feeding one
            # shared jar would mix their sessions (newest wins per name). So does the browser of a crawl or a scan
            # (session.own_cookies).
            return
        set_cookies = flow.response.headers.get_all("set-cookie")
        if set_cookies and self._same_project(flow):
            try:
                with db.write_if(self.conn, lambda: self._same_project(flow)):
                    session.jar_store(self.conn, flow.request.host, flow.request.path,
                                      [db.wire_text(c) for c in set_cookies])
            except Exception as exc:  # noqa: BLE001
                ctx.log.warn(f"Blackwall: cookie jar update failed: {exc}")

    # -- Intercept ------------------------------------------------------------
    async def _hold(self, flow: http.HTTPFlow, phase: str) -> None:
        """Queue the message for the UI and pause the flow until a decision arrives."""
        msg = flow.request if phase == "request" else flow.response
        if msg is None:
            return
        headers = self._header_text(msg)
        if phase == "request":
            start = f"{msg.method} {db.header_text(msg.data.path)} {msg.http_version}"
            shown = _shown_host(msg)
            if shown is not None:
                headers.insert(0, ("Host", db.header_text(shown)))
        else:
            start = f"{msg.http_version} {msg.status_code} {db.header_text(msg.data.reason)}"
        ok, body, decoded_ok = self._body_for_edit(flow, msg, f"intercept ({phase})")
        if not ok:
            return
        body = body or b""
        _text, head, enc = intercept.render(start, headers, body)
        req = flow.request
        try:
            row_id = db.intercept_add(
                self.conn, phase=phase, flow_key=flow.id, method=req.method,
                url=req.pretty_url, host=req.host,
                status_code=flow.response.status_code if phase == "response" else None,
                head=head, body=body, encoding=enc, scheme=req.scheme, port=req.port,
            )
        except Exception as exc:  # noqa: BLE001 — never hang a flow on a DB error
            ctx.log.warn(f"Blackwall: intercept queue failed, forwarding: {exc}")
            return
        self.held[row_id] = (flow, phase, head, body, enc, decoded_ok)
        self._ensure_intercept_loop()
        flow.intercept()
        await flow.wait_for_resume()

    def _ensure_intercept_loop(self) -> None:
        if self._itask is None or self._itask.done():
            self._itask = asyncio.ensure_future(self._intercept_loop())

    async def _intercept_loop(self) -> None:
        while self.held:
            try:
                self._process_intercepts()
            except Exception as exc:  # noqa: BLE001
                ctx.log.warn(f"Blackwall: intercept loop error: {exc}")
            await asyncio.sleep(0.1)

    def _process_intercepts(self) -> None:
        for row in db.intercept_decided(self.conn, list(self.held)):
            entry = self.held.pop(row["id"], None)
            if entry is None:
                continue
            flow, phase, head, body, enc, decoded_ok = entry
            if row["state"] == "drop":
                flow.metadata["bw_dropped"] = True
                flow.resume()
                if flow.killable:
                    flow.kill()
                db.intercept_finish(self.conn, row["id"], "done")
                continue
            error = None
            if row["edited"] is not None:
                try:
                    self._apply_edit(flow, phase, head, body, enc, decoded_ok, row["edited"])
                except Exception as exc:  # noqa: BLE001 — forward unchanged, report it
                    error = f"edit not applied: {exc}"
            if row["intercept_response"]:
                flow.metadata["bw_intercept_response"] = True
            flow.resume()
            db.intercept_finish(self.conn, row["id"], "error" if error else "done", error)
        # New project / open project emptied the queue: nobody can decide any more. A held request is dropped, not
        # sent: the project it belongs to is closed, and the scope may be another one now. A response goes on to
        # the client. Neither is stored in the project that is open now.
        for row_id in db.intercept_missing(self.conn, list(self.held)):
            flow, phase = self.held.pop(row_id)[:2]
            flow.metadata["bw_nostore"] = True
            if phase == "request":
                flow.metadata["bw_dropped"] = True
            flow.resume()
            if phase == "request" and flow.killable:
                flow.kill()
        # Client or server went away while the message was held. (While a hook waits mitmproxy keeps the news of a closed
        # client back: the state of the connection has it. It sends nothing for such a client any more.)
        for row_id, entry in list(self.held.items()):
            flow = entry[0]
            left = not flow.client_conn.state & ConnectionState.CAN_READ
            if flow.error is not None or not flow.live or left:
                self.held.pop(row_id, None)
                flow.resume()
                db.intercept_finish(self.conn, row_id, "gone", str(flow.error or "connection closed"))

    @staticmethod
    def _apply_edit(flow: http.HTTPFlow, phase: str, head: str, body: bytes,
                    enc: str, decoded_ok: bool, edited: str) -> None:
        new_head, new_body = intercept.diff_edit(head, body, enc, edited)
        msg = flow.request if phase == "request" else flow.response
        before, shown = msg.headers, _shown_host(msg)
        if new_head is not None:
            start, headers = new_head
            if phase == "request":
                method, path, version = intercept.parse_request_line(start)
                msg.method = method
                msg.data.path = db.wire_bytes(path)
                if version:
                    msg.http_version = version
            else:
                version, code, reason = intercept.parse_status_line(start)
                msg.status_code, msg.data.reason = code, db.wire_bytes(reason)
                if version:
                    msg.http_version = version
            _put_headers(msg, Headers([(db.wire_bytes(k), db.wire_bytes(v)) for k, v in headers]), shown)
        if new_body is not None and not (phase == "response" and _bodyless(flow)):
            _set_body(msg, new_body, decoded_ok)        # re-applies Content-Encoding, fixes Content-Length
        else:
            BlackwallAddon._reframe(flow, msg, before, "intercept")
        if phase == "response":
            if new_body and _bodyless(flow):
                _note(flow, "intercept: the body was not sent, an answer to HEAD and a 1xx, 204 or 304 has none")
            BlackwallAddon._end_at_headers(flow)

    # -- Injection queue ----------------------------------------------------
    def running(self) -> None:
        netguard.guard_loop(asyncio.get_running_loop())
        if self._task is None:
            try:
                self.conn.execute("CREATE TABLE IF NOT EXISTS proxy_status (key TEXT PRIMARY KEY, value TEXT)")
                self.conn.execute("DELETE FROM proxy_status WHERE key = 'storage'")      # of the run before
                db.ws_close_stale(self.conn, before=self._started)
            except Exception as exc:  # noqa: BLE001
                ctx.log.warn(f"Blackwall: WebSocket cleanup failed: {exc}")
            self._running = True
            self._task = asyncio.ensure_future(self._inject_loop())
            self._ntask = asyncio.ensure_future(self._network_loop())

    def client_disconnected(self, client) -> None:
        self.__dict__.setdefault("tunnels", {}).pop(client.id, None)

    # -- Network settings (upstream proxy, client cert, listeners, pass-through) --
    async def _network_loop(self) -> None:
        applied = None
        busy: list[str] = []
        while self._running:
            try:
                wanted = netcfg.mitm_options(config.load()["network"], config.agent_listener_port())
                if wanted != applied:
                    before = self._way_out(ctx.options)
                    self._apply_network(wanted)
                    if applied is not None:
                        self._drop_tunnels(applied.get("ignore_hosts") or [], wanted.get("ignore_hosts") or [])
                        if self._way_out(ctx.options) != before:
                            self._drop_clients()
                    applied, busy = wanted, []
                failed = self._listen_errors()      # binding is asynchronous: looked at again on every pass
                if failed != busy or self._loop_error:
                    busy, self._loop_error = failed, None
                    self._write_network_status("; ".join(failed) or None)
            except Exception as exc:  # noqa: BLE001
                ctx.log.warn(f"Blackwall: network settings loop: {exc}")
                self._loop_failed(exc, busy)
            self._tell_lost()
            await asyncio.sleep(1.0)

    @staticmethod
    def _way_out(options) -> tuple:
        """How a request leaves this machine: the upstream proxy, its login, the client certificate, the TLS check. Read
        from the options in force: settings that were refused changed nothing, and are not what the next ones replace."""
        return mitmfix.upstream_of(options), options.upstream_auth, options.client_certs, options.ssl_insecure

    def _drop_clients(self) -> None:
        """A browser's open connection keeps the way out it began with: after the upstream proxy is set, its next
        requests would still go to the target directly. Closed, the browser opens a new one."""
        proxyserver = ctx.master.addons.get("proxyserver")
        for handler in list(getattr(proxyserver, "connections", {}).values()):
            try:
                handler.transports[handler.client].writer.close()
            except Exception as exc:  # noqa: BLE001
                ctx.log.warn(f"Blackwall: could not close a client connection: {exc}")

    def _drop_tunnels(self, old: list, new: list) -> None:
        """ignore_hosts only decides for NEW connections. A browser that already holds an intercepted
        keep-alive tunnel to a host just added to the pass-through list would keep getting answers from
        this addon (BLOCKED) until a restart; close those connections so its next CONNECT is tunnelled."""
        added = [re.compile(x, re.IGNORECASE) for x in new if x not in old]
        if not added or not self.__dict__.get("tunnels"):
            return
        proxyserver = ctx.master.addons.get("proxyserver")
        for handler in list(getattr(proxyserver, "connections", {}).values()):
            hostport = self.tunnels.get(handler.client.id)
            if hostport and any(rx.search(hostport) for rx in added):
                try:
                    handler.transports[handler.client].writer.close()
                except Exception as exc:  # noqa: BLE001
                    ctx.log.warn(f"Blackwall: could not close tunnel to {hostport}: {exc}")

    @staticmethod
    def _listen_errors() -> list[str]:
        """The listeners that could not be opened (port in use, not allowed), as mitmproxy recorded them."""
        servers = getattr(ctx.master.addons.get("proxyserver"), "servers", None) or ()
        return [f"listener {s.mode.full_spec} is not open: {s.last_exception}"
                for s in servers if s.last_exception and not s.is_running]

    def _apply_network(self, wanted: dict) -> None:
        self._net_status = {"applied_at": time.time(), "options": wanted, "error": None,
                            "listen": f"{ctx.options.listen_host or '127.0.0.1'}:{ctx.options.listen_port}"}
        self._net_error = None      # of the options as a whole; a listener's own is added by _network_loop
        try:
            ctx.options.update(**wanted)
        except Exception as exc:  # noqa: BLE001 — keep the previous working options
            self._net_error = str(exc)
            ctx.log.warn(f"Blackwall: network settings not applied: {exc}")
        self._write_network_status(None)

    _net_error: Optional[str] = None        # why the options as a whole were not applied
    _loop_error: Optional[str] = None       # why the last pass of _network_loop failed (cleared by one that works)

    def _loop_failed(self, exc: Exception, busy: list[str]) -> None:
        """The settings could not even be turned into options: say so where the UI looks."""
        why = f"network settings not applied: {type(exc).__name__}: {exc}"
        if self._loop_error != why:         # told once; the loop comes by every second
            self._loop_error = why
            if "_net_status" not in self.__dict__:
                self._net_status = {"applied_at": time.time(), "options": None,
                                    "listen": f"{ctx.options.listen_host or '127.0.0.1'}:{ctx.options.listen_port}"}
            self._write_network_status("; ".join(busy) or None)

    def _write_network_status(self, listen_error: Optional[str]) -> None:
        self._net_status["error"] = "; ".join(e for e in (self._net_error, self._loop_error, listen_error) if e) or None
        try:
            self.conn.execute("CREATE TABLE IF NOT EXISTS proxy_status (key TEXT PRIMARY KEY, value TEXT)")
            self.conn.execute("INSERT OR REPLACE INTO proxy_status (key, value) VALUES ('network', ?)",
                              (json.dumps(self._net_status),))
        except Exception:  # noqa: BLE001
            pass

    async def _inject_loop(self) -> None:
        while self._running:
            try:
                self._process_injects()
            except Exception as exc:
                ctx.log.warn(f"Blackwall: injection loop error: {exc}")
            await asyncio.sleep(0.4)

    def _process_injects(self) -> None:
        pending = db.ws_pending_injects(self.conn)
        for row in pending:
            now = time.time()
            flow = self.live_ws.get(row["flow_id"])
            if flow is None:
                db.ws_mark_inject(
                    self.conn, row["id"], "gone",
                    processed_at=now, error="connection not open",
                )
                continue
            try:
                to_client = row["direction"] == "s2c"
                is_text = row["type"] == "text"
                content = row["content"] or b""
                ctx.master.commands.call(
                    "inject.websocket", flow, to_client, content, is_text
                )
                db.ws_mark_inject(self.conn, row["id"], "done", processed_at=now)
            except Exception as exc:
                db.ws_mark_inject(
                    self.conn, row["id"], "error", processed_at=now, error=str(exc)
                )

    def done(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()
        for flow, *_ in self.held.values():
            flow.resume()
        self.held.clear()
        try:
            self.conn.close()
        except Exception:
            pass


addons = [BlackwallAddon()]
