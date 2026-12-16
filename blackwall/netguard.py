"""Internal-address guard for AGENT-originated traffic.

Scope is decided by host NAME, but a name can point anywhere: a scoped name that resolves to
127.0.0.1 / 10.x / 169.254.169.254 (DNS rebinding, a hostile zone), or an IP written in an odd way
(``2130706433``, ``0x7f.1``, ``0177.0.0.1``, ``::ffff:127.0.0.1``). For traffic made by an agent the
address actually dialled is therefore checked AT CONNECT TIME: loopback, link-local, private
(RFC 1918 / ULA / CGNAT), unspecified, multicast, reserved and the cloud metadata addresses are
refused, unless that IP (or a network containing it) is listed explicitly in the scope. Human UI
traffic is not touched.

One implementation per send path:

* engine ``httpx`` clients (Repeater, Intruder, authz, recon, scanner, ...): ``install()`` wraps
  httpcore's two ``connect_tcp`` backends; the name is resolved here, checked, and the connection is
  made to the checked IP (TLS still verifies / sends SNI for the original name);
* raw sockets (``raw.py``: Raw, Race, WebSocket): ``raw.connect()`` calls ``connect_sync``;
* the proxy's agent listener (mitmproxy addon): ``guard_loop()`` filters the event loop's resolver
  while the contextvar is set by the ``server_connect`` hook, and the hook checks IP literals.

Who is "agent" is the ``agent_ctx`` ContextVar: the engine's HTTP middleware sets it for agent-token /
run-header calls (the flag follows tasks and ``to_thread``); the addon sets it for agent-listener
connections.
"""
from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import os
import socket
from typing import Any, Optional

agent_ctx: contextvars.ContextVar[bool] = contextvars.ContextVar("blackwall_agent_ctx", default=False)

REASON = "Blocked by Blackwall: agent traffic may not reach internal addresses"

# Embedded-IPv4 IPv6 forms that must be judged by the IPv4 inside.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_METADATA = {ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254"),
             ipaddress.ip_address("100.100.100.200")}   # AWS/GCP/Azure, AWS IPv6, Alibaba


class AgentBlocked(OSError):
    """The agent tried to connect to an internal address (an OSError so every send path reports it
    as a failed connection)."""


def parse_ip(host: str) -> Optional[Any]:
    """The IP a host string denotes, including the legacy spellings the C resolver accepts
    (decimal ``2130706433``, hex ``0x7f.1``, octal ``0177.0.0.1``, short ``127.1``). None when
    ``host`` is a real name. IPv4-mapped / NAT64 / 6to4 IPv6 are unwrapped to the IPv4 inside."""
    h = (host or "").strip().strip("[]").rstrip(".")
    if not h:
        return None
    h = h.split("%", 1)[0]                          # scope id
    ip = None
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        if ":" not in h and all(c in "0123456789abcdefxABCDEFX." for c in h) and h[0].isdigit():
            try:
                ip = ipaddress.IPv4Address(socket.inet_aton(h))
            except OSError:
                ip = None
    return unwrap(ip) if ip is not None else None


def unwrap(ip):
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if ip.sixtofour:
            return ip.sixtofour
    return ip


def _listed_in_scope(ip, data: dict) -> bool:
    """Is this IP named in the scope explicitly (an IP or CIDR entry containing it) and not excluded?"""
    from blackwall import config
    if not data.get("scope_enabled"):
        return False
    if config.excluded_by(str(ip), data) is not None:
        return False
    for entry in data.get("allowed_hosts") or ():
        try:
            net = ipaddress.ip_network(entry.strip().strip("[]"), strict=False)
        except ValueError:
            continue
        if net.version == ip.version and ip in net:
            return True
        if net.version == 6 and unwrap(net.network_address) == ip and net.prefixlen >= 128:
            return True
    return False


def blocked_reason(ip, data: Optional[dict] = None) -> Optional[str]:
    """Why an agent may not connect to ``ip`` (None = fine)."""
    ip = unwrap(ip)
    if ip in _METADATA:
        why = "cloud metadata address"
    elif ip.is_loopback:
        why = "loopback"
    elif ip.is_unspecified:
        why = "unspecified address"
    elif ip.is_link_local:
        why = "link-local"
    elif ip.is_multicast:
        why = "multicast"
    elif ip.is_private or not ip.is_global:
        why = "private / reserved range"
    else:
        return None
    if data is None:
        from blackwall import config
        data = config.load()
    if _listed_in_scope(ip, data):
        return None
    return f"{why} {ip}; list the IP/network in the scope to allow it"


def check_ip(ip, host: str = "", data: Optional[dict] = None) -> None:
    why = blocked_reason(ip, data)
    if why:
        raise AgentBlocked(f"{REASON} ({host or ip} -> {why})")


def check_literal(host: str, data: Optional[dict] = None) -> bool:
    """Judge a host that IS an IP in some spelling; True when it was one (and was allowed)."""
    ip = parse_ip(host)
    if ip is None:
        return False
    check_ip(ip, host, data)
    return True


def _safe(infos, host: str, data: dict) -> list[tuple]:
    """The resolved getaddrinfo entries an agent may use; AgentBlocked if there is none."""
    ok, first_err = [], None
    for info in infos:
        try:
            check_ip(ipaddress.ip_address(info[4][0].split("%", 1)[0]), host, data)
        except AgentBlocked as exc:
            first_err = first_err or exc
        else:
            ok.append(info)
    if not ok:
        raise first_err or AgentBlocked(f"{REASON} ({host} did not resolve)")
    return ok


def _proxy_endpoints() -> set[tuple[str, int]]:
    """Configured upstream proxies: the connection goes to the proxy, which resolves the target
    itself (nothing to check on this hop; the NAME was scope-checked)."""
    from urllib.parse import urlsplit
    from blackwall import config
    out = set()
    up = (config.load().get("network") or {}).get("upstream")
    for raw in ([up] if up else []):
        u = urlsplit(raw)
        if u.hostname and u.port:
            out.add((u.hostname.lower(), u.port))
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        raw = os.environ.get(var)
        if raw:
            u = urlsplit(raw if "//" in raw else "//" + raw)
            if u.hostname and u.port:
                out.add((u.hostname.lower(), u.port))
    return out


def _exempt(host: str, port: int) -> bool:
    return (str(host).lower(), int(port)) in _proxy_endpoints()


# -- sync (raw sockets, httpcore sync backend) ---------------------------------------------------
def resolve_sync(host: str, port: int) -> list[tuple]:
    from blackwall import config
    data = config.load()
    ip = parse_ip(host)
    if ip is not None:
        check_ip(ip, host, data)
        return [(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, (str(ip), port))]
    return [(i[0], i[4]) for i in _safe(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), host, data)]


def connect_sync(host: str, port: int, timeout: Optional[float] = None, source: Optional[tuple] = None) -> socket.socket:
    """``socket.create_connection`` that dials only checked addresses (agent context)."""
    last: Optional[BaseException] = None
    for family, sockaddr in resolve_sync(host, port):
        try:
            return socket.create_connection(
                (sockaddr[0], sockaddr[1]),
                timeout if timeout is not None else socket._GLOBAL_DEFAULT_TIMEOUT, source)
        except OSError as exc:
            last = exc
    raise last or OSError(f"cannot connect to {host}:{port}")


# -- async ---------------------------------------------------------------------------------------
async def resolve_async(host: str, port: int) -> list[tuple]:
    from blackwall import config
    data = config.load()
    ip = parse_ip(host)
    if ip is not None:
        check_ip(ip, host, data)
        return [(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, (str(ip), port))]
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [(i[0], i[4]) for i in _safe(infos, host, data)]


# -- install: httpcore (engine) ----------------------------------------------------------------
_installed = False


def install() -> None:
    """Wrap httpcore's TCP connect (sync + anyio). Idempotent; a no-op for human traffic."""
    global _installed
    if _installed:
        return
    _installed = True
    from httpcore._backends import anyio as _anyio, sync as _sync

    orig_async = _anyio.AnyIOBackend.connect_tcp
    orig_sync = _sync.SyncBackend.connect_tcp

    async def connect_tcp_async(self, host, port, timeout=None, local_address=None, socket_options=None):
        if not agent_ctx.get() or _exempt(host, port):
            return await orig_async(self, host, port, timeout, local_address, socket_options)
        import httpcore
        try:
            addrs = await resolve_async(host, port)
        except AgentBlocked as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        last: Optional[BaseException] = None
        for _family, sockaddr in addrs:
            try:
                return await orig_async(self, sockaddr[0], port, timeout, local_address, socket_options)
            except httpcore.ConnectError as exc:
                last = exc
        raise last or httpcore.ConnectError(f"cannot connect to {host}:{port}")

    def connect_tcp_sync(self, host, port, timeout=None, local_address=None, socket_options=None):
        if not agent_ctx.get() or _exempt(host, port):
            return orig_sync(self, host, port, timeout, local_address, socket_options)
        import httpcore
        try:
            addrs = resolve_sync(host, port)
        except AgentBlocked as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        last: Optional[BaseException] = None
        for _family, sockaddr in addrs:
            try:
                return orig_sync(self, sockaddr[0], port, timeout, local_address, socket_options)
            except httpcore.ConnectError as exc:
                last = exc
        raise last or httpcore.ConnectError(f"cannot connect to {host}:{port}")

    _anyio.AnyIOBackend.connect_tcp = connect_tcp_async
    _sync.SyncBackend.connect_tcp = connect_tcp_sync


# -- proxy process (mitmproxy asyncio resolver) ---------------------------------------------------
def guard_loop(loop: asyncio.AbstractEventLoop) -> None:
    """Make ``loop.getaddrinfo`` drop internal addresses while ``agent_ctx`` is set (the addon sets it
    in ``server_connect``, which runs in the connection's own task right before asyncio dials)."""
    if getattr(loop, "_bw_guarded", False):
        return
    loop._bw_guarded = True
    orig = loop.getaddrinfo

    async def getaddrinfo(host, port, *args, **kwargs):
        infos = await orig(host, port, *args, **kwargs)
        if not agent_ctx.get() or not isinstance(host, str):
            return infos
        from blackwall import config
        return _safe(infos, host, config.load())

    loop.getaddrinfo = getaddrinfo
