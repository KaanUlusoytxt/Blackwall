"""One request-rate limit per target host, shared by every automated tool.

Bug bounty programs cap the request rate (often 5–10 requests per second) and
ban researchers who exceed it. Intruder, the scanners, the crawler, content
discovery, Param Miner, the authorization tester and the Sequencer all send
through ``httpsend``; each request first takes the next free slot for its host,
so several tools running at once still stay under the cap together.

Not limited: what you send by hand (Repeater, exploit server, MCP discovery),
Race (bursts are the point) and your own browsing through the proxy. Hosts in
``exempt_hosts`` (local hosts and PortSwigger labs by default) are not limited.

Config (``rate_limit`` in blackwall_config.json)::

    {"enabled": true, "rps": 10.0, "exempt_hosts": ["127.0.0.1", ...],
     "per_host": {"api.example.com": 2.0}}
"""
from __future__ import annotations

import asyncio
import threading
import time

MANUAL_TOOLS = frozenset({"repeater", "exploit", "mcp", "race"})
DEFAULT_EXEMPT = ["127.0.0.1", "localhost", "::1", "*.web-security-academy.net"]
DEFAULTS = {"enabled": True, "rps": 10.0, "exempt_hosts": list(DEFAULT_EXEMPT), "per_host": {}}
MIN_RPS, MAX_RPS = 0.1, 1000.0

_lock = threading.Lock()
_next: dict[str, float] = {}       # host -> monotonic time of its next free slot


def _rps(v, default: float) -> float:
    try:
        return max(MIN_RPS, min(float(v), MAX_RPS))
    except (TypeError, ValueError):
        return default


def normalize(value) -> dict:
    from blackwall import config
    v = value if isinstance(value, dict) else {}
    per = v.get("per_host") if isinstance(v.get("per_host"), dict) else {}
    exempt = v.get("exempt_hosts")
    return {
        "enabled": bool(v.get("enabled", DEFAULTS["enabled"])),
        "rps": _rps(v.get("rps"), DEFAULTS["rps"]),
        "exempt_hosts": config._norm_hosts(exempt) if exempt is not None else list(DEFAULT_EXEMPT),
        "per_host": {str(h).strip().lower(): _rps(r, DEFAULTS["rps"]) for h, r in per.items() if str(h).strip()},
    }


def rate_for(host: str, tool: str, cfg: dict | None = None) -> float | None:
    """Requests per second allowed for this host and tool, or None when unlimited."""
    from blackwall import config
    if tool in MANUAL_TOOLS:
        return None
    rl = (cfg if cfg is not None else config.load())["rate_limit"]
    if not rl["enabled"]:
        return None
    h = config.bare_host(host)
    if any(config.host_matches(h, e) for e in rl["exempt_hosts"]):
        return None
    for pattern, rps in rl["per_host"].items():
        if config.host_matches(h, pattern):
            return rps
    return rl["rps"]


def reserve(host: str, tool: str, cfg: dict | None = None) -> float:
    """Take the host's next slot; returns how long to wait before sending."""
    rps = rate_for(host, tool, cfg)
    if rps is None:
        return 0.0
    from blackwall import config
    key = config.bare_host(host)
    with _lock:
        now = time.monotonic()
        slot = max(now, _next.get(key, 0.0))
        _next[key] = slot + 1.0 / rps
    return slot - now


def wait_sync(host: str, tool: str) -> float:
    w = reserve(host, tool)
    if w > 0:
        time.sleep(w)
    return w


async def wait_async(host: str, tool: str) -> float:
    w = reserve(host, tool)
    if w > 0:
        await asyncio.sleep(w)
    return w


def reset() -> None:
    with _lock:
        _next.clear()
