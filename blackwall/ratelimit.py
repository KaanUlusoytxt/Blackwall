"""One request-rate limit per target host, shared by every automated tool.

Bug bounty programs cap the request rate (often 5–10 requests per second) and
ban researchers who exceed it. Intruder, the scanners, the crawler, content
discovery, Param Miner and the authorization tester all send
through ``httpsend``; each request first takes the next free slot for its host,
so several tools running at once still stay under the cap together.

Not limited: what you send by hand (Repeater, exploit server, MCP discovery),
Race (bursts are the point; an agent's race first waits for one slot per request, see
``raw_routes._race_turn``) and your own browsing through the proxy. Hosts in
``exempt_hosts`` (local hosts and PortSwigger labs by default) are not limited.

Config (``rate_limit`` in blackwall_config.json)::

    {"enabled": true, "rps": 10.0, "exempt_hosts": ["127.0.0.1", ...],
     "per_host": {"api.example.com": 2.0}}

``per_host``: the entry that names the host exactly counts; else the lowest rate of the patterns that match it. The
order of the entries means nothing.
"""
from __future__ import annotations

import asyncio
import contextvars
import threading
import time
from typing import Callable, Optional

MANUAL_TOOLS = frozenset({"repeater", "exploit", "mcp", "race"})
DEFAULT_EXEMPT = ["127.0.0.1", "localhost", "::1", "*.web-security-academy.net"]
DEFAULTS = {"enabled": True, "rps": 10.0, "exempt_hosts": list(DEFAULT_EXEMPT), "per_host": {}}
MIN_RPS, MAX_RPS = 0.1, 1000.0

_lock = threading.Lock()
_last: dict[str, float] = {}       # host -> monotonic time of the last slot taken
_queue: dict[str, list] = {}       # host -> who waits for a slot, in order of arrival
_SLICE = 0.25                      # seconds a waiter sleeps at most before it looks at the rate and the job again

# "Is the job still running?" of the request that waits in this context: False ends the wait without taking a slot.
should_send: contextvars.ContextVar[Optional[Callable[[], bool]]] = contextvars.ContextVar(
    "blackwall_rate_should_send", default=None)


def _rps(v, default: float) -> float:
    try:
        return max(MIN_RPS, min(float(v), MAX_RPS))
    except (TypeError, ValueError):
        return default


def host_key(entry: str) -> str:
    """A ``per_host`` entry in the spelling scope entries have (``config.scope_entry``). A scheme, port or path typed
    with the host is dropped: the limit is per host. ValueError for a text that can match no host."""
    from blackwall import config, tools
    try:
        return config.scope_entry(entry)
    except ValueError:
        return config.scope_entry(tools.clean_host(entry)[0])


def _per_host(per: dict) -> dict[str, float]:
    out: dict[str, float] = {}
    for h, r in per.items():
        h = str(h).strip().lower()
        if not h:
            continue
        try:
            h = host_key(h)
        except ValueError:
            pass                   # POST /api/scope refuses it; one from an older file stays visible
        rps = _rps(r, DEFAULTS["rps"])
        out[h] = min(rps, out.get(h, rps))
    return out


def normalize(value) -> dict:
    from blackwall import config
    v = value if isinstance(value, dict) else {}
    per = v.get("per_host") if isinstance(v.get("per_host"), dict) else {}
    exempt = v.get("exempt_hosts")
    return {
        "enabled": bool(v.get("enabled", DEFAULTS["enabled"])),
        "rps": _rps(v.get("rps"), DEFAULTS["rps"]),
        "exempt_hosts": config._norm_hosts(exempt) if exempt is not None else list(DEFAULT_EXEMPT),
        "per_host": _per_host(per),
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
    if h in rl["per_host"]:
        return rl["per_host"][h]
    return min((rps for pattern, rps in rl["per_host"].items() if config.host_matches(h, pattern)), default=rl["rps"])


class _Turn:
    """One request's wait for its host's next free slot. A slot is taken only when it is due, never ahead: a
    cancelled job leaves none behind, and a changed rate counts at once. Waiters go in order of arrival."""

    def __init__(self, host: str, tool: str) -> None:
        from blackwall import config
        self.host, self.tool, self.key = host, tool, config.bare_host(host)
        self.started = time.monotonic()
        self.slept = False

    def step(self) -> float:
        """Seconds to sleep before asking again; 0: go on (slot taken, no limit, or the job was cancelled)."""
        ask = should_send.get()
        if ask is not None and not ask():
            return 0.0
        rps = rate_for(self.host, self.tool)
        if rps is None:
            return 0.0
        gap = 1.0 / rps
        with _lock:
            now = time.monotonic()
            queue = _queue.setdefault(self.key, [])
            last = _last.get(self.key)
            free = now if last is None else last + gap
            if now >= free:
                # Woken a little late: the next slot is counted from when this one was due, so the pace holds.
                if self in queue:
                    queue.remove(self)
                    now = max(free, now - gap)
                _last[self.key] = now
                return 0.0
            if self not in queue:
                queue.append(self)
            self.slept = True
            return min(free + queue.index(self) * gap - now, _SLICE)

    def end(self) -> float:
        with _lock:
            queue = _queue.get(self.key, [])
            if self in queue:
                queue.remove(self)
            if not queue:
                _queue.pop(self.key, None)
        return time.monotonic() - self.started if self.slept else 0.0


def wait_sync(host: str, tool: str) -> float:
    """Wait for the host's next slot and take it; returns the seconds waited."""
    turn = _Turn(host, tool)
    try:
        while (w := turn.step()) > 0:
            time.sleep(w)
    finally:
        waited = turn.end()
    return waited


async def wait_async(host: str, tool: str) -> float:
    turn = _Turn(host, tool)
    try:
        while (w := turn.step()) > 0:
            await asyncio.sleep(w)
    finally:
        waited = turn.end()
    return waited


def reset() -> None:
    with _lock:
        _last.clear()
        _queue.clear()
