"""Per-host rate limit shared by the automated tools."""
from __future__ import annotations

import asyncio
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from blackwall import config, h1scope, ratelimit, session


@pytest.fixture
def limited():
    """Limit 127.0.0.1 (exempt by default) to 20 requests/s for the test."""
    before = dict(config.load())
    config.save(dict(before, rate_limit={"enabled": True, "rps": 20, "exempt_hosts": [], "per_host": {}}))
    ratelimit.reset()
    yield
    config.save(before)
    ratelimit.reset()


def test_defaults_and_normalize():
    n = ratelimit.normalize(None)
    assert n["enabled"] and n["rps"] == 10.0 and "*.web-security-academy.net" in n["exempt_hosts"]
    n = ratelimit.normalize({"rps": "0", "per_host": {"API.x.test": 2000, "": 3}, "exempt_hosts": "a.test b.test"})
    assert n["rps"] == ratelimit.MIN_RPS and n["per_host"] == {"api.x.test": ratelimit.MAX_RPS}
    assert n["exempt_hosts"] == ["a.test", "b.test"]


def test_rate_for():
    cfg = {"rate_limit": ratelimit.normalize({"rps": 5, "per_host": {"*.slow.test": 1},
                                              "exempt_hosts": ["127.0.0.1", "*.lab.test"]})}
    assert ratelimit.rate_for("www.target.test", "intruder", cfg) == 5
    assert ratelimit.rate_for("api.slow.test:443", "scanner", cfg) == 1
    assert ratelimit.rate_for("x.lab.test", "intruder", cfg) is None
    assert ratelimit.rate_for("127.0.0.1", "intruder", cfg) is None
    for manual in ("repeater", "exploit", "mcp", "race"):
        assert ratelimit.rate_for("www.target.test", manual, cfg) is None
    cfg["rate_limit"]["enabled"] = False
    assert ratelimit.rate_for("www.target.test", "intruder", cfg) is None


def test_slots_are_shared_across_threads(limited, monkeypatch):
    # a clock moved by hand: the slots are what is tested, not how fast this machine starts ten threads
    clock = [1000.0]
    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    turns = [ratelimit._Turn("t.test", "intruder") for _ in range(10)]
    for tick in range(10):               # ten slots, 50 ms apart, whatever thread takes which
        waits: dict[int, float] = {}
        threads = [threading.Thread(target=lambda t=t: waits.update({id(t): t.step()})) for t in turns]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        went = [t for t in turns if waits[id(t)] == 0]
        assert len(went) == 1, tick
        assert all(0 < w <= ratelimit._SLICE for t, w in waits.items() if t != id(went[0]))
        went[0].end()
        turns.remove(went[0])
        clock[0] += 0.0501


def _send(tool: str, url: str):
    with httpx.Client() as client:
        return session.send_sync(client, tool=tool, method="GET", url=url, headers=[("Host", "x")],
                                 body=None, follow_redirects=False)


def test_tools_wait_but_repeater_does_not(limited, wire):
    url = wire.origin + "/"
    # not timed: six plain requests can take longer than the paced ones on a busy machine
    assert [_send("repeater", url)[1].extensions["bw_rate_wait"] for _ in range(6)] == [0] * 6
    ratelimit.reset()
    t0 = time.monotonic()
    for _ in range(6):
        _send("intruder", url)
    slow = time.monotonic() - t0
    assert slow >= 0.25 - 0.02          # 5 gaps × 50 ms
    # The wait each request reports is the gap minus the time the previous one took, so it is measured with a
    # gap that is long next to a request, also on a busy machine (50 ms was not).
    config.save(dict(config.load(), rate_limit=dict(config.load()["rate_limit"], rps=2)))
    ratelimit.reset()
    waits = [_send("intruder", url)[1].extensions["bw_rate_wait"] for _ in range(3)]
    assert waits[0] == 0 and all(0.3 < w < 1.0 for w in waits[1:]), waits      # measured: a little over


def test_async_tools_share_the_limit(limited, wire):
    async def main():
        async with httpx.AsyncClient() as client:
            async def one(tool):
                _resp, req, _raw, _n = await session.send_async(
                    client, tool=tool, method="GET", url=wire.origin + "/", headers=[("Host", "x")],
                    body=None, follow_redirects=False)
                return req.extensions["bw_rate_wait"]
            t0 = time.monotonic()
            await asyncio.gather(*[one("scanner") for _ in range(4)], *[one("crawler") for _ in range(4)])
            return time.monotonic() - t0
    took = asyncio.run(main())
    assert took >= 7 * 0.05 - 0.02      # eight requests from two tools, one shared pace


def test_suggested_rps_from_program_notes():
    assert h1scope.suggested_rps("Please keep it under 5 requests per second.") == 5
    assert h1scope.suggested_rps("max 300 req/min, and 10 rps on /search") == 5
    assert h1scope.suggested_rps("Limit: 2 r/s") == 2
    assert h1scope.suggested_rps("no automated scanning") is None
    r = h1scope.parse("identifier,asset_type,instruction,eligible_for_submission\n"
                      "*.a.test,WILDCARD,Max 3 requests/second,true\nb.a.test,URL,120 requests per minute,true\n")
    assert r["suggested_rps"] == 2


def test_scope_api_saves_rate_limit(api):
    before = dict(config.load())
    try:
        cfg = api.post("/api/scope", json={"rate_limit": {"rps": 4, "per_host": {"api.x.test": 1}}}).json()
        assert cfg["rate_limit"]["rps"] == 4 and cfg["rate_limit"]["per_host"] == {"api.x.test": 1.0}
        assert cfg["rate_limit"]["enabled"] is True and "127.0.0.1" in cfg["rate_limit"]["exempt_hosts"]
    finally:
        config.save(before)
