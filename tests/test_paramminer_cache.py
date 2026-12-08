"""Param Miner must see through a cache keyed on the URL.

Real case (PortSwigger "Web cache poisoning with an unkeyed header"): the page is
cached for 30 s, so every header guess sent to the same URL got the first stored
response and the reflected X-Forwarded-Host was never seen.
"""
import asyncio
from urllib.parse import urlsplit

from blackwall import active, paramminer


def _cached_site():
    cache: dict[str, active.Resp] = {}
    sent: list[str] = []

    async def send(url, headers, body):
        sent.append(url)
        key = url  # the cache key is the URL only: headers are unkeyed
        if key not in cache:
            xfh = next((v for k, v in headers if k.lower() == "x-forwarded-host"), "lab.example")
            text = f'<html><script src="//{xfh}/resources/js/tracking.js"></script></html>'
            cache[key] = active.Resp(status=200, text=text, headers=[("X-Cache", "miss")], elapsed=0.01)
        return cache[key]

    return send, sent


def _run(base, send):
    job = {"state": "running", "params": False, "headers": True, "total": 0, "done": 0,
           "log": [], "extra_params": [], "batch": 30}
    found = []
    asyncio.run(paramminer.mine(job, base, send, lambda kind, point, *a: found.append((kind, point))))
    return found


def test_unkeyed_header_found_behind_url_cache():
    send, sent = _cached_site()
    base = active.Base(method="GET", url="https://lab.example/?x=1", headers=[("Host", "lab.example")], body=b"")
    found = _run(base, send)
    assert ("host-header-reflect", "header:X-Forwarded-Host") in found
    # every request carries its own cache buster and keeps the original query
    assert len(set(sent)) == len(sent)
    assert all(urlsplit(u).query.startswith("x=1&bwcb=") for u in sent)
