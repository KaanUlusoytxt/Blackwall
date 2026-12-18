"""Engine robustness: compression bombs stay bounded, user regexes cannot freeze the engine."""
from __future__ import annotations

import asyncio
import gzip
import re
import time
import tracemalloc
import zlib

import brotli
import httpx
import pytest

from blackwall import db, httpsend, passive, payloads

LIMIT = 1 << 20                        # tests shrink the decode limit to 1 MiB


def _gzip_bomb(decoded_size: int) -> bytes:
    """gzip of ``decoded_size`` zero bytes, built without holding them in memory."""
    c = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = b"\0" * (1 << 20)
    out = [c.compress(block) for _ in range(decoded_size >> 20)]
    return b"".join(out) + c.flush()


@pytest.fixture
def small_limit(monkeypatch):
    monkeypatch.setattr(db, "MAX_DECODED_BODY", LIMIT)


# -- db: bounded decoding -------------------------------------------------------------------
def test_bomb_is_cut_without_expanding(small_limit):
    bomb = _gzip_bomb(64 << 20)                       # ~64 KB on the wire, 64 MiB decoded
    tracemalloc.start()
    try:
        body, removed, too_large = db.decode_body(bomb, [("Content-Encoding", "gzip")])
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert too_large and removed is None and body == bomb            # raw bytes back, case told apart
    assert db.decode_content(bomb, [("Content-Encoding", "gzip")]) == (bomb, None)
    assert peak < 6 * LIMIT, peak
    out, cut = db.decode_bounded(bomb, "gzip")
    assert cut and len(out) == LIMIT


@pytest.mark.parametrize("enc,pack", [
    ("gzip", gzip.compress), ("deflate", zlib.compress), ("deflate", lambda b: zlib.compress(b)[2:-4]),
    ("br", brotli.compress), ("gzip, br", lambda b: brotli.compress(gzip.compress(b))),
])
def test_normal_bodies_decode_as_before(enc, pack):
    page = b'{"user":"carlos","token":"x"}' * 2000
    assert db.decode_content(pack(page), [("Content-Encoding", enc)]) == (page, enc)


def test_brotli_bomb_is_cut(small_limit):
    bomb = brotli.compress(b"A" * (32 << 20))
    out, cut = db.decode_bounded(bomb, "br")
    assert cut and len(out) == LIMIT


def test_unknown_encoding_keeps_raw():
    assert db.decode_content(b"xyz", [("Content-Encoding", "bzip9")]) == (b"xyz", None)


def _insert(conn, body: bytes, ctype: str, enc: str = "gzip") -> int:
    return db.insert_flow(conn, source="proxy", method="GET", scheme="https", host="bomb.test", port=443,
                          path="/", url="https://bomb.test/", http_version="HTTP/1.1",
                          req_headers=[("Host", "bomb.test")], req_body=None, status_code=200, reason="OK",
                          resp_headers=[("Content-Type", ctype), ("Content-Encoding", enc)], resp_body=body)


def test_db_keeps_plain_copy_only_for_bounded_text(small_limit):
    db.init_db()
    conn = db.connect()
    try:
        bomb = _insert(conn, _gzip_bomb(8 << 20), "text/html")
        js = _insert(conn, gzip.compress(b"var needle_js_5e1 = 1;"), "application/javascript")
        css = _insert(conn, brotli.compress(b".needle_css_5e1{}"), "text/css", "br")
        png = _insert(conn, gzip.compress(b"\x89PNG needle_png_5e1"), "image/png")
        plain = {r["id"]: r["resp_plain"] for r in conn.execute(
            "SELECT id, resp_plain FROM flows WHERE id IN (?,?,?,?)", (bomb, js, css, png))}
        assert plain[bomb] is None and plain[png] is None
        assert plain[js] == b"var needle_js_5e1 = 1;" and plain[css] == b".needle_css_5e1{}"
        found = {r["id"] for r in db.list_flows(conn, body_q="needle_js_5e1", limit=100)}
        assert js in found
        detail = db.get_flow(conn, bomb)                                   # viewer: raw bytes + a reason
        assert "decoded_from" not in detail["resp_body"] and "not_decoded" in detail["resp_body"]
        assert db.get_flow(conn, png)["resp_body"]["decoded_from"] == "gzip"   # media still shown decoded
        row = db.get_flow_raw(conn, png)                                   # passive checks decode on demand
        assert "needle_png_5e1" in passive.flow_for_check(row)["resp_text"]
    finally:
        conn.close()


# -- httpsend: bounded reading ----------------------------------------------------------------
def _serve(wire, path: bytes, body: bytes, enc: str | None) -> str:
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n" % len(body)
    if enc:
        head += b"Content-Encoding: " + enc.encode() + b"\r\n"
    wire.responses[path] = head + b"\r\n" + body
    return wire.origin + path.decode()


def _get_sync(url: str) -> httpx.Response:
    with httpx.Client() as client:
        req, _ = httpsend.build_request(client, method="GET", url=url, headers=[("Host", "x")], body=None)
        return httpsend.send_sync(client, req, follow_redirects=False)


def _get_async(url: str) -> httpx.Response:
    async def go():
        async with httpx.AsyncClient() as client:
            req, _ = httpsend.build_request(client, method="GET", url=url, headers=[("Host", "x")], body=None)
            return await httpsend.send_async(client, req, follow_redirects=False)
    return asyncio.run(go())


@pytest.mark.parametrize("get", [_get_sync, _get_async])
def test_send_cuts_decoded_bomb(get, wire, small_limit):
    resp = get(_serve(wire, b"/bomb", _gzip_bomb(16 << 20), "gzip"))
    assert resp.status_code == 200 and len(resp.content) == LIMIT
    assert "too large to decode" in resp.extensions["bw_stream_note"]
    assert resp.text                                                       # callers can still read it


@pytest.mark.parametrize("get", [_get_sync, _get_async])
def test_send_decodes_normal_bodies(get, wire):
    page = b"<html>hello compressed world</html>" * 100
    assert get(_serve(wire, b"/gz", gzip.compress(page), "gzip")).content == page
    r = get(_serve(wire, b"/br", brotli.compress(page), "br"))
    assert r.content == page and "bw_stream_note" not in r.extensions
    assert get(_serve(wire, b"/odd", page, "x-unknown")).content == page   # unknown coding skipped, as httpx


@pytest.mark.parametrize("get", [_get_sync, _get_async])
def test_send_caps_wire_bytes(get, wire, monkeypatch):
    monkeypatch.setattr(httpsend, "MAX_WIRE_BODY", 64 * 1024)
    resp = get(_serve(wire, b"/big", b"z" * (200 * 1024), None))
    assert len(resp.content) == 64 * 1024
    assert "body truncated" in resp.extensions["bw_stream_note"]


def test_repeater_survives_bomb(api, wire, small_limit):
    _serve(wire, b"/rbomb", _gzip_bomb(8 << 20), "gzip")
    raw = f"GET /rbomb HTTP/1.1\r\nHost: 127.0.0.1:{wire.port}\r\n\r\n"
    d = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin}).json()
    assert d["status_code"] == 200 and d["error"] is None
    assert any("too large to decode" in n for n in d.get("session_notes") or [])


# -- payloads: time-limited regex ---------------------------------------------------------------
def test_redos_pattern_returns_quickly_then_normal_works():
    t = time.monotonic()
    assert payloads.extract_ex("(a*)*b", "a" * 40 + "!") == (None, True)
    assert time.monotonic() - t < 2.0
    t = time.monotonic()
    assert payloads.extract(r"token=(\w+)", "x token=abc123 y") == "abc123"
    assert time.monotonic() - t < 1.0


def test_repeated_slow_pattern_is_refused_fast():
    for _ in range(payloads._SLOW_AFTER):
        payloads.extract("(b*)*c", "b" * 40 + "!")
    t = time.monotonic()
    assert payloads.extract_ex("(b*)*c", "b" * 40 + "!") == (None, True)
    assert time.monotonic() - t < 0.2


def test_extract_results_unchanged():
    assert payloads.extract(r"token=(\w+)", "token=zz") == "zz"
    assert payloads.extract(r"tok\w+", "a token") == "token"
    assert payloads.extract(r"(x)?y", "y") is None                          # group 1 did not take part
    assert payloads.extract_ex(r"nope", "text") == (None, False)            # no match is not a timeout
    assert payloads.extract("é(.)", "café!") == "!"
    with pytest.raises(re.error):
        payloads.extract("(", "x")


def test_processing_rules_go_through_the_limit():
    rules = payloads.validate_rules([{"op": "skip-if", "regex": "^b"},
                                     {"op": "replace", "match": "(a)", "replace": "$1Z", "regex": True}])
    assert payloads.process(["aa", "ba", "c"], rules) == ["aZaZ", "c"]
    slow = [{"op": "skip-if", "regex": "(c*)*d"}]
    t = time.monotonic()
    assert payloads.process(["c" * 40 + "!"], slow) == ["c" * 40 + "!"]     # timeout: payload kept
    assert time.monotonic() - t < 2.0
