"""A response whose Content-Encoding lies is shown raw, not lost (seen on a real lab's SSRF check)."""
from __future__ import annotations

import gzip


def _send(api, wire, path):
    raw = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{wire.port}\r\n\r\n"
    return api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin})


def test_lying_content_encoding_keeps_the_body(api, wire):
    body = b"<html>admin panel: /admin/delete?username=carlos</html>"
    wire.responses[b"/lie"] = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(body)) + body
    r = _send(api, wire, "/lie")
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status_code"] == 200 and d["error"] is None
    assert "carlos" in d["resp_body"]["text"]
    assert any("could not be decoded" in n for n in d.get("session_notes") or [])


def test_real_gzip_still_decoded(api, wire):
    body = gzip.compress(b"<p>compressed hello</p>")
    wire.responses[b"/gz"] = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(body)) + body
    d = _send(api, wire, "/gz").json()
    assert d["status_code"] == 200 and "compressed hello" in d["resp_body"]["text"]
    assert not any("could not be decoded" in n for n in d.get("session_notes") or [])
