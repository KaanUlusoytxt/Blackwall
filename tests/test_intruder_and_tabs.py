"""Intruder over the shared send path (verbatim, HTTP/2) and persistent Repeater tabs."""
from __future__ import annotations

import time


def _wait(api, job_id: str, timeout: float = 10.0) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        st = api.get(f"/api/intruder/status/{job_id}").json()
        if st["state"] != "running":
            return st
        time.sleep(0.05)
    raise AssertionError("intruder job did not finish")


def test_intruder_sends_payloads_verbatim(api, wire):
    req = (f"GET /img?file=§x§ HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n"
           "User-Agent: lab\n\n")
    r = api.post("/api/intruder/start", json={
        "request_text": req, "scheme": "http", "host": "127.0.0.1", "port": wire.port,
        "attack": "sniper", "payload_sets": [["../../../etc/passwd", "....//....//etc/passwd", "<svg/onload=x>"]],
        "concurrency": 1,
    })
    assert r.status_code == 200, r.text
    st = _wait(api, r.json()["job_id"])
    assert st["state"] == "done"
    assert all(x["status"] == 200 for x in st["results"])
    lines = sorted(q.split(b"\r\n", 1)[0] for q in wire.requests)
    assert lines == sorted([
        b"GET /img?file=../../../etc/passwd HTTP/1.1",
        b"GET /img?file=....//....//etc/passwd HTTP/1.1",
        b"GET /img?file=<svg/onload=x> HTTP/1.1",
    ])
    assert not any(b"python-httpx" in q for q in wire.requests)


def test_intruder_payload_in_path_not_normalised(api, wire):
    req = f"GET /static/§a§/x HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n"
    r = api.post("/api/intruder/start", json={
        "request_text": req, "scheme": "http", "host": "127.0.0.1", "port": wire.port,
        "attack": "sniper", "payload_sets": [["../../.."]], "concurrency": 1,
    })
    _wait(api, r.json()["job_id"])
    assert wire.requests[-1].startswith(b"GET /static/../../../x HTTP/1.1\r\n")


def test_intruder_redirect_out_of_scope_is_not_followed(api, wire, scan_scope):
    wire.responses[b"GET /start"] = (f"HTTP/1.1 302 Found\r\nLocation: http://localhost:{wire.port}/outside\r\n"
                                     "Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
    r = api.post("/api/intruder/start", json={
        "request_text": f"GET /start?q=§a§ HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n",
        "scheme": "http", "host": "127.0.0.1", "port": wire.port, "follow_redirects": True,
        "attack": "sniper", "payload_sets": [["1"]], "concurrency": 1,
    })
    assert r.status_code == 200, r.text
    row, = _wait(api, r.json()["job_id"])["results"]
    assert row["error"].startswith("OutOfScope") and "localhost" in row["error"]
    assert [q.split(b"\r\n", 1)[0] for q in wire.requests] == [b"GET /start?q=1 HTTP/1.1"]


def test_intruder_http2(api, h2server):
    req = "GET /p?id=§1§ HTTP/1.1\nHost: localhost\nConnection: keep-alive\n\n"
    r = api.post("/api/intruder/start", json={
        "request_text": req, "scheme": "https", "host": "localhost", "port": h2server.port,
        "attack": "sniper", "payload_sets": [["1", "2"]], "concurrency": 1, "http2": True,
    })
    assert r.status_code == 200, r.text
    st = _wait(api, r.json()["job_id"])
    assert [x["error"] for x in st["results"]] == [None, None]
    assert sorted(dict(h)[b":path"] for h in h2server.requests) == [b"/p?id=1", b"/p?id=2"]
    assert all(b"connection" not in dict(h) for h in h2server.requests)


def test_intruder_multipart_gets_crlf(api, wire):
    body = '--B\nContent-Disposition: form-data; name="f"\n\n§v§\n--B--\n'
    req = (f"POST /up HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n"
           f"Content-Type: multipart/form-data; boundary=B\n\n{body}")
    r = api.post("/api/intruder/start", json={
        "request_text": req, "scheme": "http", "host": "127.0.0.1", "port": wire.port,
        "attack": "sniper", "payload_sets": [["x"]], "concurrency": 1,
    })
    _wait(api, r.json()["job_id"])
    sent_body = wire.requests[-1].split(b"\r\n\r\n", 1)[1]
    assert sent_body == b'--B\r\nContent-Disposition: form-data; name="f"\r\n\r\nx\r\n--B--\r\n'


TABS = {
    "tabs": [
        {"id": 1, "name": "login", "target": "https://a.test", "raw": "POST /login HTTP/1.1\nHost: a.test\n\nu=1",
         "verify": False, "follow": False, "http2": True, "resp": "HTTP/2 200", "sent": ""},
        {"id": 4, "name": "Sekme 4", "auto": True, "target": "", "raw": "", "resp": ""},
    ],
    "active_id": 4,
    "seq": 4,
}


def test_repeater_tabs_roundtrip(api):
    assert api.put("/api/repeater/tabs", json=TABS).json() == {"ok": True}
    got = api.get("/api/repeater/tabs").json()
    assert got["active_id"] == 4 and got["seq"] == 4
    assert [t["name"] for t in got["tabs"]] == ["login", "Sekme 4"]
    assert got["tabs"][0]["raw"].endswith("u=1") and got["tabs"][0]["http2"] is True


def test_repeater_tabs_travel_with_project(api):
    api.put("/api/repeater/tabs", json=TABS)
    assert api.post("/api/project/save", json={"name": "tabs-test"}).status_code == 200
    assert api.post("/api/project/new", json={"keep_config": True}).status_code == 200
    assert api.get("/api/repeater/tabs").json()["tabs"] == []
    assert api.post("/api/project/open", json={"name": "tabs-test"}).status_code == 200
    got = api.get("/api/repeater/tabs").json()
    assert [t["id"] for t in got["tabs"]] == [1, 4]
    api.delete("/api/project/tabs-test")
