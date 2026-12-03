"""Race tab: groups of different requests and payload lists, in one burst."""
from __future__ import annotations

from blackwall.web.app import race_requests


def _run(api, **kw):
    return api.post("/api/race/run", json={"timeout": 5, "read_idle": 0.5, "prefix_delay_ms": 50, **kw})


def test_group_split_and_payloads():
    group = "GET /a HTTP/1.1\nHost: x\n\n---\nPOST /b HTTP/1.1\nHost: x\n\nq=1\n---\nGET /c HTTP/1.1\nHost: x\n\n"
    reqs = race_requests(group, [])
    assert [r.split("\n", 1)[0] for r in reqs] == ["GET /a HTTP/1.1", "POST /b HTTP/1.1", "GET /c HTTP/1.1"]
    assert reqs[1].endswith("q=1")
    reqs = race_requests("POST /login HTTP/1.1\nHost: x\n\nu=carlos&p=§x§", ["a", "b", "c"])
    assert [r.rsplit("=", 1)[1] for r in reqs] == ["a", "b", "c"]
    # one payload fills every marker (battering ram)
    assert race_requests("GET /?a=§x§&b=§y§ HTTP/1.1\nHost: x\n\n", ["1"])[0].startswith("GET /?a=1&b=1 ")


def test_bad_inputs(api, wire):
    r = _run(api, host="127.0.0.1", port=wire.port, request="GET / HTTP/1.1\nHost: x\n\n", payloads=["a"])
    assert r.status_code == 400   # payloads without §markers§
    two = "GET /§a§ HTTP/1.1\nHost: x\n\n---\nGET /b HTTP/1.1\nHost: x\n\n"
    assert _run(api, host="127.0.0.1", port=wire.port, request=two, payloads=["a"]).status_code == 400
    many = "GET /?p=§x§ HTTP/1.1\nHost: x\n\n"
    assert _run(api, host="127.0.0.1", port=wire.port, request=many,
                payloads=[str(i) for i in range(300)]).status_code == 400


def test_last_byte_group_of_different_requests(api, wire):
    group = (f"POST /cart HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nContent-Type: application/x-www-form-urlencoded\n\nitem=1\n"
             f"---\nPOST /coupon HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\ncode=PROMO\n"
             f"---\nGET /checkout HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n")
    r = _run(api, host="127.0.0.1", port=wire.port, tls=False, sync_mode="last-byte", request=group, count=20)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["group_size"] == 3 and d["count"] == 3        # N is ignored for a group
    assert sorted(x["label"] for x in d["results"]) == ["GET /checkout", "POST /cart", "POST /coupon"]
    assert all(x["status"] == 200 for x in d["results"])
    lines = sorted(q.split(b"\r\n", 1)[0] for q in wire.requests)
    assert lines == [b"GET /checkout HTTP/1.1", b"POST /cart HTTP/1.1", b"POST /coupon HTTP/1.1"]
    bodies = {q.split(b"\r\n", 1)[0]: q.split(b"\r\n\r\n", 1)[1] for q in wire.requests}
    assert bodies[b"POST /cart HTTP/1.1"] == b"item=1"
    assert bodies[b"POST /coupon HTTP/1.1"] == b"code=PROMO"
    # all three completed together (held back by the last byte, then released at once)
    assert max(wire.completed_at) - min(wire.completed_at) < 0.2


def test_last_byte_payload_list(api, wire):
    req = f"POST /login HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\nusername=carlos&password=§x§"
    pw = ["123456", "password", "qwerty", "letmein"]
    r = _run(api, host="127.0.0.1", port=wire.port, tls=False, request=req, payloads=pw)
    assert r.status_code == 200, r.text
    got = sorted(q.split(b"password=", 1)[1].decode() for q in wire.requests)
    assert got == sorted(pw)
    assert all(f"Content-Length: {len('username=carlos&password=' + p)}".encode() in q
               for q, p in zip(sorted(wire.requests, key=lambda q: q.split(b"password=", 1)[1]), sorted(pw)))


def test_single_request_still_sent_n_times(api, wire):
    r = _run(api, host="127.0.0.1", port=wire.port, tls=False,
             request=f"POST /redeem HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\ncode=X", count=5)
    assert r.status_code == 200, r.text
    assert r.json()["count"] == 5 and len(wire.requests) == 5


def test_single_packet_group(api, h2server):
    group = ("POST /my-account/change-email HTTP/1.1\nHost: localhost\n\nemail=a@x.test\n"
             "---\nPOST /my-account/change-email HTTP/1.1\nHost: localhost\n\nemail=carlos@x.test\n"
             "---\nGET /admin HTTP/1.1\nHost: localhost\n\n")
    r = _run(api, host="localhost", port=h2server.port, tls=True, sync_mode="single-packet", request=group)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["error"] is None, d["error"]
    assert d["count"] == 3 and all(x["status"] == 200 for x in d["results"])
    assert sorted(dict(h)[b":path"] for h in h2server.requests) == [
        b"/admin", b"/my-account/change-email", b"/my-account/change-email"]
    assert sorted(dict(h)[b":method"] for h in h2server.requests) == [b"GET", b"POST", b"POST"]
    assert h2server.bodies[b"/my-account/change-email"] in (
        b"email=a@x.testemail=carlos@x.test", b"email=carlos@x.testemail=a@x.test")
    # every END_STREAM arrived in the same read: one packet
    assert len(set(h2server.end_stream_reads)) == 1


def test_single_packet_payload_list(api, h2server):
    req = "POST /login HTTP/1.1\nHost: localhost\n\nu=carlos&p=§x§"
    r = _run(api, host="localhost", port=h2server.port, tls=True, sync_mode="single-packet",
             request=req, payloads=["a", "b"])
    assert r.status_code == 200, r.text
    assert r.json()["count"] == 2
    assert len(set(h2server.end_stream_reads)) == 1
