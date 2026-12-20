"""New project without its settings keeps this machine's settings; HAR export / import keeps a body that could not
be decoded and never stores a status that is not a number."""
from __future__ import annotations

import gzip
import json

from blackwall import config, db, project


def test_new_project_without_settings_keeps_the_machine_keys(api):
    """arayuz-2: "keep settings" off resets the project's settings (scope ...), never this machine's: the agent
    policy, rate limit, upstream proxy, cage and plugins stay as they are live (as when a project is opened)."""
    before = dict(config.load())
    try:
        cfg = json.loads(json.dumps(before))
        cfg["agent_policy"]["approval"].update(unsafe_methods="deny", foreign_host="deny")
        cfg["agent_policy"]["budget"]["max_requests"] = 50
        cfg["rate_limit"]["rps"] = 2.0
        cfg["network"]["upstream"] = "http://127.0.0.1:3128"
        cfg.update(scope_enabled=True, allowed_hosts=["shop.test"])
        config.save(cfg)
        live = config.load()
        assert api.post("/api/project/new", json={"keep_config": False}).status_code == 200
        after = config.load()
        for k in project.MACHINE_KEYS:
            assert after[k] == live[k], k
        assert after["agent_policy"]["approval"]["unsafe_methods"] == "deny"
        assert after["rate_limit"]["rps"] == 2.0 and after["network"]["upstream"] == "http://127.0.0.1:3128"
        assert after["allowed_hosts"] == [] and not after["scope_enabled"]        # the project's settings: reset
    finally:
        config.save(before)


def _har_of(conn, resp_headers, resp_body):
    conn.execute("DELETE FROM flows")
    db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="h.test", port=80, path="/",
                   url="http://h.test/", http_version="HTTP/1.1", req_headers=[("Host", "h.test")], req_body=None,
                   status_code=200, reason="OK", resp_headers=resp_headers, resp_body=resp_body)
    har = project.to_har(conn.execute("SELECT * FROM flows").fetchall())
    conn.execute("DELETE FROM flows")
    project.import_har(conn, json.loads(json.dumps(har)))
    r = conn.execute("SELECT resp_headers, resp_body FROM flows").fetchone()
    return har["log"]["entries"][0]["response"]["content"], json.loads(r["resp_headers"]), bytes(r["resp_body"])


def test_har_round_trip_keeps_a_body_it_could_not_decode(api, monkeypatch):
    """arayuz-3: a gzip body over the decode limit is exported as stored (marked) and imported with its
    Content-Encoding, so it is still the same gzip; a small one is decoded both ways as before."""
    monkeypatch.setattr(db, "MAX_DECODED_BODY", 1024)
    conn = db.connect()
    try:
        raw = gzip.compress(b"B" * 4096)
        content, hdrs, body = _har_of(conn, [("Content-Type", "text/html"), ("Content-Encoding", "gzip")], raw)
        assert content.get("_blackwallEncoded") == "gzip"
        assert ["Content-Encoding", "gzip"] in hdrs and body == raw
        assert gzip.decompress(body) == b"B" * 4096
        # a broken gzip too: the bytes and the header stay together
        content, hdrs, body = _har_of(conn, [("Content-Encoding", "gzip")], b"\x1f\x8b notgzip")
        assert ["Content-Encoding", "gzip"] in hdrs and body == b"\x1f\x8b notgzip"
        # decodable: the HAR text is decoded and the imported flow has no Content-Encoding (as before)
        content, hdrs, body = _har_of(conn, [("Content-Type", "text/html"), ("Content-Encoding", "gzip")],
                                      gzip.compress(b"hello world"))
        assert "_blackwallEncoded" not in content and content["text"] == "hello world"
        assert body == b"hello world" and not any(k.lower() == "content-encoding" for k, _v in hdrs)
        conn.execute("DELETE FROM flows")
    finally:
        conn.close()


def test_har_import_status_is_a_number_or_none(api):
    """arayuz-4: a text status ("oops") is stored as None, not as text that breaks /api/coverage for good."""
    entries = [{"request": {"url": f"http://a.test/{i}", "method": "GET", "headers": [{"name": "X", "value": 1}]},
                "response": {"status": s, "headers": []}} for i, s in enumerate(["oops", 200.7, True, 99999, "201", 302])]
    r = api.post("/api/import/har", content=json.dumps({"log": {"entries": entries}}))
    assert r.status_code == 200 and r.json()["imported"] == 6
    assert api.get("/api/coverage").status_code == 200
    conn = db.connect()
    try:
        got = [x["status_code"] for x in conn.execute("SELECT status_code FROM flows WHERE host='a.test' ORDER BY id")]
        conn.execute("DELETE FROM flows WHERE host='a.test'")
    finally:
        conn.close()
    assert got == [None, 200, None, None, 201, 302]
