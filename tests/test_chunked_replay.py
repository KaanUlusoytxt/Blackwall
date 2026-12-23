"""A request the proxy captured with a chunked body is stored decoded, with its Transfer-Encoding header. Whatever
sends it again must not put that header in front of a body that has no chunks any more."""
from __future__ import annotations

import base64
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import agentpolicy, config, db, proof
from blackwall.proof.planning import request_of
from test_authz import _wait
from test_retest import _clean, _record  # noqa: F401

SECRET = "pwhash-7c1d90e2"


class _H(BaseHTTPRequestHandler):
    """Reads a chunked body strictly: anything that is not a chunk is a 400, as on a real server."""
    protocol_version = "HTTP/1.1"
    timeout = 3

    def log_message(self, *a):
        pass

    def _chunked(self) -> bytes:
        body = b""
        while True:
            size = int(self.rfile.readline().strip(), 16)
            body += self.rfile.read(size)
            if self.rfile.readline() != b"\r\n":
                raise ValueError("no line break after a chunk")
            if not size:
                return body

    def do_GET(self):
        self.do_POST()

    def do_POST(self):
        te = self.headers.get("Transfer-Encoding")
        self.server.paths.append(self.path)
        try:
            body = self._chunked() if te else self.rfile.read(int(self.headers.get("Content-Length") or 0))
            sid = (self.headers.get("Cookie") or "").removeprefix("sid=")
            st = 200
            if self.path == "/mine":              # each user's own page
                st = 200 if sid else 401
                out = f"<p>orders of {sid or 'nobody, log in'}</p>{SECRET if sid == 'bob' else ''}".encode()
            else:                                 # bob's item; the bug: user a may read it too
                out = b"<p>item</p>" + (SECRET.encode() if sid in ("a", "bob") else b"nothing here")
        except (ValueError, OSError):
            body, st, out = None, 400, b"bad chunk"
            self.close_connection = True
        self.server.seen.append((self.requestline.split()[0], te, self.headers.get("Content-Length"), body, st))
        self.send_response(st)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


@pytest.fixture
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    s.seen, s.paths = [], []
    threading.Thread(target=s.serve_forever, daemon=True).start()
    s.origin = f"http://127.0.0.1:{s.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield s
    config.save(before)
    s.shutdown()
    s.server_close()


def _capture(proxy: int, srv, body: bytes, sid: str = "a", path: str = "/item") -> int:
    """The body sent in two chunks through the real proxy; the id of its flow in History."""
    half = len(body) // 2
    wire = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in (body[:half], body[half:])) + b"0\r\n\r\n"
    host = srv.origin.removeprefix("http://")
    n = len(srv.seen)
    conn = db.connect()
    try:
        last = conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
    finally:
        conn.close()
    with socket.create_connection(("127.0.0.1", proxy), timeout=10) as c:
        c.sendall((f"POST {srv.origin}{path} HTTP/1.1\r\nHost: {host}\r\nCookie: sid={sid}\r\nConnection: close\r\n"
                   "Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n").encode() + wire)
        while c.recv(65536):
            pass
    assert srv.seen[n][3] == body and srv.seen[n][4] == 200
    end = time.monotonic() + 5
    while time.monotonic() < end:
        conn = db.connect()
        try:
            r = conn.execute("SELECT id, req_body FROM flows WHERE source='proxy' AND port=? AND id>? ORDER BY id DESC LIMIT 1",
                             (srv.server_address[1], last)).fetchone()
        finally:
            conn.close()
        if r and bytes(r["req_body"]) == body:
            return r["id"]
        time.sleep(0.05)
    raise AssertionError("the flow was not stored")


def _facts(row) -> dict:
    return agentpolicy._plan_send_request(request_of(row))[1][0]


def _one_length(srv) -> None:
    """Every request that arrived was understood and stated its length once, by Content-Length."""
    assert srv.seen and all(st == 200 and te is None and int(cl) == len(body) for _m, te, cl, body, st in srv.seen), srv.seen


def test_a_proof_on_captured_chunked_requests(agent_api, proxy, srv):
    x, k = _capture(proxy, srv, b"id=1"), _capture(proxy, srv, b"id=1", "carol")
    human = agent_api.human
    own = human.post("/api/repeater/send", json={"method": "GET", "url": srv.origin + "/mine",
                                                 "headers": [["Cookie", "sid=bob"]]}).json()["id"]
    del srv.seen[:]
    r = _record(human, srv, [x], {"kind": "replay_marker", "flow_id": x, "control_flow_id": k, "marker": SECRET,
                                  "owner_flow_id": own}, "/item")
    assert r["status"] == "proven", (r, srv.seen)
    posts = [s for s in srv.seen if s[0] == "POST"]
    assert posts and all(s[1:] == (None, "4", b"id=1", 200) for s in posts), posts
    row = proof.load_flows([x])[x]
    assert "transfer-encoding" in str(row["req_headers"]).lower()        # History still shows what was captured
    f = _facts(row)                                                      # and the plan judges what is sent
    assert not f["unsafe"] and not f["framing"]


def test_a_captured_request_and_its_repeater_twin_make_one_proof(agent_api, proxy, srv):
    """The control is the captured request sent from Repeater (no Transfer-Encoding there): the framing of the capture
    is no difference between the two."""
    human, x = agent_api.human, _capture(proxy, srv, b"id=1")
    row = proof.load_flows([x])[x]

    def twin(sid, body):
        hs = [[k, f"sid={sid}" if k == "Cookie" else v] for k, v in db.resend_headers("proxy", json.loads(row["req_headers"]))]
        return human.post("/api/repeater/send", json={"method": "POST", "url": row["url"], "headers": hs,
                                                      "body_text": body}).json()["id"]
    own = human.post("/api/repeater/send", json={"method": "GET", "url": srv.origin + "/mine",
                                                 "headers": [["Cookie", "sid=bob"]]}).json()["id"]
    r = _record(human, srv, [x], {"kind": "replay_marker", "flow_id": x, "control_flow_id": twin("carol", "id=1"),
                                  "marker": SECRET, "owner_flow_id": own}, "/item")
    assert r["status"] == "proven", r
    t = twin("a", "id=2")
    changed, why = proof.one_param_variant(row, proof.load_flows([t])[t])
    assert changed == ("body:id", "1", "2"), why


def _by_hand(client, srv, body: bytes, sid: str = "a") -> int:
    return client.post("/api/repeater/send", json={
        "method": "POST", "url": srv.origin + "/item", "body_base64": base64.b64encode(body).decode(),
        "headers": [["Cookie", f"sid={sid}"], ["Content-Type", "application/x-www-form-urlencoded"],
                    ["Transfer-Encoding", "chunked"]]}).json()["id"]


def test_a_transfer_encoding_written_by_hand_is_a_difference(agent_api, srv):
    fid = _by_hand(agent_api.human, srv, b"4\r\nid=1\r\n0\r\n\r\n")
    a = dict(proof.load_flows([fid])[fid])
    b = dict(a, req_headers=json.dumps(db.resend_headers("proxy", json.loads(a["req_headers"]))))
    changed, why = proof.one_param_variant(a, b)
    assert changed is None and "headers differ" in why
    a["source"] = b["source"] = "proxy"                                  # the same pair as captures: no difference
    assert "headers differ" not in proof.one_param_variant(a, b)[1]


@pytest.mark.parametrize("body", [b"4\r\nid=1\r\n0\r\n\r\n", b"2\r\n\xff\xfe\r\n0\r\n\r\n"])
def test_a_request_sent_byte_for_byte_keeps_its_path(api, srv, body):
    r = api.post("/api/repeater/send", json={
        "method": "POST", "url": srv.origin + "/a/../b%2f/./c?q=/../x", "headers": [["Transfer-Encoding", "chunked"]],
        "body_base64": base64.b64encode(body).decode()}).json()
    assert r["status_code"] == 200 and srv.paths == ["/a/../b%2f/./c?q=/../x"] and r["path"] == srv.paths[0]


@pytest.mark.parametrize("path", [b"/admin", b"/a\xa0b", b"/a\x85b", "/aà".encode()])
def test_a_second_request_in_the_body_is_charged(api, srv, path):
    body = b"0\r\n\r\nDELETE " + path + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n\xff"
    from blackwall.web import app as eng
    cost, facts, _ = agentpolicy._plan_send_request(eng.RepeaterRequest(
        method="POST", url=srv.origin + "/item", headers=[("Transfer-Encoding", "chunked")],
        body_base64=base64.b64encode(body).decode()))
    assert cost == 2 and facts[0]["unsafe"]


def test_the_low_users_own_record_is_found_for_a_body_chunked_by_hand(api, srv):
    from blackwall.web import authz_routes, scan_routes
    mine, theirs = (_by_hand(api, srv, b"4\r\nid=1\r\n0\r\n\r\n", sid) for sid in ("a", "carol"))
    conn = db.connect()
    try:
        [(_i, base)] = scan_routes._scan_bases(conn, scan_routes.ScanIn(flow_ids=[mine]))
    finally:
        conn.close()
    _stored, own = authz_routes._authz_history(mine, base, [("Cookie", "sid=carol")])
    assert theirs and own is not None and "nothing here" in own.text


def test_a_binary_body_chunked_by_hand_goes_out_as_written(agent_api, srv):
    fid = _by_hand(agent_api.human, srv, b"2\r\n\xff\xfe\r\n0\r\n\r\n")
    assert srv.seen == [("POST", "chunked", None, b"\xff\xfe", 200)]
    row = proof.load_flows([fid])[fid]
    assert _facts(row)["unsafe"]
    del srv.seen[:]
    proof.replay._engine_send(row, 5)
    assert srv.seen == [("POST", "chunked", None, b"\xff\xfe", 200)]


def test_a_body_chunked_by_hand_is_not_chunked_twice(api, srv):
    """The authorization tester, a macro step and the report's curl line state the length themselves."""
    from blackwall import h1report, project, session
    fid = _by_hand(api, srv, b"3\r\nid=\r\n1;x=y\r\n1\r\n0\r\n\r\n")
    del srv.seen[:]
    r = api.post("/api/authz", json={"flow_ids": [fid], "low_headers": "Cookie: sid=b", "resend_original": True})
    _wait(api, r.json()["job_id"])
    assert session.run_macro({"name": "m", "steps": [api.get(f"/api/flows/{fid}/as-step").json()]})["ok"]
    _one_length(srv)
    assert len(srv.seen) >= 3 and {s[3] for s in srv.seen} == {b"id=1"}
    conn = db.connect()
    try:
        curl = h1report.curl_command(db.get_flow(conn, fid))
        # its own HAR export comes back decoded, like any HAR
        project.import_har(conn, {"log": {"entries": [project.har_entry(db.get_flow_raw(conn, fid))]}})
        back = conn.execute("SELECT * FROM flows ORDER BY id DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    binary = h1report.curl_command({"method": "POST", "url": "http://h.test/", "source": "repeater", "req_body": {
        "text": None, "base64": base64.b64encode(b"2\r\n\xff\xfe\r\n0\r\n\r\n").decode()},
        "req_headers": [["Transfer-Encoding", "chunked"]]})
    assert "Transfer-Encoding" not in binary and "@body.bin" in binary
    assert "Transfer-Encoding" not in curl and curl.endswith("--data-binary id=1")
    assert back["source"] == "import" and bytes(back["req_body"]) == b"id=1"
    assert "transfer-encoding" not in back["req_headers"].lower()


@pytest.mark.parametrize("body, data", [
    (b"4\r\nid=1\r\n0\r\n\r\n", b"id=1"), (b"0\r\n\r\n", b""), (b"A \r\n0123456789\r\n0\r\n\r\n", b"0123456789"),
    (b"000000004\r\nid=1\r\n000\r\n\r\n", b"id=1"), (b"id=1", None), (b"", None), (b"5\r\nid=1\r\n0\r\n\r\n", None), (b"4\r\nid=1\r\n", None),
    (b"0\r\n\r\nDELETE /admin HTTP/1.1\r\n\r\n", None), (b"0\r\nX: y\r\n\r\n", None)])
def test_only_a_well_formed_chunked_body_is_decoded(body, data):
    hs = [["transfer-encoding", "Chunked"], ["X", "y"]]
    want = (hs, body) if data is None else ([["X", "y"]], data)
    if data is not None:
        got, _ = db.resend_decoded("repeater", [*hs, ("Content-Length", "99")], body)
        assert got[-1] == ("Content-Length", str(len(data)))
    assert db.resend_decoded("repeater", hs, body) == want
    assert db.resend_decoded("proxy", hs, body) == ([["X", "y"]], body)      # stored decoded: never read as chunks


def test_a_body_written_by_hand_keeps_its_chunks(agent_api, srv):
    """The control: Repeater stores the chunked body as written, so its replay and the replay of that replay carry the
    header, and stay unsafe for the approval."""
    j = {"method": "POST", "url": srv.origin + "/item", "headers": [["Transfer-Encoding", "chunked"]],
         "body_text": "4\r\nid=1\r\n0\r\n\r\n"}
    fid = agent_api.human.post("/api/repeater/send", json=j).json()["id"]
    for _ in range(2):
        row = proof.load_flows([fid])[fid]
        assert _facts(row)["unsafe"]
        del srv.seen[:]
        fid = proof.replay._engine_send(row, 5)["id"]
        assert srv.seen == [("POST", "chunked", None, b"id=1", 200)]


def test_run_authz_on_a_captured_chunked_request(api, proxy, srv):
    x = _capture(proxy, srv, b"id=1")
    del srv.seen[:]
    r = api.post("/api/authz", json={"flow_ids": [x], "low_headers": "Cookie: sid=b", "resend_original": True,
                                     "swap_with_privileged": True, "replace": [{"from": "id=1", "to": "id=22"}]})
    assert r.status_code == 200, r.text
    _wait(api, r.json()["job_id"])
    _one_length(srv)
    assert {s[3] for s in srv.seen} == {b"id=1", b"id=22"}


def test_the_scanner_and_param_miner_base_of_a_captured_chunked_request(proxy, srv):
    from blackwall.web.scan_routes import ScanIn, _scan_bases
    from blackwall.web.tool_routes import _flow_base
    x = _capture(proxy, srv, b"id=1")
    conn = db.connect()
    try:
        bases = [b for _i, b in _scan_bases(conn, ScanIn(flow_ids=[x]))] + [_flow_base(conn, x)[1]]
    finally:
        conn.close()
    assert len(bases) == 2
    for b in bases:
        assert b.body == b"id=1" and "transfer-encoding" not in {k.lower() for k, _ in b.headers}


def test_a_macro_step_from_a_captured_chunked_request(api, proxy, srv):
    from blackwall import session
    x = _capture(proxy, srv, b"user=a&pass=b")
    del srv.seen[:]
    r = session.run_macro({"name": "m", "steps": [api.get(f"/api/flows/{x}/as-step").json()]})
    assert r["ok"], r
    _one_length(srv)
    assert srv.seen[0][3] == b"user=a&pass=b"


def test_what_get_flow_shows_an_agent_can_be_sent(api, proxy, srv, monkeypatch):
    from contextlib import nullcontext
    from blackwall.mcp_tools import engine, history
    x = _capture(proxy, srv, b"id=1")
    del srv.seen[:]
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(engine, "_client", lambda *a, **k: nullcontext(api))
    p = history.get_flow(x, parts=["request_headers", "request_body"])
    assert "transfer-encoding" not in history.get_flow(x)["request"].lower()
    r = api.post("/api/repeater/send", json={
        "method": "POST", "url": p["url"], "body_text": p["request_body"],
        "headers": [line.split(": ", 1) for line in p["request_headers"].splitlines()]})
    assert r.json()["status_code"] == 200, r.text
    _one_length(srv)
