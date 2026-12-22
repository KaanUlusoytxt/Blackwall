"""Authz tester: session headers from a flow, id replacements, the swapped-id replay, MCP tools."""
from __future__ import annotations

import contextlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from blackwall import active, authz, db

OWNERS = {"sessA": "100", "sessB": "200"}      # session cookie -> portal it owns
CSRF = "X-HubSpot-CSRF-hubspotapi"
NOTES = {"100": "alpha record of the first tenant, quite long text to look different",
         "200": "completely other content that belongs to the second tenant and is not similar at all"}
DATA_OF = {"100": [{"id": 1, "name": "Alice Example", "mail": "alice@example.test"}, {"id": 2, "name": "Bob Example"}],
           "200": [{"id": 9, "name": "Carol Other", "mail": "carol@other.test"}, {"id": 8, "name": "Dave Other"}]}


class _App(BaseHTTPRequestHandler):
    """Tiny multi-tenant app. /own/<id> checks ownership, /leaky/<id> does not, POST /api/contact reads JSON."""
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []
    grants = 0

    def log_message(self, *a):
        pass

    def _reply(self, status, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        _App.seen.append({"path": self.path, "headers": dict(self.headers), "body": body, "raw_len": n})
        if self.path.startswith("/public/socket-info"):   # the same constant for every caller, logged in or not
            return self._reply(200, '{"socketResource":"1001/01/0/0/socket.io","serverSocketVersion":"4.7.5",'
                                    '"serverProtocolVersion":5}')
        if self.path.startswith("/open/"):     # no auth check at all: the object itself leaks
            fid = self.path.split("?")[0].rsplit("/", 1)[-1]
            return self._reply(200, json.dumps({"file": fid, "name": "q3-plan.docx", "size": 4096}))
        cookie = self.headers.get("Cookie", "")
        sess = cookie.split("=", 1)[1] if cookie.startswith("s=") else ""
        me = OWNERS.get(sess)
        if not me:
            return self._reply(401, '{"err":"login"}')
        if self.headers.get(CSRF) != "csrf-" + sess:
            return self._reply(403, '{"err":"csrf"}')
        path = self.path.split("?")[0]
        pid = path.rsplit("/", 1)[-1]
        if path.startswith("/own/"):
            if pid != me:
                return self._reply(403, '{"err":"not yours"}')
            return self._reply(200, json.dumps({"portal": pid, "secret": "data-of-" + pid}))
        if path.startswith("/leaky/"):
            return self._reply(200, json.dumps({"portal": pid, "secret": "data-of-" + pid, "notes": NOTES.get(pid, "n/a")}))
        if path.startswith("/ignore/"):      # ignores the id: always the caller's own object
            return self._reply(200, json.dumps({"portal": me, "secret": "data-of-" + me, "notes": NOTES[me]}))
        if path.startswith("/empty/"):       # 200 with an empty list for somebody else's tenant
            return self._reply(200, json.dumps(DATA_OF[pid] if pid == me else []))
        if path.startswith("/soft404/"):
            return self._reply(200, json.dumps(DATA_OF[pid] if pid == me else {"error": "not found", "code": 404}))
        if path.startswith("/echo/"):        # same page for any id, only echoing it
            return self._reply(200, "<html><body>" + "Welcome to the portal page. " * 12 + f"You asked for {pid}.</body></html>")
        if path == "/api/me/self":          # identity-free: every caller gets THEIR OWN record, same shape
            return self._reply(200, json.dumps({"id": me, "name": "User " + me, "role": "member", "plan": "free", "bio": "x" * 300}))
        if path.startswith("/space/"):       # another user's space: a plain redirect to the caller's own
            if pid != me:
                text = f"Found. Redirecting to /space/{me}"
                self.send_response(302)
                self.send_header("Location", f"/space/{me}")
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(text)))
                self.end_headers()
                self.wfile.write(text.encode())
                return
            return self._reply(200, "<html><body>" + "Space content. " * 600 + "</body></html>")
        if path.startswith("/etag/") or path.startswith("/always304/"):   # conditional GET: 304 with no body
            if path.startswith("/always304/") or self.headers.get("If-None-Match") \
                    or self.headers.get("If-Modified-Since"):
                self.send_response(304)
                self.send_header("ETag", '"v1"')
                self.end_headers()
                return
            return self._reply(200, json.dumps({"portal": pid, "secret": "data-of-" + pid, "notes": NOTES.get(pid, "n/a")}))
        if path.startswith("/api/files/delete"):   # 200 whatever happens; the body tells
            return self._reply(200, '{"deleted": true}' if me == "100" else '{"deleted": false}')
        if path == "/api/grant":           # state-changing: the 2nd grant by the owner fails
            _App.grants += 1
            return self._reply(200, json.dumps({"success": _App.grants == 1, "n": "x" * 40}))
        if path == "/api/contact":
            cid = json.loads(body or b"{}").get("contactId", "")
            return self._reply(200, json.dumps({"contact": cid, "owner": "x" * (len(cid) + 40)}))
        self._reply(404, "{}")

    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = _handle


@pytest.fixture
def app_server():
    _App.seen = []
    _App.grants = 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def _flow(port, sess, path, method="GET", body=b"", extra=(), ctype="application/json", resp_body=None):
    hdrs = [("Host", f"127.0.0.1:{port}"), ("Cookie", "s=" + sess), (CSRF, "csrf-" + sess),
            ("X-Other", "keep-me-" + sess), *extra]
    if body:
        hdrs += [("Content-Type", ctype), ("Content-Length", str(len(body)))]
    conn = db.connect()
    try:
        fid = db.insert_flow(conn, source="proxy", method=method, scheme="http", host="127.0.0.1", port=port,
                             path=path.split("?")[0], url=f"http://127.0.0.1:{port}{path}", http_version="HTTP/1.1",
                             req_headers=hdrs, req_body=body or None, status_code=200,
                             **({"resp_headers": [("Content-Type", "application/json")], "resp_body": resp_body}
                                if resp_body is not None else {}))
    finally:
        conn.close()
    return fid


def _wait(api, jid):
    for _ in range(100):
        j = api.get(f"/api/tools/job/{jid}").json()
        if j["state"] != "running":
            return j
        time.sleep(0.1)
    raise AssertionError("authz job did not finish")


# -- units -----------------------------------------------------------------------------
def test_extract_session_headers_picks_cookie_and_csrf_only():
    hs = [("Host", "x"), ("cookie", "a=1"), ("Authorization", "Bearer t"), ("X-HubSpot-CSRF-hubspotapi", "c"),
          ("X-XSRF-TOKEN", "d"), ("User-Agent", "ua"), ("Accept", "*/*")]
    assert authz.extract_session_headers(hs) == [("cookie", "a=1"), ("Authorization", "Bearer t"),
                                                 ("X-HubSpot-CSRF-hubspotapi", "c"), ("X-XSRF-TOKEN", "d")]
    assert authz.extract_session_headers(hs, names=["cookie"], csrf_patterns=["^x-xsrf"]) == \
        [("cookie", "a=1"), ("X-XSRF-TOKEN", "d")]
    assert authz.extract_session_headers(hs, names=[], csrf_patterns=[]) == []


def test_replacements_path_query_json_body_and_content_length():
    b = active.Base("POST", "https://h.test/portal/149971790/c?portalId=149971790&x=1#f",
                    [("Host", "h.test"), ("Content-Length", "47"), ("Content-Type", "application/json")],
                    b'{"portalId":149971790,"contactId":"951283581161"}')
    out, n = authz.apply_replacements(b, [("149971790", "149971836"), ("951283581161", "7")])
    assert n == 3
    assert out.url == "https://h.test/portal/149971836/c?portalId=149971836&x=1#f"
    assert out.body == b'{"portalId":149971836,"contactId":"7"}'
    assert dict(out.headers)["Content-Length"] == str(len(out.body)) != "47"
    # the host is never rewritten, and nothing matching -> unchanged, 0
    same, k = authz.apply_replacements(b, [("h.test", "evil.test")])
    assert k == 0 and same.url == b.url and same.body == b.body


# -- API end to end --------------------------------------------------------------------
def test_low_session_from_flow_lifts_cookie_and_csrf(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/own/100")
    b = _flow(app_server, "sessB", "/own/200")        # user B's own request: the session source
    r = api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": True})
    assert r.status_code == 200, r.text
    job = _wait(api, r.json()["job_id"])
    row = job["rows"][0]
    assert row["orig_status"] == 200
    assert row["low"]["verdict"] == "enforced" and row["low"]["status"] == 403     # B may not read A's portal
    assert row["unauth"]["status"] == 401 and row["unauth"]["verdict"] == "enforced"
    low_req = next(s for s in _App.seen if s["headers"].get("Cookie") == "s=sessB" and s["path"] == "/own/100")
    assert low_req["headers"][CSRF] == "csrf-sessB"            # B's CSRF travelled with B's cookie
    assert low_req["headers"]["X-Other"] == "keep-me-sessA"    # other headers are the original's
    assert row["low"]["snippet"] and "not yours" in row["low"]["snippet"]


def test_swapped_ids_privileged_replay_detects_idor(api, scan_scope, app_server):
    leaky = _flow(app_server, "sessA", "/leaky/100?portalId=100")
    safe = _flow(app_server, "sessA", "/own/100?portalId=100")
    r = api.post("/api/authz", json={"flow_ids": [leaky, safe], "unauth": False, "swap_with_privileged": True,
                                     "replace": [{"from": "100", "to": "200"}]})
    assert r.status_code == 200, r.text
    job = _wait(api, r.json()["job_id"])
    rows = {x["flow_id"]: x for x in job["rows"]}
    assert rows[leaky]["swap"]["verdict"] == "bypassed" and rows[leaky]["swap"]["replaced"] == 2
    assert "data-of-200" in rows[leaky]["swap"]["snippet"]
    assert rows[safe]["swap"]["verdict"] == "enforced" and rows[safe]["swap"]["status"] == 403
    assert [f["type"] for f in job["found"]] == ["authz-idor"]
    # the wire: ORIGINAL session (A), swapped id in path and query
    assert any(s["path"] == "/leaky/200?portalId=200" and s["headers"]["Cookie"] == "s=sessA" for s in _App.seen)


def test_replace_in_json_body_keeps_content_length(api, scan_scope, app_server):
    body = b'{"contactId":"951283581161","portalId":100}'
    f = _flow(app_server, "sessA", "/api/contact", "POST", body)
    r = api.post("/api/authz", json={"flow_ids": [f], "unauth": False, "swap_with_privileged": True, "resend_original": True,
                                     "replace": [{"from": "951283581161", "to": "42"}]})
    job = _wait(api, r.json()["job_id"])
    sent = [s for s in _App.seen if s["body"] == b'{"contactId":"42","portalId":100}']
    assert sent and sent[0]["raw_len"] == len(sent[0]["body"])
    assert job["rows"][0]["swap"]["verdict"] == "bypassed"          # different contact data came back 200


def test_swap_needs_replace_and_unknown_flow(api, scan_scope, app_server):
    f = _flow(app_server, "sessA", "/leaky/100")
    assert api.post("/api/authz", json={"flow_ids": [f], "swap_with_privileged": True}).status_code == 400
    assert api.post("/api/authz", json={"flow_ids": [f], "low_from_flow_id": 99999999}).status_code == 404
    nosess = _flow(app_server, "sessA", "/leaky/1")
    conn = db.connect()
    conn.execute("UPDATE flows SET req_headers = '[[\"Host\",\"x\"]]' WHERE id = ?", (nosess,))
    conn.close()
    assert api.post("/api/authz", json={"flow_ids": [f], "low_from_flow_id": nosess}).status_code == 400


def test_old_style_low_headers_still_work(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/own/100")
    r = api.post("/api/authz", json={"flow_ids": [a], "low_headers": f"Cookie: s=sessB\n{CSRF}: csrf-sessB"})
    job = _wait(api, r.json()["job_id"])
    assert job["rows"][0]["low"]["verdict"] == "enforced" and "swap" in job["rows"][0]


# -- MCP tools -------------------------------------------------------------------------
@pytest.fixture
def mcp(api, monkeypatch, app_server):
    from blackwall import mcp_server
    from blackwall.mcp_tools import engine as mcp_engine
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(api))   # the real API, in-process
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    return mcp_server


def test_mcp_run_authz_returns_compact_rows(api, scan_scope, mcp, app_server):
    a = _flow(app_server, "sessA", "/leaky/100?portalId=100")
    b = _flow(app_server, "sessB", "/own/200")
    out = mcp.run_authz(flow_ids=[a], low_from_flow_id=b, swap_with_privileged=True,
                        replace=[{"from": "100", "to": "200"}], max_wait=20)
    assert out["state"] == "done" and out["total"] == 1
    row = out["rows"][0]
    assert row["method"] == "GET" and row["path"] == "/leaky/100?portalId=100" and row["orig"]["status"] == 200
    assert set(row["low"]) >= {"status", "len", "verdict", "reason", "snippet"}
    assert row["swap"]["verdict"] == "bypassed"
    assert out["summary"]["swap"] == {"bypassed": 1} and out["summary"]["requests"] == 1
    assert "sessA" not in json.dumps(out) and "sessB" not in json.dumps(out)      # no credentials echoed
    again = mcp.get_authz_job(out["job_id"])
    assert again["summary"] == out["summary"]


def test_mcp_run_authz_respects_allow_list(mcp, monkeypatch, app_server):
    a = _flow(app_server, "sessA", "/leaky/100")
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "other.example")
    with pytest.raises(ValueError, match="allow-list"):
        mcp.run_authz(flow_ids=[a])
    with pytest.raises(ValueError, match="allow-list"):
        mcp.run_authz(host="127.0.0.1")
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "")
    with pytest.raises(ValueError, match="BLACKWALL_ALLOWED_HOSTS"):
        mcp.run_authz(host="127.0.0.1")
    with pytest.raises(ValueError, match="flow_ids or host"):
        mcp.run_authz()


def test_mcp_run_authz_payload_mapping(monkeypatch):
    from blackwall import mcp_server
    from blackwall.mcp_tools import engine as mcp_engine
    sent = {}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.startswith("/api/flows/"):
            return httpx.Response(200, json={"url": "http://a.example.com/x"})
        if req.url.path == "/api/authz":
            sent.update(json.loads(req.content))
            return httpx.Response(200, json={"job_id": "j1"})
        return httpx.Response(200, json={"id": "j1", "kind": "authz", "state": "done", "done": 0, "total": 0, "rows": [], "found": []})

    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_client", lambda: httpx.Client(base_url="http://bw.test", transport=httpx.MockTransport(handler)))
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "*.example.com")
    mcp_server.run_authz(host="a.example.com", path_prefix="/api", low_from_flow_id=7, unauth=False,
                         replace=[{"from": "1", "to": "2"}], swap_with_privileged=True, enforce_regex="denied", max_requests=9,
                         low_header_names=["cookie", "x-api-key"], csrf_patterns=["^x-csrf"], priv_from_flow_id=8)
    assert sent["priv_from_flow_id"] == 8
    assert sent["low_header_names"] == ["cookie", "x-api-key"] and sent["csrf_patterns"] == ["^x-csrf"]
    assert sent["host"] == "a.example.com" and sent["low_from_flow_id"] == 7 and sent["unauth"] is False
    assert sent["replace"] == [{"from": "1", "to": "2"}] and sent["swap_with_privileged"] is True
    assert sent["enforce_regex"] == "denied" and sent["max_requests"] == 9 and sent["path_prefix"] == "/api"


# -- review fixes ------------------------------------------------------------------------
def _other_host_flow(port, host="127.0.0.2"):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method="GET", scheme="http", host=host, port=port, path="/me",
                              url=f"http://{host}:{port}/me", http_version="HTTP/1.1",
                              req_headers=[("Host", host), ("Cookie", "s=sessB"), (CSRF, "csrf-sessB")],
                              req_body=None, status_code=200)
    finally:
        conn.close()


def test_low_session_from_another_host_is_refused_and_never_sent(api, app_server):
    from blackwall import config
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "127.0.0.2"]))
    try:
        a = _flow(app_server, "sessA", "/leaky/100")
        foreign = _other_host_flow(app_server)
        r = api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": foreign})
        assert r.status_code == 400 and "another host" in r.text
        assert not _App.seen                                    # nothing was sent at all
        config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
        assert api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": foreign}).status_code == 403
        assert not _App.seen
    finally:
        config.save(before)


def test_mcp_run_authz_low_flow_host_must_be_allowed(api, scan_scope, mcp, app_server, monkeypatch):
    a = _flow(app_server, "sessA", "/leaky/100")
    foreign = _other_host_flow(app_server, "evil.example")
    with pytest.raises(ValueError, match="allow-list"):
        mcp.run_authz(flow_ids=[a], low_from_flow_id=foreign)
    assert not _App.seen


def test_low_replay_strips_privileged_headers_the_low_flow_lacks(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/leaky/100", extra=[("X-Api-Key", "PRIV-KEY"), ("X-Custom-CSRF-Id", "priv-c")])
    b = _flow(app_server, "sessB", "/own/200")            # B has no x-api-key
    r = api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "low_header_names": ["cookie", "x-api-key"]})
    assert r.status_code == 200, r.text
    _wait(api, r.json()["job_id"])
    low = [s for s in _App.seen if s["headers"].get("Cookie") == "s=sessB" and s["path"] == "/leaky/100"]
    assert low
    names = {k.lower() for k in low[0]["headers"]}
    assert "x-api-key" not in names and "x-custom-csrf-id" not in names
    assert "PRIV-KEY" not in json.dumps(low[0]["headers"])
    assert low[0]["headers"]["X-Other"] == "keep-me-sessA"


def test_unauth_replay_drops_csrf_and_configured_headers(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/leaky/100", extra=[("X-Api-Key", "PRIV-KEY")])
    r = api.post("/api/authz", json={"flow_ids": [a], "unauth": True, "low_header_names": ["cookie", "x-api-key"]})
    assert r.status_code == 200, r.text
    _wait(api, r.json()["job_id"])
    anon = [s for s in _App.seen if "Cookie" not in s["headers"]]
    assert anon
    names = {k.lower() for k in anon[0]["headers"]}
    assert CSRF.lower() not in names and "x-api-key" not in names and "authorization" not in names
    assert anon[0]["headers"]["X-Other"] == "keep-me-sessA"


def test_low_from_flow_with_typed_headers_when_flow_has_no_session(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/own/100")
    nosess = _flow(app_server, "sessA", "/leaky/1")
    conn = db.connect()
    conn.execute("UPDATE flows SET req_headers = '[[\"Host\",\"x\"]]' WHERE id = ?", (nosess,))
    conn.close()
    r = api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": nosess,
                                     "low_headers": f"Cookie: s=sessB\n{CSRF}: csrf-sessB"})
    assert r.status_code == 200, r.text
    assert _wait(api, r.json()["job_id"])["rows"][0]["low"]["verdict"] == "enforced"


def _swap_job(api, fid, **kw):
    r = api.post("/api/authz", json={"flow_ids": [fid], "unauth": False, "replace": [{"from": "100", "to": "200"}], **kw})
    assert r.status_code == 200, r.text
    return _wait(api, r.json()["job_id"])


@pytest.mark.parametrize("path,why", [
    ("/ignore/100", "same response"),       # id ignored: the caller's own object
    ("/empty/100", "tiny body"),         # 200 [] for another tenant
    ("/soft404/100", "much smaller"),       # 200 {"error": "not found"}
    ("/echo/100", "same response"),         # page that only echoes the id
])
def test_swapped_ids_false_positives_are_unknown_and_raise_no_issue(api, scan_scope, app_server, path, why):
    f = _flow(app_server, "sessA", path)
    job = _swap_job(api, f, swap_with_privileged=True)
    sw = job["rows"][0]["swap"]
    assert sw["verdict"] == "unknown" and why.replace("tiny body", "tiny") in sw["reason"], sw
    assert job["found"] == []


def test_low_replay_with_swapped_ids_uses_an_unswapped_low_baseline(api, scan_scope, app_server):
    f = _flow(app_server, "sessA", "/ignore/100")
    b = _flow(app_server, "sessB", "/own/200")
    job = _swap_job(api, f, low_from_flow_id=b)
    row = job["rows"][0]
    assert row["low_baseline"]["status"] == 200
    assert row["low"]["verdict"] == "unknown" and "original ids" in row["low"]["reason"]
    assert job["found"] == []
    # the baseline went out with B's session and the ORIGINAL id
    assert any(s["path"] == "/ignore/100" and s["headers"].get("Cookie") == "s=sessB" for s in _App.seen)


def test_truly_leaky_endpoint_is_still_a_confident_bypass(api, scan_scope, app_server):
    f = _flow(app_server, "sessA", "/leaky/100")
    job = _swap_job(api, f, swap_with_privileged=True)
    assert job["rows"][0]["swap"]["verdict"] == "bypassed"
    assert [x["type"] for x in job["found"]] == ["authz-idor"]


def test_error_shaped_bodies():
    for t in ('{"error":"not found"}', "[]", "{}", '{"success": false, "message": "x"}', '{"data": [], "total": 0}',
              "<html>404 Not Found</html>", '{"status":"error"}'):
        assert authz.error_shaped(t), t
    for t in ('{"id": 5, "name": "Carol"}', '[{"id":1}]', "<html>" + "welcome " * 200 + "</html>"):
        assert not authz.error_shaped(t), t


def test_judge_tiny_body_is_unknown():
    mk = lambda t: active.Resp(200, t, [], 0.0, None)
    big = mk("x" * 300)
    assert authz.judge(big, mk("ok"), None, swapped=True)[0] == "unknown"
    assert authz.judge(big, mk("y" * 300 + "z"), None, swapped=True)[0] == "bypassed"


def test_error_key_inside_a_real_object_is_not_an_error_body():
    leaked = json.dumps({"id": 7, "name": "Carol Other", "mail": "carol@other.test", "plan": "gold",
                         "detail": "VIP customer", "credit": 1200})
    assert not authz.error_shaped(leaked)
    mk = lambda t: active.Resp(200, t, [], 0.0, None)
    orig = mk(json.dumps({"id": 1, "name": "Alice Example", "mail": "alice@example.test", "plan": "free",
                          "detail": "regular", "credit": 3}))
    v, why = authz.judge(orig, mk(leaked), None, swapped=True)
    assert v == "bypassed", why
    # small / error-dominated bodies are still errors
    assert authz.error_shaped('{"error": "boom"}') and authz.error_shaped('{"detail": "Not found", "code": 404}')
    assert authz.error_shaped(json.dumps({"a": 1, "b": 2, "c": 3, "d": 4, "error": "x" * 400}))


def test_leaked_list_endpoint_with_fewer_rows_is_a_bypass():
    mk = lambda t: active.Resp(200, t, [], 0.0, None)
    rows = lambda n, who: json.dumps([{"id": i, "name": f"{who} {i}", "mail": f"{who}{i}@x.test"} for i in range(n)])
    v, why = authz.judge(mk(rows(20, "alice")), mk(rows(5, "carol")), None, swapped=True)
    assert v == "bypassed", why
    # the size rule still protects against non-list / differently shaped replies
    assert authz.judge(mk(rows(20, "alice")), mk('{"error": "not found", "code": 404, "hint": "' + "x" * 50 + '"}'),
                       None, swapped=True)[0] == "unknown"
    other = json.dumps([{"foo": "bar"}])
    assert authz.judge(mk(rows(20, "alice")), mk(other + " " * 30), None, swapped=True)[0] == "unknown"
    assert authz.judge(mk(rows(20, "alice")), mk("[]"), None, swapped=True)[0] == "unknown"


def test_baseline_is_not_sent_for_state_changing_methods(api, scan_scope, app_server):
    f = _flow(app_server, "sessA", "/leaky/100", method="DELETE")
    b = _flow(app_server, "sessB", "/leaky/200")
    job = _swap_job(api, f, low_from_flow_id=b, resend_original=True)
    row = job["rows"][0]
    assert "low_baseline" not in row and "DELETE" in row["low_baseline_skipped"]
    # nothing went out with the low session and the ORIGINAL id; the swapped low replay did
    sent = [(s["path"], s["headers"].get("Cookie")) for s in _App.seen]
    assert ("/leaky/100", "s=sessB") not in sent and ("/leaky/200", "s=sessB") in sent
    # opt-in sends it
    _App.seen.clear()
    job = _swap_job(api, f, low_from_flow_id=b, baseline_unsafe_methods=True, resend_original=True)
    assert ("/leaky/100", "s=sessB") in [(s["path"], s["headers"].get("Cookie")) for s in _App.seen]
    assert job["rows"][0]["low_baseline"]["verdict"] == "bypassed"


def test_get_baseline_is_judged_and_reported(api, scan_scope, app_server):
    f = _flow(app_server, "sessA", "/leaky/100")
    b = _flow(app_server, "sessB", "/leaky/200")
    job = _swap_job(api, f, low_from_flow_id=b)
    row = job["rows"][0]
    assert row["low_baseline"]["verdict"] == "bypassed" and "same status and content" in row["low_baseline"]["reason"]
    assert "authz-bypass" in [x["type"] for x in job["found"]]
    # a non-bypassing baseline raises nothing
    f = _flow(app_server, "sessA", "/own/100")
    job = _swap_job(api, f, low_from_flow_id=b)
    assert job["rows"][0]["low_baseline"]["verdict"] == "enforced" and job["found"] == []


# -- field round 4 -------------------------------------------------------------------------
def _flow_resp(fid, body: str, status=200):
    conn = db.connect()
    try:
        conn.execute("UPDATE flows SET resp_body = ?, status_code = ?, resp_headers = ? WHERE id = ?",
                     (body.encode(), status, '[["Content-Type","application/json"]]', fid))
    finally:
        conn.close()


def test_identity_free_self_path_is_not_a_bypass(api, scan_scope, app_server):
    """/self returns each caller's OWN record: the low replay looks identical to the original but is
    the low user's own data. With the low user's own request in History it is "unknown"."""
    a = _flow(app_server, "sessA", "/api/me/self")
    b = _flow(app_server, "sessB", "/api/me/self")          # B's own request, the session source
    _flow_resp(b, json.dumps({"id": "200", "name": "User 200", "role": "member", "plan": "free", "bio": "x" * 300}))
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": False,
                                                  "resend_original": True}).json()["job_id"])
    low = job["rows"][0]["low"]
    assert low["verdict"] == "unknown" and "own record at an identity-free path" in low["reason"]
    assert job["found"] == []


def test_judge_own_record_only_downgrades_a_bypass():
    mk = lambda t, st=200: active.Resp(st, t, [], 0.0)
    rec = json.dumps({"id": "200", "role": "member", "name": "x" * 40})
    assert authz.judge(mk(rec), mk(rec), None, own=mk(rec))[0] == "unknown"
    assert authz.judge(mk(rec), mk(rec), None, own=mk('{"other": "own record of somebody else, long enough"}'))[0] == "bypassed"
    assert authz.judge(mk(rec), mk(rec), None)[0] == "bypassed"


def test_state_changing_original_is_not_resent(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/api/grant", "POST", b'{"user":"7"}')
    _flow_resp(a, '{"success": true, "n": "' + "x" * 40 + '"}')
    low = _flow(app_server, "sessB", "/own/200")
    _App.grants = 1                     # the owner's grant already happened (that is what History recorded)
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": low, "unauth": False}).json()["job_id"])
    row = job["rows"][0]
    assert row["orig_status"] == 200 and row["orig_source"] == "history"
    # the original was NOT sent again: only the low replay (and nothing as session A)
    sent = [(s["path"], s["headers"].get("Cookie")) for s in _App.seen]
    assert sent == [("/api/grant", "s=sessB")]
    assert _App.grants == 2
    # the owner's grant had succeeded once; the low replay's {"success": false} is "enforced", not "bypassed"
    assert row["low"]["verdict"] == "enforced" and job["found"] == []


def test_state_changing_original_without_stored_response_is_skipped_unless_opted_in(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/api/grant", "POST", b'{"user":"7"}')       # no response stored
    low = _flow(app_server, "sessB", "/own/200")
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": low}).json()["job_id"])
    row = job["rows"][0]
    assert "resend_original" in row["skipped"] and row["low"] is None
    assert _App.seen == []
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": low, "unauth": False,
                                                  "resend_original": True}).json()["job_id"])
    assert job["rows"][0]["orig_source"] == "resent" and _App.grants == 2       # the opt-in resends it


def test_every_authz_request_is_written_to_history_as_authz(api, scan_scope, app_server):
    # the host-wide run below replays every flow of 127.0.0.1: one left by an earlier test names a port that may be
    # another test's server by now
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.close()
    a = _flow(app_server, "sessA", "/own/100")
    b = _flow(app_server, "sessB", "/own/200")
    _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": True}).json()["job_id"])
    conn = db.connect()
    try:
        rows = conn.execute("SELECT id, path, status_code FROM flows WHERE source = 'authz' AND id > ? ORDER BY id",
                            (b,)).fetchall()
    finally:
        conn.close()
    assert [(r["path"], r["status_code"]) for r in rows] == [("/own/100", 200), ("/own/100", 403), ("/own/100", 401)]
    # and a second authz run never takes its own replays as originals
    job = _wait(api, api.post("/api/authz", json={"host": "127.0.0.1", "low_from_flow_id": b}).json()["job_id"])
    assert not {r["id"] for r in rows} & {x["flow_id"] for x in job["rows"]}


NEG = ['{"deleted": false}', '{"success": false}', '{"ok": false, "n": 1, "m": 2, "k": 3}', '{"updated": false}',
       '{"allowed": false}', '{"authorized": false}', '{"result": false}', '{"error": "no permission"}',
       '{"errors": [{"message": "denied"}]}', '{"status": "error", "message": "x"}', '{"status": "Forbidden"}',
       '{"status": "denied"}']
POS = ['{"deleted": true}', '{"success": true}', '{"error": null, "items": [1, 2, 3], "n": 3, "m": 4}',
       '{"errors": [], "data": {"id": 1}}', '{"status": "ok"}', '{"result": {"id": 3}}', 'plain text', '[]',
       '{"id": 7, "name": "Alice", "email": "a@x.test", "role": "admin", "error_count": 0}']


@pytest.mark.parametrize("body", NEG)
def test_2xx_with_negative_result_body_is_enforced(body):
    ok = '{"deleted": true, "success": true, "result": "yes", "status": "ok"}'
    v, why = authz.judge(active.Resp(200, ok, [], 0.0), active.Resp(200, body, [], 0.0), None)
    assert v == "enforced", (body, why)


@pytest.mark.parametrize("body", POS)
def test_non_negative_2xx_bodies_are_not_enforced_by_the_body_rule(body):
    assert authz.negative_body(body) is None


def test_negative_body_already_in_the_original_does_not_count():
    neg = '{"success": false}'
    assert authz.judge(active.Resp(200, neg, [], 0.0), active.Resp(200, neg, [], 0.0), None)[0] == "bypassed"


# -- false positives, field round 5 (Kayak) ---------------------------------------------------
def _hist_flow(host, sess_cookie, path, body, method="GET", source="proxy", extra=()):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source=source, method=method, scheme="https", host=host, port=443, path=path,
                              url=f"https://{host}{path}", http_version="HTTP/1.1",
                              req_headers=[("Cookie", sess_cookie), *extra], req_body=None, status_code=200,
                              resp_headers=[("Content-Type", "application/json")], resp_body=body.encode())
    finally:
        conn.close()


def test_own_record_matches_when_session_cookies_rotate(api):
    """Kayak renews mst_*/forterToken on every response: the low session's own earlier request never has the
    identical Cookie header, but most of its cookies keep their values (>= OWN_COOKIE_RATIO)."""
    from blackwall.web import app as webapp
    host, path = "own-rot.example.test", "/api/me/self"
    _hist_flow(host, "sid=B1; pref=en; mst_1=old1; forterToken=old2; consent=1; cluster=c1", path, '{"who":"B"}')
    _hist_flow(host, "sid=A1; pref=tr; mst_1=a1; forterToken=a2; consent=1; cluster=c9", path, '{"who":"A"}')
    base = active.Base("GET", f"https://{host}{path}", [("Cookie", "sid=A1")], b"")
    # B's current Cookie: forterToken rotated, the other five values are unchanged (5/6)
    _stored, own = webapp._authz_history(0, base, [("Cookie", "sid=B1; pref=en; mst_1=old1; forterToken=new2; consent=1; cluster=c1")])
    assert own is not None and '"B"' in own.text
    # A's record must never count as B's: only the session-less cookie (consent) is shared
    _stored, own = webapp._authz_history(0, base, [("Cookie", "sid=Bx; pref=en; mst_1=n; forterToken=m; consent=1; cluster=c2")])
    assert own is None


def test_same_session_ratio_and_authorization():
    ss = authz.same_session
    low = [("Cookie", "a=1; b=2; c=3; d=4; e=5")]
    assert ss(low, [("Cookie", "a=1; b=2; c=3; x=9")])            # 3/5 = 60%
    assert not ss(low, [("Cookie", "a=1; b=2; x=9")])             # 2/5
    assert not ss(low, [("Cookie", "a=9; b=9; c=9; d=9; e=9")])   # same names, other values
    assert ss([("Authorization", "Bearer t1")], [("Authorization", "Bearer t1")])
    assert not ss([("Authorization", "Bearer t1")], [("Authorization", "Bearer t2")])
    # Authorization present on the low side must be equal even when the cookies match
    assert not ss([("Cookie", "a=1; b=2"), ("Authorization", "Bearer t1")],
                  [("Cookie", "a=1; b=2"), ("Authorization", "Bearer t2")])
    assert not ss([], [("Cookie", "a=1")])


def test_low_response_with_the_low_users_own_email_is_unknown():
    mk = lambda t, st=200: active.Resp(st, t, [], 0.0)
    pad = ',"plan":"premium","name":"' + "n" * 60 + '"}'
    orig = mk('{"userEmail":"a@x.com"' + pad)
    low = mk('{"userEmail":"b@x.com"' + pad)
    v, why = authz.judge(orig, low, None)
    assert v == "unknown" and "low user's own identity" in why
    # identical, identity-free body keeps the old behaviour
    same = mk('{"allowDataSharing":true,"flag":"' + "z" * 60 + '"}')
    assert authz.judge(same, same, None)[0] == "bypassed"
    # the same e-mail in both is not "own identity"
    assert authz.judge(orig, orig, None)[0] == "bypassed"


def test_upsert_into_the_low_users_own_account_is_unknown():
    mk = lambda t, st=200: active.Resp(st, t, [], 0.0)
    tail = ',"name":"Traveler","country":"TR","passport":"' + "p" * 40 + '"}'
    orig = mk('{"travelerId":4481003' + tail)
    low = mk('{"travelerId":4481005' + tail)
    url = "https://www.example.test/i/api/account/traveler/v1/4481003"
    v, why = authz.judge(orig, low, None, url=url)
    assert v == "unknown" and "different object id" in why
    # id echoed unchanged: still a bypass; id absent from the original: untouched
    assert authz.judge(orig, orig, None, url=url)[0] == "bypassed"
    assert authz.judge(mk('{"x":1' + tail), mk('{"x":1' + tail), None, url=url)[0] == "bypassed"
    # query values count too
    assert authz.judge(orig, low, None, url="https://e.test/t?id=4481003")[0] == "unknown"


def test_issue_replays_are_not_rewritten_as_scanner(api, scan_scope, app_server):
    """A reported finding used to re-store the replay with source 'scanner' next to the 'authz' copy."""
    a = _flow(app_server, "sessA", "/leaky/100")
    b = _flow(app_server, "sessB", "/own/200")
    conn = db.connect()
    conn.execute("DELETE FROM flows WHERE source IN ('authz', 'scanner')")
    conn.close()
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": True,
                                                  "replace": [{"from": "100", "to": "200"}]}).json()["job_id"])
    conn = db.connect()
    try:
        srcs = [r["source"] for r in conn.execute("SELECT source FROM flows WHERE id > ?", (b,))]
    finally:
        conn.close()
    assert job["found"], job
    assert "scanner" not in srcs and srcs and set(srcs) == {"authz"}


# -- cookies never leak between replays ------------------------------------------------
class _SetCookieApp(_App):
    """Same app, but every response sets cookies (as a real login-aware server would)."""

    def _reply(self, status, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "s=sessLEAK; Path=/")
        self.send_header("Set-Cookie", "csrf-token=leaked; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def cookie_server():
    _App.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _SetCookieApp)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_unauth_and_low_replays_never_carry_cookies_the_client_remembered(api, scan_scope, cookie_server):
    a = _flow(cookie_server, "sessA", "/leaky/100")
    b = _flow(cookie_server, "sessB", "/own/200")
    r = api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": True})
    assert r.status_code == 200, r.text
    _wait(api, r.json()["job_id"])
    seen = [s for s in _App.seen if s["path"] == "/leaky/100"]
    assert len(seen) >= 3
    cookies = [s["headers"].get("Cookie") for s in seen]
    assert cookies.count("s=sessA") == 1                       # the privileged original, as recorded
    assert cookies.count("s=sessB") == 1                       # the low replay: only the low cookie
    assert cookies.count(None) == 1                            # unauth: no Cookie header at all
    assert not any("LEAK" in (c or "") or "csrf-token" in (c or "") for c in cookies)


def test_session_jar_never_applies_to_authz_replays():
    from blackwall import session
    cfg = {"session": {"cookie_jar": {"enabled": True, "tools": ["repeater", "authz"]}}}
    assert session.jar_applies(cfg, "repeater")
    assert not session.jar_applies(cfg, "authz")
    assert not session.jar_applies(cfg, "authz", True)


# -- empty identical responses are not a bypass ---------------------------------------
@pytest.mark.parametrize("body", [
    '{"d_447198174758":[]}',
    '{"data":{"files":{},"folders":{},"metadataTemplate":null,"metadataTemplateUniqueKey":null}}',
    '[]', '{"a":{"b":[{}, null, ""]}}',
])
def test_identical_empty_body_is_unknown_not_bypassed(body):
    mk = lambda t: active.Resp(200, t, [], 0.0, None)
    v, why = authz.judge(mk(body), mk(body), None)
    assert v == "unknown" and "empty response" in why and "no data" in why


@pytest.mark.parametrize("body", ['{"d_1":[{"id":5}]}', '{"data":{"files":{"a":1}}}', '{"ok":true}', '{"n":0,"on":false}'])
def test_identical_non_empty_body_is_still_bypassed(body):
    mk = lambda t: active.Resp(200, t, [], 0.0, None)
    assert authz.judge(mk(body), mk(body), None)[0] == "bypassed"
    assert not authz.carries_no_data("not json at all") and not authz.carries_no_data("")


def test_tool_client_drops_cookies_it_was_given_or_learned():
    from blackwall import httpsend
    client = httpx.AsyncClient()
    client.cookies.set("z", "remembered", domain="127.0.0.1")
    req, _raw = httpsend.build_request(client, method="GET", url="http://127.0.0.1:1/x", headers=[("Host", "x")], body=None)
    assert "cookie" not in req.headers
    req, _raw = httpsend.build_request(client, method="GET", url="http://127.0.0.1:1/x",
                                       headers=[("Cookie", "mine=1")], body=None)
    assert req.headers["cookie"] == "mine=1"


def test_unauth_same_constant_for_everyone_is_tentative_not_firm(api, scan_scope, app_server):
    """Field (Box notes clientSocketConnectionInfo): a small constant JSON for owner, other user and no session.
    The verdict stays 'bypassed' (nothing is hidden), but the reason says it may be public and the findings are
    tentative."""
    a = _flow(app_server, "sessA", "/public/socket-info?fileId=2661419850488&_=1797543440973")
    b = _flow(app_server, "sessB", "/own/200")
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": True}).json()["job_id"])
    row = job["rows"][0]
    assert row["unauth"]["verdict"] == "bypassed" and row["unauth"]["reason"] == authz.PUBLIC_WHY
    assert row["low"]["verdict"] == "bypassed" and row["low"]["reason"] == authz.PUBLIC_WHY
    assert sorted((f["type"], f.get("confidence")) for f in job["found"]) == \
        [("authz-bypass", "tentative"), ("authz-unauth", "tentative")]
    conn = db.connect()
    try:
        conf = {r["type"]: r["confidence"] for r in conn.execute(
            "SELECT type, confidence FROM issues WHERE url LIKE ?", (f"%{app_server}/public/socket-info%",))}
    finally:
        conn.close()
    assert conf == {"authz-bypass": "tentative", "authz-unauth": "tentative"}


def test_unauth_object_data_without_auth_stays_firm(api, scan_scope, app_server):
    """The body names the requested id: that is the object's data, a firm finding as before."""
    a = _flow(app_server, "sessA", "/open/2661419850488")
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "unauth": True}).json()["job_id"])
    row = job["rows"][0]
    assert row["unauth"]["verdict"] == "bypassed" and row["unauth"]["reason"] != authz.PUBLIC_WHY
    assert [(f["type"], f.get("confidence")) for f in job["found"]] == [("authz-unauth", None)]


def test_names_object_or_user():
    url = "https://n.test/info?fileId=2661419850488&_=1797543440973"
    assert not authz.names_object_or_user(url, '{"serverSocketVersion":"4.7.5","serverProtocolVersion":5}')
    assert authz.names_object_or_user(url, '{"id":"2661419850488"}')
    assert authz.names_object_or_user(url, '{"owner":"a@b.test"}')


# -- field round: redirect away, CSRF token in the body, soft denial with 200 ----------------------
def test_2xx_original_redirected_to_another_place_is_enforced():
    """Privileged: 200 with a 10 kB page. Low: 302 to ANOTHER object's page with a 53-byte body. The statuses
    differ, so the reason must not say "same status"; the low user was sent away: enforced."""
    oid, other = "65f1a2b3c4d5e6f7a8b0", "65f1a2b3c4d5e6f7a8b9"
    url = f"https://app.test/workplace/{oid}"
    orig = active.Resp(200, "<html>" + "x" * 10_000 + "</html>", [("Content-Type", "text/html")], 0.0)
    body = f"Found. Redirecting to /workplace/{other}"
    assert len(body) == 53
    low = active.Resp(302, body, [("Location", f"/workplace/{other}")], 0.0)
    v, why = authz.judge(orig, low, None, url=url)
    assert v == "enforced" and "redirected elsewhere" in why and "same status" not in why, why
    # the unauthenticated replay sent to the login page stays enforced
    assert authz.judge(orig, active.Resp(302, "Found.", [("Location", "/login")], 0.0), None, url=url)[0] == "enforced"
    # another host (single sign-on) is elsewhere too
    sso = active.Resp(302, "", [("Location", "https://id.test/start")], 0.0)
    assert authz.judge(orig, sso, None, url=url)[0] == "enforced"


def test_redirect_to_the_same_path_is_unknown_with_a_true_reason():
    url = "http://app.test/workplace/42"
    orig = active.Resp(200, "<html>" + "x" * 5000 + "</html>", [], 0.0)
    for loc in ("https://app.test/workplace/42", "/workplace/42/"):
        v, why = authz.judge(orig, active.Resp(301, "", [("Location", loc)], 0.0), None, url=url)
        assert v == "unknown" and why.startswith("status 200 -> 301"), (loc, why)
    # a redirect without Location, or a redirect original, is not "redirected elsewhere"
    assert authz.judge(orig, active.Resp(302, "", [], 0.0), None, url=url)[0] == "unknown"
    moved = active.Resp(302, "", [("Location", "/a")], 0.0)
    assert authz.judge(moved, active.Resp(302, "", [("Location", "/b")], 0.0), None, url=url)[0] != "enforced"


def test_low_replay_redirected_to_its_own_object_is_enforced_end_to_end(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/space/100")
    b = _flow(app_server, "sessB", "/space/200")
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b}).json()["job_id"])
    row = job["rows"][0]
    assert row["orig_status"] == 200 and row["low"]["status"] == 302
    assert row["low"]["verdict"] == "enforced" and "redirected elsewhere" in row["low"]["reason"], row["low"]
    assert job["found"] == []


def test_body_csrf_fields_and_swap_units():
    rx = authz.csrf_regex()
    jh = [("Content-Type", "application/json"), ("Content-Length", "30")]
    assert authz.body_csrf_fields(b'{"name":"b","_csrf":"tok-B","inner":{"csrf":"n"}}', jh, rx) == [
        ("_csrf", "tok-B"), ("inner.csrf", "n")]
    fh = [("Content-Type", "application/x-www-form-urlencoded")]
    assert authz.body_csrf_fields(b"name=b&xsrf_token=tok%2BB&csrf=", fh, rx) == [("xsrf_token", "tok+B"), ("csrf", "")]
    assert authz.body_csrf_fields(b"name=b", fh, rx) == []
    assert authz.body_csrf_fields(b"<x/>", [("Content-Type", "text/xml")], rx) == []
    assert authz.body_csrf_fields(None, jh, rx) == []

    base = active.Base("POST", "https://h.test/api/rename", jh, b'{"name":"x","_csrf":"tok-A"}')
    out, names = authz.swap_body_csrf(base, [("_csrf", "tok-BB")])
    assert names == ["_csrf"] and json.loads(out.body) == {"name": "x", "_csrf": "tok-BB"}
    assert dict(out.headers)["Content-Length"] == str(len(out.body))
    # a field the tested body lacks is never added; no fields: unchanged
    same, names = authz.swap_body_csrf(base, [("xsrf", "t")])
    assert names == [] and same is base
    assert authz.swap_body_csrf(base, [])[0] is base
    fb = active.Base("POST", "https://h.test/f", fh + [("Content-Length", "26")], b"a=1&csrf_token=tok%2FA&b=2")
    out, names = authz.swap_body_csrf(fb, [("csrf_token", "tok/B")])
    assert names == ["csrf_token"] and out.body == b"a=1&csrf_token=tok%2FB&b=2"
    assert dict(out.headers)["Content-Length"] == str(len(out.body))


def _csrf_job(api, app_server, priv_body, low_body, ctype):
    a = _flow(app_server, "sessA", "/api/rename", "POST", priv_body, ctype=ctype, resp_body=b'{"ok":true,"id":1}')
    b = _flow(app_server, "sessB", "/api/rename", "POST", low_body, ctype=ctype)
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": True}).json()["job_id"])
    sent = [s for s in _App.seen if s["path"] == "/api/rename"]
    low = next(s for s in sent if s["headers"].get("Cookie") == "s=sessB")
    unauth = next(s for s in sent if "Cookie" not in s["headers"])
    return job["rows"][0], low, unauth


def test_low_replay_uses_the_low_flows_json_body_csrf_token(api, scan_scope, app_server):
    row, low, unauth = _csrf_job(api, app_server, b'{"name":"x","_csrf":"tok-A"}', b'{"name":"y","_csrf":"tok-BBBB"}',
                                 "application/json")
    assert json.loads(low["body"]) == {"name": "x", "_csrf": "tok-BBBB"}     # the tested body, B's token
    assert low["raw_len"] == len(low["body"])
    assert row["low"]["csrf_body"] == ["_csrf"]
    assert json.loads(unauth["body"])["_csrf"] == "tok-A"                     # unauth replay: unchanged
    assert "csrf_body" not in row["unauth"]


def test_low_replay_uses_the_low_flows_form_body_csrf_token(api, scan_scope, app_server):
    row, low, _ = _csrf_job(api, app_server, b"name=x&_csrf=tok-A", b"_csrf=tok-B%2B&name=y",
                            "application/x-www-form-urlencoded")
    assert low["body"] == b"name=x&_csrf=tok-B%2B" and low["raw_len"] == len(low["body"])
    assert row["low"]["csrf_body"] == ["_csrf"]


def test_low_flow_without_body_csrf_field_leaves_the_body_alone(api, scan_scope, app_server):
    row, low, _ = _csrf_job(api, app_server, b'{"name":"x","_csrf":"tok-A"}', b'{"name":"y"}', "application/json")
    assert low["body"] == b'{"name":"x","_csrf":"tok-A"}'
    assert "csrf_body" not in row["low"]


def test_mcp_compact_row_keeps_the_body_csrf_note():
    from blackwall import mcp_server
    job = {"id": "j", "state": "done", "rows": [{"url": "https://h.test/a", "method": "POST", "orig_status": 200,
           "low": {"status": 403, "len": 2, "verdict": "enforced", "reason": "r", "csrf_body": ["_csrf"]}}]}
    assert mcp_server._authz_compact(job)["rows"][0]["low"]["csrf_body"] == ["_csrf"]


def test_enforce_regex_turns_a_soft_200_denial_into_enforced():
    import re
    data = active.Resp(200, json.dumps({"id": 7, "rows": [{"name": "n" * 40}] * 5}), [], 0.0)
    soft = active.Resp(200, '{"next":"/space/200","success":true,"csrf":"abc"}', [], 0.0)
    rx = re.compile(r'^\{"(replaceState":true,")?next":')
    assert authz.judge(data, soft, rx)[0] == "enforced"
    soft2 = active.Resp(200, '{"replaceState":true,"next":"/space/200","success":true}', [], 0.0)
    assert authz.judge(data, soft2, rx)[0] == "enforced"
    # the original matching the regex too: the rule does not apply
    assert authz.judge(soft, soft, rx)[0] == "bypassed"


def test_own_record_needs_the_same_query(api):
    """uctanuca-3: with the id in the query (``/acct?id=1`` vs the low user's ``/acct?id=2``) the low session's
    record at the same path is another object, not "its own record" of the tested one."""
    from blackwall.web import app as webapp
    host = "own-query.example.test"
    _hist_flow(host, "sid=B1", "/acct?id=2", '{"who":"B"}')
    _hist_flow(host, "sid=B1", "/me", '{"who":"B"}')
    low = [("Cookie", "sid=B1")]
    _stored, own = webapp._authz_history(0, active.Base("GET", f"https://{host}/acct?id=1", [("Cookie", "sid=A1")], b""), low)
    assert own is None
    _stored, own = webapp._authz_history(0, active.Base("GET", f"https://{host}/acct?id=2", [("Cookie", "sid=A1")], b""), low)
    assert own is not None
    _stored, own = webapp._authz_history(0, active.Base("GET", f"https://{host}/me", [("Cookie", "sid=A1")], b""), low)
    assert own is not None and '"B"' in own.text


# -- authz-1: a session carried by a configured header (low_header_names, e.g. X-Api-Key) ------------------
class _ApiKeyApp(BaseHTTPRequestHandler):
    """Authenticates by X-Api-Key only, with no role check: the low key also gets the admin data."""
    protocol_version = "HTTP/1.1"
    keys = {"ADMINKEY": "admin", "LOWKEY": "low"}
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        key = self.headers.get("X-Api-Key", "")
        type(self).seen.append((self.path, key))
        who = self.keys.get(key)
        b = (json.dumps({"users": [{"id": 1001, "mail": "root@corp.test", "role": "admin"}] * 5}) if who
             else '{"err":"no key"}').encode()
        self.send_response(200 if who else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


@pytest.fixture
def apikey_server():
    _ApiKeyApp.seen = []
    s = ThreadingHTTPServer(("127.0.0.1", 0), _ApiKeyApp)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_address[1]
    s.shutdown()


def _apikey_flow(port, key, status=200, resp_body=None):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=port,
                              path="/api/admin/users", url=f"http://127.0.0.1:{port}/api/admin/users",
                              http_version="HTTP/1.1", req_headers=[("Host", f"127.0.0.1:{port}"), ("X-Api-Key", key)],
                              req_body=None, status_code=status, resp_body=resp_body)
    finally:
        conn.close()


def test_api_key_session_is_tested_not_skipped(api, scan_scope, apikey_server):
    """The documented low_header_names example: an API keyed by X-Api-Key only. The original is tested (not
    'carries no Cookie/Authorization'), the low replay carries the low key, the unauthenticated one no key."""
    admin, low = _apikey_flow(apikey_server, "ADMINKEY"), _apikey_flow(apikey_server, "LOWKEY")
    r = api.post("/api/authz", json={"flow_ids": [admin], "low_from_flow_id": low,
                                     "low_header_names": ["cookie", "x-api-key"]})
    assert r.status_code == 200, r.text
    job = _wait(api, r.json()["job_id"])
    row = job["rows"][0]
    assert not row.get("skipped"), row
    assert row["low"]["verdict"] == "bypassed"
    keys = [k for _p, k in _ApiKeyApp.seen]
    assert keys.count("ADMINKEY") == 1 and "LOWKEY" in keys and "" in keys   # original, low, unauth
    assert job["found"]


def test_test_request_session_check_uses_configured_names():
    sent = []

    async def send(url, headers, body):
        sent.append(headers)
        return active.Resp(200, '{"secret":"admin"}', [], 0.0)

    job = {"enforce_regex": None, "low_headers": [("X-Api-Key", "low")], "low_strip": ["x-api-key"],
           "priv_strip": ["x-api-key"], "replace": [], "unauth": True}
    import asyncio
    base = active.Base("GET", "http://127.0.0.1:9/admin", [("X-Api-Key", "admin")], b"")
    row = asyncio.run(authz.test_request(job, base, send, lambda *a, **k: None))
    assert not row.get("skipped") and len(sent) == 3
    assert all(("X-Api-Key", "admin") not in h for h in sent[1:])    # the privileged key never leaks into a replay
    # a request with no session header at all is still skipped
    sent.clear()
    base = active.Base("GET", "http://127.0.0.1:9/admin", [("Accept", "*/*")], b"")
    assert asyncio.run(authz.test_request(job, base, send, lambda *a, **k: None)).get("skipped") and not sent


def test_same_session_with_configured_header_names():
    ss = authz.same_session
    low = [("X-Api-Key", "LOWKEY")]
    assert ss(low, [("X-Api-Key", "LOWKEY")], ["x-api-key"])
    assert not ss(low, [("X-Api-Key", "ADMINKEY")], ["x-api-key"])
    assert not ss(low, [("X-Api-Key", "LOWKEY")])          # without the name it is no session (old behaviour)
    # cookie session plus a configured header: both must match
    low = [("Cookie", "a=1; b=2"), ("X-Api-Key", "K")]
    assert ss(low, [("Cookie", "a=1; b=2"), ("X-Api-Key", "K")], ["x-api-key"])
    assert not ss(low, [("Cookie", "a=1; b=2"), ("X-Api-Key", "Z")], ["x-api-key"])


def test_authz_history_finds_own_record_by_api_key(api, apikey_server):
    from blackwall.web import app as webapp
    _apikey_flow(apikey_server, "LOWKEY", resp_body=b'{"own":"low"}')
    admin = _apikey_flow(apikey_server, "ADMINKEY", resp_body=b'{"own":"admin"}')
    base = active.Base("GET", f"http://127.0.0.1:{apikey_server}/api/admin/users", [("X-Api-Key", "ADMINKEY")], b"")
    _stored, own = webapp._authz_history(admin, base, [("X-Api-Key", "LOWKEY")], ["cookie", "x-api-key"])
    assert own is not None and '"low"' in own.text
    _stored, own = webapp._authz_history(admin, base, [("X-Api-Key", "LOWKEY")])
    assert own is None
