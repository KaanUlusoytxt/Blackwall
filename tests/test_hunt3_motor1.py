"""What was sent in one project is never stored in the next one (m1-0), and passwords in nested, GraphQL, XML, NDJSON
and URL-parameter places are masked for an agent (m1-1)."""
from __future__ import annotations

import json
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

import pytest

from blackwall import addon, agentpolicy, config, db, project, proof, session
from blackwall.agentpolicy import MASK
from conftest import patch_agent_routes_proof
from test_hunt_policy import _H, _proven, lab  # noqa: F401 - lab is a fixture
from test_hunt_ui import _page

S = "S3cretPw9"


# -- m1-0: another project is opened while a request is out ---------------------------------------------------------
class _Server(ThreadingHTTPServer):
    """``during()`` runs while the answer to a request is awaited."""
    daemon_threads = True

    def __init__(self):
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _go(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.hits.append(f"{self.command} {self.path}")
                if outer.during:
                    run, outer.during = outer.during, None
                    run()
                self.send_response(200)
                self.send_header("Set-Cookie", "session=OLD; Path=/")
                self.send_header("Content-Length", "3")
                self.end_headers()
                self.wfile.write(b"old")
            do_GET = do_POST = _go
        super().__init__(("127.0.0.1", 0), H)
        self.hits: list = []
        self.during = None
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        threading.Thread(target=self.serve_forever, daemon=True).start()


@pytest.fixture
def srv():
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    project.new_project(True)
    s = _Server()
    yield s
    s.shutdown()
    s.server_close()
    project.new_project(True)
    config.save(before)


def _stored() -> tuple[int, int, int]:
    conn = db.connect()
    try:
        return (conn.execute("SELECT count(*) FROM flows").fetchone()[0], conn.execute("SELECT count(*) FROM cookie_jar").fetchone()[0],
                len(proof.list_findings()))
    finally:
        conn.close()


def _raw(srv, path="/x"):
    return {"raw": f"GET {path} HTTP/1.1\nHost: {srv.url[7:]}\n\n", "target": srv.url}


def test_a_late_repeater_answer_is_given_but_not_stored(api, srv):
    srv.during = project.new_project
    r = api.post("/api/repeater/send", json=_raw(srv)).json()
    assert r["status_code"] == 200 and r["resp_body"]["text"] == "old"
    assert r["id"] is None and r["project_changed"] is True
    assert _stored() == (0, 0, 0)
    ok = api.post("/api/repeater/send", json=_raw(srv)).json()          # in the new project everything is as before
    assert ok["id"] and "project_changed" not in ok and _stored()[:2] == (1, 1)


def test_a_late_verbatim_answer_is_not_stored(api, srv):
    srv.during = project.new_project
    body = {"raw": f"GET /x HTTP/1.1\nHost: {srv.url[7:]}\nBad Header : 1\nX: a\nX : b\n\n", "target": srv.url}
    r = api.post("/api/repeater/send", json=body).json()
    assert r["id"] is None and r["project_changed"] and _stored() == (0, 0, 0)


def test_the_exploit_server_action_stops_and_stores_nothing(api, srv):
    srv.during = project.new_project
    r = api.post("/api/poc/exploit-server", json={"server": srv.url, "html": "x", "action": "DELIVER_TO_VICTIM"}).json()
    assert r["project_changed"] and r["flow_id"] is None and r["flow_ids"] == []
    assert len(srv.hits) == 1 and "not requested" in r["error"] and _stored() == (0, 0, 0)


def test_mcp_discovery_stops_and_stores_nothing(api, srv):
    srv.during = project.new_project
    r = api.post("/api/mcp/discover", json={"endpoint": srv.url + "/mcp", "headers": []}).json()
    assert r["project_changed"] and r["flow_ids"] == [] and len(srv.hits) == 1 and _stored() == (0, 0, 0)


def test_a_macro_of_the_old_project_leaves_no_cookie(api, srv):
    srv.during = project.new_project
    macro = session.normalize_macro({"name": "m", "steps": [{
        "scheme": "http", "host": "127.0.0.1", "port": srv.server_address[1], "request_text": "GET /m HTTP/1.1\r\nHost: h\r\n\r\n"}]})
    try:
        session.run_macro(macro)
    except Exception:  # noqa: BLE001 - cancelled: that is an answer too
        pass
    assert srv.hits and _stored() == (0, 0, 0)


def test_a_har_that_came_in_during_the_switch_is_not_imported(api, srv):
    since = project.generation()
    project.new_project()
    har = {"log": {"entries": [{"request": {"method": "GET", "url": "http://a.test/", "headers": []},
                                "response": {"status": 200, "headers": [], "content": {}}}]}}
    conn = db.connect()
    try:
        with pytest.raises(project.Moved):
            project.import_har(conn, har, [], since)
        assert _stored()[0] == 0 and project.import_har(conn, har) == 1
    finally:
        conn.close()


def test_the_switch_cannot_come_between_the_check_and_the_write():
    conn = db.connect()
    done = threading.Event()
    t = threading.Thread(target=lambda: (project.new_project(), done.set()), daemon=True)
    try:
        with project.storing(conn) as same:
            t.start()
            assert same and not done.wait(0.15)         # it waits for the write lock
            db.insert_flow(conn, source="t", method="GET", scheme="http", host="a", port=80, path="/", url="http://a/",
                           http_version="HTTP/1.1", req_headers=[], req_body=None)
        t.join(20)
        assert done.is_set() and _stored()[0] == 0
        with pytest.raises(RuntimeError), project.storing(conn):
            db.insert_flow(conn, source="t", method="GET", scheme="http", host="a", port=80, path="/", url="http://a/",
                           http_version="HTTP/1.1", req_headers=[], req_body=None)
            raise RuntimeError
        assert not conn.in_transaction and _stored()[0] == 0
    finally:
        conn.close()


@pytest.mark.parametrize("call", ["record", "record, switch at the write", "verify", "retest"])
def test_a_proof_replayed_across_a_switch_proves_and_stores_nothing(agent_api, lab, call, monkeypatch):
    f = _proven(agent_api, lab)
    stored = proof.get(f["id"])
    body = {k: stored[k] for k in ("title", "vuln_class", "url", "flow_ids", "evidence", "confidence", "proof")}
    answer, sent = _H.answer, len(_H.hits)

    def switch(h):
        if len(_H.hits) == sent + 1:
            project.new_project()
        return answer(h)
    if call.endswith("write"):
        def insert(*a, _real=proof.insert, **kw):
            project.new_project()
            return _real(*a, **kw)
        patch_agent_routes_proof(monkeypatch, insert=insert)
    else:
        _H.answer = switch
    url = "/api/agent/findings" + (f"/{f['id']}/{call}" if call in ("verify", "retest") else "")
    r = agent_api.post(url, json=body if call.startswith("record") else None)
    assert _stored()[::2] == (0, 0) and len(_H.hits) <= sent + 1
    if call.endswith("write"):
        assert r.status_code == 409
        return
    out = r.json()
    assert r.status_code == 200 and out["id"] is None and out["project_changed"]
    if call == "retest":
        assert out["verdict"] == "inconclusive" and not out["recorded"] and out["replay_flow_ids"] == []
    else:
        assert out["status"] == "candidate" and out["proof_result"]["passed"] is False
    conn = db.connect()                 # the audit names no finding or flow of the new project
    try:
        rows = [tuple(x) for x in conn.execute("SELECT * FROM agent_audit")]
    finally:
        conn.close()
    assert f"/findings/{f['id']}/" not in repr([x for x in rows if "project_changed" in repr(x)])


def test_websocket_repeater_connections_end_with_the_project(api):
    from blackwall.web import repeater_routes
    closed = threading.Event()
    repeater_routes.WS_REPEATER["old"] = types.SimpleNamespace(id="old", created=0, close=closed.set)
    try:
        assert api.post("/api/project/new", json={}).status_code == 200
        assert closed.wait(5) and "old" not in repeater_routes.WS_REPEATER
        assert api.get("/api/wsrep/old").status_code == 404
    finally:
        repeater_routes.WS_REPEATER.pop("old", None)


def test_the_proxy_asks_again_under_the_write_lock(monkeypatch):
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.conn = db.connect()
    asked = []

    def same(flow):                 # still the same at the first look, another one when the row is written
        asked.append(a.conn.in_transaction)
        return len(asked) == 1
    try:
        project.new_project()
        monkeypatch.setattr(a, "_same_project", same, raising=False)
        monkeypatch.setattr(a, "is_agent_flow", lambda f: False, raising=False)
        monkeypatch.setattr(addon, "ctx", types.SimpleNamespace(log=types.SimpleNamespace(warn=lambda m: None)))
        from mitmproxy.test import tflow
        a._store(tflow.tflow(resp=True))
        assert asked == [False, True] and _stored()[0] == 0
    finally:
        a.conn.close()


class _R:
    status_code, is_success = 200, True

    def __init__(self, d):
        self.d = d

    def json(self):
        return self.d


def test_mcp_send_request_tells_it_and_does_not_go_on(monkeypatch):
    from blackwall import mcp_server
    from blackwall.mcp_tools import engine
    sent = []

    class C:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None):
            sent.append(json)
            first = len(sent) == 1
            return _R({"id": 1 if first else None, "status_code": 302, "reason": "Found",
                       "resp_headers": [["Location", f"/n{len(sent)}"]], "resp_body": {"text": "", "size": 0},
                       **({} if first else {"project_changed": True})})
    monkeypatch.setattr(engine, "_client", lambda: C())
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(engine, "_require_allowed", lambda h: None)
    out = mcp_server.send_request("https://app.test/a", follow_redirects=True)
    assert len(sent) == 2 and out["flow_id"] is None and "not in History" in out["project_changed"]


@pytest.mark.parametrize("lang,text", [("en", "Another project was opened"), ("tr", "başka bir proje açıldı")])
def test_the_repeater_shows_why_the_answer_is_not_in_history(lang, text):
    out = _page("""setLang(%s); engine = (m, u) => u === "/api/repeater/send"
        ? { ...flow(1), id: null, project_changed: true, sent_raw: "GET /" } : undefined;
      await repLoadTabs(); await sendRepeater(); done($("#rep-resp").textContent);""" % json.dumps(lang))
    assert text in out and "HTTP/1.1 200" in out


def test_a_websocket_repeater_the_engine_forgot_is_shown_closed():
    out = _page("""wsr.id = "a"; wsrSetState({ state: "open" });
      engine = (m, u) => u.startsWith("/api/wsrep/") ? [404, {}] : undefined;
      const before = $("#wsr-send").disabled; await wsrPoll(); done([before, $("#wsr-send").disabled]);""")
    assert out == [False, True]


# -- m1-1: masking ---------------------------------------------------------------------------------------------------
_MP = "--x\r\nContent-Disposition: form-data; {}\r\n\r\n{}\r\n--x\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nkeep\r\n--x--\r\n"
BODIES = {
    "graphql": json.dumps({"query": 'mutation{login(user:"bob",password:"%s"){t}}' % S}),
    "graphql block string": 'mutation{login(password:"""%s x""",a:1){t}}' % S,
    "json in json": json.dumps({"requests": [{"body": json.dumps({"password": S, "a": "b"})}]}),
    "json in json in json": json.dumps({"r": json.dumps({"q": json.dumps({"password": S})})}),
    "form in json": json.dumps({"body": f"user=b&password={S}"}),
    "json in form": "a=1&data=" + quote(json.dumps({"password": S})) + "&z=%2f",
    "plain json in form": 'data={"password": "%s"}&x=1' % S,
    "query in form": "next=" + quote(f"/l?a=1&password={S}") + "&k=2",
    "semicolons": f"user=b;password={S}",
    "white space": f"password={S} more{S}&b=1",
    "unquoted name": _MP.format("name=password", S),
    "single quotes": _MP.format("name='password'", S),
    "extended name": _MP.format("name*=UTF-8''password", S),
    "more lines": _MP.format('name="password"', f"ab\r\n{S}"),
    "ndjson": '{"password":12345678901,"a":1}\n{"password":12345678901}\n',
    "xml": f"<E><user>b</user><password>{S}</password></E>",
    "wsse": f'<wsse:Password Type="http://x#T">{S}</wsse:Password>',
    "cdata": f"<Password><![CDATA[{S}]]></Password>",
    "attribute": f'<login user="b" password="{S} x"/>',
    "xml in xml": f"<a>&lt;password&gt;{S}&lt;/password&gt;</a>",
    "first of two keys": '{"password":"%s","password":""}' % S,
    "cut json": '{"q":"{\\"password\\":\\"%s' % S,
}


@pytest.mark.parametrize("name", BODIES)
def test_a_password_is_masked_wherever_it_stands(name):
    out, fields = agentpolicy.mask_passwords(BODIES[name])
    assert S not in out and "12345678901" not in out and MASK in out
    assert [f.lower() for f in fields] == ["password"]
    assert agentpolicy.mask_passwords(out) == (out, fields)         # the MCP server masks the engine's text again
    if "keep" in BODIES[name]:
        assert "keep" in out


@pytest.mark.parametrize("url", ["/a;password={}/b?x=1", "/a?b=1#password={}&z=1", "/a#x=1;pwd={}", "/a?b=1;password={}",
                                 "/a;x=1;password={}", "/r?next=" + quote("/l?password=") + "{}"])
def test_a_password_in_a_urls_other_parts_is_masked(url):
    out, fields = agentpolicy.mask_url_fields(url.format(S))
    assert S not in out and fields and agentpolicy.mask_url_fields(out) == (out, fields)


@pytest.mark.parametrize("text", [
    "mutation($password: String!){login(password: $password){t}}", '{"a" : "x=1&y=2",\n "b":"{\\"c\\": 1}"}',
    "<password/><a>keep</a>", "a=1&data=%7b%22x%22%3a+1%7D&z=%2f", '{"a":1}\r\n{"b":"c=d"}\r\n', _MP.format("name=c", "v"),
    "the password: please choose one", '{"a":1,"a":2}'])
def test_text_without_a_password_stays_byte_identical(text):
    assert agentpolicy.mask_passwords(text) == (text, [])
    assert agentpolicy.mask_url_fields("/x?" + text)[1] == []


def test_masking_is_bounded():
    x = f"password={S}"
    for _ in range(14):
        x = json.dumps({"a": x})
    assert S not in agentpolicy.mask_passwords(x)[0]
    n = 100_000
    hostile = ["\\" * n, '"a' * n, "password:[" * n, 'password:"' * n, "<password>" * n, "<password " * n, "a=%41&" * n,
               "password" + " " * n, "a:" * n, 'password:\\"' + '\\\\\\"' * n, "form-data; " + "name=" * n,
               "--x\r\nform-data; name=password\r\n\r\na\r\n" * (n // 10), '{"a":"b=c"}\n' * (n // 5), "&lt;password&gt;" * n]
    for text in hostile:
        start = time.process_time()
        agentpolicy.mask_passwords(text)
        agentpolicy.mask_url_fields("/x;" + text)
        assert time.process_time() - start < 5, text[:30]


def test_the_mcp_tools_show_no_such_password(agent_api, srv, monkeypatch):
    from blackwall import mcp_server
    from blackwall.mcp_tools import engine
    conn = db.connect()
    try:
        fid = db.insert_flow(conn, source="proxy", status_code=200, method="POST", scheme="http", host="127.0.0.1", port=80,
                             path=f"/a;password={S}?x=1", url=f"http://127.0.0.1/a;password={S}?x=1",
                             http_version="HTTP/1.1", req_headers=[("Content-Type", "application/json")], req_body=BODIES["graphql"].encode())
    finally:
        conn.close()

    class C:
        def __enter__(self):
            return agent_api

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(engine, "_client", lambda: C())
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(engine, "_require_allowed", lambda h: None)
    paths = [mcp_server.get_sitemap("127.0.0.1")["nodes"], mcp_server.get_coverage()["endpoints"]]
    assert all(MASK in repr(p) and S not in repr(p) for p in paths)
    one, many = repr(mcp_server.get_flow(fid)), repr(mcp_server.get_history())
    assert "login" in one and MASK in one and MASK in many and S not in one + many


def test_the_docs_name_the_places():
    text = (Path(__file__).parent.parent / "docs" / "mcp.md").read_text(encoding="utf-8")
    assert "GraphQL query" in text and ";password=" in text
