"""What the UI needs from the engine: approval details, one-step scope, stored preferences, strict base64, both languages."""
from __future__ import annotations

import base64
import json
import stat
import subprocess
import threading
import time

import pytest

from blackwall import agentpolicy, approvalview, config, db, uiprefs
from blackwall.web import repeater_routes
from test_agent_containment import _allow_race, lab  # noqa: F401
from test_agent_policy_review import _set_policy, flow_cleanup  # noqa: F401


# -- approval details ----------------------------------------------------------------------------------
def _pending(lab_) -> dict:
    return lab_.api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"][0]


def _ask(lab_, **req):
    _set_policy(lab_.api, approval={"unsafe_methods": "ask"})
    req = {"method": "PUT", "url": f"http://127.0.0.1:{lab_.inn.port}/u/5?token=urlsecret", **req}
    return lab_.api.post("/api/repeater/send", json=req)


def test_the_human_sees_headers_and_body_of_what_he_approves(lab):
    r = _ask(lab, headers=[["X-Role", "super-admin"], ["Authorization", "Bearer abcdef123456"], ["Cookie", "sid=topsecret"]],
             body_text='{"role":"admin","password":"hunter2"}')
    assert r.status_code == 428
    d = _pending(lab)["request_details"]
    assert (d["requests_total"], d["max_requests"], d["truncated"]) == (1, 1, False)
    [q] = d["requests"]
    assert q["method"] == "PUT" and q["connect"] == f"http://127.0.0.1:{lab.inn.port}" and q["state_changing"]
    assert q["url"]["masked"] and "/u/5?token=[redacted]" in q["url"]["text"]
    h = {x["name"]: x for x in q["headers"]}
    assert h["X-Role"] == {"name": "X-Role", "value": "super-admin", "size": 11, "masked": False, "truncated": False}
    assert h["Authorization"]["masked"] and h["Cookie"]["masked"] and h["Cookie"]["value"] == "[redacted]"
    assert q["body"]["text"] == '{"role":"admin","password":"«masked»"}'
    assert q["body"]["size"] == 37 and q["body"]["masked"] and not q["body"]["truncated"]
    for secret in ("urlsecret", "abcdef123456", "topsecret", "hunter2"):
        assert secret not in json.dumps(d)


def test_the_details_reach_no_agent_no_audit_row_and_no_file(lab):
    r = _ask(lab, headers=[["X-Mark", "HEADERMARK"]], body_text="note=BODYMARK")
    again = _ask(lab, headers=[["X-Mark", "HEADERMARK"]], body_text="note=BODYMARK")
    assert "BODYMARK" in json.dumps(_pending(lab))
    assert lab.api.get("/api/agent/approvals").status_code == 403
    seen = [r.text, again.text, lab.api.get("/api/agent/status").text,
            lab.api.human.get("/api/agent/audit").text, json.dumps(agentpolicy.list_approvals())]
    for text in seen:
        assert "BODYMARK" not in text and "HEADERMARK" not in text and "request_details" not in text
    # in another process: closing a database file this process has open drops SQLite's locks on it
    found = subprocess.run(["grep", "-rlaE", "BODYMARK|HEADERMARK", str(config.CONFIG_PATH.parent)], capture_output=True, text=True)
    assert found.returncode == 1 and not found.stdout, found


def test_details_are_dropped_with_the_decision_and_with_the_expiry(lab):
    _ask(lab, body_text="a=1")
    aid = _pending(lab)["id"]
    assert "request_details" not in lab.api.human.post(f"/api/agent/approvals/{aid}/deny").json()
    assert "view" not in agentpolicy._approvals[aid]
    _ask(lab, body_text="a=2")
    aid = _pending(lab)["id"]
    agentpolicy._approvals[aid]["expires"] = 0
    lab.api.human.get("/api/agent/approvals")
    assert agentpolicy._approvals[aid]["status"] == "expired" and "view" not in agentpolicy._approvals[aid]


@pytest.mark.parametrize("change", [{"body_text": "role=admin"}, {"headers": [["X-A", "2"]]}])
def test_an_approval_does_not_cover_another_body_or_header(lab, change):
    first = {"headers": [["X-A", "1"]], "body_text": "role=user"}
    _ask(lab, **first)
    lab.api.human.post(f"/api/agent/approvals/{_pending(lab)['id']}/approve")
    assert _ask(lab, **{**first, **change}).status_code == 428 and lab.inn.hits == 0
    assert _ask(lab, **first).status_code == 200 and lab.inn.hits == 1          # exactly the approved one, once
    assert _ask(lab, **first).status_code == 428 and lab.inn.hits == 1


def test_a_proof_approval_is_bound_to_the_content_of_its_flows(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})

    def charge(body: bytes):
        fact = agentpolicy._fact("PUT", "PUT /x HTTP/1.1", "http://127.0.0.1:80", len(body), [], raw=("http://127.0.0.1/x", [], body))
        return agentpolicy.charge_verification("k-proof", "", 1, {"kind": "marker"}, [7], 1, [fact])
    aid = charge(b"a=1")[2]
    agentpolicy.decide(aid, True)
    assert charge(b"a=2")[0] == "pending"            # same flow number and size, another body
    assert charge(b"a=1")[0] == "allowed"


def test_the_body_is_shown_as_sent_on_every_way_in(lab):
    url = f"http://127.0.0.1:{lab.inn.port}"
    for req, want in (({"raw": "PUT /r HTTP/1.1\nHost: 127.0.0.1\n\na=1", "target": url}, "a=1"),
                      ({"body_base64": "YT0x\nYg=="}, "a=1b"),
                      ({"headers": [["Transfer-Encoding", "chunked"]], "body_text": "3\r\na=1\r\n0\r\n\r\n"}, "3\r\na=1\r\n0\r\n\r\n")):
        r = _ask(lab, **req)
        assert r.status_code == 428, r.text
        q = _pending(lab)["request_details"]["requests"][0]
        assert q["body"]["text"] == want and q["body"]["size"] == len(want)
    assert any("verbatim" in n for n in q["notes"])


def test_binary_and_long_bodies_say_so(lab):
    raw = b"\x89PNG\x00\xff" + b"\x80" * 50_000
    _ask(lab, body_base64=base64.b64encode(raw).decode())
    b = _pending(lab)["request_details"]["requests"][0]["body"]
    assert b["encoding"] == "base64" and b["truncated"] and b["size"] == len(raw)
    assert base64.b64decode(b["base64"]) == raw[:approvalview.MAX_BODY]
    _ask(lab, body_text="x" * 40_000 + "&delete=all")
    b = _pending(lab)["request_details"]["requests"][0]["body"]
    assert b["truncated"] and b["size"] == 40_011 and len(b["text"]) == approvalview.MAX_BODY


def _view(body: bytes = b"", headers=(), url="http://t.test/", n=1):
    f = agentpolicy._fact("POST", "POST / HTTP/1.1", "http://t.test:80", len(body), headers, raw=(url, list(headers), body))
    return approvalview.view([f] * n, n, n)


def test_masking_cannot_hide_the_rest_of_the_request():
    def text(b: bytes) -> str:
        return _view(b)["requests"][0]["body"]["text"]
    # mask_passwords writes JSON anew, which drops the first of two equal keys: a target may read that one
    assert text(b'{"role":"admin","password":"x","role":"user"}') == '{"role":"admin","password":"«masked»","role":"user"}'
    assert '"role":"admin"' in text(b'{"a":"cookie: ","role":"admin"}')
    odd = _view(b'{"password":{"$in":["s3cret"]},"b":1}')["requests"][0]["body"]
    assert "s3cret" not in odd["text"] and odd["rewritten"] and odd["masked"]
    # only the value itself: what an agent puts under the name by another name is for the human to see
    assert '"to":"someone"' in text(b'{"password":{"to":"someone"},"b":1}')
    assert "12345" not in text(b'{"pin":1,"password":12345}')
    assert text("a\u202eb\x00".encode()) == "a\\u202eb\\u0000"            # written out, not removed
    q = _view(headers=[("X-A\u202e", "1\r\nX-B: 2")])["requests"][0]["headers"][0]
    assert q["name"] == "X-A\\u202e" and q["value"] == "1\\u000d\\u000aX-B: 2"


def test_a_password_in_a_binary_body_is_masked_and_the_other_bytes_stay():
    body = b'--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--b\r\n\r\n\xff\xfe\r\n--b--'
    b = _view(body)["requests"][0]["body"]
    raw = base64.b64decode(b["base64"])
    assert b["masked"] and b"hunter2" not in raw and b"\xff\xfe" in raw


def test_the_details_are_bounded():
    assert _view(b"a", n=7)["requests"][0]["times"] == 7
    big = [agentpolicy._fact("POST", f"POST /{i} HTTP/1.1", "http://t.test:80", 0, [],
                             raw=(f"http://t.test/{i}", [("X" * 300, "v" * 9000)] * 500, b"z" * 300_000)) for i in range(50)]
    d = approvalview.view(big, 50, 50)
    assert d["truncated"] and d["requests_total"] == 50 and len(d["requests"]) < 20
    assert len(json.dumps(d)) < 2 * approvalview.MAX_TOTAL
    q = d["requests"][0]
    assert q["headers_truncated"] and q["headers_total"] == 500 and q["headers"][0]["truncated"]


def test_a_bulk_call_shows_its_state_changing_requests_and_the_count(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    r = lab.api.post("/api/intruder/start", json={
        "request_text": "§GET§ /i HTTP/1.1\nHost: 127.0.0.1\n\na={{hex:41}}", "scheme": "http", "host": "127.0.0.1",
        "port": lab.inn.port, "payload_sets": [["GET"] * 5 + [f"GET /{i}?" for i in range(40)] + ["DELETE"]]})
    assert r.status_code == 428, r.text
    d = _pending(lab)["request_details"]
    assert d["requests_total"] == 46 and d["truncated"] and len(d["requests"]) == approvalview.MAX_REQUESTS
    assert d["requests"][0]["method"] == "DELETE" and d["requests"][0]["body"]["text"] == "a=A"
    assert d["requests"][1]["times"] == 5


def test_race_and_exploit_server_show_their_requests(lab):
    _set_policy(lab.api, approval={"race": "ask", "exploit_write": "ask"})
    origin = f"http://127.0.0.1:{lab.inn.port}"
    assert lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.inn.port, "tls": False, "count": 6,
                                               "request": "POST /buy HTTP/1.1\nHost: 127.0.0.1\n\nid=1"}).status_code == 428
    q = _pending(lab)["request_details"]
    assert q["requests_total"] == 6 and q["requests"][0]["times"] == 6 and q["requests"][0]["body"]["text"] == "id=1"
    assert q["requests"][0]["url"]["text"] == origin + "/buy"
    assert lab.api.post("/api/poc/exploit-server", json={"server": origin, "html": "<b>hi</b>"}).status_code == 428
    q = _pending(lab)["request_details"]["requests"][0]
    assert q["method"] == "POST" and "responseBody=%3Cb%3Ehi%3C%2Fb%3E" in q["body"]["text"] and lab.inn.hits == 0


def test_authz_shows_the_recorded_request_it_replays(lab, flow_cleanup):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    conn = db.connect()
    fid = db.insert_flow(conn, source="proxy", method="DELETE", scheme="http", host="127.0.0.1", port=lab.inn.port,
                         path="/o/1", url=f"http://127.0.0.1:{lab.inn.port}/o/1", http_version="HTTP/1.1",
                         req_headers=[("Cookie", "sid=PRIVSECRET"), ("X-T", "7")], req_body=b"why=1", status_code=200,
                         reason="OK", resp_headers=[], resp_body=b"", duration_ms=1, error=None)
    conn.close()
    assert lab.api.post("/api/authz", json={"flow_ids": [fid], "low_headers": "Cookie: sid=LOWSECRET"}).status_code == 428
    d = _pending(lab)["request_details"]
    q = d["requests"][0]
    assert q["method"] == "DELETE" and q["body"]["text"] == "why=1" and ["X-T", "7"] in [[h["name"], h["value"]] for h in q["headers"]]
    assert "SECRET" not in json.dumps(d)


# -- one-step scope --------------------------------------------------------------------------------------
@pytest.fixture
def scope():
    before = config.load()
    yield lambda **kw: config.save(dict(before, **kw))
    config.save(before)


def _add(api, host, lang="en", **kw):
    return api.post("/api/scope/hosts", json={"host": host, **kw}, headers={"Cookie": f"lang={lang}"})


def test_add_host_keeps_everything_else(api, scope):
    scope(scope_enabled=False, allowed_hosts=["a.test"], excluded_hosts=["x.test"],
          global_headers=[{"name": "X-R", "value": "me", "enabled": True}])
    before = config.load()
    r = _add(api, " B.Test. ")
    assert r.status_code == 200 and (r.json()["host"], r.json()["added"], r.json()["covered_by"]) == ("b.test", True, None)
    assert r.json()["config"] == config.load() == dict(before, allowed_hosts=["a.test", "b.test"])       # the switch too
    r = _add(api, "b.test", scope_enabled=True)
    assert r.json()["added"] is False and config.load()["scope_enabled"] is True
    assert config.load()["allowed_hosts"] == ["a.test", "b.test"]


def test_add_host_that_is_covered_or_excluded(api, scope):
    scope(scope_enabled=True, allowed_hosts=["*.a.test", "mytest.b.test"], excluded_hosts=["*test*.b.test", "admin.a.test", "10.0.0.0/8"])
    assert _add(api, "api.a.test").json()["covered_by"] == "*.a.test"
    assert _add(api, "mytest.b.test").json()["added"] is False          # listed by name: it is in scope already
    before = config.load()
    for host, rule in (("admin.a.test", "admin.a.test"), ("test2.b.test", "*test*.b.test"), ("10.1.0.0/16", "10.0.0.0/8"),
                       ("10.1.2.3", "10.0.0.0/8"), ("*.xtest.b.test", "*test*.b.test")):
        r = _add(api, host)
        assert r.status_code == 409 and f"exclusion '{rule}' blocks it" in r.json()["detail"], host
    assert "dışlama kuralı 'admin.a.test' engelliyor" in _add(api, "admin.a.test", "tr").json()["detail"]
    assert config.load() == before
    config.save(dict(before, scope_enabled=False))                       # an exclusion counts with the scope off too
    assert _add(api, "admin.a.test").status_code == 409
    assert _add(api, "*.b.test").json()["added"] is True                 # excluded only in part


@pytest.mark.parametrize("bad", ["", "  ", "https://a.test/x", "a.test:8443", "a.test b.test", "a.test,b.test", "a/b.test", "[x]"])
def test_add_host_refuses_what_is_no_host(api, scope, bad):
    scope(allowed_hosts=["a.test"])
    r = _add(api, bad)
    assert r.status_code == 400 and r.json()["detail"].startswith("Not a valid host") and config.load()["allowed_hosts"] == ["a.test"]


@pytest.mark.parametrize("good, stored", [("[::1]", "::1"), ("10.0.0.0/24", "10.0.0.0/24"), ("*.München.de", "*.xn--mnchen-3ya.de")])
def test_add_host_accepts_every_kind_of_entry(api, scope, good, stored):
    scope(allowed_hosts=["a.test"], excluded_hosts=[])
    assert _add(api, good).json()["host"] == stored and config.load()["allowed_hosts"] == ["a.test", stored]


def test_hosts_added_at_the_same_time_are_all_kept(api, scope):
    scope(allowed_hosts=["a.test"], excluded_hosts=[])
    ts = [threading.Thread(target=_add, args=(api, f"h{i}.test")) for i in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert set(config.load()["allowed_hosts"]) == {"a.test", *(f"h{i}.test" for i in range(8))}


# -- preferences ------------------------------------------------------------------------------------------
@pytest.fixture
def prefs():
    uiprefs._path().unlink(missing_ok=True)
    yield
    uiprefs._path().unlink(missing_ok=True)


def test_preferences_are_kept_per_key_in_a_private_file(api, prefs):
    assert api.get("/api/ui/prefs").json() == {"prefs": {}}
    api.post("/api/ui/prefs", json={"prefs": {"bw-lang": "tr", "bw-sections": {"a": True}}})
    r = api.post("/api/ui/prefs", json={"prefs": {"bw-lang": "en", "bw-sections": None}})
    assert r.json() == api.get("/api/ui/prefs").json() == {"prefs": {"bw-lang": "en"}}
    assert stat.S_IMODE(uiprefs._path().stat().st_mode) == 0o600
    for bad in ({"lang": "en"}, {"bw-x": "y" * 70_000}, {f"bw-{i}": 1 for i in range(65)}):
        assert api.post("/api/ui/prefs", json={"prefs": bad}).status_code == 400
    assert uiprefs.load() == {"bw-lang": "en"}
    uiprefs._path().write_text("{broken")
    assert api.get("/api/ui/prefs").json() == {"prefs": {}}


def test_login_brings_the_saved_language_to_a_window_that_starts_empty(prefs):
    from fastapi.testclient import TestClient
    from blackwall import security
    from blackwall.web.app import app
    uiprefs.update({"bw-lang": "tr"})

    def cookies(**kw):
        c = TestClient(app, base_url="http://127.0.0.1:8000")
        r = c.get("/login", params={"launch": security.new_launch_secret()}, follow_redirects=False, **kw)
        assert r.status_code == 303
        return [x for x in r.headers.get_list("set-cookie") if x.startswith("lang=")], r.headers.get_list("set-cookie")
    mine, every = cookies()
    assert mine and mine[0].startswith("lang=tr;")
    token = next(x for x in every if x.startswith("bw_token="))
    assert "max-age" not in token.lower() and "expires" not in token.lower() and "HttpOnly" in token
    assert cookies(headers={"Cookie": "lang=en"})[0] == []             # the browser's own choice stays


def test_the_desktop_window_stays_private():
    import inspect
    from blackwall import desktop
    assert "private_mode=True" in inspect.getsource(desktop._show_window)


@pytest.mark.parametrize("method, path", [("POST", "/api/scope/hosts"), ("GET", "/api/ui/prefs"), ("POST", "/api/ui/prefs"),
                                          ("GET", "/api/agent/approvals")])
def test_the_new_endpoints_are_for_the_human_only(agent_api, method, path):
    assert agentpolicy.route(method, path) is None
    before = config.load(), uiprefs.load()
    r = agent_api.request(method, path, json={"host": "evil.test", "prefs": {"bw-lang": "en"}})
    assert r.status_code == 403 and (config.load(), uiprefs.load()) == before


# -- strict base64 ----------------------------------------------------------------------------------------
class _Ws:
    host = "127.0.0.1"

    def __init__(self):
        self.sent = []

    def send(self, data, binary=False):
        self.sent.append((data, binary))


def test_base64_with_foreign_characters_is_refused_everywhere(api, monkeypatch):
    ws = _Ws()
    monkeypatch.setitem(repeater_routes.WS_REPEATER, "s1", ws)
    for bad in ("YW!Jj", "YWJj*", "_-8=", "YQ==YQ=="):
        assert api.post("/api/wsrep/s1/send", json={"base64": bad}).status_code == 400, bad
        assert api.post("/api/ws/inject", json={"flow_id": "x", "type": "binary", "content_base64": bad}).status_code == 400
        r = api.post("/api/repeater/send", json={"method": "POST", "url": "http://127.0.0.1:9/", "body_base64": bad})
        assert r.status_code == 400 and "body_base64 is not valid base64" in r.json()["detail"]
    assert ws.sent == []
    assert api.post("/api/wsrep/s1/send", json={"base64": " YW\r\nJj\tZGVm\n"}).status_code == 200
    assert api.post("/api/wsrep/s1/send", json={"base64": ""}).status_code == 200
    assert ws.sent == [(b"abcdef", True), (b"", True)]


# -- languages ----------------------------------------------------------------------------------------------
def _flow(source, path, host="lang.test"):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source=source, method="GET", scheme="http", host=host, port=80, path=path,
                              url=f"http://{host}{path}", http_version="HTTP/1.1", req_headers=[], req_body=None,
                              status_code=200, reason="OK", resp_headers=[], resp_body=b"", duration_ms=1, error=None)
    finally:
        conn.close()


def test_a_refused_scan_says_why_in_both_languages(api, scan_scope, flow_cleanup):
    ids = [_flow("blocked", "/"), _flow("intruder", "/"), _flow("proxy", "/a.png"), 99999999]
    en = api.post("/api/scan", json={"flow_ids": ids}, headers={"Cookie": "lang=en"})
    tr = api.post("/api/scan", json={"flow_ids": ids}, headers={"Cookie": "lang=tr"})
    assert en.status_code == tr.status_code == 400
    assert en.json()["detail"] == ("No request found to scan: 1 blocked as out of scope; 1 tool traffic (intruder); "
                                   "1 static file; 1 not in History")
    assert tr.json()["detail"] == ("Taranacak istek bulunamadı: 1 kapsam dışı olduğu için engellenmiş; "
                                   "1 araç trafiği (intruder); 1 statik dosya; 1 Geçmiş'te yok")
    r = api.post("/api/scan", json={"host": "lang.test"}, headers={"Cookie": "lang=en"})
    assert r.json()["detail"].endswith("1 blocked as out of scope; 1 tool traffic (intruder); 1 static file")
    r = api.post("/api/scan", json={"host": "none.test"}, headers={"Cookie": "lang=en"})
    assert r.json()["detail"] == "No request found to scan: History has no request for this host and path"
    r = api.post("/api/authz", json={"flow_ids": [ids[0]], "unauth": True}, headers={"Cookie": "lang=en"})
    assert r.json()["detail"] == "No request found to scan: 1 blocked as out of scope"


def test_an_agent_is_not_told_about_flows_it_may_not_read(lab, flow_cleanup):
    fid = _flow("blocked", "/")
    r = lab.api.post("/api/authz", json={"flow_ids": [fid], "unauth": True}, headers={"Cookie": "lang=en"})
    assert r.status_code == 400 and r.json()["detail"] == "No request found to scan"


@pytest.mark.parametrize("headers, lang", [
    ({}, "tr"), ({"Accept-Language": "*"}, "tr"), ({"Accept-Language": "en-US,en;q=0.9"}, "en"), ({"Accept-Language": "de"}, "en"),
    ({"Accept-Language": "en;q=0.5, tr-TR"}, "tr"), ({"Accept-Language": "tr", "Cookie": "lang=en"}, "en"),
    ({"Accept-Language": "en", "Cookie": "lang=tr"}, "tr"), ({"Accept-Language": "en;q=x"}, "tr")])
def test_errors_follow_the_cookie_then_the_browser(api, headers, lang):
    r = api.post("/api/scope/import", json={"text": " "}, headers=headers)
    assert r.json()["detail"] == {"tr": "Scope metni boş", "en": "The scope text is empty"}[lang]


@pytest.mark.parametrize("headers, lang", [({}, "en"), ({"Accept-Language": "tr-TR,tr;q=0.9,en;q=0.8"}, "tr"),
                                           ({"Accept-Language": "tr", "Cookie": "lang=en"}, "en"), ({"Cookie": "lang=tr"}, "tr")])
def test_the_login_page_speaks_both_languages(headers, lang):
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    c = TestClient(app, base_url="http://127.0.0.1:8000")
    for path in ("/", "/login?launch=wrong"):
        r = c.get(path, headers=headers)
        assert r.status_code == 401 and f'<html lang="{lang}">' in r.text
        assert ("tek kullanımlık giriş adresini" in r.text) == (lang == "tr") and "{" not in r.text


# -- what a second review found ---------------------------------------------------------------------------------
@pytest.mark.parametrize("position", ["PUT /u HTTP/1.1\nHost: 127.0.0.1\n\ncsrf=§a§", "PUT /u HTTP/1.1\nHost: 127.0.0.1\nX-T: §a§\n\na=1"])
def test_a_recursive_grep_does_not_look_like_the_same_request_n_times(lab, position):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})

    def ask(count):
        r = lab.api.post("/api/intruder/start", json={
            "request_text": position, "scheme": "http", "host": "127.0.0.1", "port": lab.inn.port,
            "payload_specs": [{"type": "recursive", "regex": "(?s)csrf=(.*?);", "initial": "SAFE", "count": count}]})
        assert r.status_code == 428, r.text
        a = _pending(lab)
        [q] = a["request_details"]["requests"]
        return a, q
    a, q = ask(3)
    assert q["times"] == 1 and a["request_details"]["requests_total"] == 3 and a["request_details"]["truncated"]
    assert any("only the first of 3 requests is known" in n for n in q["notes"])
    assert "only the first of 3 requests is known" in a["what"]
    a, q = ask(1)                                                        # one request: nothing is left open
    assert not a["request_details"]["truncated"] and not any("only the first" in n for n in q["notes"])


def test_a_recursive_grep_in_the_body_of_a_plain_request_needs_no_approval(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    d = agentpolicy.describe("run_intruder", "POST", "/api/intruder/start", "", json.dumps({
        "request_text": "POST /u HTTP/1.1\nHost: 127.0.0.1\n\ncsrf=§a§", "scheme": "http", "host": "127.0.0.1", "port": lab.inn.port,
        "payload_specs": [{"type": "recursive", "regex": "csrf=(.*?);", "initial": "SAFE", "count": 3}]}).encode())
    assert d["categories"] == [] and d["summary"]["unsafe_requests"] == 0          # the note changes no decision


def test_user_and_password_of_a_url_are_masked(lab):
    _ask(lab, url=f"http://bob:s3cretpw@127.0.0.1:{lab.inn.port}/a@b", headers=[["Referer", "https://al:pw1234@r.test/x"]])
    d = _pending(lab)["request_details"]
    q = d["requests"][0]
    assert q["url"]["masked"] and q["url"]["text"] == f"http://[redacted]@127.0.0.1:{lab.inn.port}/a@b"
    assert "s3cretpw" not in json.dumps(d) and "pw1234" not in json.dumps(d)
    assert not _view(url="http://t.test/a?m=x@y.test")["requests"][0]["url"]["masked"]


def test_a_folded_secret_header_is_masked(lab):
    raw = ("PUT /r HTTP/1.1\nHost: 127.0.0.1\nAuthorization:\n Bearer abcdefSECRET123\n\tx:SECRETTAIL\nX-A: 1\n plain:2\n"
           "Cookie: a=SECRETC;\n sid=SECRETSID\nBasic SECRETBASIC1\nCookie : b=SECRETB\n\na=1")
    assert _ask(lab, raw=raw, target=f"http://127.0.0.1:{lab.inn.port}").status_code == 428
    a = _pending(lab)
    d = a["request_details"]
    assert "SECRET" not in json.dumps(a) and "folded header line" in a["what"]         # the text quotes the lines too
    rows = [(h["name"], h["value"], h["masked"]) for h in d["requests"][0]["headers"]]
    assert (" [redacted]", "", True) in rows and (" plain", "2", False) in rows and ("Basic [redacted]", "", True) in rows


@pytest.mark.parametrize("body, notes, changing", [
    ({"action": "STORE", "html": "x"}, ["exploit server write (STORE)"], True),
    ({"action": "DELIVER_TO_VICTIM", "html": "x"}, ["exploit server write (DELIVER_TO_VICTIM)", "up to 3 redirects",
                                                    "GET /deliver-to-victim"], True),
    ({"action": "VIEW_EXPLOIT", "html": ""}, [], False)])
def test_an_exploit_server_write_says_what_it_does(lab, body, notes, changing):
    _set_policy(lab.api, approval={"exploit_write": "ask"})
    r = lab.api.post("/api/poc/exploit-server", json={"server": f"http://127.0.0.1:{lab.inn.port}", **body})
    assert r.status_code == 428, r.text
    a = _pending(lab)
    [q] = a["request_details"]["requests"]
    assert q["state_changing"] is changing and len(q["notes"]) == len(notes) and a["categories"] == ["exploit_write"]
    assert all(want in got for want, got in zip(notes, q["notes"]))


@pytest.mark.parametrize("req", [
    {"method": "PU\ud800T"}, {"headers": [["X-\ud800", "\ud800"]]}, {"body_text": "a=\ud800"}, {"url_tail": "\ud800"},
    {"raw": "PUT /\ud800 HTTP/1.1\nHost: 127.0.0.1\nTransfer-Encoding: \ud800\nX-HTTP-Method-Override: PUT\ud800\n\na=\ud800"}])
def test_a_lone_surrogate_cannot_take_the_approval_list_down(lab, req):
    origin = f"http://127.0.0.1:{lab.inn.port}"
    if "url_tail" in req:
        req = {"url": origin + "/" + req["url_tail"]}
    if "raw" in req:
        req = {**req, "target": origin}
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    r = lab.api.post("/api/repeater/send", content=json.dumps({"method": "PUT", "url": origin + "/x", **req}),
                     headers={"Content-Type": "application/json"})
    assert r.status_code in (400, 428), r.text
    if "method" in req:
        assert r.status_code == 428
    for path in ("/api/agent/approvals", "/api/agent/audit"):
        assert lab.api.human.get(path).status_code == 200
    assert lab.api.get("/api/agent/status").status_code == 200 and lab.inn.hits == 0


def test_a_glob_that_its_own_exclusion_blocks_is_refused(api, scope):
    scope(scope_enabled=True, allowed_hosts=["*test*.a.test"], excluded_hosts=["*test*.a.test"])
    r = _add(api, "*test*.a.test")
    assert r.status_code == 409 and "exclusion '*test*.a.test' blocks it" in r.json()["detail"]
    scope(scope_enabled=True, allowed_hosts=["*test*.a.test"], excluded_hosts=["mytest.a.test"])
    assert _add(api, "*test*.a.test").json()["added"] is False


@pytest.mark.parametrize("bad", [r'"\ud83d"', r'{"q":["\ud83d"]}', r'{"\ud83d":1}', "NaN", "1e999", "[-Infinity]"])
def test_a_preference_that_no_answer_can_carry_is_refused(api, prefs, bad):
    def post(value):
        return api.post("/api/ui/prefs", content='{"prefs":{"bw-x":' + value + '}}',
                        headers={"Content-Type": "application/json", "Cookie": "lang=en"})
    uiprefs.update({"bw-lang": "tr"})
    r = post(bad)
    assert r.status_code == 400 and r.json()["detail"].startswith("Invalid preference: "), r.text
    assert api.get("/api/ui/prefs").json() == {"prefs": {"bw-lang": "tr"}}
    uiprefs._path().write_text('{"bw-x":' + bad + ',"bw-lang":"en"}')           # stored by an earlier version
    assert api.get("/api/ui/prefs").json() == {"prefs": {"bw-lang": "en"}}
    assert post(r'"\ud83d\ude00"').json()["prefs"] == {"bw-lang": "en", "bw-x": "\U0001f600"}


def test_the_reason_of_an_empty_scan_does_not_read_the_bodies(api, scan_scope, flow_cleanup, monkeypatch):
    import tracemalloc

    from blackwall import passive
    from blackwall.web import scan_routes
    monkeypatch.setattr(passive, "scan_new", lambda *a, **k: 0)      # the background scan reads the bodies, in the same process
    conn = db.connect()
    try:
        ids = [db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="big.test", port=80, path=f"/{i}.js",
                              url=f"http://big.test/{i}.js", http_version="HTTP/1.1", req_headers=[], req_body=None,
                              status_code=200, reason="OK", resp_headers=[], resp_body=b"x" * 1_000_000, duration_ms=1,
                              error=None) for i in range(10)]
        tracemalloc.start()
        try:
            exc = scan_routes.nothing_to_scan(conn, scan_routes.ScanIn(flow_ids=ids))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    finally:
        conn.close()
    assert exc.detail_en == "No request found to scan: 10 static file" and peak < 1_000_000


def test_an_oast_proof_says_that_its_label_changes(flow_cleanup):
    from blackwall import proof
    fid = _flow("repeater", "/?u=" + "a" * 24)
    p = {"kind": "oast", "flow_id": fid, "oast_id": "a" * 24}
    facts = proof.plan(p, proof.load_flows([fid]))["facts"]
    [q] = approvalview.view(facts, len(facts), len(facts))["requests"]
    assert q["notes"] == [f"History flow {fid}; its OAST label is replaced by a fresh one when sent"]


def test_a_host_with_half_a_character_is_a_plain_refusal(api, scope):
    r = api.post("/api/scope/hosts", content='{"host": "a\\ud800.test"}', headers={"Content-Type": "application/json"})
    assert r.status_code == 400 and "a.test" in r.json()["detail"]


@pytest.mark.parametrize("text", ["a." * 500_000, "a://" * 250_000, "a://b" + "x" * 1_000_000, "http" * 250_000],
                         ids=["dots", "schemes", "long", "letters"])
def test_masking_a_long_value_is_linear(text):
    # 100 KB of "a.a.a." froze the whole process for 13 s (a scheme scan started again after every dot)
    t0 = time.process_time()
    approvalview._mask_line(text)
    assert time.process_time() - t0 < 3


@pytest.mark.parametrize("text", ["http://bob:pw@h/", "-https://bob:pw@h/", "x" * 50 + "http://bob:pw@h/", "http://bob:p@pw@h/"])
def test_a_password_in_a_url_is_masked_wherever_it_starts(text):
    out = approvalview._mask_line(text)
    assert "pw" not in out and "bob" not in out and out.endswith("@h/")
