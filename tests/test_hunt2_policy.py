"""Agent policy: the approval card shows everything that is sent, an approval covers what it showed, limits hold for running
jobs, and an agent reads nothing of the human's through a side door."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from blackwall import agentpolicy, approvalview, config, db, hostguard, mcp_server, plugins, project, rawrequest, security
from test_agent_containment import Srv, lab  # noqa: F401
from test_agent_policy_review import _set_policy, flow_cleanup  # noqa: F401
from test_field_gaps import engine, sender  # noqa: F401
from test_hunt_recon import _redirect
from test_hunt_ui import _page
from test_proof import fake_oast  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent


def _pending(lab_) -> list[dict]:
    return lab_.api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]


def _origin(lab_) -> str:
    return f"http://127.0.0.1:{lab_.inn.port}"


def _ask(lab_, **req) -> dict:
    """The request shown on the card of one Repeater call that asks."""
    _set_policy(lab_.api, approval={"unsafe_methods": "ask"})
    r = lab_.api.post("/api/repeater/send", json=req)
    assert r.status_code == 428, r.text
    [q] = _pending(lab_)[0]["request_details"]["requests"]
    return q


def _approve(lab_, approval_id: str) -> None:
    assert lab_.api.human.post(f"/api/agent/approvals/{approval_id}/approve").status_code == 200


def _raw(lab_, line: str, headers: str = "") -> dict:
    return {"raw": f"{line}\nHost: 127.0.0.1:{lab_.inn.port}\n{headers}\n", "target": _origin(lab_)}


@pytest.fixture
def jar():
    """One cookie in the jar and one macro; both gone afterwards."""
    conn = db.connect()
    db.jar_upsert(conn, {"domain": "127.0.0.1", "path": "/", "name": "humansid", "value": "JARVALUE", "secure": 0,
                         "host_only": 1, "path_default": 1, "expires": None, "updated_at": time.time()})
    macro = db.macro_save(conn, {"name": "login", "steps": [{"request": "GET / HTTP/1.1\nHost: x\n\n"}]})
    conn.commit()
    yield macro
    conn.execute("DELETE FROM cookie_jar WHERE name='humansid'")
    db.macro_delete(conn, macro)
    conn.commit()
    conn.close()


# -- policy-0: what the engine adds -------------------------------------------------------------------------
def _with_header(**extra) -> None:
    config.save(dict(config.load(), global_headers=[{"name": "X-Bounty", "value": "delete-1", "enabled": True}], **extra))


def test_global_headers_are_on_the_card(lab):
    _with_header()
    q = _ask(lab, method="PUT", url=_origin(lab) + "/a", headers=[["X-Role", "a"]])
    assert ("X-Bounty", "delete-1") in [(h["name"], h["value"]) for h in q["headers"]]


def test_global_headers_are_on_the_card_of_a_raw_request(lab):
    _with_header()
    q = _ask(lab, **_raw(lab, "PUT /a HTTP/1.1"))
    assert ("X-Bounty", "delete-1") in [(h["name"].strip(), h["value"].strip()) for h in q["headers"]]


def test_global_headers_are_on_the_card_of_intruder_and_race(lab):
    _with_header()
    _set_policy(lab.api, approval={"unsafe_methods": "ask", "race": "ask"})
    text = f"PUT /§a§ HTTP/1.1\nHost: 127.0.0.1:{lab.inn.port}\n\n"
    base = {"host": "127.0.0.1", "port": lab.inn.port}
    assert lab.api.post("/api/intruder/start", json={"request_text": text, "scheme": "http", "payload_sets": [["1"]],
                                                     **base}).status_code == 428
    assert lab.api.post("/api/race/run", json={"request": text.replace("§", ""), "tls": False, "count": 2,
                                               **base}).status_code == 428
    cards = _pending(lab)
    assert {c["tool"] for c in cards} == {"run_intruder", "race"} or len(cards) == 2
    for c in cards:
        assert all("X-Bounty" in [h["name"] for h in q["headers"]] for q in c["request_details"]["requests"])


def test_jar_redirects_and_session_rules_are_on_the_card(lab, jar):
    cfg = json.loads(json.dumps(config.load()))
    cfg["session"]["rules"] = [{"name": "keep in", "enabled": True, "tools": ["repeater"], "hosts": ["127.0.0.1"],
                                "macro_id": jar, "when": "always"}]
    config.save(cfg)
    q = _ask(lab, method="PUT", url=_origin(lab) + "/a", use_jar=True, follow_redirects=True)
    notes = "\n".join(q["notes"])
    assert "cookies of the cookie jar are added when it is sent, now: humansid" in notes and "JARVALUE" not in notes
    assert "redirects are followed" in notes
    assert "session rule 'keep in'" in notes and "macro 'login' (1 requests) runs first" in notes
    # neither makes a harmless request one that asks
    assert lab.api.post("/api/repeater/send", json={"method": "GET", "url": _origin(lab) + "/g"}).status_code == 200


def test_a_plugin_that_may_change_the_request_is_on_the_card(lab, monkeypatch):
    class Changer(plugins.Plugin):
        id = "changer"

        def on_request(self, *a, **k):
            return None
    monkeypatch.setattr(plugins, "current", lambda: [Changer()])
    assert "plugins may change it before it is sent: changer" in _ask(lab, method="PUT", url=_origin(lab) + "/a")["notes"]


def test_the_notes_of_the_card_are_translated():
    notes = ["line break inside a header (a server can read more headers or another request)", "request line as sent: PUT /a b", "request line as sent (cut): PUT /a", "cookies of the cookie jar are added when it is sent",
             "cookies of the cookie jar are added when it is sent, now: none", "cookies of the cookie jar are added when it is sent, now: sid",
             "session rule 'a': macro 'b' (2 requests) runs first; its values and cookies go into this request",
             "session rule 'a': if the answer looks logged out, macro 'b' (2 requests) runs and this request is sent again",
             "plugins may change it before it is sent: x", "TLS SNI: a.test",
             "up to 5 redirects are followed, to addresses in the scope that the target names"]
    got = _page(f"done({json.dumps(notes)}.map((n) => AG_NOTES.filter(([re]) => re.test(n)).slice(0, 1).map((x) => [x[1], t(x[1]) !== x[1]])));")
    assert [len(g) for g in got] == [1] * len(notes) and all(g[0][1] for g in got)
    i18n = (ROOT / "blackwall/web/static/i18n.js").read_text("utf-8")
    assert all(i18n.count(f'"{g[0][0]}":') == 2 for g in got)


# -- policy-1: an approval covers the first request, not a repetition elsewhere -----------------------------------
def _redirecting() -> Srv:
    return Srv("127.0.0.1", lambda req: Srv.reply(b"end") if b" /two " in req.split(b"\r\n")[0] else
               Srv.reply(b"", "307 Temporary Redirect", "Location: /two\r\n"))


def test_an_approved_delete_is_not_repeated_by_a_redirect(lab):
    srv = _redirecting()
    try:
        _set_policy(lab.api, approval={"unsafe_methods": "ask"})
        body = {"method": "DELETE", "url": f"http://127.0.0.1:{srv.port}/one", "follow_redirects": True}
        r = lab.api.post("/api/repeater/send", json=body)
        assert r.status_code == 428
        _approve(lab, _pending(lab)[0]["id"])
        r = lab.api.post("/api/repeater/send", json=body)
        assert r.status_code == 200 and srv.hits == 1 and "redirect not followed" in r.text
        # a GET, an agent whose policy allows it, and the human go on as before
        lab.api.post("/api/repeater/send", json={**body, "method": "GET"})
        assert srv.hits == 3
        lab.api.human.post("/api/repeater/send", json=body)
        assert srv.hits == 5
        _set_policy(lab.api, approval={"unsafe_methods": "allow"})
        lab.api.post("/api/repeater/send", json=body)
        assert srv.hits == 7
    finally:
        srv.close()


# -- policy-2: no question for a call that cannot go out ----------------------------------------------------------
def test_a_foreign_host_name_is_refused_without_asking(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask", "race": "ask"})
    calls = [("/api/repeater/send", {"raw": "PUT /a HTTP/1.1\nHost: evil.example\n\n", "target": _origin(lab)}),
             ("/api/repeater/send", {"method": "PUT", "url": _origin(lab) + "/a", "headers": [["Host", "evil.example"]]}),
             ("/api/intruder/start", {"request_text": "PUT /§a§ HTTP/1.1\nHost: evil.example\n\n", "scheme": "http",
                                      "host": "127.0.0.1", "port": lab.inn.port, "payload_sets": [["1"]]}),
             ("/api/race/run", {"host": "127.0.0.1", "port": lab.inn.port, "tls": False, "count": 2,
                                "request": "PUT /a HTTP/1.1\nHost: evil.example\n\n"})]
    for path, body in calls:
        assert lab.api.post(path, json=body).status_code == 403, path
        assert _pending(lab) == [], path
        assert lab.api.post(path, json={**body, "allow_foreign_host": True}).status_code == 428, path
        agentpolicy._approvals.clear()
    assert lab.inn.hits == 0


@pytest.fixture
def flows(lab):
    """A recorded DELETE, a read without a session, and the session of another host."""
    conn = db.connect()
    ids = [db.insert_flow(conn, source="proxy", method=method, scheme="http", host=host, port=lab.inn.port, path="/x",
                          url=f"http://{host}:{lab.inn.port}/x", http_version="HTTP/1.1", req_headers=headers, req_body=None,
                          status_code=200, reason="OK", resp_headers=[], resp_body=b"", duration_ms=1.0)
           for method, host, headers in (("DELETE", "127.0.0.1", [("Cookie", "s=1")]), ("GET", "127.0.0.1", []),
                                         ("GET", "localhost", [("Cookie", "s=2")]))]
    conn.commit()
    yield ids
    conn.execute(f"DELETE FROM flows WHERE id IN ({','.join(map(str, ids))})")
    conn.commit()
    conn.close()


@pytest.mark.parametrize("key", ["low_from_flow_id", "priv_from_flow_id"])
def test_authz_with_a_session_flow_the_engine_refuses_does_not_ask(lab, flows, key):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    delete, bare, foreign = flows
    body = {"flow_ids": [delete], "low_headers": "" if key.startswith("low") else "Cookie: s=low"}
    for fid in (999_999_999, bare, foreign):
        r = lab.api.post("/api/authz", json={**body, key: fid})
        assert r.status_code == 403 and key in r.text, r.text
        assert _pending(lab) == []
    assert lab.api.post("/api/authz", json={**body, key: delete}).status_code == 428        # a usable one asks
    assert lab.inn.hits == 0


def test_an_intruder_call_that_cannot_be_sent_as_written_does_not_ask(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    r = lab.api.post("/api/intruder/start", json={
        "request_text": f"PUT /§a§ HTTP/1.1\nHost: 127.0.0.1:{lab.inn.port}\nTransfer-Encoding: chunked\nContent-Length: 3\n\nabc",
        "scheme": "http", "host": "127.0.0.1", "port": lab.inn.port, "payload_sets": [["1", "2"]]})
    assert r.status_code == 400 and "as written" in r.text and _pending(lab) == []


def test_an_approval_is_not_used_up_when_nothing_was_sent(lab, monkeypatch):
    """The engine refuses after the approval (here: the name is only judged there): the answer is not a new question."""
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    monkeypatch.setattr(agentpolicy.describing, "name_refusal", lambda *a: None, raising=False)
    body = {"raw": "PUT /a HTTP/1.1\nHost: evil.example\n\n", "target": _origin(lab)}
    assert lab.api.post("/api/repeater/send", json=body).status_code == 428
    aid = _pending(lab)[0]["id"]
    _approve(lab, aid)
    for _ in range(2):
        assert lab.api.post("/api/repeater/send", json=body).status_code == 403
        assert agentpolicy._approvals[aid]["status"] == "approved" and _pending(lab) == []
    assert lab.inn.hits == 0


def test_an_approval_is_used_up_by_a_request_that_went_out(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    body = {"method": "PUT", "url": _origin(lab) + "/a"}
    lab.api.post("/api/repeater/send", json=body)
    aid = _pending(lab)[0]["id"]
    _approve(lab, aid)
    assert lab.api.post("/api/repeater/send", json=body).status_code == 200
    assert agentpolicy._approvals[aid]["status"] == "used"


# -- policy-4: a bad value never loosens the policy ---------------------------------------------------------------
@pytest.mark.parametrize("body", [
    {"approval": {"unsafe_methods": "denied"}}, {"approval": {"unsafe_methods": None}}, {"approval": {"nope": "ask"}},
    {"budget": {"max_requests": "many"}}, {"budget": {"max_requests": None}}, {"budget": {"max_requests": -1}},
    {"budget": {"max_requests": True}}, {"budget": {"max_request": 5}}, {"budgets": {}},
    {"approval": {"large_job_threshold": "x"}}])
def test_a_policy_value_that_cannot_be_read_is_refused(agent_api, body):
    _set_policy(agent_api, budget={"max_requests": 7}, approval={"unsafe_methods": "deny"})
    before = config.load()["agent_policy"]
    assert before["budget"]["max_requests"] == 7
    assert agent_api.human.post("/api/agent/policy", json=body).status_code == 400
    assert config.load()["agent_policy"] == before


def test_an_unknown_stored_mode_asks_and_infinity_does_not_crash():
    p = agentpolicy.normalize({"approval": {"unsafe_methods": "denied"}, "budget": {"max_requests": float("inf")}})
    assert p["approval"]["unsafe_methods"] == "ask"
    assert p["budget"]["max_requests"] == agentpolicy.DEFAULT_POLICY["budget"]["max_requests"]


# -- policy-5, policy-8, docs-0: the time budget ------------------------------------------------------------------
def test_a_job_stops_when_the_time_budget_is_over(lab, monkeypatch):
    def off():                      # the app's own loop would stop the job in between: this keeps it from getting there
        raise RuntimeError("off in this test")
    monkeypatch.setattr(security, "purge_expired", off)
    stop = agentpolicy.stop_overdue
    r = lab.api.post("/api/intruder/start", json={
        "request_text": f"GET /§a§ HTTP/1.1\nHost: 127.0.0.1:{lab.inn.port}\n\n", "scheme": "http", "host": "127.0.0.1",
        "port": lab.inn.port, "payload_sets": [[str(i) for i in range(40)]], "concurrency": 1, "delay_ms": 1000})
    assert r.status_code == 200, r.text
    job = r.json()["job_id"]
    assert stop() == 0
    _set_policy(lab.api, budget={"max_duration_s": 5})
    next(iter(agentpolicy._runs.values())).started -= 100
    assert stop() == 1 and stop() == 0
    got = lab.api.get(f"/api/intruder/status/{job}")          # what it found can still be read
    assert got.status_code == 200, got.text
    assert got.json()["state"] == "cancelled" and "time budget" in got.json()["stopped"]
    assert sum(a["tool"] == "time_limit" for a in lab.api.human.get("/api/agent/audit").json()["audit"]) == 1
    r = lab.api.post("/api/repeater/send", json={"method": "GET", "url": _origin(lab)})
    assert r.status_code == 429 and "Reset budget" in r.text and "new run id does not reset" in r.text
    assert "start a new agent run" not in r.text


def test_a_minted_token_is_told_to_start_a_new_run():
    assert "start a new agent run" in agentpolicy._more_budget("some-minted-id", "max_requests")
    assert "Reset budget" in agentpolicy._more_budget(security.MAIN_AGENT_KEY, "max_requests")


def test_the_budget_label_says_token():
    text = (ROOT / "blackwall/web/static/i18n.js").read_text("utf-8")
    assert "Budget per agent token (0 = unlimited)" in text and "Budget per agent run" not in text


def test_the_jar_note_uses_the_name_of_the_setting():
    text = (ROOT / "blackwall/web/static/i18n.js").read_text("utf-8")
    assert "kavanoz" not in text and text.count("cookie jar'daki çerezler eklenir") == 3


# -- policy-6, policy-7: approvals of tokens and runs -------------------------------------------------------------
def test_open_approvals_of_a_revoked_token_expire(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    tok = lab.api.human.post("/api/agent/tokens", json={"label": "t"}).json()
    h = {"X-Blackwall-Token": tok["token"]}
    assert lab.api.post("/api/repeater/send", json={"method": "PUT", "url": _origin(lab)}, headers=h).status_code == 428
    [a] = _pending(lab)
    assert lab.api.human.delete(f"/api/agent/tokens/{tok['id']}").status_code == 200
    assert _pending(lab) == [] and agentpolicy._approvals[a["id"]]["status"] == "expired"


def test_the_approval_names_the_run_that_asked(lab, monkeypatch):
    """Two runs share the token: the other one calls while this one is being decided."""
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    real = agentpolicy.gate._decide

    def other_first(run, *a, **k):
        run.label = "main:other"
        return real(run, *a, **k)
    monkeypatch.setattr(agentpolicy.gate, "_decide", other_first)
    assert lab.api.post("/api/repeater/send", json={"method": "PUT", "url": _origin(lab)}).status_code == 428
    assert _pending(lab)[0]["run_id"] == "main:test-run"


# -- uixss-0, uixss-1: the card and History show the request line and the lines of the wire ------------------------
def test_a_lone_cr_is_a_line_end_on_the_card(lab):
    q = _ask(lab, **_raw(lab, "GET /a HTTP/1.1\rX-HTTP-Method-Override: DELETE\rTransfer-Encoding: chunked"))
    got = [(h["name"].strip(), h["value"].strip()) for h in q["headers"]]
    assert ("X-HTTP-Method-Override", "DELETE") in got and ("Transfer-Encoding", "chunked") in got
    assert any("override" in n.lower() for n in q["notes"])


def _race(lab_, headers: str, **more) -> dict:
    return {"host": "127.0.0.1", "port": lab_.inn.port, "tls": False, "count": 2,
            "request": f"GET /a HTTP/1.1\nHost: 127.0.0.1:{lab_.inn.port}\n{headers}\n\n", **more}


@pytest.mark.parametrize("mode", ["last-byte", "single-packet"])
def test_a_lone_cr_is_a_line_end_on_the_card_of_a_race(lab, mode):
    _set_policy(lab.api, approval={"unsafe_methods": "ask", "race": "allow"})
    body = _race(lab, "X-A: b\rX-HTTP-Method-Override: DELETE", sync_mode=mode)
    assert lab.api.post("/api/race/run", json=body).status_code == 428 and lab.inn.hits == 0
    q = _pending(lab)[0]["request_details"]["requests"][0]
    got = [(h["name"].strip(), h["value"].strip()) for h in q["headers"]]
    assert ("X-A", "b") in got and ("X-HTTP-Method-Override", "DELETE") in got
    assert q["state_changing"] and any("override" in n for n in q["notes"]) and any("line break" in n for n in q["notes"])


def test_a_request_after_a_lone_cr_asks(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask", "race": "allow"})
    r = lab.api.post("/api/race/run", json=_race(lab, "X-A: b\r\rDELETE /x HTTP/1.1\rX-B: c"))
    assert r.status_code == 428 and lab.inn.hits == 0
    assert lab.api.post("/api/race/run", json=_race(lab, "X-A: b")).status_code == 200      # a plain one does not


def test_a_lone_cr_over_http2_asks(lab):
    """HTTP/2 carries it as well; the HTTP/1.1 client refuses it, so nobody is asked there."""
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    head = f"Host: 127.0.0.1:{lab.inn.port}\nX-A: b\rX-HTTP-Method-Override: DELETE\n\n"
    calls = [("/api/repeater/send", {"raw": "GET /a HTTP/1.1\n" + head, "target": _origin(lab)}),
             ("/api/repeater/send", {"method": "GET", "url": _origin(lab), "headers": [["X-A", "b\rX-HTTP-Method: PUT"]]}),
             ("/api/intruder/start", {"request_text": "GET /§a§ HTTP/1.1\n" + head, "scheme": "http", "host": "127.0.0.1",
                                      "port": lab.inn.port, "payload_sets": [["1"]]})]
    for path, body in calls:
        assert lab.api.post(path, json={**body, "http2": True}).status_code == 428, path
        assert lab.api.post(path, json=body).status_code != 428, path
        agentpolicy._approvals.clear()
    assert lab.inn.hits == 0


def test_a_host_line_after_a_lone_cr_is_judged(lab):
    assert ("Host header", "evil.example") in [(a, b.strip()) for a, b in hostguard.header_names(
        "GET", "/", [("Host", "a.test"), ("X-A", "b\rHost: evil.example")])]
    assert hostguard.header_names("GET", "/", [("Host", "a.test"), ("X-A", "b")]) == [("Host header", "a.test")]
    _set_policy(lab.api, approval={"unsafe_methods": "allow", "race": "allow"})
    r = lab.api.post("/api/race/run", json=_race(lab, "X-A: b\rHost: evil.example"))
    assert r.status_code == 403 and "evil.example" in r.text and lab.inn.hits == 0
    # over HTTP/2 a second Host, and in both modes a Transfer-Encoding, is refused before anything else is judged
    for headers, more in (("X-A: b\rHost: evil.example", {"sync_mode": "single-packet"}), ("X-A: b\rTransfer-Encoding: chunked", {})):
        r = lab.api.post("/api/race/run", json=_race(lab, headers, **more))
        assert r.status_code == 400 and "nothing was sent" in r.text and lab.inn.hits == 0


@pytest.mark.parametrize("line, target", [
    ("GET /a b HTTP/1.1", "/a b"), ("GET /a", "/a"), ("GET  /a  HTTP/1.0", "/a"), ("GET", ""), ("", ""),
    ("GET /a HTTP/1.1 x HTTP/1.1", "/a HTTP/1.1 x")])
def test_the_target_is_everything_before_the_version(line, target):
    assert rawrequest.line_target(line) == target


def test_a_target_with_a_space_is_shown_whole(lab):
    q = _ask(lab, **_raw(lab, "PUT /ok HTTP/1.1 /../admin/delete HTTP/1.1"))
    assert "/admin/delete" in q["url"]["text"]
    assert any(n.startswith("request line as sent: ") and "/admin/delete" in n for n in q["notes"])
    agentpolicy._approvals.clear()
    q = _ask(lab, **_raw(lab, "PUT /ok HTTP/1.1"))
    assert not any(n.startswith("request line") for n in q["notes"])


def test_history_keeps_the_whole_target(lab, flow_cleanup):
    r = lab.api.human.post("/api/repeater/send", json=_raw(lab, "GET /a b?c=1 HTTP/1.1"))
    assert r.status_code == 200, r.text
    conn = db.connect()
    try:
        row = conn.execute("SELECT path, url FROM flows ORDER BY id DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    assert row["path"] == "/a b?c=1" and row["url"].endswith("/a%20b?c=1")


# -- uixss-2: stacked marks -----------------------------------------------------------------------------------------
def test_stacked_marks_are_written_out_on_both_sides():
    stack = "a" + "\u0301" * 6 + "b"
    want = "a" + "\u0301" * 4 + "\\u0301" * 2 + "b"
    plain = "e\u0301 ที่ नमस्ते שָׁ"
    assert approvalview._visible(stack) == want and approvalview._visible(plain) == plain
    assert _page(f"done([vis({json.dumps(stack)}), visText({json.dumps(stack)} + '\\n'), vis({json.dumps(plain)})]);") \
        == [want, want + "\n", plain]


# -- docs-2: the MCP tool's own limit ------------------------------------------------------------------------------
def test_send_request_says_that_the_tenth_redirect_was_the_last(sender):
    for i in range(12):
        sender.responses[f"GET /r{i} ".encode()] = _redirect(f"/r{i + 1}")
    out = mcp_server.send_request(sender.origin + "/r0", follow_redirects=True)
    assert len(sender.requests) == 11 and len(out["redirects"]) == 10
    assert "limit" in out["redirect_not_followed"]["reason"] and out["redirect_not_followed"]["url"].endswith("/r11")


# -- docs-1, docs-3: what the texts say -----------------------------------------------------------------------------
def test_the_documentation_says_what_the_budget_and_the_host_list_cover():
    doc = " ".join(mcp_server.__doc__.split())
    assert "belong to the agent token" in doc and "every tool that sends to a target" in doc
    readme = (ROOT / "MCP_README.md").read_text("utf-8")
    assert "`verify_finding` and `retest_finding` (the finding's host)" in readme


# -- ws-2: the notes of the human's OAST payloads ---------------------------------------------------------------------
def test_an_agent_reads_no_oast_note_and_a_new_project_keeps_none(lab, fake_oast, monkeypatch):
    from blackwall.web import oast_routes
    note = "GET https://other.example/x?token=SECRETNOTE"
    fake_oast["urls"][0].update(note=note, hits=1)
    fake_oast["interactions"] = [{"index": 0, "protocol": "dns", "q_type": "A", "remote_address": "203.0.113.9", "timestamp": "t",
                                  "full_id": "x", "unique_id": "x", "received_at": 1.0, "note": note}]
    mine, his = lab.api.get("/api/oast/status"), lab.api.human.get("/api/oast/status")
    assert mine.status_code == his.status_code == 200, mine.text
    assert "SECRETNOTE" not in mine.text and his.text.count("SECRETNOTE") == 2
    one = lab.api.get("/api/oast/interaction/0")
    assert one.status_code == 403 and "SECRETNOTE" not in one.text
    assert lab.api.human.get("/api/oast/interaction/0").json()["note"] == note
    monkeypatch.setattr(project, "new_project", lambda keep: None)
    assert lab.api.human.post("/api/project/new", json={}).status_code == 200
    left = lab.api.human.get("/api/oast/status").json()
    assert left["interactions"] == [] and "SECRETNOTE" not in json.dumps(left) and len(left["urls"]) == 1
    assert oast_routes.OAST_STATE["client"] is not None


# -- where two fixes meet: the engine sends the method and a race's HTTP version as typed ------------------------------
def test_the_card_shows_the_method_and_version_that_are_sent(lab):
    assert _ask(lab, method="delete", url=_origin(lab) + "/x")["method"] == "delete"
    _set_policy(lab.api, approval={"unsafe_methods": "ask", "race": "allow"})
    body = _race(lab, "X-A: b")
    body["request"] = body["request"].replace("GET /a HTTP/1.1", "delete /a HTTP/1.0")
    assert lab.api.post("/api/race/run", json=body).status_code == 428 and lab.inn.hits == 0
    [q] = [x["request_details"]["requests"][0] for x in _pending(lab) if x["tool"] == "race_run"]
    assert q["method"] == "delete" and "request line as sent: delete /a HTTP/1.0" in q["notes"]


def test_a_recursive_payload_of_raw_bytes_can_be_planned():
    job = {"request_text": "POST /a HTTP/1.1\nHost: t.test\n\nx=\u00a7a\u00a7", "scheme": "http", "host": "t.test", "port": 80,
           "payload_specs": [{"type": "recursive", "regex": "id=(.)", "initial": "c0ae", "count": 2,
                              "processing": [{"op": "transform", "name": "hex-decode"}]}]}
    assert agentpolicy.describe("run_intruder", "POST", "/api/intruder/start", "", json.dumps(job).encode())["cost"] >= 1
