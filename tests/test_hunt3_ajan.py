"""Third bug hunt, agent tools: a masked password stays masked in run_authz, exploit_server and approval texts; a host
that redirects out of scope is alive; a refused method is no refused host."""
from __future__ import annotations

import json
import time

import pytest

from blackwall import active, agentbrowser, agentpolicy, authz, db
from test_agent_containment import Srv, _clean_history, _set_scope, _wait_job, lab  # noqa: F401
from test_agentbrowser_blocked_hosts import _blocks, _req, _resp
from test_agentbrowser_containment import AGENT_PORT, _cfg, _run_request

pytestmark = pytest.mark.usefixtures("changes_allowed")
PW = "S3cretPw9"


def _flow(port, method="POST", path="/login", body=b"username=bob&password=S3cretPw9&id=11"):
    conn = db.connect()
    try:
        return db.insert_flow(conn, created_at=time.time(), source="proxy", method=method, scheme="http",
                              host="127.0.0.1", port=port, path=path, url=f"http://127.0.0.1:{port}{path}",
                              http_version="HTTP/1.1",
                              req_headers=[("Host", f"127.0.0.1:{port}"), ("Cookie", "s=1"),
                                           ("Content-Type", "application/x-www-form-urlencoded")], req_body=body,
                              status_code=200, reason="OK", resp_headers=[], resp_body=b"ok", duration_ms=1.0)
    finally:
        conn.close()


def _authz(lab, **body):
    return lab.api.post("/api/authz", json={"low_headers": "Cookie: s=2", "unauth": False, **body})


@pytest.mark.parametrize("frm,to", [("password", "comment"), ("password=S3", "x=S3"), ("&", ";"), (PW, "guess")])
def test_an_agents_replacement_never_touches_a_request_with_a_password(lab, frm, to):
    fid = _flow(lab.inn.port)
    r = _authz(lab, flow_ids=[fid], replace=[{"from": frm, "to": to}])
    assert r.status_code == 200, r.text
    job = _wait_job(lab.api, f"/api/tools/job/{r.json()['job_id']}")
    assert job["rows"][0]["replace_skipped"] == authz.HOLDS_PASSWORD_WHY         # the same for a right and a wrong guess
    conn = db.connect()
    try:
        sent = [bytes(r[0]) for r in conn.execute("SELECT req_body FROM flows WHERE source = 'authz' AND id > ?", (fid,))]
    finally:
        conn.close()
    assert sent and set(sent) == {b"username=bob&password=S3cretPw9&id=11"}
    job.pop("replace")                      # (what the agent typed itself)
    assert PW not in json.dumps(job)


def test_replacements_still_work_without_a_password_and_for_a_human():
    base = active.Base("POST", "http://h.test/a/11", [], b"id=11")
    assert authz.apply_replacements(base, [("11", "22")], True)[0].body == b"id=22"
    secret = active.Base("POST", "http://h.test/a/11", [], b"password=x&id=11")
    assert authz.apply_replacements(secret, [("11", "22")], True) == (secret, 0)
    assert authz.apply_replacements(secret, [("11", "22")])[1] == 2
    in_url = active.Base("GET", "http://h.test/a/11?pwd=x", [], b"")
    assert authz.apply_replacements(in_url, [("pwd", "q")], True) == (in_url, 0)


def test_the_approval_text_does_not_show_the_password_under_another_name(lab):
    fid = _flow(lab.inn.port, "PUT", f"/u?password={PW}&z=1", b"a=1")
    from blackwall.agentpolicy import authz_plan
    from blackwall.web.authz_routes import AuthzIn
    body = AuthzIn(flow_ids=[fid], low_headers="Cookie: s=2", replace=[{"from": "password", "to": "comment"}]).model_dump()
    assert PW not in repr(authz_plan._plan_authz(body)[1])


def test_path_prefix_is_no_password_oracle(lab):
    _flow(lab.inn.port, "GET", "/acct?password=Zk7", b"")
    for guess in ("Z", "zk7", "X"):
        assert _authz(lab, host="127.0.0.1", path_prefix="/acct?password=" + guess).status_code == 400, guess
    assert _authz(lab, host="127.0.0.1", path_prefix="/acct").status_code == 200
    assert _authz(lab, host="127.0.0.1", path_prefix="/acct?password=«masked»").status_code == 200


def test_a_host_that_redirects_out_of_scope_is_alive(lab):
    lab.inn.respond = lambda req: Srv.reply(b"<title>Moved</title>", "302 Found",
                                            f"Location: http://127.0.0.2:{lab.out.port}/sso\r\n")
    r = lab.api.post("/api/recon/probe", json={"hosts": [f"127.0.0.1:{lab.inn.port}"], "schemes": ["http"],
                                               "follow_redirects": True})
    job = _wait_job(lab.api, f"/api/recon/probe/{r.json()['job_id']}")
    row = job["rows"][0]
    assert (job["live"], row["status"], row["title"], row["error"]) == (1, 302, "Moved", "")
    assert row["location"].endswith("/sso") and "127.0.0.2" in row["redirect_refused"] and lab.out.hits == 0


def test_exploit_server_masks_a_password_in_the_location(lab):
    lab.inn.respond = lambda req: Srv.reply(b"", "302 Found", "Location: /x2?password=q1&k=1\r\n")
    body = {"server": f"http://127.0.0.1:{lab.inn.port}", "html": "x", "action": "STORE"}
    out = lab.api.post("/api/poc/exploit-server", json=body).json()
    assert out["location"] == "/x2?password=«masked»&k=1" and out["masked_fields"] == ["password"]
    assert lab.api.human.post("/api/poc/exploit-server", json=body).json()["location"].endswith("password=q1&k=1")


def test_a_refused_method_is_not_reported_as_a_refused_host(monkeypatch):
    cfg = _cfg(scope_enabled=True, allowed_hosts=["target.test"])
    cfg["agent_policy"] = {"approval": {"unsafe_methods": "ask"}}
    monkeypatch.setenv("AGENT_PROXY_PORT", str(AGENT_PORT))
    monkeypatch.setitem(agentpolicy.DEFAULT_POLICY["approval"], "unsafe_methods", "ask")
    f = _run_request("target.test", True, cfg, extra_headers={"X-HTTP-Method-Override": "DELETE"})
    assert f.response.status_code == 403 and f.metadata["blackwall_blocked"]
    head = dict(f.response.headers)
    evs = [_req("1", "http://target.test/zz"), _resp("1", "http://target.test/zz", 403, head)]
    assert agentbrowser.blocked_hosts(evs, _blocks) == ([], 0)
    f = _run_request("cdn.example", True, cfg)
    evs = [_req("1", "http://cdn.example/a"), _resp("1", "http://cdn.example/a", 403, dict(f.response.headers))]
    assert agentbrowser.blocked_hosts(evs, _blocks)[0] == [{"host": "cdn.example", "requests": 1}]
