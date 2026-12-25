"""Third bug hunt: what a verification says when nothing could be concluded, and a project change during a proof."""
from __future__ import annotations

import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from blackwall import project, proof
from test_retest import _RH, _bool, _calls_back, _clean, _flow, _record, _retest, fake_oast, tgt  # noqa: F401 - fixtures


def _verify(c, fid):
    r = c.post(f"/api/agent/findings/{fid}/verify")
    assert r.status_code == 200, r.text
    return r.json()


def _oast_finding(c, t, st, status):
    mine = st["mine"]
    fid = _flow(c, t, f"/o?q={mine}.oast.example")
    r = _record(c, t, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, "/o", "ssrf")
    assert r["status"] == status, r
    return r


pytestmark = pytest.mark.usefixtures("changes_allowed")


# -- OAST: a server that cannot be polled says nothing about the proof ----------------------------------------------
def test_a_proven_oast_finding_stays_proven_while_the_oast_server_cannot_be_polled(agent_api, tgt, fake_oast):
    _calls_back(fake_oast, 1)
    r = _oast_finding(agent_api, tgt, fake_oast, "proven")
    fake_oast["error"] = "Poll error (HTTP 500)"
    res = _verify(agent_api, r["id"])
    assert res["status"] == "proven", res
    stored = proof.get(r["id"])
    assert stored["status"] == "proven" and stored["proof_result"]["passed"], stored


def test_a_new_oast_finding_names_the_failing_poll(agent_api, tgt, fake_oast):
    fake_oast["error"] = "Poll error (HTTP 500)"
    r = _oast_finding(agent_api, tgt, fake_oast, "candidate")
    assert "poll reports an error" in r["proof_result"]["reason"] and "no OAST interaction" not in r["proof_result"]["reason"], r


def test_a_quiet_target_is_still_no_proof(agent_api, tgt, fake_oast):
    r = _oast_finding(agent_api, tgt, fake_oast, "candidate")
    assert "no OAST interaction" in r["proof_result"]["reason"], r


# -- boolean injection: what a parameterised query answers -----------------------------------------------------------
def test_a_parameterised_query_is_named_in_the_retest(agent_api, tgt, monkeypatch):
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE p (id INTEGER, name TEXT)")
    db.execute("INSERT INTO p VALUES (1, ?)", ("lamp " * 40,))
    fixed, lock, old = {"on": False}, threading.Lock(), _RH.do_GET

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/sql":
            return old(self)
        v = parse_qs(u.query)["id"][0]
        with lock:
            row = (db.execute("SELECT name FROM p WHERE id = ?", (v,)) if fixed["on"]
                   else db.execute("SELECT name FROM p WHERE id = " + v)).fetchone()
        body = (row[0] if row else "nothing found").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    monkeypatch.setattr(_RH, "do_GET", do_GET)
    f = [_flow(agent_api, tgt, "/sql?id=" + v.replace(" ", "%20"))
         for v in ("1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3")]
    r = _record(agent_api, tgt, f[:1], {"kind": "differential", "original_flow_id": f[0], "true_flow_ids": f[1:3],
                                        "false_flow_ids": f[3:]}, "/sql", "sqli")
    assert r["status"] == "proven", r
    fixed["on"] = True
    res = _retest(agent_api, r["id"])
    # a block page with status 200 looks the same: not called fixed, but the reason says what happened
    assert res["verdict"] == "inconclusive" and "parameterised query" in res["reason"], res
    assert "a template prints" not in res["reason"], res


# -- a project change during a proof ----------------------------------------------------------------------------------
def test_a_retest_sends_nothing_more_after_a_project_change(agent_api, tgt):
    fid = _bool(agent_api, tgt)
    hits, old = [], _RH.do_GET

    def do_GET(self):
        hits.append(self.path)
        if len(hits) == 2:
            project.new_project()
        return old(self)
    _RH.do_GET = do_GET
    try:
        res = _retest(agent_api, fid)
    finally:
        _RH.do_GET = old
    assert len(hits) == 2 and res["verdict"] == "inconclusive" and res["project_changed"], (hits, res)
    assert agent_api.get("/api/flows").json()["flows"] == []


# -- an open that is refused is no project change ---------------------------------------------------------------------
def test_a_refused_open_does_not_count_as_a_switch(agent_api):
    project.save("broken", overwrite=True)
    con = sqlite3.connect(project._path("broken"))
    con.execute("UPDATE project_meta SET value = '{' WHERE key = 'config'")
    con.commit()
    con.close()
    before = project.generation()
    assert agent_api.human.post("/api/project/open", json={"name": "broken"}).status_code == 400
    assert project.generation() == before
    project.new_project()
    assert project.generation() == before + 1


# -- masking hides the password, not what follows it --------------------------------------------------------------------
S = "S3cr3tX"


@pytest.mark.parametrize("text", [
    f"password='{S}&role=admin&n=7", f'a=1&password="{S}&role=admin&n=7', f"note=<password>{S}&role=admin&n=7",
    f"note=password:'{S}&role=admin&n=7", f"note=pwd:[{S}&role=admin&n=7", f'password="a"/{S}&role=admin&n=7',
    f"password='a',{S}&role=admin&n=7", f"password='{S}'&role=admin&n=7"])
def test_an_open_quote_hides_no_other_field(text):
    from blackwall import agentpolicy, approvalview
    out, fields = agentpolicy.mask_passwords(text)
    assert S not in out and out.endswith("&role=admin&n=7") and fields, out
    assert agentpolicy.mask_passwords(out) == (out, fields)
    assert approvalview._body(text.encode(), 9999)["text"].endswith("&role=admin&n=7")
    if text.startswith("note"):                 # (in a query only fields named like a password are masked)
        return
    url, names = agentpolicy.mask_url_fields("/x?" + text)
    assert S not in url and url.endswith("&role=admin&n=7") and names, url


@pytest.mark.parametrize("text", ["password='x&role=admin&z='", 'note="password":"x&role=admin&z="',
                                  "note=<password><![CDATA[&role=admin&]]></password>", "password:'x&role=admin&z='"])
def test_the_human_who_approves_sees_every_field(text):
    from blackwall import approvalview
    assert "role=admin" in approvalview._body(text.encode(), 9999)["text"]


def test_xml_passwords_with_entities_and_cdata_are_masked_whole():
    from blackwall import agentpolicy
    for text in (f"<a><password>a&amp;{S}</password><b>1</b></a>", f"<a><password><![CDATA[a&{S}]]></password><b>1</b></a>",
                 f"<a><password>a\n{S}</password><b>1</b></a>"):
        out = agentpolicy.mask_passwords(text)[0]
        assert S not in out and "<b>1</b>" in out, out
