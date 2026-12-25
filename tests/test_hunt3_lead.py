"""Third hunt: "Clear" on the Issues screen, and the membership rule of the authorization tester."""
from __future__ import annotations

import pytest
from test_hunt_passive import _add, _during_batch, _scan_all, _upto, conn  # noqa: F401 - conn is a fixture

from blackwall import active, authz, config, db, passive

ORG, PROJ, OTHER = "org-7f3a9111", "project-9c2e4455", "project-1b1b7777"


# -- Clear: "only new requests add findings"

def test_clear_is_not_undone_by_requests_the_scan_had_not_reached(conn, api):  # noqa: F811
    for n in range(3):
        _add(conn, "old.test", f"/{n}")
    config.update(lambda d: dict(d, scanner={**d["scanner"], "passive": False}))      # nothing is scanned: a backlog
    try:
        assert api.delete("/api/issues").status_code == 200
        _scan_all(conn)
        assert conn.execute("SELECT COUNT(*) FROM issues").fetchone()[0] == 0 and _upto(conn) == 3
        _add(conn, "new.test", "/")
        _scan_all(conn)
        assert {r["host"] for r in conn.execute("SELECT host FROM issues")} == {"new.test"}
    finally:
        config.update(lambda d: dict(d, scanner={**d["scanner"], "passive": True}))


def test_clear_during_a_batch_drops_the_batch(conn, api, monkeypatch):  # noqa: F811
    for n in range(6):
        _add(conn, "old.test", f"/{n}")
    _during_batch(monkeypatch, lambda: api.delete("/api/issues"))
    _scan_all(conn)
    assert conn.execute("SELECT COUNT(*) FROM issues").fetchone()[0] == 0 and _upto(conn) == 6


def test_clear_of_an_empty_history_keeps_the_bookmark(conn):  # noqa: F811
    _add(conn)
    _scan_all(conn)
    conn.execute("DELETE FROM flows")
    assert passive.clear(conn) > 0 and _upto(conn) == 1


# -- low_member_of

def _get(path, headers=()):
    return active.Base("GET", "https://t.example" + path, list(headers), b"")


def test_a_swapped_in_id_that_is_declared_counts_below_its_organisation():
    both = authz.member_map({ORG: "viewer", PROJ: "", "projects/acme": ""})
    assert authz.member_access(_get(f"/orgs/{ORG}/projects/{PROJ}/roles"), both, [PROJ])
    assert authz.member_access(_get(f"/orgs/{ORG}/projects/acme/roles"), both, ["acme"])
    assert authz.member_access(_get(f"/orgs/{ORG}/users/{PROJ}"), both, [PROJ]) is None        # not as a project
    assert authz.member_access(_get(f"/orgs/{ORG}/users/acme"), both, ["acme"]) is None
    assert authz.member_access(_get(f"/orgs/{ORG}/projects/{OTHER}"), both, [OTHER]) is None


@pytest.mark.parametrize("name", ["X-Uid", "X-Subject", "x-jwt-sub", "X-Principal-Id", "X-Actor", "X-Identity", "X-Profile-Id", "X-Acct"])
def test_more_headers_that_name_a_user_keep_the_verdict(name):
    assert authz.member_access(_get(f"/orgs/{ORG}", [(name, "5")]), {ORG: ""}) is None


@pytest.mark.parametrize("name", ["X-Subscription-Hint", "X-Fluid", "Accept", "X-Profiler"])
def test_words_that_only_look_like_them_do_not(name):
    assert authz.member_access(_get(f"/orgs/{ORG}", [(name, "5")]), {ORG: ""})


@pytest.mark.parametrize("bad", [{"7": ""}, {"a b": ""}, {str(i): "" for i in range(51)}, {ORG: ""}])
def test_a_refused_membership_is_explained_in_the_language_of_the_screen(api, bad):
    body = {"flow_ids": [1], "low_member_of": bad} | ({} if ORG in bad else {"low_headers": "Cookie: s=1"})
    tr, en = (api.post("/api/authz", json=body, headers={"Accept-Language": lang}) for lang in ("tr", "en"))
    assert tr.status_code == en.status_code == 400, (tr.text, en.text)
    assert tr.json()["detail"].startswith("Üyelik")
    assert en.json()["detail"].startswith("low_member_of")


# -- an approval while another project is opened

def test_an_approval_used_during_the_switch_does_not_come_back():
    from blackwall import agentpolicy
    from blackwall.agentpolicy import approvals
    with approvals._lock:
        approvals._approvals["sw1"] = {"id": "sw1", "key": "k", "fp": "f", "status": "used", "decided": 1.0, "created": 1.0}
    try:
        agentpolicy.forget_project()
        assert approvals._approvals["sw1"]["gone"] and approvals._approvals["sw1"]["status"] == "used"
    finally:
        approvals._approvals.pop("sw1", None)


def test_an_approval_of_the_project_before_is_refused_while_the_next_one_is_opened(conn, agent_api):  # noqa: F811
    from blackwall import project
    fid = db.insert_flow(conn, source="proxy", method="DELETE", scheme="http", host="127.0.0.1", port=9, path="/x", url="http://127.0.0.1:9/x",
                         http_version="HTTP/1.1", req_headers=[("Host", "127.0.0.1:9")], req_body=None, status_code=200, reason="OK",
                         resp_headers=[], resp_body=b"x")
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    ask = lambda: agent_api.post("/api/authz", json={"flow_ids": [fid], "unauth": True, "low_headers": "Cookie: s=1"})      # noqa: E731
    aid = ask().json()["approval_id"]
    assert agent_api.human.post(f"/api/agent/approvals/{aid}/approve").status_code == 200
    project._switch()              # New / Open project has begun; forget_project has not run yet
    again = ask()
    assert again.status_code == 428 and again.json()["approval_id"] != aid
