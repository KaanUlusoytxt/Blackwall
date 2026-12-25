"""Third bug hunt, project files from someone else: a row id at the end of the number range stopped all recording, and
one cell of a wrong type opened as fine and then broke whole screens and the passive scan. Such a file is refused with
nothing changed; what Blackwall itself has written, older versions included, still opens."""
from __future__ import annotations

import json
import sqlite3

import pytest

from blackwall import config, db, passive, project, target

LIVE = "live.test"
FLOW = dict(created_at=1.0, source="proxy", method="GET", scheme="http", host="file.test", port=80, path="/", url="http://file.test/",
            req_headers='[["Host", "file.test"]]', status_code=200, resp_headers='[["Content-Type", "text/html"]]',
            resp_body=b"<a href='/next'>x</a>")
ISSUE = dict(key="k", type="sql-error", severity="high", confidence="firm", host="file.test", path="/", url="http://file.test/",
             origin="active", status="open", count=1, created_at=1.0, updated_at=1.0)
FINDING = dict(token_id="t", run_label="r", title="t", vuln_class="xss", host="file.test", url="http://file.test/", flow_ids="[1]",
               evidence="e", impact="i", reproduction="r", confidence="firm", status="unverified", created_at=1.0, updated_at=1.0)
COOKIE = dict(domain="file.test", host_only=1, path="/", name="a", value="b", updated_at=1.0, path_default=0, secure=0)
SCREENS = ("/api/flows", "/api/flows/1", "/api/coverage", "/api/sitemap", "/api/issues", "/api/report", "/api/export/history",
           "/api/export/history?fmt=json", "/api/macros", "/api/cookies", "/api/ws/flows", "/api/agent/findings",
           "/api/dom/events", "/api/repeater/tabs")


@pytest.fixture
def conn(api, tmp_path, monkeypatch):
    monkeypatch.setattr(project, "PROJECT_DIR", tmp_path / "projects")
    before = json.loads(json.dumps(config.load()))
    project.new_project(True)
    c = db.connect()
    yield c
    c.close()
    project.new_project(True)
    config.save(before)


def _add(conn, host=LIVE) -> int:
    return db.insert_flow(conn, source="proxy", method="GET", scheme="http", host=host, port=80, path="/", url=f"http://{host}/",
                          http_version="HTTP/1.1", req_headers=[("Host", host)], req_body=None, status_code=200, reason="OK",
                          resp_headers=[("Set-Cookie", "sid=1")], resp_body=b"x")


def _file(name: str, table: str, /, **row) -> None:
    """A saved project without rows, and in it this one."""
    project.save(name, overwrite=True)
    c = sqlite3.connect(project._path(name))
    c.execute(f"INSERT OR REPLACE INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    c.commit()
    c.close()


def _refused(api, conn, name="odd") -> str:
    """Opening it is a clean refusal: the live flow is still there, and recording and the passive scan go on."""
    _add(conn)
    r = api.post("/api/project/open", json={"name": name}, headers={"Accept-Language": "en"})
    assert r.status_code == 400, r.text
    assert [f["host"] for f in db.list_flows(conn)] == [LIVE]
    new = _add(conn, "later.test")
    while passive.scan_new(conn):
        pass
    assert new == 2
    assert "later.test" in {i["host"] for i in passive.list_issues(conn)}
    return r.json()["detail"]


@pytest.mark.parametrize("bad", [2 ** 63 - 1, project._MAX_ID + 1, 0, -5])
@pytest.mark.parametrize("table,row", [("flows", FLOW), ("issues", ISSUE)])
def test_a_made_up_row_id_is_refused(api, conn, table, row, bad):
    _file("odd", table, id=bad, **row)
    assert f"{table}, row {bad}, id" in _refused(api, conn)


ODD = {
    "blob-host": ("flows", FLOW | {"host": b"\xff"}),
    "text-port": ("flows", FLOW | {"port": "x"}),
    "text-status": ("flows", FLOW | {"status_code": "abc"}),
    "text-time": ("flows", FLOW | {"created_at": "zz"}),
    "text-body": ("flows", FLOW | {"resp_body": "text"}),
    "broken-headers": ("flows", FLOW | {"req_headers": "{bad"}),
    "headers-no-pairs": ("flows", FLOW | {"resp_headers": "[1, 2]"}),
    "headers-null": ("flows", FLOW | {"resp_headers": "null"}),
    "headers-half-emoji": ("flows", FLOW | {"resp_headers": '[["a", "\\ud800"]]'}),
    "headers-nan": ("flows", FLOW | {"req_headers": '[["a", NaN]]'}),
    "proof-nan": ("agent_findings", FINDING | {"proof": '{"a": 1e999}'}),
    "issue-time": ("issues", ISSUE | {"created_at": float("inf")}),
    "cookie-time": ("cookie_jar", COOKIE | {"expires": float("inf")}),
    "ws-id": ("ws_flows", dict(flow_id=b"\xff", created_at=1.0, state="closed")),
    "dom-page": ("dom_events", dict(created_at=1.0, page=b"\xff", sink="x")),
    "macro": ("macros", dict(name="m", steps="{bad", updated_at=1.0)),
    "macro-steps": ("macros", dict(name="m", steps="[1]", updated_at=1.0)),
    "tabs": ("ui_state", dict(key="repeater", value="{bad", updated_at=1.0)),
    "proof-result": ("agent_findings", FINDING | {"proof_result": '["verifying"]'}),
    "proof-deep": ("agent_findings", FINDING | {"proof": '{"a":' * 60 + "1" + "}" * 60}),
    "proof-bottomless": ("agent_findings", FINDING | {"proof": "[" * 200_000}),
    "passive-bookmark": ("scan_meta", dict(key="passive_upto", value="x")),
    "passive-bookmark-huge": ("scan_meta", dict(key="passive_upto", value="9" * 30)),
    "plain-bookmark": ("scan_meta", dict(key="plain_upto", value="-1")),
    "link-bookmark": ("target_meta", dict(key="analyzed_upto", value="x")),
}


@pytest.mark.parametrize("table,row", ODD.values(), ids=ODD)
def test_a_cell_of_a_wrong_type_is_refused(api, conn, table, row):
    _file("odd", table, **row)
    detail = _refused(api, conn)
    assert "damaged" in detail and f"{table}, row " in detail


def test_text_that_is_not_utf8_is_refused(api, conn):
    _file("odd", "flows", **FLOW)
    c = sqlite3.connect(project._path("odd"))
    c.execute("UPDATE flows SET method = CAST(x'ff' AS TEXT)")
    c.commit()
    c.close()
    assert "damaged" in _refused(api, conn)


def test_a_bottomless_config_is_refused(api, conn):
    _file("odd", "project_meta", key="config", value="[" * 200_000)
    assert "not valid JSON" in _refused(api, conn)


def test_a_good_file_opens_and_every_screen_answers(api, conn):
    _file("good", "flows", id=project._MAX_ID - 1000, **FLOW)
    for table, row in (("flows", FLOW | {"id": 1}), ("issues", ISSUE), ("agent_findings", FINDING), ("cookie_jar", COOKIE)):
        c = sqlite3.connect(project._path("good"))
        c.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
        c.commit()
        c.close()
    assert api.post("/api/project/open", json={"name": "good"}).status_code == 200
    assert {u: api.get(u).status_code for u in SCREENS} == dict.fromkeys(SCREENS, 200)
    assert _add(conn) == project._MAX_ID - 999


def test_what_an_older_version_imported_from_a_har_still_opens(api, conn):
    """It stored a status and a time that are text, and header values that are none."""
    _file("old", "flows", **FLOW | {"source": "import", "status_code": "abc", "duration_ms": "slow",
                                    "resp_headers": '[["a", null], ["b", 1]]'})
    assert api.post("/api/project/open", json={"name": "old"}).status_code == 200
    assert tuple(conn.execute("SELECT status_code, duration_ms FROM flows").fetchone()) == (None, None)
    assert {u: api.get(u).status_code for u in SCREENS} == dict.fromkeys(SCREENS, 200)


@pytest.mark.parametrize("when", [1e300, -1e300])
def test_a_flow_from_no_year_does_not_stop_the_export(api, conn, when):
    _file("far", "flows", **FLOW | {"created_at": when})
    assert api.post("/api/project/open", json={"name": "far"}).status_code == 200
    r = api.get("/api/export/history")
    assert r.status_code == 200 and r.json()["log"]["entries"][0]["startedDateTime"] == "1970-01-01T00:00:00Z"


def test_new_responses_are_above_the_bookmark_of_the_link_search(api, conn):
    """As for the passive scan: History cleared and the id counter lost, but responses up to here count as read."""
    target.init(conn)
    _file("links", "target_meta", key="analyzed_upto", value="7")
    assert api.post("/api/project/open", json={"name": "links"}).status_code == 200
    assert _add(conn) == 8
    assert target.analyze_new(conn) == 1


def test_a_plugins_bytes_stored_by_an_older_version_open_as_text(api, conn):
    """Versions up to 1.0.3 stored evidence=resp.body[:200] of a plugin as a BLOB: the user's own project must still open."""
    _file("own", "issues", **(ISSUE | {"type": "plugin:dbg:debug-page", "evidence": b"DEBUG=1 \xff", "detail": b"marker"}))
    r = api.post("/api/project/open", json={"name": "own"})
    assert r.status_code == 200, r.text
    assert [tuple(i) for i in conn.execute("SELECT evidence, detail FROM issues")] == [("DEBUG=1 \ufffd", "marker")]
    assert [api.get(u).status_code for u in ("/api/issues", "/api/report", "/api/export/issues")] == [200] * 3
    _file("other", "issues", **(ISSUE | {"evidence": b"DEBUG"}))
    assert "issues, row " in _refused(api, conn, "other")
