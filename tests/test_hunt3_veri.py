"""Third hunt, stored data: project switches, a database that takes no write, imports, the curl line of a report."""
from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import threading
import types
from contextlib import closing

import pytest
from test_hunt2_data import _flow, conn  # noqa: F401 - conn is a fixture
from test_hunt_ui import _page

from blackwall import addon, db, h1report, h1scope, launch, project

FULL = "database or disk is full"


def _full(*_a, **_k):
    exc = sqlite3.OperationalError(FULL)
    exc.sqlite_errorcode = sqlite3.SQLITE_FULL
    raise exc


@pytest.fixture
def no_writes(monkeypatch):
    """The database takes no row any more: what ``project.storing`` guards fails when it starts."""
    def switch(on=True):
        monkeypatch.setattr(project, "storing", _full) if on else monkeypatch.undo()
    return switch


# -- veri-0: scope text

@pytest.mark.parametrize("dash", ["-", "\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212", "\uff0d"])
def test_any_dash_at_the_start_of_a_line_excludes(dash):
    p = h1scope.parse(f"*.a.com\n{dash} c.a.com\n{dash}d.a.com, e.a.com")
    assert p["allowed"] == ["*.a.com"] and p["excluded"] == ["c.a.com", "d.a.com", "e.a.com"] and not p["skipped"]
    assert h1scope.parse(f"b.com {dash} main")["allowed"] == ["b.com"]


# -- veri-1: the proxy and two files saved from one project

@pytest.fixture
def proxy_addon(monkeypatch):
    monkeypatch.setattr(addon, "ctx", types.SimpleNamespace(log=types.SimpleNamespace(warn=lambda m: None, info=lambda m: None)))
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.conn = db.connect()
    monkeypatch.setattr(a, "is_agent_flow", lambda f: False, raising=False)
    monkeypatch.setattr(a, "_to_own_ui", lambda f: False, raising=False)
    yield a
    a.conn.close()


def _proxied(a):
    import asyncio

    from mitmproxy.test import tflow
    f = tflow.tflow(resp=True)
    asyncio.run(a.request(f))
    return f


def test_a_proxied_request_stays_out_of_a_second_file_of_the_same_project(conn, proxy_addon):  # noqa: F811
    _flow(conn, path="/first")
    _proxied(proxy_addon)               # the project has been seen by the proxy before it is saved
    project.save("A")
    project.save("B")
    project.open_project("A")
    late = _proxied(proxy_addon)
    project.open_project("B")
    proxy_addon._store(late)
    assert [r["path"] for r in db.list_flows(conn)] == ["/first"]
    proxy_addon._store(_proxied(proxy_addon))           # and one of the project that is open is kept
    assert len(db.list_flows(conn)) == 2


# -- veri-2: sent, but not stored

@pytest.mark.parametrize("bad_header", ["", "Bad Header : 1\n"])        # the normal and the byte-for-byte path
def test_the_answer_is_given_when_it_cannot_be_stored(api, wire, no_writes, bad_header):
    body = {"raw": f"POST /once HTTP/1.1\nHost: 127.0.0.1\n{bad_header}\nx=1", "target": wire.origin}
    no_writes()
    r = api.post("/api/repeater/send", json=body)
    no_writes(False)
    out = r.json()
    assert r.status_code == 200 and out["id"] is None and out["not_stored"] == FULL
    assert out["status_code"] == 200 and out["resp_body"]["text"] == "ok" and len(wire.requests) == 1
    assert "not_stored" not in api.post("/api/repeater/send", json=body).json()


def test_the_exploit_server_action_is_told_as_done(api, wire, no_writes):
    no_writes()
    r = api.post("/api/poc/exploit-server", json={"server": wire.origin, "html": "x", "action": "STORE"})
    assert r.status_code == 200 and r.json()["ok"] and r.json()["not_stored"] == FULL and r.json()["flow_id"] is None


def test_mcp_discovery_goes_on_without_its_rows(api, wire, no_writes):
    no_writes()
    r = api.post("/api/mcp/discover", json={"endpoint": wire.origin + "/mcp", "headers": []})
    assert r.status_code == 200 and r.json()["not_stored"] == FULL and r.json()["flow_ids"] == []


def test_a_proof_does_not_stand_on_an_answer_without_a_row(monkeypatch):
    from blackwall.proof import replay
    rp = replay.Replayer.__new__(replay.Replayer)
    rp.__dict__.update(rows={1: {"id": 1}}, costs={}, sent=0, sent_cost=0, flow_ids=[], proof={}, _changed=None, cap=30.0)
    monkeypatch.setattr(rp, "remaining", lambda: 30.0, raising=False)
    monkeypatch.setattr(rp, "_send_within", lambda *a: {"id": None, "not_stored": FULL, "status_code": 200}, raising=False)
    with pytest.raises(replay.Stop, match="could not be stored"):
        rp.replay(1)
    assert rp.sent == 1


@pytest.mark.parametrize("lang,word", [("tr", "okunamadı ya da yazılamadı"), ("en", "could not be read or written")])
def test_other_calls_name_the_reason(api, conn, monkeypatch, lang, word):  # noqa: F811
    monkeypatch.setattr(db, "annotate_flow", _full)
    fid = _flow(conn)
    r = api.post(f"/api/flows/{fid}/annotate", json={"note": "n"}, cookies={"lang": lang})
    assert r.status_code == 500 and word in r.json()["detail"] and FULL in r.json()["detail"]


@pytest.mark.parametrize("exc,word,not_word", [
    (sqlite3.DatabaseError("database disk image is malformed"), "may be damaged", "disk space"),
    (ConnectionResetError(104, "Connection reset by peer"), "connection failed", "disk space"),
    (PermissionError(13, "Permission denied", "/home/x/f"), "disk space", "damaged")])
def test_the_advice_fits_the_error(api, conn, monkeypatch, exc, word, not_word):  # noqa: F811
    def fail(*_a, **_k):
        raise exc
    monkeypatch.setattr(db, "annotate_flow", fail)
    r = api.post(f"/api/flows/{_flow(conn)}/annotate", json={"note": "n"}, cookies={"lang": "en"})
    assert r.status_code == 500 and word in r.json()["detail"] and not_word not in r.json()["detail"]


def test_an_agents_answer_outlives_its_audit_row(agent_api, monkeypatch):
    from blackwall.agentpolicy import gate
    monkeypatch.setattr(gate, "_audit_update", _full)
    body = {"text": "YWJj", "ops": ["base64_decode"]}
    r, human = (c.post("/api/decoder/run", json=body) for c in (agent_api, agent_api.human))
    assert r.status_code == human.status_code == 200 and r.json() == human.json()


@pytest.mark.parametrize("lang,text", [("en", "The request was sent"), ("tr", "İstek gönderildi")])
def test_the_repeater_shows_that_it_was_sent_and_not_stored(lang, text):
    out = _page("""setLang(%s); engine = (m, u) => u === "/api/repeater/send"
        ? { ...flow(1), id: null, not_stored: "disk full", sent_raw: "GET /" } : undefined;
      await repLoadTabs(); await sendRepeater(); done($("#rep-resp").textContent);""" % json.dumps(lang))
    assert text in out and "disk full" in out and "HTTP/1.1 200" in out


# -- veri-3: History that stopped growing

def test_what_the_proxy_could_not_store_is_told(api, conn, proxy_addon, monkeypatch):  # noqa: F811
    f = _proxied(proxy_addon)
    with monkeypatch.context() as m:
        m.setattr(db, "insert_flow", _full)
        proxy_addon._store(f)
        proxy_addon._store(_proxied(proxy_addon))
    proxy_addon._tell_lost()
    for url in ("/api/flows", "/api/network"):
        lost = api.get(url).json()["storage"]["lost"]
        assert lost["count"] == 2 and FULL in lost["error"]
    project.new_project()                   # another project's History lacks nothing
    assert "lost" not in (api.get("/api/flows").json()["storage"] or {})


def test_telling_it_does_not_hold_the_proxy_while_the_database_is_locked(conn, proxy_addon):  # noqa: F811
    proxy_addon._not_stored(sqlite3.OperationalError(FULL))
    conn.execute("BEGIN IMMEDIATE")
    proxy_addon._tell_lost()                # (would wait 15 s)
    assert proxy_addon._lost_told is False
    conn.execute("ROLLBACK")
    proxy_addon._tell_lost()
    assert proxy_addon._lost_told and proxy_addon.conn.execute("PRAGMA busy_timeout").fetchone()[0] == 15000


def test_a_nearly_full_disk_is_told_and_an_agent_gets_neither(api, agent_api, monkeypatch):
    monkeypatch.setattr(shutil, "disk_usage", lambda p: types.SimpleNamespace(free=5))
    assert api.get("/api/flows").json()["storage"] == {"free": 5}
    assert "storage" not in agent_api.get("/api/flows").json()
    monkeypatch.setattr(shutil, "disk_usage", lambda p: types.SimpleNamespace(free=10 ** 12))
    assert "free" not in (api.get("/api/flows").json()["storage"] or {})


def test_history_shows_the_storage_line():
    out = _page("""const say = async (s) => { engine = (m, u) => u.startsWith("/api/flows?") ? { flows: [], project: "p", storage: s } : undefined;
        await loadFlows(); return [$("#flows-store").hidden, $("#flows-store").textContent]; };
      done([await say({ free: 5, lost: { count: 7, error: "disk full", since: 1, until: 2 } }), await say(null)]);""")
    assert out[0][0] is False and "7 requests" in out[0][1] and "disk full" in out[0][1] and "left on the disk" in out[0][1]
    assert out[1] == [True, ""]


# -- veri-4, veri-7, veri-10: HAR import

def _entry(**req):
    return {"request": {"method": "POST", "url": "https://a.test/x", "headers": [], **req},
            "response": {"status": 200, "headers": [], "content": {}}}


def _import(api, *entries) -> dict:
    r = api.post("/api/import/har", json={"log": {"entries": list(entries)}})
    assert r.status_code == 200, r.text
    return r.json()


def test_a_form_given_as_params_keeps_its_body(api, conn):  # noqa: F811
    form = "application/x-www-form-urlencoded"
    params = [{"name": "user", "value": "a b"}, {"name": "p", "value": "x&y=ü"}, {"name": "e"}]
    out = _import(api, _entry(postData={"mimeType": form + "; charset=UTF-8", "params": params}),
                  _entry(postData={"params": params}, headers=[{"name": "Content-Type", "value": form}]),
                  _entry(postData={"mimeType": form, "text": "a=1", "params": params}),
                  _entry(postData={"mimeType": "multipart/form-data; boundary=x", "params": params}),
                  _entry(postData={"mimeType": form, "text": "", "params": []}))
    assert out["imported"] == 5 and out["skipped"] == 0
    assert out["without_body"] == 1 and out["without_body_entries"] == [4]
    bodies = [r["req_body"] for r in conn.execute("SELECT req_body FROM flows ORDER BY id")]
    assert bodies == [b"user=a+b&p=x%26y%3D%C3%BC&e="] * 2 + [b"a=1", None, None]


def test_the_import_names_the_requests_without_a_body():
    out = _page("""globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => (
        { imported: 5, skipped: 0, skipped_entries: [], without_body: 1, without_body_entries: [4] }) });
      await $("#ex-har-in").onchange({ target: { files: [{ text: async () => "{}" }], value: "" } });
      done($("#ex-state").textContent);""")
    assert "5 requests imported" in out and "without their body" in out and "#4" in out


def test_a_websocket_handshake_is_imported_as_the_proxy_stores_it(api, conn):  # noqa: F811
    _import(api, _entry(method="GET", url="wss://a.test/ws"), _entry(method="GET", url="ws://a.test/ws"),
            _entry(method="GET", url="WSS://a.test:8443/ws"))
    rows = [(r["scheme"], r["port"], r["url"]) for r in conn.execute("SELECT * FROM flows ORDER BY id")]
    assert rows == [("https", 443, "https://a.test/ws"), ("http", 80, "http://a.test/ws"), ("https", 8443, "https://a.test:8443/ws")]


def test_a_har_is_not_read_on_the_event_loop(api, conn, monkeypatch):  # noqa: F811
    import asyncio
    real, seen = project.import_har, []

    def spy(*a, **k):
        try:
            asyncio.get_running_loop()
            seen.append("event loop")
        except RuntimeError:
            seen.append("thread")
        return real(*a, **k)
    monkeypatch.setattr(project, "import_har", spy)
    _import(api, _entry())
    assert seen == ["thread"]


# -- veri-5, veri-6: a switch that is refused

def _damage(name: str) -> None:
    """Saved with rows, then one page of the flows table is overwritten: it is only met when the rows are read."""
    path = project._path(name)
    with closing(sqlite3.connect(path)) as c:
        root = c.execute("SELECT rootpage FROM sqlite_master WHERE name='flows'").fetchone()[0]
        size = c.execute("PRAGMA page_size").fetchone()[0]
    data = bytearray(path.read_bytes())
    data[(root - 1) * size:root * size] = b"\xaa" * size
    path.write_bytes(data)


@pytest.fixture
def job():
    from blackwall.web import tool_routes
    j = {"state": "running", "created": 0}
    tool_routes.TOOL_JOBS["veri"] = j
    yield j
    tool_routes.TOOL_JOBS.pop("veri", None)


@pytest.fixture
def hits():
    from blackwall.web.oast_routes import OAST_STATE
    before = OAST_STATE["interactions"]
    OAST_STATE["interactions"] = [{"full_id": "x", "protocol": "http"}]
    yield lambda: len(OAST_STATE["interactions"])
    OAST_STATE["interactions"] = before


def test_a_damaged_project_stops_no_job(api, conn, job, hits):  # noqa: F811
    _flow(conn)
    project.save("p")
    _damage("p")
    before = project.generation()
    assert api.post("/api/project/open", json={"name": "p"}).status_code == 400
    assert job["state"] == "running" and hits() == 1 and project.generation() == before


def test_a_project_with_broken_settings_stops_no_job(api, conn, job):  # noqa: F811
    project.save("p")
    with closing(sqlite3.connect(project._path("p"))) as c:
        c.execute("UPDATE project_meta SET value='[]' WHERE key='config'")
        c.commit()
    assert api.post("/api/project/open", json={"name": "p"}).status_code == 400 and job["state"] == "running"


def test_a_locked_database_stops_no_job(api, conn, job, hits, monkeypatch):  # noqa: F811
    project.save("p")
    real = db.connect

    def impatient(*a, **k):
        c = real(*a, **k)
        c.execute("PRAGMA busy_timeout=0")
        return c
    monkeypatch.setattr(db, "connect", impatient)
    conn.execute("BEGIN IMMEDIATE")
    try:
        for url, body in (("/api/project/open", {"name": "p"}), ("/api/project/new", {})):
            r = api.post(url, json=body)
            assert r.status_code == 409 and "locked" in r.json()["detail"], r.text
    finally:
        conn.execute("ROLLBACK")
    assert job["state"] == "running" and hits() == 1


class _FullAtCommit:
    """A connection whose COMMIT fails, as on a full disk."""

    def __init__(self, c, seen):
        self.c, self.seen = c, seen

    def execute(self, sql, *a):
        if sql == "COMMIT":
            self.seen.append(project.generation())
            _full()
        return self.c.execute(sql, *a)

    def __getattr__(self, k):
        return getattr(self.c, k)


@pytest.mark.parametrize("url,body", [("/api/project/open", {"name": "p"}), ("/api/project/new", {})])
def test_a_switch_that_fails_at_its_commit_is_no_switch(api, conn, job, hits, monkeypatch, url, body):  # noqa: F811
    _flow(conn, path="/kept")
    project.save("p")
    before, seen, real = project.generation(), [], project._ensure_tables

    # only the connection that switches gets the failing COMMIT
    connect = db.connect
    made = []

    def wrap(*a, **k):
        made.append(_FullAtCommit(connect(*a, **k), seen))
        return made[-1]

    def tables(c):
        real(c.c if isinstance(c, _FullAtCommit) else c)
    monkeypatch.setattr(project, "_ensure_tables", tables)
    monkeypatch.setattr(project, "db", types.SimpleNamespace(**{**vars(db), "connect": wrap}))
    r = api.post(url, json=body, cookies={"lang": "en"})
    monkeypatch.undo()
    assert r.status_code == 409 and FULL in r.json()["detail"] and "Nothing was changed" in r.json()["detail"]
    assert "Running jobs were stopped" in r.json()["detail"] and job["state"] == "cancelled"
    assert hits() == 1 and [f["path"] for f in db.list_flows(conn)] == ["/kept"]
    assert project.generation() == before and seen and seen[0] != before
    project.new_project()
    assert project.generation() not in (before, *seen)          # what began in between belongs to no project


def test_new_project_still_forgets_the_callbacks(api, conn, hits):  # noqa: F811
    assert api.post("/api/project/new", json={}).status_code == 200 and hits() == 0


# -- veri-8: the curl line

def test_the_curl_line_sends_the_bytes_of_a_header(conn):  # noqa: F811
    def line(raw: bytes) -> str:
        fid = _flow(conn, req_headers=[("Host", "old.test"), ("X-Name", db.header_text(raw))])
        return h1report.curl_command(db.get_flow(conn, fid), False)
    cmd = line(b"it's caf\xe9 1\\2")
    assert "$'X-Name: it\\047s caf\\351 1\\1342'" in cmd
    bash = shutil.which("bash")
    if bash:
        arg = next(p for p in cmd.split(" \\\n") if "X-Name" in p).strip()[3:]
        assert subprocess.run([bash, "-c", "printf %s " + arg], capture_output=True).stdout == b"X-Name: it's caf\xe9 1\\2"
    assert "'X-Name: café'" in line("café".encode())           # UTF-8 stays readable


# -- veri-9: a database that cannot be opened

@pytest.mark.parametrize("data,why", [(b"hello" * 3000, "not a database"), (None, "unable to open")])
def test_a_start_names_the_database_that_cannot_be_opened(tmp_path, monkeypatch, capsys, data, why):
    from blackwall import cli
    path = tmp_path / "x.db"
    path.write_bytes(data) if data else path.mkdir()
    monkeypatch.setattr(db, "DB_PATH", path)
    monkeypatch.setattr(launch, "claim_instance", lambda *a: None)
    monkeypatch.setattr(launch, "start_proxy", lambda *a: pytest.fail("the proxy was started"))
    args = cli.build_parser().parse_args(["--headless", "--agent-proxy-port", "8099"])
    assert cli.run_headless(args) == 1
    err = capsys.readouterr().err
    assert str(path) in err and "port" not in err.replace("--db", "") and ("Move the file away" in err) == bool(data)


def test_a_read_only_database_is_noticed(tmp_path):
    path = tmp_path / "x.db"
    sqlite3.connect(path).execute("CREATE TABLE t (a)").connection.close()
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True, isolation_level=None)) as c:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            db.try_write(c)
    with closing(sqlite3.connect(path, isolation_level=None)) as c:
        db.try_write(c)
        assert not c.in_transaction


def test_checking_the_database_does_not_wait_for_another_thread(conn):  # noqa: F811
    t = threading.Thread(target=launch.check_database, daemon=True)
    t.start()
    t.join(20)
    assert not t.is_alive()
