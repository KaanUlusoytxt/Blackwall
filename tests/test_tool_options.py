"""Intruder -> History, Race + per-request cookie jar, Path-less jar cookies."""
from __future__ import annotations

import time

from blackwall import config, db, session


def _wait(api, job_id: str, timeout: float = 20.0) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        st = api.get(f"/api/intruder/status/{job_id}").json()
        if st["state"] != "running":
            return st
        time.sleep(0.05)
    raise AssertionError("intruder job did not finish")


def _jar(tools, cookies=()):
    """Global jar setting + a clean jar holding ``cookies`` for 127.0.0.1."""
    cfg = dict(config.load())
    cfg["session"] = session.normalize_settings({"cookie_jar": {"enabled": True, "tools": list(tools)}})
    config.save(cfg)
    conn = db.connect()
    try:
        db.jar_delete(conn)
        for name, value in cookies:
            db.jar_upsert(conn, {"domain": "127.0.0.1", "host_only": True, "path": "/", "name": name, "value": value})
    finally:
        conn.close()


def _flows(api, source):
    return api.get("/api/flows", params={"sources": source, "limit": 1000}).json()["flows"]


def _intruder(api, wire, payloads, **kw):
    req = f"GET /item/§x§ HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nX-T: 1\n\n"
    r = api.post("/api/intruder/start", json={
        "request_text": req, "scheme": "http", "host": "127.0.0.1", "port": wire.port,
        "attack": "sniper", "payload_sets": [payloads], "concurrency": 5, **kw})
    assert r.status_code == 200, r.text
    return _wait(api, r.json()["job_id"])


def _cookie_of(raw: bytes):
    for line in raw.split(b"\r\n")[1:]:
        if line.lower().startswith(b"cookie:"):
            return line.split(b":", 1)[1].strip().decode()
    return None


# -- 1. Intruder requests land in History ---------------------------------------------
def _last_flow_id() -> int:
    conn = db.connect()
    try:
        return conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
    finally:
        conn.close()


def test_intruder_writes_every_request_to_history(api, wire):
    # only the rows this test writes: earlier tests (test_intruder_grup3) leave /item/p* Intruder flows in the
    # shared test database, and a count over a capped list breaks once History holds 1000 of them
    mark = _last_flow_id()
    n = 230                                    # > one write batch: exercises the batching
    st = _intruder(api, wire, [f"p{i}" for i in range(n)])
    assert st["state"] == "done" and len(st["results"]) == n
    mine = api.get("/api/flows", params={"sources": "intruder", "after_id": mark, "limit": 1000}).json()["flows"]
    assert len(mine) == n
    assert {r["source"] for r in mine} == {"intruder"}
    assert sorted(r["path"] for r in mine) == sorted(f"/item/p{i}" for i in range(n))
    assert all(r["status_code"] == 200 for r in mine)
    full = api.get(f"/api/flows/{mine[0]['id']}").json()
    assert any(h[0] == "X-T" for h in full["req_headers"]) and full["resp_body"] is not None
    # other sources are unaffected by the filter
    assert all(r["source"] != "intruder" for r in _flows(api, "repeater"))


def test_intruder_history_can_be_switched_off(api, wire):
    before = len(_flows(api, "intruder"))
    st = _intruder(api, wire, ["a", "b", "c"], save_history=False)
    assert st["state"] == "done"
    assert len(_flows(api, "intruder")) == before


def test_insert_flows_is_one_batch():
    conn = db.connect()
    try:
        row = dict(source="intruder", method="GET", scheme="http", host="h", port=80, path="/x", url="http://h/x",
                   http_version="HTTP/1.1", req_headers=[("A", "b")], req_body=None, status_code=200, reason="OK",
                   resp_headers=[("Content-Type", "text/plain")], resp_body=b"hi", duration_ms=1.0)
        assert db.insert_flows(conn, [row, dict(row, path="/y")]) == 2
        assert db.insert_flows(conn, []) == 0
        got = conn.execute("SELECT path FROM flows WHERE source='intruder' AND host='h' ORDER BY id").fetchall()
        assert [g["path"] for g in got][-2:] == ["/x", "/y"]
    finally:
        conn.close()


# -- 2. Race applies the jar, like Repeater/Intruder ------------------------------------
def test_race_adds_missing_jar_cookies_and_keeps_typed_ones(api, wire):
    _jar([], [("session", "JAR"), ("lang", "en")])
    group = f"GET /a HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nCookie: session=TYPED\n\n---\nGET /b HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n"
    r = api.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, "tls": False, "request": group,
                                         "use_jar": True, "timeout": 5, "read_idle": 0.5, "prefix_delay_ms": 50})
    assert r.status_code == 200, r.text
    by_line = {q.split(b"\r\n", 1)[0]: _cookie_of(q) for q in wire.requests[-2:]}
    assert sorted(by_line[b"GET /a HTTP/1.1"].split("; ")) == ["lang=en", "session=TYPED"]   # typed value kept
    assert sorted(by_line[b"GET /b HTTP/1.1"].split("; ")) == ["lang=en", "session=JAR"]
    assert r.json()["session_notes"]


def test_race_jar_follows_global_setting_and_can_be_off(api, wire):
    req = f"GET /r HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n"
    body = {"host": "127.0.0.1", "port": wire.port, "tls": False, "request": req, "count": 1,
            "timeout": 5, "read_idle": 0.5, "prefix_delay_ms": 20}
    _jar([], [("session", "JAR")])
    api.post("/api/race/run", json=body)
    assert _cookie_of(wire.requests[-1]) is None                       # default: global list has no race
    _jar(["race"], [("session", "JAR")])
    api.post("/api/race/run", json=body)
    assert _cookie_of(wire.requests[-1]) == "session=JAR"             # global setting applies
    api.post("/api/race/run", json=dict(body, use_jar=False))
    assert _cookie_of(wire.requests[-1]) is None                       # per-request override wins


# -- 3. Per-request jar option (Repeater / Intruder) -----------------------------------
def test_repeater_use_jar_overrides_global(api, wire):
    raw = f"GET /p HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n"
    send = lambda **kw: api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{wire.port}", **kw})
    _jar(["repeater"], [("session", "JAR")])
    assert send().status_code == 200 and _cookie_of(wire.requests[-1]) == "session=JAR"       # None = global (on)
    send(use_jar=False)
    assert _cookie_of(wire.requests[-1]) is None                                              # off: nothing added
    send(use_jar=False, raw=raw.replace("\n\n", "\nCookie: session=MINE\n\n", 1))
    assert _cookie_of(wire.requests[-1]) == "session=MINE"                                    # nothing changed either
    _jar([], [("session", "JAR")])
    send()
    assert _cookie_of(wire.requests[-1]) is None                                              # global off
    send(use_jar=True)
    assert _cookie_of(wire.requests[-1]) == "session=JAR"                                     # per-request on


def test_intruder_use_jar_overrides_global(api, wire):
    _jar(["intruder"], [("session", "JAR")])
    _intruder(api, wire, ["x"])
    assert _cookie_of(wire.requests[-1]) == "session=JAR"
    _intruder(api, wire, ["y"], use_jar=False)
    assert _cookie_of(wire.requests[-1]) is None
    _jar([], [("session", "JAR")])
    _intruder(api, wire, ["z"], use_jar=True)
    assert _cookie_of(wire.requests[-1]) == "session=JAR"


def test_jar_off_leaves_macro_rules_alone(monkeypatch):
    cfg = {"session": {"cookie_jar": {"enabled": True, "from_proxy": True, "tools": ["repeater"]}, "rules": []}}
    monkeypatch.setattr(session, "jar_cookies_for", lambda conn, host, path: [("session", "JAR")])
    res = [{"cookies": {"session": "MACRO"}, "values": {}}]
    _u, h, _b = session._prepare(cfg, "repeater", "https://x.example/", [], None, res, [], jar=False)
    assert dict(h)["Cookie"] == "session=MACRO"        # jar silent, macro login still applied


def test_repeater_tab_keeps_use_jar_in_ui_state_and_project(api):
    tabs = {"tabs": [{"id": 1, "name": "a", "raw": "GET / HTTP/1.1\n\n", "useJar": True},
                     {"id": 2, "name": "b", "raw": "GET / HTTP/1.1\n\n", "useJar": False}], "active_id": 1, "seq": 2}
    assert api.put("/api/repeater/tabs", json=tabs).status_code == 200
    assert [t["useJar"] for t in api.get("/api/repeater/tabs").json()["tabs"]] == [True, False]
    assert api.post("/api/project/save", json={"name": "jar-opt-test"}).status_code == 200
    api.put("/api/repeater/tabs", json={"tabs": [], "active_id": None, "seq": 0})
    assert api.post("/api/project/open", json={"name": "jar-opt-test"}).status_code == 200
    assert [t["useJar"] for t in api.get("/api/repeater/tabs").json()["tabs"]] == [True, False]
    api.delete("/api/project/jar-opt-test")


# -- 4. Path-less Set-Cookie: one jar row per name ---------------------------------------
def test_pathless_cookie_is_one_row_whatever_the_request_path():
    conn = db.connect()
    try:
        db.jar_delete(conn)
        for i, path in enumerate(["/a/../b", "/x/y/z", "/%2e%2e/etc", "/p/§payload§/q", "/"]):
            session.jar_store(conn, "lab.example", path, [f"trk=v{i}; HttpOnly"])
        rows = [r for r in db.jar_list(conn) if r["name"] == "trk"]
        assert [(r["path"], r["value"]) for r in rows] == [("/", "v4")]       # newest wins
        # explicit Path stays a separate row and keeps its specificity
        session.jar_store(conn, "lab.example", "/admin/x", ["trk=adm; Path=/admin"])
        assert {(r["path"], r["value"]) for r in db.jar_list(conn) if r["name"] == "trk"} == {("/", "v4"), ("/admin", "adm")}
        assert dict(session.jar_cookies_for(conn, "lab.example", "/admin/x"))["trk"] == "adm"
        assert dict(session.jar_cookies_for(conn, "lab.example", "/shop"))["trk"] == "v4"
        # expiring it without Path removes the Path-less cookie
        session.jar_store(conn, "lab.example", "/q/r", ["trk=; Max-Age=0"])
        assert [r["path"] for r in db.jar_list(conn) if r["name"] == "trk"] == ["/admin"]
    finally:
        db.jar_delete(conn)
        conn.close()


def test_legacy_default_path_pileup_is_collapsed_by_migration():
    import sqlite3
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""CREATE TABLE cookie_jar (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL,
        host_only INTEGER NOT NULL DEFAULT 1, path TEXT NOT NULL DEFAULT '/', name TEXT NOT NULL, value TEXT NOT NULL,
        expires REAL, updated_at REAL NOT NULL, UNIQUE (domain, path, name));
        INSERT INTO cookie_jar (domain,path,name,value,updated_at) VALUES ('h','/a','t','old1',1),('h','/b','t','old2',1),('h','/','s','keep',1);""")
    conn.execute("ALTER TABLE cookie_jar ADD COLUMN path_default INTEGER NOT NULL DEFAULT 0")
    conn.execute("ALTER TABLE cookie_jar ADD COLUMN secure INTEGER NOT NULL DEFAULT 0")      # init_db adds this one too
    from blackwall import db as _db
    # same statement init_db runs when it adds the column
    import inspect
    assert "path_default" in inspect.getsource(_db.init_db)
    conn.execute("UPDATE cookie_jar SET path_default=1 WHERE EXISTS (SELECT 1 FROM cookie_jar j2"
                 " WHERE j2.domain=cookie_jar.domain AND j2.name=cookie_jar.name AND j2.id<>cookie_jar.id)")
    _db.jar_upsert(conn, {"domain": "h", "name": "t", "value": "new", "path": "/", "path_default": True})
    rows = conn.execute("SELECT path,name,value FROM cookie_jar ORDER BY name").fetchall()
    assert [tuple(r) for r in rows] == [("/", "s", "keep"), ("/", "t", "new")]
