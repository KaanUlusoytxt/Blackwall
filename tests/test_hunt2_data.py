"""Second bug hunt, saved data: project files, the ids and bookmarks in them, imports, searches, and what a second
window does to all of it."""
from __future__ import annotations

import json
import sqlite3
import threading

import pytest

from blackwall import agentpolicy, db, passive, project
from test_hunt_ui import _page

OLD, NEW = "old.test", "bank.test"


@pytest.fixture
def conn(api, tmp_path, monkeypatch):
    """An empty project, its own project folder."""
    monkeypatch.setattr(project, "PROJECT_DIR", tmp_path / "projects")
    project.new_project(True)
    c = db.connect()
    yield c
    c.close()
    project.new_project(True)


def _flow(conn, host=OLD, path="/", **kw) -> int:
    return db.insert_flow(conn, **{**dict(source="proxy", method="GET", scheme="https", host=host, port=443, path=path,
                                          url=f"https://{host}{path}", http_version="HTTP/1.1", req_headers=[("Host", host)],
                                          req_body=None, status_code=200, reason="OK", resp_headers=[("Content-Type", "text/html")],
                                          resp_body=b"x"), **kw})


def _issue(conn, flow_id: int, host=OLD, path="/p", **kw) -> None:
    ref = {"id": flow_id, "host": host, "url": f"https://{host}{path}"}
    passive.record(conn, {"type": "sql-error", "severity": "high", "confidence": "firm", "key": "k", "path": path, "detail": "", "evidence": "", **kw}, ref)


def _save(api, name, **kw):
    return api.post("/api/project/save", json={"name": name, **kw})


def _flows(api, **params) -> list[str]:
    r = api.get("/api/flows", params=params)
    assert r.status_code == 200, r.text
    return [f["path"] for f in r.json()["flows"]]


def _in_file(name: str) -> list[str]:
    c = sqlite3.connect(project._path(name))
    try:
        return [r[0] for r in c.execute("SELECT host FROM flows ORDER BY id")]
    finally:
        c.close()


# -- data-0: ids --------------------------------------------------------------------------------------------------------

def _cleared_project(conn, name="p") -> int:
    for i in range(5):
        last = _flow(conn, path=f"/{i}")
    passive.init(conn)
    _issue(conn, last)
    while passive.scan_new(conn):
        pass
    db.clear_flows(conn)
    project.save(name)
    return last


def test_an_issue_does_not_get_a_new_request_as_its_evidence_after_clear_save_open(api, conn):
    last = _cleared_project(conn)
    project.open_project("p")
    first = _flow(conn, NEW, "/private")
    assert first == last + 1
    for _ in range(5):
        _flow(conn, NEW, "/private")
    assert "/private" not in api.get("/api/report", params={"host": OLD}).text
    assert passive.scan_new(conn) == 6          # and none of them is below the bookmark


def test_a_file_that_lost_its_counter_and_one_with_mad_ids_open(conn):
    last = _cleared_project(conn)
    c = sqlite3.connect(project._path("p"))
    c.execute("DELETE FROM sqlite_sequence")
    c.commit()
    c.close()
    project.open_project("p")
    assert _flow(conn) == last + 1
    c = sqlite3.connect(project._path("p"))
    c.executemany("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)", [("flows", 2 ** 63 - 2), ("issues", "text"), ("nope", 4)])
    c.execute("UPDATE scan_meta SET value = 'x'")
    c.commit()
    c.close()
    project.open_project("p")
    assert _flow(conn) == last + 1 and _flow(conn) == last + 2


def test_new_flows_stay_clear_of_the_flows_a_finding_names(conn):
    conn.execute("INSERT INTO agent_findings (token_id, title, flow_ids, proof_result, created_at, updated_at)"
                 " VALUES ('t', 'x', '[7]', '{\"replay_flow_ids\": [8, 9]}', 1, 1)")
    project.save("p")
    project.open_project("p")
    assert _flow(conn) == 10


# -- data-1, data-2, uitraffic-1: a saved project is not replaced without a question --------------------------------------

def test_another_projects_file_is_only_replaced_when_told_to(api, conn):
    _flow(conn)
    assert _save(api, "a").status_code == 200
    _flow(conn)
    assert _save(api, "a").status_code == 200 and _in_file("a") == [OLD] * 2        # its own file: no question
    assert _save(api, "copy").status_code == 200
    r = _save(api, "a")                                     # now "copy" is the file of the live project
    assert r.status_code == 409 and "'a'" in r.json()["detail"]
    api.post("/api/project/new", json={})
    _flow(conn, NEW)
    assert _save(api, "a").status_code == 409 and _in_file("a") == [OLD] * 2
    assert _save(api, "a", overwrite=True).status_code == 200 and _in_file("a") == [NEW]
    assert api.post("/api/project/open", json={"name": "copy"}).status_code == 200
    assert _save(api, "copy").status_code == 200            # opened from it


def test_an_upload_does_not_replace_a_project_unasked(api, conn):
    _flow(conn, NEW)
    _save(api, "other")
    data = project._path("other").read_bytes()
    api.post("/api/project/new", json={})
    _flow(conn)
    _save(api, "a")
    up = lambda **p: api.post("/api/project/upload", params={"name": "a", **p}, content=data)  # noqa: E731
    assert up().status_code == 409 and _in_file("a") == [OLD]
    assert not list(project.PROJECT_DIR.glob("*.upload"))
    assert up(overwrite=True).status_code == 200 and _in_file("a") == [NEW]
    assert _save(api, "a").status_code == 409               # the uploaded file is not what is open here
    assert api.post("/api/project/upload", params={"name": "free"}, content=data).status_code == 200


_SAVES = """let taken = true; const names = () => calls.filter((c) => c.url.startsWith("/api/project/")).map((c) => [c.url, c.body]);
  engine = (m, u, b) => u === "/api/project/save" ? (taken && !b.overwrite ? [409, { detail: "TAKEN" }] : { name: b.name, size: 1 })
    : u.startsWith("/api/project/upload") ? (u.includes("overwrite=true") ? { name: "a" } : [409, { detail: "TAKEN" }])
    : u === "/api/project/new" ? { ok: true } : undefined;
"""


def test_the_page_asks_before_it_replaces_a_file_and_new_project_empties_the_name():
    out = _page(_SAVES + """let yes = false; globalThis.confirm = (m) => { dialogs.push(m); return yes; };
      $("#pj-name").value = "a"; await $("#pj-save").onclick(); const no = [names(), $("#pj-state").textContent];
      yes = true; calls.length = 0; await $("#pj-save").onclick(); const ok = [names(), $("#pj-state").textContent, $("#pj-save").disabled];
      calls.length = 0; await $("#pj-upload").onchange({ target: { files: [{ name: "a.bwproj" }] } }); const up = names().map((x) => x[0]);
      await $("#pj-new").onclick(); done([no, ok, up, dialogs.length, $("#pj-name").value]);""")
    no, ok, up, asked, name = out
    save = "/api/project/save"
    assert no == [[[save, {"name": "a", "overwrite": False}]], "⚠ TAKEN"]
    assert [c[1]["overwrite"] for c in ok[0]] == [False, True] and "saved" in ok[1] and ok[2] is False
    assert up == ["/api/project/upload?name=a", "/api/project/upload?name=a&overwrite=true"]
    assert asked == 4 and name == ""


# -- data-5, life-1: two saves at once -----------------------------------------------------------------------------------

def test_a_second_save_waits_for_the_first(conn, monkeypatch):
    _flow(conn)
    real, inside, second, at_once = project._check_project_file, threading.Event(), threading.Event(), []
    busy = threading.Lock()
    write = project.config.is_placeholder

    def slow(cfg):                      # runs once in every save
        if not busy.acquire(blocking=False):
            at_once.append(1)
            return write(cfg)
        try:
            inside.set()
            second.wait(0.2)
            return write(cfg)
        finally:
            busy.release()
    monkeypatch.setattr(project.config, "is_placeholder", slow)
    errors = []

    def run():
        try:
            project.save("p")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=run) for _ in range(2)]
    threads[0].start()
    assert inside.wait(10)
    threads[1].start()
    for t in threads:
        t.join(30)
    assert not errors and not at_once
    real(project._path("p"))


def test_the_save_button_is_off_while_a_save_runs():
    out = _page("""const [slow, go] = later(); engine = (m, u) => u === "/api/project/save" ? slow : undefined;
      $("#pj-name").value = "a"; const p = $("#pj-save").onclick(); await sleep();
      const during = $("#pj-save").disabled; go({ name: "a", size: 1 }); await p; const after = $("#pj-save").disabled;
      engine = (m, u) => { if (u === "/api/project/save") throw new Error("down"); };
      await $("#pj-save").onclick(); done([during, after, $("#pj-save").disabled, $("#pj-state").textContent.slice(0, 1)]);""")
    assert out == [True, False, False, "⚠"]


# -- data-9: damaged files, a full disk ----------------------------------------------------------------------------------

def test_a_damaged_project_file_is_refused_with_a_reason(api, conn):
    for i in range(40):
        _flow(conn, path=f"/{i}", resp_body=b"y" * 9000)
    _save(api, "good")
    data = project._path("good").read_bytes()
    r = api.post("/api/project/upload", params={"name": "cut"}, content=data[:len(data) // 2], headers={"accept-language": "en"})
    assert r.status_code == 400 and "damaged" in r.json()["detail"]
    assert not list(project.PROJECT_DIR.glob("cut*"))
    project._path("cut").write_bytes(data[:len(data) // 2])
    assert api.post("/api/project/open", json={"name": "cut"}).status_code == 400
    # the table list is fine, the rows are not
    project._path("cut").write_bytes(data[:len(data) // 2] + b"\xff" * (len(data) - len(data) // 2))
    r = api.post("/api/project/open", json={"name": "cut"}, headers={"accept-language": "tr"})
    assert r.status_code == 400 and "hasarlı" in r.json()["detail"]
    assert len(_flows(api)) == 40


def test_a_save_that_fails_leaves_the_old_file_and_no_partial_copy(api, conn, monkeypatch):
    _flow(conn)
    _save(api, "p")
    old = project._path("p").read_bytes()

    real = project.paths.create_private

    def full(tmp):
        if tmp.suffix != ".tmp":
            return real(tmp)
        tmp.write_bytes(b"part")
        tmp.with_name(tmp.name + "-journal").write_bytes(b"part")
        raise sqlite3.OperationalError("database or disk is full")
    monkeypatch.setattr(project.paths, "create_private", full)
    r = _save(api, "p")
    assert r.status_code == 500 and "disk is full" in r.json()["detail"]
    assert [p.name for p in project.PROJECT_DIR.iterdir()] == ["p.bwproj"] and project._path("p").read_bytes() == old


# -- data-3, data-7, uitools-0, uitools-3, uitraffic-4: Repeater tabs and more than one window ----------------------------

TABS = "/api/repeater/tabs"


def _tab(i: int, raw: str) -> dict:
    return {"id": i, "key": f"k{i}", "name": "n", "raw": raw}


def test_half_an_emoji_does_not_stop_the_saving_of_tabs(api, conn):
    body = json.dumps({"tabs": [_tab(1, "\ud83d"), _tab(2, "\U0001f600")]})
    assert api.put(TABS, content=body, headers={"Content-Type": "application/json"}).status_code == 200
    assert [t["raw"] for t in api.get(TABS).json()["tabs"]] == ["\ufffd", "\U0001f600"]


def test_the_page_cuts_a_long_answer_between_emoji():
    out = _page("""const c = (pre) => repPersistCopy({ resp: pre + "\\u{1f600}".repeat(140000), sent: "" }).resp;
      done([c(""), c("x")].map((x) => /[\\ud800-\\udbff](?![\\udc00-\\udfff])/.test(x)));""")
    assert out == [False, False]


def test_tabs_of_another_project_or_an_older_list_are_refused(api, conn):
    first = api.get(TABS).json()
    mine = {"project": first["project"], "rev": first["rev"]}
    r = api.put(TABS, json={"tabs": [_tab(1, "A")], **mine})
    assert r.json() == {"ok": True, "rev": first["rev"] + 1}
    assert api.put(TABS, json={"tabs": [], **mine}).status_code == 409             # another window saved since
    assert api.get(TABS).json()["tabs"][0]["raw"] == "A"
    _save(api, "a")
    now = api.get(TABS).json()
    for change in ("new", "open"):              # the same file opened again is another state too
        assert api.post(f"/api/project/{change}", json={"name": "a"}).status_code == 200
        got = api.get(TABS).json()
        assert got["project"] != now["project"]
        assert api.put(TABS, json={"tabs": [], "project": now["project"], "rev": got["rev"]}).status_code == 409
        assert api.get(TABS).json() == got
        now = got
    assert [t["raw"] for t in now["tabs"]] == ["A"]
    assert api.put(TABS, json={"tabs": [_tab(3, "C")]}).json() == {"ok": True}      # a client that names nothing


def test_a_mad_revision_in_a_project_file_does_not_stop_the_saving(api, conn):
    for rev in (2 ** 60, -1, "x", None):
        db.set_ui_state(conn, "repeater", {"tabs": [], "rev": rev})
        now = api.get(TABS).json()
        assert api.put(TABS, json={"tabs": [], "rev": now["rev"]}).json() == {"ok": True, "rev": 1}


def test_a_note_of_the_old_project_does_not_land_on_a_new_request(api, conn):
    fid = _flow(conn)
    load = api.get("/api/flows").json()["project"]
    note = lambda p: api.post(f"/api/flows/{fid}/annotate", json={"note": "n", "project": p}).status_code  # noqa: E731
    assert note(load) == 200 and load == api.get(TABS).json()["project"]
    api.post("/api/project/new", json={})
    assert _flow(conn, NEW) == fid
    assert note(load) == 409 and db.get_flow(conn, fid)["note"] is None
    now = api.get("/api/flows").json()["project"]
    assert now != load and note(now) == 200
    assert api.post("/api/flows/999/annotate", json={"note": "n", "project": now}).status_code == 404


# the engine's rule for the tabs, and the page as one of two windows on it
_ENGINE = """
  const T = (id, raw, more) => ({ id, key: "k" + id, name: "n" + id, target: "", raw, resp: "", sent: "", ...more });
  let db = { tabs: [T(1, "one"), T(2, "two")], active_id: 1, seq: 2, rev: 1, project: "P" };
  engine = (m, u, b) => {
    if (u !== "/api/repeater/tabs") return u.startsWith("/api/flows?") ? { flows: [], project: db.project } : undefined;
    if (m === "GET") return db;
    if (b.project !== db.project || b.rev !== db.rev) return [409, { detail: "NO" }];
    db = { ...b, rev: db.rev + 1 }; return { ok: true, rev: db.rev }; };
  const other = (tabs) => { db = { ...db, tabs, rev: db.rev + 1 }; };      // the other window saves
  const raws = () => db.tabs.map((x) => x.raw);
  const timer = setTimeout; globalThis.setTimeout = (f, ms) => (ms >= 500 ? 0 : timer(f, ms));       // no save but the ones asked for
  repPersist(); project.id = null; await loadFlows(); await repLoadTabs();
"""


def test_tabs_of_two_windows_are_merged():
    out = _page(_ENGINE + """const res = [];
      other([...db.tabs, T(3, "theirs")]); repNewTab({ raw: "mine" }, "m"); await repSave(); res.push(raws());
      res.push(new Set(db.tabs.map((x) => x.id)).size, new Set(db.tabs.map((x) => x.key)).size);
      other(db.tabs.map((x) => x.raw === "one" ? { ...x, raw: "one changed there" } : x)); repSwitch(2); await repSave(); res.push(raws());
      other(db.tabs.filter((x) => x.raw !== "theirs")); await repSave(); res.push(raws());
      other(db.tabs.map((x) => x.raw === "two" ? { ...x, raw: "two there" } : x)); $("#rep-raw").value = "two here"; await repSave();
      res.push(raws(), $("#rep-raw").value, rep.tabs.map((x) => x.raw).join() === raws().join(), $("#rep-save-state").textContent);
      done(res);""")
    assert out == [["one", "two", "mine", "theirs"], 4, 4, ["one changed there", "two", "mine", "theirs"],
                   ["one changed there", "two", "mine"], ["one changed there", "two here", "mine", "two there"], "two here", True, ""]


def test_a_tab_closed_here_stays_closed_unless_it_was_changed_there():
    out = _page(_ENGINE + """repCloseTab(1); other([...db.tabs]); await repSave(); const a = raws();
      repNewTab({ raw: "x" }, "x"); await repSave(); const id = rep.tabs[0].id;
      other(db.tabs.map((x) => x.id === id ? { ...x, raw: "two changed" } : x)); repCloseTab(id); await repSave(); done([a, raws()]);""")
    assert out == [["two"], ["x", "two changed"]]


def test_an_answer_reaches_its_tab_after_a_merge():
    out = _page(_ENGINE + """const [slow, go] = later(), was = engine; engine = (m, u, b) => u === "/api/repeater/send" ? slow : was(m, u, b);
      const p = sendRepeater(); other(db.tabs.map((x) => ({ ...x, raw: x.raw + "!" }))); await repSave();
      go({ ...flow(1), sent_raw: "S" }); await p; done([rep.tabs[0].raw, rep.tabs[0].sent, rep.tabs.length]);""")
    assert out == ["one!", "S", 2]


def test_a_change_during_a_save_is_saved_after_it():
    out = _page(_ENGINE + """const was = engine, [slow, go] = later(); let n = 0;
      engine = async (m, u, b) => { if (m === "PUT" && !n++) await slow; return was(m, u, b); };
      const p = repSave(); $("#rep-raw").value = "later"; await repSave(); const during = n; go(); await p;
      done([during, n, raws(), $("#rep-save-state").textContent]);""")
    assert out == [1, 2, ["later", "two"], ""]


@pytest.mark.parametrize("how", ["repeater", "history"])
def test_a_window_follows_when_another_one_opens_a_project(how):
    out = _page(_ENGINE + """selectedId = 3; current = flow(3); $("#pj-name").value = "old"; db = { tabs: [T(1, "NEW")], active_id: 1, seq: 1, rev: 1, project: "Q" };
      $("#rep-raw").value = "old text"; await (%s ? repSave() : loadFlows()); await sleep(30); const now = raws(); await repSave();
      done([now, raws(), $("#rep-raw").value, selectedId, current, $("#pj-name").value, project.id, rep.switching, dialogs.length]);"""
                % json.dumps(how == "repeater"))
    assert out == [["NEW"], ["NEW"], "NEW", None, None, "", "Q", False, 1]


def test_a_late_list_of_the_old_project_is_not_shown():
    out = _page(_ENGINE + """const [slow, go] = later(), was = engine; engine = (m, u, b) => u.startsWith("/api/flows?") ? slow : was(m, u, b);
      const p = loadFlows(); db = { ...db, project: "Q" }; engine = (m, u, b) => u === "/api/project/new" ? { ok: true } : was(m, u, b);
      await $("#pj-new").onclick(); await sleep(); go({ flows: [flow(8)], project: "P" }); await p; await sleep();
      done([project.id, body.children.length, dialogs.length]);""")
    assert out == ["Q", 0, 0]


def test_a_note_says_which_project_it_is_for():
    out = _page(_ENGINE + """current = flow(3); calls.length = 0; await $("#ann-save").onclick(); done(calls[0].body.project);""")
    assert out == "P"


def test_saved_tabs_survive_a_failed_read():
    out = _page(_ENGINE + """const was = engine; engine = (m, u, b) => m === "GET" && u === "/api/repeater/tabs" ? [500, {}] : was(m, u, b);
      await repLoadTabs(); await repSave(); const kept = raws(), msg = $("#rep-save-state").textContent;
      $("#rep-raw").value = "typed"; await repSave(); engine = was; await repReadAgain(rep.loads); const shown = $("#rep-raw").value;
      await repSave(); done([kept, msg.slice(0, 1), raws(), shown, $("#rep-save-state").textContent]);""")
    assert out == [["one", "two"], "⚠", ["one", "two", "typed"], "typed", ""]


# -- data-4, data-10: HAR ------------------------------------------------------------------------------------------------

def _har(**entry) -> dict:
    req = {"method": "GET", "url": "https://h2.test/a", "httpVersion": "http/2.0", "headers": []}
    return {"log": {"entries": [{"request": {**req, **entry.pop("request", {})}, "response": {"status": 200, **entry.pop("response", {})}, **entry}]}}


def test_pseudo_headers_of_a_browsers_har_are_not_header_lines(conn):
    h = lambda **kw: [{"name": k.replace("_", ":"), "value": v} for k, v in kw.items()]  # noqa: E731
    project.import_har(conn, _har(request={"headers": h(_authority="h2.test:8443", _method="GET", _path="/a", accept="*/*")},
                                  response={"headers": h(_status="200", server="x")}))
    f = db.get_flow(conn, 1)
    assert f["req_headers"] == [["Host", "h2.test:8443"], ["accept", "*/*"]] and f["resp_headers"] == [["server", "x"]]
    project.import_har(conn, _har(request={"headers": h(_authority="other", host="h2.test")}))
    assert db.get_flow(conn, 2)["req_headers"] == [["host", "h2.test"]]


def test_an_infinite_time_does_not_stop_the_history_list(api, conn):
    text = json.dumps(_har(time=1)).replace('"time": 1', '"time": 1e999')
    assert api.post("/api/import/har", content=text).json()["imported"] == 1
    assert conn.execute("SELECT duration_ms FROM flows").fetchone()[0] is None
    conn.execute("UPDATE flows SET duration_ms = 9e999, created_at = 9e999")        # stored by an older version
    assert _flows(api) == ["/a"] and api.get("/api/flows/1").json()["duration_ms"] is None
    for fmt in ("har", "json"):
        assert "Infinity" not in api.get("/api/export/history", params={"fmt": fmt}).text


# -- data-11, ws-9, ws-7: WebSocket --------------------------------------------------------------------------------------

def _ws(conn, fid="w") -> None:
    db.ws_flow_start(conn, flow_id=fid, created_at=1.0, host=OLD, port=443, path="/ws", url=f"wss://{OLD}/ws")


def test_a_connection_saved_as_open_is_closed_in_the_opened_project(api, conn):
    _ws(conn)
    project.save("p")
    project.open_project("p")
    (row,) = db.ws_list_flows(conn)
    assert row["state"] == "closed" and row["closed_at"] and row["close_reason"] == db.WS_SAVED_REASON
    # one that is still alive: its next message writes the row again
    assert not db.ws_flow_known(conn, "w")
    _ws(conn)
    (row,) = db.ws_list_flows(conn)
    assert (row["state"], row["closed_at"], row["close_reason"]) == ("open", None, None) and db.ws_flow_known(conn, "w")
    db.ws_flow_end(conn, flow_id="w", closed_at=2.0)
    assert db.ws_flow_known(conn, "w")          # a late message does not open it


def test_websocket_search_looks_behind_a_nul_but_not_behind_the_mask(conn):
    _ws(conn)
    for d in ("c2s", "s2c"):
        db.ws_insert_message(conn, flow_id="w", created_at=1.0, direction=d, type="binary", content=b"\x00\x04MQTT\x00role=admin")
    db.ws_insert_message(conn, flow_id="w", created_at=1.0, direction="c2s", type="binary", content=b"\x00&password=hunter2")
    hits = lambda q, mask=None: [m["id"] for m in db.ws_list_messages(conn, "w", q=q, mask_c2s=mask)]  # noqa: E731
    assert hits("admin") == [1, 2] and hits("hunter2") == [3] and hits("absent") == []
    assert hits("admin", agentpolicy.search_text) == [1, 2] and hits("hunter2", agentpolicy.search_text) == []


# -- data-8, uixss-6: History search -------------------------------------------------------------------------------------

def test_percent_and_underscore_are_searched_as_written(api, conn):
    for p in ("/a?x=%27", "/item-27", "/user_id", "/user-id", "/back\\slash"):
        _flow(conn, path=p, req_body=p.encode(), resp_body=b"-")
    for key in ("q", "body_q"):
        assert _flows(api, **{key: "%27"}) == ["/a?x=%27"] and _flows(api, **{key: "USER_ID"}) == ["/user_id"]
        assert _flows(api, **{key: "k\\s"}) == ["/back\\slash"]


def test_a_very_long_path_can_be_selected_in_the_site_map(api, conn):
    from blackwall.web.scan_routes import ScanIn, _scan_bases
    long = "/Longs/" + "A" * 55_000
    for p in (long, "/longs/b", "/x_y", "/xzy", "/b\\c"):
        _flow(conn, path=p, url=f"https://{OLD}{p}")
    rows = lambda prefix: sorted(f["path"] for f in db.iter_flows(conn, path_prefix=prefix))  # noqa: E731
    assert rows(long.lower()) == [long] and rows("/x_") == ["/x_y"] and rows("/b\\") == ["/b\\c"]
    assert len(_scan_bases(conn, ScanIn(host=OLD, path_prefix=long))) == 1


def test_the_site_map_says_why_a_path_shows_nothing():
    out = _page("""tg.host = "a.test"; tg.sel = "/x"; engine = (m, u) => u.startsWith("/api/flows?") ? [500, { detail: "WHY" }] : undefined;
      await tgShowNode({ path: "/x" }); done($("#tg-flows").textContent);""")
    assert out == "⚠ WHY"


# -- uixss-7: characters that turn the reading direction ------------------------------------------------------------------

RLO = "\u202e"


def test_the_report_writes_out_characters_that_reorder_text(conn):
    host = f"a{RLO}b.test"
    _issue(conn, _flow(conn, host), host, detail=f"d\u200b{RLO}", path=f"/{RLO}<i>")
    html = project.report_html(conn, "en", include_requests=False)      # (the request itself is shown as it was sent)
    assert RLO not in html and "\u200b" not in html
    assert html.count("a\\u202eb.test") >= 3 and "\\u202e&lt;i&gt;" in html and "d\\u200b\\u202e" in html


def test_the_page_writes_them_out_too():
    out = _page("""const R = "\\u202e", it = { id: 1, severity: "low", status: "open", count: 1, url: "u", host: "h" + R, detail: "a" + R + "\\nb" };
      issShow(it); const res = [$("#is-d-detail").textContent];
      const tb = new El("tbody"); agDrawFindings(tb, [{ id: 1, status: "candidate", title: "T" + R, vuln_class: "x", confidence: "high", host: "h" + R }]);
      res.push(tb.textContent.includes(R), tb.textContent.includes("T\\\\u202e [x, high]"));
      engine = (m, u) => u === "/api/cookies" ? { cookies: [{ id: 1, domain: "d" + R, path: "/" + R, name: "n" + R, value: "v" + R }] }
        : u === "/api/issues" ? { issues: [it] } : undefined;
      await jarLoad(); res.push($("#jar-body").textContent.includes(R));
      await rpHosts(); const o = $("#rp-host").children[1]; res.push(o.textContent, o.value === "h" + R);
      const kv = document.querySelector("#insp-query tbody"); kvRows("#insp-query", [["k" + R, "v" + R]]);
      res.push(kv.children.map((c) => c.innerHTML).join("").includes(R)); done(res);""")
    assert out == ["a\\u202e\nb", False, True, False, "h\\u202e", True, False]


# -- Start: the target belongs to a project -------------------------------------------------------------------------------

# ui.js on the small DOM: what it needs on top of app.js, and the text of the Start screen
_START = """
  const proto = El.prototype;
  Object.assign(proto, { removeAttribute(k) { delete this.attrs[k]; }, contains(n) { return n === this || this.all().includes(n); }, closest() { return new El("?"); },
    scrollIntoView() {}, replaceChildren(...c) { this.children = []; this.append(...c); }, getClientRects: () => [1], getBoundingClientRect: () => ({}) });
  Object.assign(globalThis, { MutationObserver: class { observe() {} disconnect() {} takeRecords() { return []; } }, matchMedia: () => ({ matches: false, addEventListener() {} }), getSelection: () => null, innerWidth: 1200 });
  let open = "P", hosts = [];
  engine = (m, u, b) => u.startsWith("/api/flows?") ? { flows: [], project: open } : u === "/api/sitemap" ? { hosts } : u === "/api/repeater/tabs" ? { tabs: [], rev: 0, project: open }
    : u === "/api/project/new" ? { ok: true } : undefined;
  $("#his").style.setProperty = () => {};
  $("#pane-home").classList.add("active");
  const ui = () => vm.runInThisContext(fs.readFileSync(process.argv[3] + "/ui.js", "utf-8"), { filename: "ui.js" });
  const shown = () => $("#home-body").textContent, has = (s) => shown().includes(s);
  const press = (label) => [...$("#home-body").all(), ...$("#home-acts").all()].find((x) => x.tag === "button" && x.textContent === t(label)).onclick();
  const type = async (url) => { const i = $("#home-body").all().find((x) => x.attrs.id === "home-url"); i.value = url; i.oninput();
    const c = $("#home-body").all().find((x) => x.attrs.type === "checkbox"); c.checked = false; c.onchange(); press("home.save"); await sleep(); };
  const until = async (ok) => { for (let n = 0; n < 1000 && !ok(); n++) await sleep(); };
"""


def test_the_target_of_the_old_project_is_gone_when_another_window_opens_a_project():
    """The two windows (desktop window, browser) have separate storage: nobody else clears it here."""
    out = _page(_START + """ui(); await until(shown); await type("http://clienta.test/"); const res = [has("http://clienta.test/")];
      open = "Q"; await loadFlows(); await until(() => project.id === "Q" && has(t("home.save"))); res.push(has("clienta"), has(t("home.save")));
      calls.length = 0; await type("http://clientb.test/"); press("home.open"); await sleep(); res.push(calls.filter((c) => c.url === "/api/browser/open").map((c) => c.body));
      open = "P"; await loadFlows(); await until(() => project.id === "P" && has(t("home.save"))); res.push(has("client")); done(res);""")
    assert out == [True, False, True, [{"url": "http://clientb.test/"}], False]


@pytest.mark.parametrize("stored, target, first", [
    ({"bw-target": {"url": "http://a.test/", "project": "P"}}, True, True), ({"bw-target": {"url": "http://a.test/", "project": "O"}}, False, True),
    ({"bw-target": "http://a.test/", "bw-home-skip": True}, False, True),           # an older version did not say whose they are
    ({"bw-home-skip": "P"}, False, False), ({"bw-home-skip": "O"}, False, True)])
def test_what_start_keeps_counts_for_its_own_project_only(stored, target, first):
    """Shared storage: what another window has just stored for the new project is used, not deleted."""
    out = _page(_START + f"""for (const [k, v] of Object.entries({json.dumps(stored)})) store[k] = JSON.stringify(v); const was = JSON.stringify(store);
      project.id = null; ui(); await until(shown); done([has("http://a.test/"), has(t("home.s1")), JSON.stringify(store) === was]);""")
    assert out == [target, first, True]


# -- more on opening, saving, the report and the ids -----------------------------------------------------------------------

def test_a_locked_or_full_database_is_not_called_a_damaged_file(api, conn, monkeypatch):
    _flow(conn)
    _save(api, "good")
    project.open_project("good")            # every table is there: nothing left to create
    real = db.connect

    def impatient(*args, **kw):
        c = real(*args, **kw)
        c.execute("PRAGMA busy_timeout=0")
        return c
    monkeypatch.setattr(db, "connect", impatient)
    open_ = lambda lang: api.post("/api/project/open", json={"name": "good"}, headers={"accept-language": lang})  # noqa: E731
    conn.execute("BEGIN IMMEDIATE")
    try:
        r, tr = open_("en"), open_("tr")
    finally:
        conn.execute("ROLLBACK")
    assert r.status_code == 409 and "locked" in r.json()["detail"] and "Nothing was changed" in r.json()["detail"] and "damaged" not in r.json()["detail"]
    assert tr.status_code == 409 and "Hiçbir şey" in tr.json()["detail"] and "hasarlı" not in tr.json()["detail"]

    def full(c):
        exc = sqlite3.OperationalError("database or disk is full")
        exc.sqlite_errorcode = sqlite3.SQLITE_FULL
        raise exc
    with monkeypatch.context() as m:
        m.setattr(project, "clear_all", full)
        r = open_("en")
    assert r.status_code == 409 and "disk is full" in r.json()["detail"] and "damaged" not in r.json()["detail"]
    assert _flows(api) == ["/"] and open_("en").status_code == 200


def test_text_in_a_file_that_is_not_utf8_is_the_files_fault(api, conn):
    _save(api, "p")
    c = sqlite3.connect(project._path("p"))
    c.execute("INSERT INTO project_meta (key, value) VALUES ('x', CAST(x'ff' AS TEXT))")
    c.commit()
    c.close()
    r = api.post("/api/project/open", json={"name": "p"}, headers={"accept-language": "en"})
    assert r.status_code == 400 and "damaged" in r.json()["detail"]


def test_a_change_during_a_save_that_fails_is_saved_too():
    out = _page(_ENGINE + """const was = engine, [slow, go] = later(); let n = 0;
      engine = async (m, u, b) => { if (m === "PUT" && !n++) { await slow; throw new TypeError("Failed to fetch"); } return was(m, u, b); };
      const p = repSave(); $("#rep-raw").value = "later"; await repSave(); go(); await p; const ok = [n, raws(), $("#rep-save-state").textContent, rep.saving];
      engine = (m) => { if (m === "PUT") throw new TypeError("Failed to fetch"); }; await repSave(); done([...ok, $("#rep-save-state").textContent.slice(0, 1), rep.saving]);""")
    assert out == [2, ["later", "two"], "", False, "⚠", False]


def test_a_tab_that_waits_for_its_answer_is_not_closed_by_another_window():
    out = _page(_ENGINE + """const [slow, go] = later(), was = engine; engine = (m, u, b) => u === "/api/repeater/send" ? slow : was(m, u, b);
      const p = sendRepeater(); other(db.tabs.filter((x) => x.raw !== "one")); await repSave(); const during = raws().sort();
      go({ ...flow(1), sent_raw: "S" }); await p; await repSave(); const tab = db.tabs.find((x) => x.raw === "one"), res = [during, tab && tab.sent, "sending" in (tab || {})];
      other(db.tabs.filter((x) => x.raw !== "one")); await repSave(); done([...res, raws()]);""")
    assert out == [["one", "two"], "S", False, ["two"]]         # answered and saved: closed there is closed here again


def test_the_report_keeps_the_lines_of_a_detail(conn):
    _issue(conn, _flow(conn), detail=f"line <one>\r\nline two\tx{RLO}")
    html = project.report_html(conn, "en", include_requests=False)
    assert "line &lt;one&gt;\nline two\tx\\u202e</div>" in html


@pytest.mark.parametrize("column, value, top", [
    ("proof", {"kind": "x", "flow_id": 11, "control_flow_id": 12}, 12), ("proof", {"original_flow_id": 3, "true_flow_ids": [4, 21], "marker": "99"}, 21),
    ("retests", [{"replay_flow_ids": [30], "at": 1700000000}], 30), ("proof", {"flow_id": "x", "true_flow_ids": None}, 7)])
def test_new_flows_stay_clear_of_the_flows_a_proof_names(conn, column, value, top):
    conn.execute(f"INSERT INTO agent_findings (token_id, title, flow_ids, {column}, created_at, updated_at) VALUES ('t', 'x', '[7]', ?, 1, 1)", (json.dumps(value),))
    project.save("p")
    project.open_project("p")
    assert _flow(conn) == top + 1
