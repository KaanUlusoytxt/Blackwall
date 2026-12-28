"""State-changing agent requests ask by default (older settings files too); stored data is the owner's only."""
import json
import os
import sqlite3
import stat
from pathlib import Path

import pytest

from blackwall import agentpolicy, config, db, hunt, paths, project
from test_agent_policy import scope  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


def mode(p) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


@pytest.fixture
def home(tmp_path, monkeypatch):
    old = os.umask(0o022)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "blackwall.db")
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "blackwall_config.json")
    monkeypatch.setattr(config, "_cache", {"mtime": None, "data": None})
    monkeypatch.setattr(project, "PROJECT_DIR", tmp_path / "projects")
    yield tmp_path
    os.umask(old)


def unsafe() -> str:
    return config.load()["agent_policy"]["approval"]["unsafe_methods"]


def write(home: Path, data: dict) -> None:
    (home / "blackwall_config.json").write_text(json.dumps(data))


def test_a_new_install_asks(home):
    assert agentpolicy.normalize(None)["approval"]["unsafe_methods"] == "ask" and unsafe() == "ask"


def test_an_old_file_asks_and_a_later_allow_stays(home):
    write(home, {"allowed_hosts": ["a.test"], "agent_policy": {"budget": {"max_requests": 7},
                                                               "approval": {"unsafe_methods": "allow", "race": "allow"}}})
    p = config.load()["agent_policy"]
    assert p["approval"]["unsafe_methods"] == "ask"
    assert p["approval"]["race"] == "allow" and p["budget"]["max_requests"] == 7      # nothing else changes
    # saving something else keeps ask; the user's own allow is kept from then on
    config.update(lambda d: dict(d, allowed_hosts=["b.test"]))
    assert unsafe() == "ask"
    config.update(lambda d: dict(d, agent_policy={"approval": {"unsafe_methods": "allow"}}))
    config._cache.update(mtime=None, data=None)
    assert unsafe() == "allow"


@pytest.mark.parametrize("was", ["deny", "ask"])
def test_an_old_stricter_choice_stays(home, was):
    write(home, {"agent_policy": {"approval": {"unsafe_methods": was}}})
    assert unsafe() == was


@pytest.mark.parametrize("policy", [None, [], "x", {"approval": 3}, {"approval": {"unsafe_methods": 5}}])
def test_a_strange_old_policy_is_read_as_ask(home, policy):
    write(home, {"agent_policy": policy, "agent_policy_rev": "2"})
    assert unsafe() == "ask"


def test_the_database_and_its_side_files_are_private(home):
    db.init_db()
    c = db.connect()
    try:
        c.execute("CREATE TABLE t (a)")
        for s in ("", "-wal", "-shm"):
            assert mode(str(db.DB_PATH) + s) == 0o600
    finally:
        c.close()


def test_an_old_readable_database_is_fixed_and_keeps_its_rows(home):
    c = sqlite3.connect(db.DB_PATH)
    c.execute("CREATE TABLE old (a)")
    c.execute("INSERT INTO old VALUES (1)")
    c.commit()
    c.close()
    assert mode(db.DB_PATH) == 0o644
    db.init_db()
    c = db.connect()
    try:
        assert mode(db.DB_PATH) == 0o600 and c.execute("SELECT a FROM old").fetchone()[0] == 1
    finally:
        c.close()


def test_opening_a_second_connection_keeps_the_locks_of_the_first(home):
    """A second descriptor of the database, closed, would drop them (POSIX locks belong to the process)."""
    import subprocess
    import sys
    db.init_db()
    a = db.connect()
    try:
        a.execute("BEGIN IMMEDIATE")
        db.connect().close()
        r = subprocess.run([sys.executable, "-c", "import sqlite3,sys\nc=sqlite3.connect(sys.argv[1],timeout=0)\n"
                            "c.execute('BEGIN IMMEDIATE')", str(db.DB_PATH)], capture_output=True, text=True)
        assert r.returncode and "locked" in r.stderr
    finally:
        a.close()


def test_settings_projects_and_uploads_are_private(home):
    db.init_db()
    config.save({"allowed_hosts": ["a.test"]})
    assert mode(config.CONFIG_PATH) == 0o600
    os.chmod(config.CONFIG_PATH, 0o644)
    config.save({"allowed_hosts": ["b.test"]})
    assert mode(config.CONFIG_PATH) == 0o600
    project.save("one")
    f = project.PROJECT_DIR / "one.bwproj"
    assert mode(f) == 0o600 and mode(project.PROJECT_DIR) == 0o700
    project.import_file("two", f.read_bytes())
    assert mode(project.PROJECT_DIR / "two.bwproj") == 0o600


def test_start_fixes_what_an_older_version_left(home):
    (home / "projects").mkdir()
    (home / "exports").mkdir()
    old = [home / "blackwall_config.json", home / "projects" / "p.bwproj", home / "exports" / "blackwall-history-1.har"]
    other = home / "exports" / "mine.txt"
    for p in (*old, other):
        p.write_text("{}")
    project.make_files_private()
    assert [mode(p) for p in old] == [0o600] * 3 and mode(other) == 0o644


def test_write_private_replaces_a_readable_file(home):
    p = home / "x"
    p.write_text("a much longer old text")
    paths.write_private(p, b"new")
    assert p.read_bytes() == b"new" and mode(p) == 0o600


def test_hunt_says_that_changes_will_wait(monkeypatch, capsys):
    for m, said in (("ask", True), ("allow", False), ("deny", False)):
        monkeypatch.setattr(hunt.cage, "_engine_call", lambda *a, m=m: {"approval": {"unsafe_methods": m}})
        hunt._note_approvals("http://127.0.0.1:9", "t")
        assert ("wait for your approval" in capsys.readouterr().err) is said

    monkeypatch.setattr(hunt.cage, "_engine_call", lambda *a: {"approval": {"unsafe_methods": "allow", "race": "ask"}})
    hunt._note_approvals("http://127.0.0.1:9", "t")
    assert "races" in capsys.readouterr().err

    def down(*a):
        raise OSError("down")
    monkeypatch.setattr(hunt.cage, "_engine_call", down)
    hunt._note_approvals("http://127.0.0.1:9", "t")
    assert capsys.readouterr().err == ""


def test_a_link_to_a_database_that_is_not_there_yet(home):
    real = home / "disk2"
    real.mkdir()
    db.DB_PATH.symlink_to(real / "r.db")
    db.init_db()
    c = db.connect()
    try:
        c.execute("CREATE TABLE t (a)")
        for s in ("", "-wal", "-shm"):
            assert mode(str(real / "r.db") + s) == 0o600
            os.chmod(str(real / "r.db") + s, 0o644)
        db.init_db()                                            # the side files are found next to the real one
        for s in ("", "-wal", "-shm"):
            assert mode(str(real / "r.db") + s) == 0o600
    finally:
        c.close()


def test_a_database_that_cannot_be_created_is_still_a_database_error(home, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", home / "missing" / "x.db")
    with pytest.raises(sqlite3.OperationalError):
        db.connect()
    loop = home / "loop.db"
    loop.symlink_to(loop)
    monkeypatch.setattr(db, "DB_PATH", loop)
    with pytest.raises(sqlite3.OperationalError):
        db.connect()


def test_start_fixes_unfinished_saves_plugin_settings_and_the_browser_log(home, monkeypatch):
    from blackwall import plugins
    monkeypatch.setattr(plugins, "PLUGIN_DIR", home / "plugins")
    monkeypatch.setattr(paths, "data_dir", lambda: home)
    for d in ("projects", "exports", "plugins"):
        (home / d).mkdir()
    old = [home / "projects" / "x.tmp", home / "projects" / "x.upload", home / "plugins" / "request_signer.json",
           home / "browser.log", home / "browser.log.1"]
    for p in old:
        p.write_bytes(b"SQLite format 3\x00")
    # not Blackwall's: with --db ~/x.db these directories can be the user's own
    link_target = home / "elsewhere.har"
    theirs = [home / "projects" / "notes.tmp", home / "plugins" / "team.json", link_target]
    for p in theirs:
        p.write_text("{}")
    (home / "exports" / "blackwall-history-2.har").symlink_to(link_target)
    (home / "exports" / "blackwall-report-dir").mkdir()
    dirs = [home / "projects", home / "exports", home / "plugins", home / "exports" / "blackwall-report-dir"]
    project.make_files_private()
    assert [mode(p) for p in old] == [0o600] * len(old)
    assert [mode(p) for p in theirs] == [0o644] * 3 and [mode(p) for p in dirs] == [0o755] * 4


def test_the_browser_log_is_private(home):
    from blackwall import browser
    log = home / "browser.log"
    log.write_text("old\n")
    proc, _ = browser._launch(["/bin/true", "http://a.test/?token=1"], log)
    proc.wait(5)
    assert mode(log) == 0o600 and log.read_text().startswith("old\n")


def test_the_upgrade_is_told_once(home, caplog, monkeypatch):
    monkeypatch.setattr(config, "_upgrade_told", False)
    write(home, {"agent_policy": {"approval": {"unsafe_methods": "allow"}}})
    for _ in range(2):
        config._cache.update(mtime=None, data=None)
        config.load()
    assert caplog.text.count("agent_policy_rev") == 1


def test_a_target_out_of_scope_is_refused_not_asked(agent_api, scope):
    """(fixtures of test_agent_policy) With ``ask`` a human was asked to approve what the scope refuses anyway."""
    for body in ({"method": "DELETE", "url": "http://evil.example/x"},
                 {"raw": "DELETE / HTTP/1.1\nHost: evil.example\nHost: b\n\n", "target": "http://evil.example"}):
        r = agent_api.post("/api/repeater/send", json=body)
        assert r.status_code == 403 and "evil.example" in r.json()["detail"], r.text
    assert agent_api.human.get("/api/agent/approvals").json()["approvals"] == []
    assert agent_api.human.get("/api/agent/audit").json()["audit"][0]["decision"] == "blocked-scope"
    r = agent_api.post("/api/repeater/send", json={"method": "DELETE", "url": scope.origin + "/x"})
    assert r.status_code == 428 and scope.requests == []


@pytest.fixture
def scope_v6(agent_api):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["2001:db8::5", "*.ok.test"]))
    yield
    config.save(before)


@pytest.mark.parametrize("path, body", [
    ("/api/repeater/send", {"method": "DELETE", "url": "http://[2001:db8::5]/x"}),
    ("/api/repeater/send", {"raw": "DELETE /x HTTP/1.1\nHost: a.ok.test\nHost: b.ok.test\n\n", "target": "http://[2001:db8::5]:81"}),
    ("/api/race/run", {"host": "2001:db8::5", "port": 80, "request": "GET / HTTP/1.1\nHost: a.ok.test\n\n", "count": 2}),
    ("/api/intruder/start", {"request_text": "DELETE /§a§ HTTP/1.1\nHost: a.ok.test\n\n", "scheme": "http",
                             "host": "2001:db8::5", "port": 80, "payload_sets": [["1"]]}),
])
def test_an_ipv6_target_in_scope_asks(agent_api, scope_v6, path, body):
    r = agent_api.post(path, json=body)
    assert r.status_code == 428, r.text
    assert "[2001:db8::5]:" in agent_api.human.get("/api/agent/approvals").json()["approvals"][0]["what"]


def test_a_mixed_probe_list_asks(agent_api, scope_v6):
    agent_api.human.post("/api/agent/policy", json={"approval": {"large_job_threshold": 50}})
    hosts = [f"out{i}.example" for i in range(20)] + [f"a{i}.ok.test" for i in range(60)]
    r = agent_api.post("/api/recon/probe", json={"hosts": hosts, "max_hosts": 80})
    assert r.status_code == 428, r.text


def test_the_refusal_says_when_no_scope_is_defined(agent_api):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=False, allowed_hosts=[]))
    try:
        r = agent_api.post("/api/repeater/send", json={"method": "DELETE", "url": "http://ok.test/"})
        assert r.status_code == 403 and "need a defined scope" in r.json()["detail"]
    finally:
        config.save(before)
