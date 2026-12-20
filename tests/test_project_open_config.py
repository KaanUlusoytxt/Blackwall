"""Opening a project whose stored config is broken is refused BEFORE anything changes. The config was parsed
after the tables were committed, so ``{not json`` or a wrong type left History from the new project and the
scope (config) of the old one."""
from __future__ import annotations

import json
import sqlite3

import pytest

from blackwall import config, db, project


@pytest.fixture
def projdir(tmp_path, monkeypatch):
    monkeypatch.setattr(project, "PROJECT_DIR", tmp_path / "projects")
    before = dict(config.load())
    db.init_db()
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()
    yield
    config.save(before)
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()


def _flow(host: str) -> None:
    conn = db.connect()
    try:
        db.insert_flow(conn, source="proxy", method="GET", scheme="https", host=host, port=443, path="/",
                       url=f"https://{host}/", http_version="HTTP/1.1", req_headers=[], req_body=None)
        conn.commit()
    finally:
        conn.close()


def _hosts() -> list[str]:
    conn = db.connect()
    try:
        return [r[0] for r in conn.execute("SELECT host FROM flows ORDER BY id")]
    finally:
        conn.close()


def _make(name: str, cfg_text: str) -> None:
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["project.example"], excluded_hosts=[]))
    _flow("project.example")
    project.save(name)
    c = sqlite3.connect(project._path(name))
    c.execute("INSERT OR REPLACE INTO project_meta (key, value) VALUES ('config', ?)", (cfg_text,))
    c.commit()
    c.close()


BAD = [
    pytest.param("{not json", id="not-json"),
    pytest.param('"just a string"', id="string"),
    pytest.param("[1, 2]", id="list"),
    pytest.param(json.dumps({"scope_enabled": True, "allowed_hosts": ["a.example"], "excluded_hosts": 5,
                             "session": [], "match_replace": {"a": 1}}), id="wrong-types"),
]


@pytest.mark.parametrize("cfg_text", BAD)
def test_broken_project_config_changes_nothing(projdir, cfg_text):
    _make("broken", cfg_text)
    # the live state the user has now: another scope, another History
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["live.example"], excluded_hosts=[]))
    _flow("live.example")
    live_cfg = json.dumps(config.load(), sort_keys=True)
    with pytest.raises(ValueError, match="config"):
        project.open_project("broken")
    assert _hosts() == ["live.example"]
    assert json.dumps(config.load(), sort_keys=True) == live_cfg


def test_good_project_still_opens(projdir):
    _make("good", json.dumps({"scope_enabled": True, "allowed_hosts": ["project.example"], "excluded_hosts": []}))
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["live.example"], excluded_hosts=[]))
    out = project.open_project("good")
    assert out["rows"]["flows"] == 1 and _hosts() == ["project.example"]
    assert config.load()["allowed_hosts"] == ["project.example"]


def test_api_answers_400_for_a_broken_project(projdir, api):
    _make("broken2", "{not json")
    r = api.post("/api/project/open", json={"name": "broken2"})
    assert r.status_code == 400
