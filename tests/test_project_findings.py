"""Agent findings belong to the project: a new project starts empty, save/open carries them, and a project
file saved before the table existed opens with an empty list (no rows left over from the previous project)."""
from __future__ import annotations

import sqlite3
import uuid

from blackwall import project, proof

FINDING = {"title": "Reflected XSS in q", "vuln_class": "xss", "host": "program-a.example",
           "url": "http://program-a.example/search?q=x", "flow_ids": [3, 7], "evidence": "marker echoed",
           "impact": "script runs", "reproduction": "open the URL", "confidence": "high",
           "proof": {"kind": "replay_marker", "flow_id": 3, "control_flow_id": 7, "marker": "bwmark123"}}
FIELDS = ("token_id", "run_label", "title", "vuln_class", "host", "url", "flow_ids", "evidence", "impact",
          "reproduction", "confidence", "status", "proof", "proof_result", "created_at", "updated_at")


def _listed(api) -> list[dict]:
    r = api.get("/api/agent/findings")
    assert r.status_code == 200, r.text
    d = r.json()
    return d["findings"] if isinstance(d, dict) else d


def test_findings_travel_with_the_project(api):
    name = f"pf-{uuid.uuid4().hex[:8]}"
    assert api.post("/api/project/new", json={"keep_config": True}).status_code == 200
    fid = proof.insert("tok-a", "run-1", FINDING, "proven", {"passed": True, "reason": "ok", "replay_flow_ids": [9]})
    before = proof.get(fid)
    try:
        assert api.post("/api/project/save", json={"name": name}).status_code == 200
        assert api.post("/api/project/new", json={"keep_config": True}).status_code == 200
        assert proof.list_findings() == []
        assert _listed(api) == []
        assert api.post("/api/project/open", json={"name": name}).status_code == 200
        after = proof.get(fid)
        assert after is not None
        assert {k: after[k] for k in FIELDS} == {k: before[k] for k in FIELDS}
        assert [f["id"] for f in proof.list_findings()] == [fid]
    finally:
        api.delete(f"/api/project/{name}")
        api.post("/api/project/new", json={"keep_config": True})


def test_project_saved_without_the_table_opens_empty(api):
    name = f"pf-old-{uuid.uuid4().hex[:8]}"
    assert api.post("/api/project/new", json={"keep_config": True}).status_code == 200
    try:
        assert api.post("/api/project/save", json={"name": name}).status_code == 200
        path = project._path(name)
        c = sqlite3.connect(str(path))          # make it look like a file from before agent_findings was saved
        c.execute("DROP TABLE agent_findings")
        c.commit()
        c.close()
        proof.insert("tok-b", "", FINDING, "proven", {"passed": True, "reason": "ok", "replay_flow_ids": []})
        assert len(proof.list_findings()) == 1
        r = api.post("/api/project/open", json={"name": name})
        assert r.status_code == 200, r.text
        assert proof.list_findings() == []
        assert _listed(api) == []
        # the table is still usable afterwards
        assert proof.get(proof.insert("tok-b", "", FINDING, "candidate", {"passed": False, "reason": "x",
                                                                          "replay_flow_ids": []}))
    finally:
        api.delete(f"/api/project/{name}")
        api.post("/api/project/new", json={"keep_config": True})
