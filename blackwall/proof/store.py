"""The ``agent_findings`` table: its schema and migration, and every read and write of a finding."""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Optional

from blackwall import db
from blackwall.proof.base import MAX_RETEST_HISTORY

# -- the table -----------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id     TEXT NOT NULL,
    run_label    TEXT NOT NULL DEFAULT '',
    title        TEXT NOT NULL,
    vuln_class   TEXT NOT NULL DEFAULT '',
    host         TEXT NOT NULL DEFAULT '',
    url          TEXT NOT NULL DEFAULT '',
    flow_ids     TEXT NOT NULL DEFAULT '[]',     -- JSON [int]
    evidence     TEXT NOT NULL DEFAULT '',
    impact       TEXT NOT NULL DEFAULT '',
    reproduction TEXT NOT NULL DEFAULT '',
    confidence   TEXT NOT NULL DEFAULT 'medium',
    status       TEXT NOT NULL DEFAULT 'candidate',   -- proven | candidate | false_positive
    proof        TEXT,                                -- JSON, what the agent claimed
    proof_result TEXT,                                -- JSON {passed, reason, replay_flow_ids}
    retests      TEXT,                                -- JSON [{at, verdict, reason, ...}], oldest first
    created_at   REAL NOT NULL,
    updated_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_findings_token ON agent_findings (token_id, id);
"""
_schema_ready: set[str] = set()


def _connect() -> sqlite3.Connection:
    conn = db.connect()
    key = str(db.DB_PATH)
    if key not in _schema_ready:
        init(conn)
        _schema_ready.add(key)
    return conn


def init(conn) -> None:
    """Create the table on an open connection (projects clear, save and restore it with the other tables). A table
    from before retests gets the column (idempotent; its rows have no retest history)."""
    conn.executescript(SCHEMA)
    def missing() -> bool:
        return "retests" not in {r[1] for r in conn.execute("PRAGMA table_info(agent_findings)")}
    if missing():
        conn.execute("BEGIN IMMEDIATE")          # another connection may be adding it right now: wait, then look again
        try:
            if missing():
                conn.execute("ALTER TABLE agent_findings ADD COLUMN retests TEXT")
        finally:
            conn.execute("COMMIT")


def _row(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("flow_ids", "proof", "proof_result", "retests"):
        try:
            d[k] = json.loads(d[k]) if d.get(k) else None
        except ValueError:
            d[k] = None
    if d["flow_ids"] is None:
        d["flow_ids"] = []
    d["retests"] = [e for e in d["retests"] if isinstance(e, dict)] if isinstance(d.get("retests"), list) else []
    return d


def insert(token_id: str, run_label: str, f: dict, status: str, proof_result: dict,
           since: Optional[int] = None) -> Optional[int]:
    """The new finding's id. None: not stored, another project was opened after ``since`` (``project.begun()`` of the
    call that checked its flows; not given: nothing to compare)."""
    from blackwall import project
    now = time.time()
    conn = _connect()
    try:
        with project.storing(conn, project.generation() if since is None else since) as same:
            cur = conn.execute(
                "INSERT INTO agent_findings (token_id, run_label, title, vuln_class, host, url, flow_ids, evidence,"
                " impact, reproduction, confidence, status, proof, proof_result, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (token_id, run_label, f["title"], f["vuln_class"], f["host"], f["url"], json.dumps(f["flow_ids"]),
                 f["evidence"], f.get("impact") or "", f.get("reproduction") or "", f["confidence"], status,
                 json.dumps(f["proof"]) if f.get("proof") else None, json.dumps(proof_result), now, now))
        return cur.lastrowid if same else None
    finally:
        conn.close()


def get(finding_id: int) -> Optional[dict]:
    conn = _connect()
    try:
        r = conn.execute("SELECT * FROM agent_findings WHERE id = ?", (finding_id,)).fetchone()
    finally:
        conn.close()
    return _row(r) if r else None


def count_for(token_id: str, run_label: Optional[str] = None) -> int:
    """Findings of a token; for a SHARED token (one id across every run) pass the run label to count that run only."""
    q, args = "SELECT COUNT(*) FROM agent_findings WHERE token_id = ?", [token_id]
    if run_label is not None:
        q += " AND run_label = ?"
        args.append(run_label)
    conn = _connect()
    try:
        return int(conn.execute(q, args).fetchone()[0])
    finally:
        conn.close()


def list_findings(token_id: Optional[str] = None, status: Optional[str] = None, limit: int = 500,
                  run_labels: Optional[list[str]] = None) -> list[dict]:
    q, args = "SELECT * FROM agent_findings WHERE 1=1", []
    if token_id:
        q += " AND token_id = ?"
        args.append(token_id)
    if run_labels:
        q += f" AND run_label IN ({','.join('?' * len(run_labels))})"
        args += run_labels
    if status:
        q += " AND status = ?"
        args.append(status)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(limit, 2000)))
    conn = _connect()
    try:
        return [_row(r) for r in conn.execute(q, args)]
    finally:
        conn.close()


# After a project switch the ids start again: a result is only written while the row is still the finding it is for.
_SAME = "id=? AND created_at=? AND token_id=?"


def _identity(f: dict) -> tuple:
    return f["id"], f["created_at"], f["token_id"]


def update_result(f: dict, status: str, proof_result: dict) -> bool:
    """Store the result for finding ``f`` (as ``get`` gave it). False when it is no longer in the database, or another
    project was opened meanwhile (``project.bound``): the same file opened again has the same row."""
    from blackwall import project
    conn = _connect()
    try:
        # a human's false_positive is never overwritten (a background verification may finish after it); the result is
        # stored all the same: reopening the finding restores its status from it
        with project.storing(conn) as same:
            cur = conn.execute("UPDATE agent_findings SET status=CASE WHEN status='false_positive' THEN status ELSE ? END, "
                               f"proof_result=?, updated_at=? WHERE {_SAME}",
                               (status, json.dumps(proof_result), time.time(), *_identity(f)))
        return same and cur.rowcount == 1
    finally:
        conn.close()


def fail_stale_verifying(conn: Optional[sqlite3.Connection] = None) -> int:
    """Engine startup, or a project that is being opened (``conn``: its open transaction): a ``verifying`` row whose
    thread died with the process that saved it gets the reason "interrupted" (its status stays: candidate, or a
    human's false_positive). One that was proven before (``previous``) gets that result back: an interruption says
    nothing about the proof. Returns how many rows changed."""
    own = conn is None
    if own:
        conn = _connect()
    try:
        n = 0
        for r in conn.execute("SELECT id, proof_result FROM agent_findings "
                              "WHERE proof_result LIKE '%\"verifying\"%'").fetchall():
            try:
                pr = json.loads(r["proof_result"] or "{}")
            except ValueError:
                continue
            if pr.get("state") != "verifying":
                continue
            new = {"passed": False, "reason": "interrupted: the engine stopped while this proof was being verified; "
                   "call verify_finding again", "replay_flow_ids": [], "attempts": pr.get("attempts", 1)}
            old = pr.get("previous")
            if isinstance(old, dict) and old.get("passed"):
                new = old | {"attempts": pr.get("attempts", 1)}
                conn.execute("UPDATE agent_findings SET status='proven' WHERE id=? AND status!='false_positive'", (r["id"],))
            conn.execute("UPDATE agent_findings SET proof_result=?, updated_at=? WHERE id=?",
                         (json.dumps(new), time.time(), r["id"]))
            n += 1
        return n
    finally:
        if own:
            conn.close()


def add_retest(f: dict, entry: dict) -> bool:
    """Append one retest to the history of finding ``f`` (as ``get`` gave it; the newest ``MAX_RETEST_HISTORY`` are
    kept). Touches nothing else: the status, the proof result and ``updated_at`` stay those of the proof. False when
    the finding is no longer in the database, or another project was opened meanwhile."""
    from blackwall import project
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            r = conn.execute(f"SELECT retests FROM agent_findings WHERE {_SAME}", _identity(f)).fetchone()
            if r is None or project.changed():
                conn.execute("ROLLBACK")
                return False
            try:
                hist = json.loads(r["retests"]) if r["retests"] else []
            except ValueError:
                hist = []
            hist = (hist if isinstance(hist, list) else []) + [entry]
            conn.execute("UPDATE agent_findings SET retests=? WHERE id=?",
                         (json.dumps(hist[-MAX_RETEST_HISTORY:]), f["id"]))
            conn.execute("COMMIT")
            return True
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def set_status(finding_id: int, status: str) -> None:
    conn = _connect()
    try:
        conn.execute("UPDATE agent_findings SET status=?, updated_at=? WHERE id=?", (status, time.time(), finding_id))
    finally:
        conn.close()
