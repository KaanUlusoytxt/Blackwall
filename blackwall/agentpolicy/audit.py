"""The audit log: the ``agent_audit`` table of the current project database."""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Optional

from blackwall import db
from blackwall.agentpolicy.base import clean_text
from blackwall.agentpolicy.masking import redact
from blackwall.agentpolicy.runs import current


def audit_extra(tool: str, what: str, sent: int, refused: Optional[str] = None) -> None:
    """One audit row for the extra requests ``charge_extra`` charged for one piece of work (one macro run)."""
    cur = current.get()
    if cur is None or not (sent or refused):
        return
    key, label = cur
    _audit_insert({"ts": time.time(), "run_id": label or key, "tool": tool, "method": "-", "path": "-",
                   "summary": {"macro": clean_text(what, 80), "token": key},
                   "decision": "blocked-budget" if refused else "allowed", "reason": refused,
                   "requests": sent, "status": None})


def audit_host(connect: str, foreign: Optional[str], refused: Optional[str],
               pieces: Optional[list] = None) -> None:
    """One audit row for a name an agent request addressed beyond its dialled host (``hostguard``): a foreign name
    sent under allow_foreign_host (decision ``allowed``, ``summary.foreign_host``), or a refusal at send time
    (``blocked-scope``). Called once per (connect host, name) per agent call. ``pieces``: for a malformed value,
    the name-like pieces in it."""
    cur = current.get()
    if cur is None:
        return
    key, label = cur
    summ = {"connect": clean_text(connect, 120), "token": key}
    if foreign is not None:
        summ["foreign_host"] = clean_text(foreign, 300)     # hostguard.value_key: whole value or prefix + digest
    if pieces:
        summ["pieces"] = [clean_text(p, 80) for p in pieces[:20]]     # the names a server could read out of it
    _audit_insert({"ts": time.time(), "run_id": label or key, "tool": "host_header", "method": "-", "path": "-",
                   "summary": summ, "decision": "blocked-scope" if refused else "allowed",
                   "reason": redact(refused, 300) if refused else None, "requests": 0, "status": None})


def audit_replays(key: str, label: str, finding_id: int, kind: str, passed: bool, sent: int, approval_id=None,
                  verdict: Optional[str] = None) -> None:
    """One audit row for the replays a verification (or, with ``verdict``, a retest) actually sent. When another
    project was opened meanwhile, the row does not name the finding: its number is another finding's there."""
    from blackwall import project
    gone = project.changed()
    _audit_insert({"ts": time.time(), "run_id": label or key, "tool": "proof_replay", "method": "POST",
                   "path": f"/api/agent/findings/{'-' if gone else finding_id}/{'retest' if verdict else 'verify'}",
                   "summary": {**({"project_changed": True} if gone else {"finding": finding_id}), "proof_kind": kind, "passed": passed, "token": key,
                               **({"retest": verdict} if verdict else {})},
                   "decision": "allowed", "requests": sent, "approval_id": approval_id, "status": 200})


AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    run_id      TEXT NOT NULL,
    tool        TEXT NOT NULL,
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    summary     TEXT NOT NULL,       -- JSON, redacted
    decision    TEXT NOT NULL,       -- allowed | blocked-scope | blocked-budget | pending | denied
    reason      TEXT,
    requests    INTEGER NOT NULL DEFAULT 0,   -- target requests charged to the budget
    approval_id TEXT,
    status      INTEGER              -- HTTP status the engine answered
);
CREATE INDEX IF NOT EXISTS idx_agent_audit_run ON agent_audit (run_id, id);
"""


_schema_ready: set[str] = set()


def _ensure_schema(conn, force: bool = False) -> None:
    """Create the audit table once per database file (not on every insert)."""
    key = str(db.DB_PATH)
    if force or key not in _schema_ready:
        conn.executescript(AUDIT_SCHEMA)
        _schema_ready.add(key)


def _audit_insert(row: dict) -> int:
    conn = db.connect()
    try:
        try:
            _ensure_schema(conn)
            return _insert_row(conn, row)
        except sqlite3.OperationalError:          # the table vanished (new / replaced database): create and retry
            _ensure_schema(conn, force=True)
            return _insert_row(conn, row)
    finally:
        conn.close()


def _insert_row(conn, row: dict) -> int:
    cur = conn.execute(
        "INSERT INTO agent_audit (ts, run_id, tool, method, path, summary, decision, reason, requests,"
        " approval_id, status) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (row["ts"], row["run_id"], row["tool"], row["method"], row["path"],
         json.dumps(row["summary"], ensure_ascii=False), row["decision"], row.get("reason"),
         row.get("requests", 0), row.get("approval_id"), row.get("status")))
    return cur.lastrowid


def _audit_update(row_id: int, decision: str, reason: Optional[str], status_code: int, requests: int) -> None:
    conn = db.connect()
    try:
        conn.execute("UPDATE agent_audit SET decision=?, reason=?, status=?, requests=? WHERE id=?",
                     (decision, reason, status_code, requests, row_id))
    finally:
        conn.close()


def audit_rows(limit: int = 200, run_id: Optional[str] = None, decision: Optional[str] = None,
               after_id: int = 0) -> list[dict]:
    conn = db.connect()
    try:
        _ensure_schema(conn)
        q, args = "SELECT * FROM agent_audit WHERE id > ?", [after_id]
        if run_id:
            q += " AND run_id = ?"
            args.append(run_id)
        if decision:
            q += " AND decision = ?"
            args.append(decision)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(limit, 10000)))
        rows = [dict(r) for r in conn.execute(q, args)]
    finally:
        conn.close()
    for r in rows:
        try:
            r["summary"] = json.loads(r["summary"])
        except ValueError:
            pass
    return rows
