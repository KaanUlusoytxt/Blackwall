"""Proven findings: the ENGINE re-runs the proof an agent claims for a finding (docs/plans/proof.md).

A finding an agent reports is a *candidate* until this module has reproduced its proof with the engine's own
re-send path (``POST /api/repeater/send``: the replays land in History with source ``proof``). Four kinds:

``replay_marker``  flow_id, marker, regex?, control_flow_id?   the request is re-sent twice, the marker is in both
                                                                responses (and not in the control flow's replay)
``oast``           flow_id, oast_id                            after one re-send the running OAST session records a
                                                                new interaction containing oast_id (poll <= 20 s)
``timing``         flow_id, baseline_flow_id, min_delay_s      3x alternately; min(payload) - max(baseline) >= 0.8 * delay
``differential``   true_flow_id, false_flow_id                 2x each; each side stable, the two sides differ

Everything is bounded: a per-request timeout, a fixed number of replays per kind, a total time cap. The result is
``{passed, reason, replay_flow_ids}`` with a specific reason. Also here: the ``agent_findings`` table.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import time
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from blackwall import agentpolicy, db

KINDS = ("replay_marker", "oast", "timing", "differential")
TOTAL_CAP_S = 60.0          # all replays of one verification
REQUEST_TIMEOUT_S = 15.0    # one replay
OAST_WAIT_S = 20.0
MAX_MARKER = 300
MAX_DELAY_S = 20.0
MAX_BODY = 2_000_000        # response bytes looked at for a marker
REPLAYS = {"replay_marker": 2, "oast": 1, "timing": 6, "differential": 4}   # control flow adds one to replay_marker


class ProofError(ValueError):
    """The proof (or the finding) is malformed: HTTP 400 with this reason."""


class Stop(Exception):
    """A replay could not run (time cap, ...): the finding stays a candidate with this reason."""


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
        conn.executescript(SCHEMA)
        _schema_ready.add(key)
    return conn


def _row(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("flow_ids", "proof", "proof_result"):
        try:
            d[k] = json.loads(d[k]) if d.get(k) else None
        except ValueError:
            d[k] = None
    if d["flow_ids"] is None:
        d["flow_ids"] = []
    return d


def insert(token_id: str, run_label: str, f: dict, status: str, proof_result: dict) -> int:
    now = time.time()
    conn = _connect()
    try:
        cur = conn.execute(
            "INSERT INTO agent_findings (token_id, run_label, title, vuln_class, host, url, flow_ids, evidence,"
            " impact, reproduction, confidence, status, proof, proof_result, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (token_id, run_label, f["title"], f["vuln_class"], f["host"], f["url"], json.dumps(f["flow_ids"]),
             f["evidence"], f.get("impact") or "", f.get("reproduction") or "", f["confidence"], status,
             json.dumps(f["proof"]) if f.get("proof") else None, json.dumps(proof_result), now, now))
        return cur.lastrowid
    finally:
        conn.close()


def get(finding_id: int) -> Optional[dict]:
    conn = _connect()
    try:
        r = conn.execute("SELECT * FROM agent_findings WHERE id = ?", (finding_id,)).fetchone()
    finally:
        conn.close()
    return _row(r) if r else None


def list_findings(token_id: Optional[str] = None, status: Optional[str] = None, limit: int = 500) -> list[dict]:
    q, args = "SELECT * FROM agent_findings WHERE 1=1", []
    if token_id:
        q += " AND token_id = ?"
        args.append(token_id)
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


def update_result(finding_id: int, status: str, proof_result: dict) -> None:
    conn = _connect()
    try:
        conn.execute("UPDATE agent_findings SET status=?, proof_result=?, updated_at=? WHERE id=?",
                     (status, json.dumps(proof_result), time.time(), finding_id))
    finally:
        conn.close()


def set_status(finding_id: int, status: str) -> None:
    conn = _connect()
    try:
        conn.execute("UPDATE agent_findings SET status=?, updated_at=? WHERE id=?", (status, time.time(), finding_id))
    finally:
        conn.close()


# -- validation ----------------------------------------------------------------------
def _flow_id(p: dict, key: str, required: bool = True) -> Optional[int]:
    v = p.get(key)
    if v is None:
        if required:
            raise ProofError(f"proof.{key} is required")
        return None
    if isinstance(v, bool) or not isinstance(v, int) or v < 1:
        raise ProofError(f"proof.{key} must be a flow id (positive integer)")
    return v


def normalize(proof: Any) -> dict:
    """The proof with every parameter checked for type and range. Raises ProofError."""
    if not isinstance(proof, dict):
        raise ProofError("proof must be an object with a 'kind'")
    kind = proof.get("kind")
    if kind not in KINDS:
        raise ProofError(f"proof.kind must be one of {', '.join(KINDS)}")
    out: dict = {"kind": kind}
    if kind == "replay_marker":
        out["flow_id"] = _flow_id(proof, "flow_id")
        marker = proof.get("marker")
        if not isinstance(marker, str) or not marker or len(marker) > MAX_MARKER:
            raise ProofError(f"proof.marker must be a non-empty string of at most {MAX_MARKER} characters")
        rx = proof.get("regex", False)
        if not isinstance(rx, bool):
            raise ProofError("proof.regex must be true or false")
        if rx:
            try:
                re.compile(marker)
            except re.error as exc:
                raise ProofError(f"proof.marker is not a valid regex: {exc}")
        out.update(marker=marker, regex=rx, control_flow_id=_flow_id(proof, "control_flow_id", False))
    elif kind == "oast":
        out["flow_id"] = _flow_id(proof, "flow_id")
        oid = proof.get("oast_id")
        if not isinstance(oid, str) or not re.fullmatch(r"[A-Za-z0-9._-]{6,120}", oid):
            raise ProofError("proof.oast_id must be the interaction id / subdomain (6-120 chars: letters, digits, . _ -)")
        out["oast_id"] = oid
    elif kind == "timing":
        out["flow_id"] = _flow_id(proof, "flow_id")
        out["baseline_flow_id"] = _flow_id(proof, "baseline_flow_id")
        d = proof.get("min_delay_s")
        if isinstance(d, bool) or not isinstance(d, (int, float)) or not 0 < d <= MAX_DELAY_S:
            raise ProofError(f"proof.min_delay_s must be a number in (0, {MAX_DELAY_S:g}]")
        out["min_delay_s"] = float(d)
    else:
        out["true_flow_id"] = _flow_id(proof, "true_flow_id")
        out["false_flow_id"] = _flow_id(proof, "false_flow_id")
    return out


def proof_flow_ids(proof: dict) -> list[int]:
    keys = ("flow_id", "control_flow_id", "baseline_flow_id", "true_flow_id", "false_flow_id")
    return list(dict.fromkeys(proof[k] for k in keys if proof.get(k)))


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def load_flows(ids: list[int]) -> dict[int, sqlite3.Row]:
    conn = db.connect()
    try:
        return {i: r for i in ids if (r := db.get_flow_raw(conn, i)) is not None}
    finally:
        conn.close()


def check_flows(ids: list[int], host: str, in_scope: Callable[[str], bool]) -> dict[int, sqlite3.Row]:
    """Every flow exists, is on the finding's host and that host is in scope. Raises ProofError."""
    if not host:
        raise ProofError("url must be an absolute http(s) URL with a host")
    if not in_scope(host):
        raise ProofError(f"host {host} is not in scope")
    rows = load_flows(ids)
    for i in ids:
        if i not in rows:
            raise ProofError(f"flow {i} does not exist")
        fh = str(rows[i]["host"]).lower()
        if fh != host:
            raise ProofError(f"flow {i} is on host {fh}, the finding is on {host}")
    return rows


def unsafe_flows(rows: dict[int, sqlite3.Row], ids: list[int]) -> list[int]:
    """Flows whose replay is state-changing under the agent policy (method, or a method-override header)."""
    out = []
    for i in ids:
        r = rows[i]
        try:
            headers = json.loads(r["req_headers"]) if r["req_headers"] else []
        except ValueError:
            headers = []
        if agentpolicy.method_is_unsafe(r["method"]) or agentpolicy.override_unsafe(headers):
            out.append(i)
    return out


def check_proof_flows(proof: dict, rows: dict[int, sqlite3.Row]) -> None:
    """Kind-specific checks against the stored flows. Raises ProofError."""
    if proof["kind"] == "oast":
        r = rows[proof["flow_id"]]
        hay = " ".join([str(r["url"]), str(r["req_headers"] or ""), (r["req_body"] or b"").decode("utf-8", "replace")]).lower()
        if proof["oast_id"].lower() not in hay:
            raise ProofError(f"proof.oast_id {proof['oast_id']} does not appear in the request of flow {proof['flow_id']}")


def planned_requests(proof: dict) -> int:
    n = REPLAYS[proof["kind"]]
    return n + (1 if proof.get("control_flow_id") else 0)


# -- replays -------------------------------------------------------------------------
class Replayer:
    """Re-sends stored flows through the engine's Repeater endpoint, keeps the evidence, enforces the time cap."""

    def __init__(self, rows: dict[int, sqlite3.Row], send: Optional[Callable] = None, total_cap: float = TOTAL_CAP_S):
        self.rows = rows
        self.send = send or _engine_send
        self.deadline = time.monotonic() + total_cap
        self.flow_ids: list[int] = []        # the replays' own flow ids (History), in order
        self.sent = 0

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def replay(self, flow_id: int, timeout: float = REQUEST_TIMEOUT_S) -> dict:
        left = self.remaining()
        if left < 1.0:
            raise Stop(f"time cap of {TOTAL_CAP_S:g} s reached before replay {self.sent + 1}")
        r = self.rows[flow_id]
        detail = self.send(r, min(timeout, left))
        self.sent += 1
        if detail.get("id"):
            self.flow_ids.append(int(detail["id"]))
        return detail


def _engine_send(row: sqlite3.Row, timeout: float) -> dict:
    """The stored request, sent by ``POST /api/repeater/send`` (same function, same scope / netguard rules),
    then relabelled in History (source ``proof``)."""
    from fastapi import HTTPException
    from blackwall.web import app as eng
    try:
        headers = [(str(k), str(v)) for k, v in (json.loads(row["req_headers"]) if row["req_headers"] else [])]
    except ValueError:
        headers = []
    body = row["req_body"]
    req = eng.RepeaterRequest(
        method=row["method"], url=row["url"], headers=headers,
        body_base64=base64.b64encode(body).decode("ascii") if body else None,
        verify_tls=False, follow_redirects=False, timeout=timeout)
    try:
        detail = eng.api_repeater_send(req)
    except HTTPException as exc:
        raise Stop(f"replay of flow {row['id']} refused: {exc.detail}")
    except Exception as exc:  # noqa: BLE001 — scope refusals etc. must not become a 500
        raise Stop(f"replay of flow {row['id']} failed: {type(exc).__name__}: {exc}")
    if detail.get("id"):
        conn = db.connect()
        try:
            conn.execute("UPDATE flows SET source='proof' WHERE id=?", (detail["id"],))
        finally:
            conn.close()
        detail["source"] = "proof"
    return detail


def _body(detail: dict) -> bytes:
    b = detail.get("resp_body") or {}
    if b.get("text") is not None:
        return b["text"].encode("utf-8", "replace")
    if b.get("base64"):
        try:
            return base64.b64decode(b["base64"])
        except ValueError:
            return b""
    return b""


def _haystack(detail: dict) -> str:
    head = "\n".join(f"{k}: {v}" for k, v in detail.get("resp_headers") or [])
    return head + "\n\n" + _body(detail)[:MAX_BODY].decode("utf-8", "replace")


def _failed(detail: dict) -> Optional[str]:
    if detail.get("status_code") is None:
        return detail.get("error") or "no response"
    return None


def _fail(reason: str, rp: Replayer) -> dict:
    return {"passed": False, "reason": reason, "replay_flow_ids": rp.flow_ids}


def _ok(reason: str, rp: Replayer) -> dict:
    return {"passed": True, "reason": reason, "replay_flow_ids": rp.flow_ids}


# -- the four proofs -----------------------------------------------------------------
def _has(marker: str, rx: bool, text: str) -> bool:
    return bool(re.search(marker, text)) if rx else marker in text


def _replay_marker(p: dict, rp: Replayer) -> dict:
    fid = p["flow_id"]
    for n in (1, 2):
        d = rp.replay(fid)
        if (err := _failed(d)):
            return _fail(f"replay {n} of flow {fid} got no response: {err}", rp)
        if not _has(p["marker"], p["regex"], _haystack(d)):
            return _fail(f"marker not found in replay {n} of flow {fid}", rp)
    cid = p.get("control_flow_id")
    if cid:
        d = rp.replay(cid)
        if (err := _failed(d)):
            return _fail(f"control replay of flow {cid} got no response: {err}", rp)
        if _has(p["marker"], p["regex"], _haystack(d)):
            return _fail(f"marker also found in the control flow {cid} replay: it does not depend on the payload", rp)
        return _ok(f"marker found in both replays of flow {fid} and absent from control flow {cid}", rp)
    return _ok(f"marker found in both replays of flow {fid}", rp)


def _oast_hit(oast_id: str, from_index: int) -> Optional[dict]:
    from blackwall.web import app as eng
    needle = oast_id.lower()
    for i in list(eng.OAST_STATE["interactions"])[from_index:]:
        hay = " ".join(str(i.get(k) or "") for k in ("full_id", "unique_id")).lower()
        if needle in hay:
            return i
    return None


def _oast(p: dict, rp: Replayer, wait_s: float = OAST_WAIT_S, poll_s: float = 0.5) -> dict:
    from blackwall.web import app as eng
    st = eng.OAST_STATE
    if st["client"] is None:
        return _fail("no active OAST session: start one in the OAST tab / check_oast first", rp)
    if not st["polling"]:
        return _fail("the OAST session is paused (not polling); resume it and verify again", rp)
    fid = p["flow_id"]
    before = len(st["interactions"])
    d = rp.replay(fid)
    if (err := _failed(d)):
        # the target may still have fired the callback before failing; keep waiting below
        note = f" (replay got no response: {err})"
    else:
        note = ""
    end = min(time.monotonic() + wait_s, rp.deadline)
    while True:
        hit = _oast_hit(p["oast_id"], before)
        if hit:
            return _ok(f"OAST interaction ({hit.get('protocol', '?')}) for {p['oast_id']} received after "
                       f"re-sending flow {fid}", rp)
        if time.monotonic() >= end:
            break
        time.sleep(poll_s)
    return _fail(f"no OAST interaction containing {p['oast_id']} within {wait_s:g} s of re-sending flow {fid}{note}", rp)


def _timing(p: dict, rp: Replayer) -> dict:
    fid, bid, delay = p["flow_id"], p["baseline_flow_id"], p["min_delay_s"]
    tmo = min(max(delay * 2 + 5, 10.0), 30.0)
    base, pay = [], []
    for n in (1, 2, 3):
        b = rp.replay(bid, tmo)
        if (err := _failed(b)):
            return _fail(f"baseline replay {n} of flow {bid} got no response: {err}", rp)
        base.append((b.get("duration_ms") or 0.0) / 1000.0)
        d = rp.replay(fid, tmo)
        # a payload request that times out is delay evidence, not a failure: its duration is what it took
        pay.append((d.get("duration_ms") or 0.0) / 1000.0)
        if d.get("status_code") is None and not d.get("error"):
            return _fail(f"payload replay {n} of flow {fid} got no response", rp)
    slow, fast = max(base), min(pay)
    if slow >= delay:
        return _fail(f"baseline too slow: flow {bid} took up to {slow:.2f} s, not below the claimed delay of {delay:g} s", rp)
    gap = fast - slow
    need = 0.8 * delay
    if gap < need:
        return _fail(f"payload not slow enough: fastest payload {fast:.2f} s - slowest baseline {slow:.2f} s = "
                     f"{gap:.2f} s, needs >= {need:.2f} s (0.8 x {delay:g} s)", rp)
    return _ok(f"fastest payload replay {fast:.2f} s vs slowest baseline {slow:.2f} s: +{gap:.2f} s "
               f"(needed >= {need:.2f} s)", rp)


def _sig(d: dict) -> tuple[Any, int, str]:
    body = _body(d)
    return d.get("status_code"), len(body), hashlib.sha256(body).hexdigest()


def _len_close(a: int, b: int, tol: float) -> bool:
    return abs(a - b) <= tol * max(a, b)


def _differential(p: dict, rp: Replayer) -> dict:
    tid, fid = p["true_flow_id"], p["false_flow_id"]
    sides: dict[str, list] = {"true": [], "false": []}
    for n in (1, 2):
        for side, flow in (("true", tid), ("false", fid)):
            d = rp.replay(flow)
            if (err := _failed(d)):
                return _fail(f"{side} replay {n} of flow {flow} got no response: {err}", rp)
            sides[side].append(_sig(d))
    for side, flow in (("true", tid), ("false", fid)):
        a, b = sides[side]
        if a[0] != b[0]:
            return _fail(f"{side} side unstable: flow {flow} answered {a[0]} then {b[0]}", rp)
        if not _len_close(a[1], b[1], 0.02):
            return _fail(f"{side} side unstable: flow {flow} body length {a[1]} then {b[1]} (more than 2 % apart)", rp)
    t, f = sides["true"][0], sides["false"][0]
    if t[0] != f[0]:
        return _ok(f"stable sides differ in status: {t[0]} (flow {tid}) vs {f[0]} (flow {fid})", rp)
    if not _len_close(t[1], f[1], 0.05):
        return _ok(f"stable sides differ in length: {t[1]} (flow {tid}) vs {f[1]} (flow {fid})", rp)
    if sides["true"][0][2] == sides["true"][1][2] and sides["false"][0][2] == sides["false"][1][2] and t[2] != f[2]:
        return _ok(f"stable sides differ in content (identical status, length {t[1]} vs {f[1]}, different body)", rp)
    return _fail(f"no difference: both sides answer {t[0]} with the same length (+-5 %) and content", rp)


_RUN = {"replay_marker": _replay_marker, "oast": _oast, "timing": _timing, "differential": _differential}


def run(proof: dict, rows: dict[int, sqlite3.Row], send: Optional[Callable] = None,
        total_cap: float = TOTAL_CAP_S) -> dict:
    """Execute a normalized proof against flows that were already checked. Returns
    {passed, reason, replay_flow_ids}; never raises for an expected failure (it is a candidate with a reason)."""
    rp = Replayer(rows, send, total_cap)
    try:
        res = _RUN[proof["kind"]](proof, rp)
    except Stop as exc:
        res = {"passed": False, "reason": str(exc), "replay_flow_ids": rp.flow_ids}
    res["requests_sent"] = rp.sent
    return res
