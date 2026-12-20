"""Proven findings: the ENGINE re-runs the proof an agent claims for a finding (docs/plans/proof.md).

A finding an agent reports is a *candidate* until this module has reproduced its proof with the engine's own
re-send path (``POST /api/repeater/send``: the replays land in History with source ``proof``). Five kinds:

``replay_marker``  flow_id, control_flow_id, marker, reflection?   access mode: the control is the SAME request with
                                                                    another identity and the same kind of answer;
                                                                    marker (plain text, >= 6 chars) in both exploit
                                                                    BODIES, in no control body, in no request.
                                                                    reflection (xss only): marker is the payload in
                                                                    the request, control = one parameter changed,
                                                                    verbatim in a text/html response
``oast``           flow_id, oast_id                                 the engine swaps oast_id for a FRESH label of the
                                                                    running OAST session and needs that label back
``timing``         flow_id, double_flow_id, baseline_flow_id,       the same request, ONE parameter value changed:
                   min_delay_s (1..8)                               d / 2d / none (values contain d, 2d); payload
                                                                    >= 0.8 d and double >= 1.6 d slower than the
                                                                    slowest baseline; a timeout is never a delay
``differential``   original_flow_id, true_flow_ids[2],              the same request, ONE parameter value changed to
                   false_flow_ids[2]                                four different values; same status everywhere;
                                                                    trues ~ original, falses alike and different
``state_change``   action_flow_id, control_action_flow_id,          reset? -> read -> control action -> read ->
                   check_flow_id, marker, reset_flow_id?            exploit action -> read -> read: the marker (a
                                                                    CONSEQUENCE, in no request) shows up only after
                                                                    the exploit, on a separate read of the same
                                                                    identity; the control differs in ONE parameter

Binding (every kind): the proof flows are bound to the finding URL (same scheme/host/port/path as the primary flow)
and to each other (same method, same parameter NAMES, headers; see the kind). Agents may only use flows their own
token AND run sent with send_request / run_intruder. Everything is
bounded: a per-request timeout, a fixed number of replays per kind, a total time cap, a concurrency slot. The result is
``{passed, reason, replay_flow_ids}`` with a specific reason. Also here: the ``agent_findings`` table.
"""
from __future__ import annotations

import base64
import codecs
import contextlib
import hashlib
import html
import json
import os
import random
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus, urlsplit

from blackwall import active, agentpolicy, db

KINDS = ("replay_marker", "oast", "timing", "differential", "state_change")
TOTAL_CAP_S = 60.0          # all replays of one verification (timing: see cap_for)
REQUEST_TIMEOUT_S = 15.0    # one replay (timing: 2 d + 5)
OAST_WAIT_S = 20.0
MIN_MARKER = 6
MAX_MARKER = 300
MIN_DELAY_S = 1.0
MAX_DELAY_S = 8.0
MAX_BODY = 2_000_000        # response bytes looked at for a marker
MAX_FINDINGS_PER_TOKEN = 100
MAX_VERIFICATIONS = 3       # replaying verifications per finding (the record counts as the first), agents only
MAX_PARALLEL_ENGINE = 4
MAX_RETESTS = 3             # replaying retests per finding for an agent (a human is not limited)
MAX_RETEST_HISTORY = 50     # retest entries kept per finding (oldest dropped)
REFLECTION_CHARS = "<>\"'"


class ProofError(ValueError):
    """The proof (or the finding) is malformed: HTTP 400 with this reason."""


class Stop(Exception):
    """A replay could not run (time cap, ...): the finding stays a candidate with this reason."""


class Busy(Exception):
    """Too many verifications are running (per token / engine-wide)."""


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
    if "retests" not in {r[1] for r in conn.execute("PRAGMA table_info(agent_findings)")}:
        conn.execute("ALTER TABLE agent_findings ADD COLUMN retests TEXT")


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


def update_result(finding_id: int, status: str, proof_result: dict) -> None:
    conn = _connect()
    try:
        # a human's false_positive is never overwritten (a background verification may finish after it)
        conn.execute("UPDATE agent_findings SET status=?, proof_result=?, updated_at=? WHERE id=? "
                     "AND status != 'false_positive'",
                     (status, json.dumps(proof_result), time.time(), finding_id))
    finally:
        conn.close()


def fail_stale_verifying() -> int:
    """Engine startup: a ``verifying`` row whose thread died with the previous process becomes a candidate with
    the reason "interrupted". Returns how many rows changed."""
    conn = _connect()
    try:
        n = 0
        for r in conn.execute("SELECT id, proof_result FROM agent_findings WHERE status='candidate' "
                              "AND proof_result LIKE '%\"verifying\"%'").fetchall():
            try:
                pr = json.loads(r["proof_result"] or "{}")
            except ValueError:
                continue
            if pr.get("state") != "verifying":
                continue
            new = {"passed": False, "reason": "interrupted: the engine stopped while this proof was being verified; "
                   "call verify_finding again", "replay_flow_ids": [], "attempts": pr.get("attempts", 1)}
            conn.execute("UPDATE agent_findings SET proof_result=?, updated_at=? WHERE id=?",
                         (json.dumps(new), time.time(), r["id"]))
            n += 1
        return n
    finally:
        conn.close()


def add_retest(finding_id: int, entry: dict) -> None:
    """Append one retest to the finding's history (the newest ``MAX_RETEST_HISTORY`` are kept). Touches nothing
    else: the status, the proof result and ``updated_at`` stay those of the proof."""
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            r = conn.execute("SELECT retests FROM agent_findings WHERE id=?", (finding_id,)).fetchone()
            if r is None:
                conn.execute("ROLLBACK")
                return
            try:
                hist = json.loads(r["retests"]) if r["retests"] else []
            except ValueError:
                hist = []
            hist = (hist if isinstance(hist, list) else []) + [entry]
            conn.execute("UPDATE agent_findings SET retests=? WHERE id=?",
                         (json.dumps(hist[-MAX_RETEST_HISTORY:]), finding_id))
            conn.execute("COMMIT")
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


_OAST_LABEL = re.compile(r"[A-Za-z0-9]{20,63}")


def normalize(proof: Any) -> dict:
    """The proof with every parameter checked for type and range. Raises ProofError."""
    if not isinstance(proof, dict):
        raise ProofError("proof must be an object with a 'kind'")
    kind = proof.get("kind")
    if kind not in KINDS:
        raise ProofError(f"proof.kind must be one of {', '.join(KINDS)}")
    out: dict = {"kind": kind}
    if kind == "replay_marker":
        if "regex" in proof:
            raise ProofError("proof.regex was removed: the marker is plain text")
        out["flow_id"] = _flow_id(proof, "flow_id")
        # access mode: the control is required unless the exploit carries no session (checked against the flows in
        # _check_marker); reflection mode: always required
        out["control_flow_id"] = _flow_id(proof, "control_flow_id", required=False)
        owner = _flow_id(proof, "owner_flow_id", required=False)
        marker = proof.get("marker")
        if not isinstance(marker, str) or not MIN_MARKER <= len(marker) <= MAX_MARKER:
            raise ProofError(f"proof.marker must be a string of {MIN_MARKER} to {MAX_MARKER} characters")
        refl = proof.get("reflection", False)
        if not isinstance(refl, bool):
            raise ProofError("proof.reflection must be true or false")
        if refl and not any(c in marker for c in REFLECTION_CHARS):
            raise ProofError("proof.reflection needs a marker with at least one of < > \" ' "
                             "(an echo only proves something when markup characters come back unencoded)")
        if refl and out["control_flow_id"] is None:
            raise ProofError("proof.control_flow_id is required")
        if refl and owner is not None:
            raise ProofError("proof.owner_flow_id is for access mode only (whose data the marker is); a reflection "
                             "proof has no owner")
        if owner is not None:
            if owner in (out["flow_id"], out["control_flow_id"]):
                raise ProofError("proof.owner_flow_id must be another flow than flow_id and control_flow_id")
            out["owner_flow_id"] = owner
        if out["control_flow_id"] is not None and out["control_flow_id"] == out["flow_id"]:
            raise ProofError("proof.control_flow_id must be another flow than flow_id")
        out.update(marker=marker, reflection=refl)
    elif kind == "oast":
        out["flow_id"] = _flow_id(proof, "flow_id")
        oid = proof.get("oast_id")
        if not isinstance(oid, str) or not _OAST_LABEL.fullmatch(oid):
            raise ProofError("proof.oast_id must be a full OAST payload label as issued by the running session "
                             "(the first DNS label of a URL from check_oast: 20-63 letters/digits)")
        out["oast_id"] = oid.lower()
    elif kind == "timing":
        for k in ("flow_id", "double_flow_id", "baseline_flow_id"):
            out[k] = _flow_id(proof, k)
        if len({out["flow_id"], out["double_flow_id"], out["baseline_flow_id"]}) != 3:
            raise ProofError("proof.flow_id, double_flow_id and baseline_flow_id must be three different flows")
        d = proof.get("min_delay_s")
        if isinstance(d, bool) or not isinstance(d, (int, float)) or not MIN_DELAY_S <= d <= MAX_DELAY_S:
            raise ProofError(f"proof.min_delay_s must be a number from {MIN_DELAY_S:g} to {MAX_DELAY_S:g}")
        out["min_delay_s"] = float(d)
    elif kind == "state_change":
        for k in ("action_flow_id", "control_action_flow_id", "check_flow_id"):
            out[k] = _flow_id(proof, k)
        out["reset_flow_id"] = _flow_id(proof, "reset_flow_id", required=False)
        given = [out[k] for k in _STATE_KEYS if out.get(k)]
        if len(set(given)) != len(given):
            raise ProofError("proof.action_flow_id, control_action_flow_id, check_flow_id and reset_flow_id must be "
                             "different flows")
        marker = proof.get("marker")
        if not isinstance(marker, str) or not MIN_MARKER <= len(marker) <= MAX_MARKER:
            raise ProofError(f"proof.marker must be a string of {MIN_MARKER} to {MAX_MARKER} characters")
        out["marker"] = marker
    else:
        out["original_flow_id"] = _flow_id(proof, "original_flow_id")
        for k in ("true_flow_ids", "false_flow_ids"):
            v = proof.get(k)
            if not isinstance(v, list) or len(v) != 2 or any(isinstance(x, bool) or not isinstance(x, int) or x < 1 for x in v):
                raise ProofError(f"proof.{k} must be a list of exactly two flow ids (two variants with different values)")
            out[k] = list(v)
        if len({out["original_flow_id"], *out["true_flow_ids"], *out["false_flow_ids"]}) != 5:
            raise ProofError("proof.original_flow_id, true_flow_ids and false_flow_ids must be five different flows")
    return out


_STATE_KEYS = ("action_flow_id", "control_action_flow_id", "check_flow_id", "reset_flow_id")
_ID_KEYS = ("flow_id", "control_flow_id", "owner_flow_id", "baseline_flow_id", "double_flow_id",
            "original_flow_id") + _STATE_KEYS


def proof_flow_ids(proof: dict) -> list[int]:
    ids = [proof[k] for k in _ID_KEYS if proof.get(k)]
    ids += list(proof.get("true_flow_ids") or []) + list(proof.get("false_flow_ids") or [])
    return list(dict.fromkeys(ids))


def primary_flow(proof: dict) -> int:
    if proof["kind"] == "state_change":
        return proof["action_flow_id"]                  # the exploit request is the finding's own request
    return proof["original_flow_id"] if proof["kind"] == "differential" else proof["flow_id"]


def schedule(proof: dict) -> list[int]:
    """The flows of one verification in the order they are replayed (one entry per request)."""
    k = proof["kind"]
    if k == "replay_marker":
        # access mode, per round: exploit, control (when given), the owner's own view as the owner, then the same
        # view as the exploit identity (built from the owner flow: charged as one more owner request); in round 1
        # with a control also the owner's view as the control identity and without any session (the session
        # witness: both identities are really logged in). See _owner_rows.
        rnd = [proof["flow_id"]] + ([proof["control_flow_id"]] if proof.get("control_flow_id") else [])
        if proof.get("reflection") or not proof.get("owner_flow_id"):
            return rnd * 2
        own = proof["owner_flow_id"]
        extra = [own, own] if proof.get("control_flow_id") else []
        return rnd + [own, own] + extra + rnd + [own, own]
    if k == "oast":
        return [proof["flow_id"]]
    if k == "state_change":
        chk = proof["check_flow_id"]
        rid, act = proof.get("reset_flow_id"), proof["action_flow_id"]
        # round 1: reset? read, control, read, exploit, read, read. Round 2 (only with a reset, other order:
        # the exploit is the FIRST action): reset, read (marker gone), exploit, read (marker back)
        return ([rid] if rid else []) + [chk, proof["control_action_flow_id"], chk, act, chk, chk] + (
            [rid, chk, act, chk] if rid else [])
    if k == "timing":
        return [proof["baseline_flow_id"], proof["flow_id"], proof["double_flow_id"]] * 3
    return [proof["original_flow_id"], *proof["true_flow_ids"], *proof["false_flow_ids"]] * 2


def cap_for(proof: dict) -> float:
    """Wall-clock cap of one verification. Timing replays are legitimately slow (3 x (d + 2 d + base)), so the cap
    follows the claimed delay; the per-request timeout (2 d + 5) always fits inside it."""
    if proof["kind"] == "timing":
        return 12 * proof["min_delay_s"] + 21        # 3 x (base < d + payload + double) with room; d = 8: 117 s
    return TOTAL_CAP_S


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _origin_of(url: str) -> tuple[str, str, int, str]:
    u = urlsplit(url)
    scheme = (u.scheme or "").lower()
    port = u.port or (443 if scheme == "https" else 80)
    return scheme, (u.hostname or "").lower(), port, u.path or "/"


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


# -- binding: the proof flows must be the finding's flows, and differ only where the proof says -----------------
IDENTITY_HEADERS = frozenset({
    "cookie", "authorization", "proxy-authorization", "x-api-key", "x-auth-token", "x-access-token",
    "x-csrf-token", "x-xsrf-token", "x-user", "x-user-id", "x-userid", "x-session-id", "x-session",
    "x-forwarded-user", "x-remote-user"})
_DERIVED_HEADERS = frozenset({"content-length"})


def _headers_of(row) -> list[tuple[str, str]]:
    try:
        return [(str(k), str(v)) for k, v in (json.loads(row["req_headers"]) if row["req_headers"] else [])]
    except (ValueError, TypeError):
        return []


def _json_keys(v: Any, prefix: str = "") -> list[str]:
    if isinstance(v, dict):
        out: list[str] = []
        for k, x in v.items():
            out += [f"{prefix}{k}"] + _json_keys(x, f"{prefix}{k}.")
        return out
    if isinstance(v, list):
        return [k for x in v for k in _json_keys(x, f"{prefix}[].")]
    return []


def _body_params(ctype: str, body: bytes) -> tuple[str, frozenset]:
    """(kind, parameter names) of a request body. A body that is none of form / JSON object / multipart is one
    opaque value ('raw'), so its content may differ but its presence and kind may not."""
    if not body:
        return "none", frozenset()
    ct = ctype.lower()
    text = body.decode("utf-8", "replace")
    if "application/x-www-form-urlencoded" in ct:
        return "form", frozenset(k for k, _ in parse_qsl(text, keep_blank_values=True))
    if "multipart/form-data" in ct:
        return "multipart", frozenset(re.findall(r'name="([^"]+)"', text))
    try:
        data = json.loads(text)
    except ValueError:
        return "raw", frozenset()
    if isinstance(data, (dict, list)):
        return "json", frozenset(_json_keys(data))
    return "raw", frozenset()


def _shape(row) -> dict:
    u = urlsplit(str(row["url"]))
    headers = _headers_of(row)
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    kind, names = _body_params(ctype, row["req_body"] or b"")
    plain = sorted((k.lower(), re.sub(r";\s*boundary=[^;]+", "", v) if k.lower() == "content-type" else v)
                   for k, v in headers if k.lower() not in IDENTITY_HEADERS and k.lower() not in _DERIVED_HEADERS)
    return {"method": str(row["method"]).upper(), "scheme": str(row["scheme"]).lower(),
            "host": str(row["host"]).lower(), "port": int(row["port"]), "segments": (u.path or "/").split("/"),
            "query": frozenset(k for k, _ in parse_qsl(u.query, keep_blank_values=True)),
            "body_kind": kind, "body_names": names, "headers": plain}


def bind_reason(a_id: int, a, b_id: int, b) -> Optional[str]:
    """Why flow b is not a variant of flow a (None when it is): only parameter values, one path segment and the
    values of Cookie / Authorization / identity headers may differ."""
    sa, sb = _shape(a), _shape(b)
    pre = f"flow {b_id} is not bound to flow {a_id}: "
    for k, label in (("method", "method"), ("scheme", "scheme"), ("host", "host"), ("port", "port")):
        if sa[k] != sb[k]:
            return pre + f"{label} {sb[k]} vs {sa[k]}"
    if len(sa["segments"]) != len(sb["segments"]) or sum(x != y for x, y in zip(sa["segments"], sb["segments"])) > 1:
        return pre + (f"paths {urlsplit(str(b['url'])).path or '/'} and {urlsplit(str(a['url'])).path or '/'} differ in "
                      f"more than one path segment")
    if sa["query"] != sb["query"]:
        return pre + (f"query parameter names differ ({', '.join(sorted(sb['query'])) or 'none'} vs "
                      f"{', '.join(sorted(sa['query'])) or 'none'}): only values may change")
    if sa["body_kind"] != sb["body_kind"] or sa["body_names"] != sb["body_names"]:
        return pre + (f"body parameters differ ({sb['body_kind']}: {', '.join(sorted(sb['body_names'])) or '-'} vs "
                      f"{sa['body_kind']}: {', '.join(sorted(sa['body_names'])) or '-'}): only values may change")
    if sa["headers"] != sb["headers"]:
        ha, hb = set(sa["headers"]), set(sb["headers"])
        diff = sorted({k for k, _ in (ha ^ hb)})
        return pre + (f"header(s) {', '.join(diff)} differ: only Cookie / Authorization / identity header "
                      f"values may change")
    return None


def _scrub(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)[:120]


_PROOF_SOURCES = ("repeater", "intruder", "proof")     # flows an agent's own request tools write


def _params_of(row) -> dict[str, tuple]:
    """name -> values of every query / form / JSON-leaf parameter. An opaque body (XML, multipart, ...) is ONE
    parameter named 'body'."""
    u = urlsplit(str(row["url"]))
    out: dict[str, list] = {}
    for k, v in parse_qsl(u.query, keep_blank_values=True):
        out.setdefault("query:" + k, []).append(v)
    headers = _headers_of(row)
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    body = row["req_body"] or b""
    kind, _names = _body_params(ctype, body)
    text = body.decode("utf-8", "replace")
    if kind == "form":
        for k, v in parse_qsl(text, keep_blank_values=True):
            out.setdefault("body:" + k, []).append(v)
    elif kind == "json":
        for k, v in _json_leaves(json.loads(text)):
            out.setdefault("body:" + k, []).append(v)
    elif kind != "none":
        out["body"] = [hashlib.sha256(body).hexdigest()[:12] + f" ({len(body)} bytes)"]
    return {k: tuple(v) for k, v in out.items()}


def _json_leaves(v: Any, prefix: str = "") -> list[tuple[str, str]]:
    if isinstance(v, dict):
        return [x for k, e in v.items() for x in _json_leaves(e, f"{prefix}{k}.")]
    if isinstance(v, list):
        return [x for e in v for x in _json_leaves(e, f"{prefix}[].")]
    return [(prefix.rstrip("."), json.dumps(v))]


def _all_headers(row) -> list[tuple[str, str]]:
    return sorted((k.lower(), re.sub(r";\s*boundary=[^;]+", "", v) if k.lower() == "content-type" else v)
                  for k, v in _headers_of(row) if k.lower() not in _DERIVED_HEADERS)


def _cookie_spans(value: str) -> list[tuple[str, int, int]]:
    """[(name, start, end)] of every cookie in one Cookie header value: the name stripped, (start, end) the span of
    its raw value (surrounding blanks excluded). A piece without '=' is a value with the empty name."""
    out, pos = [], 0
    for piece in value.split(";"):
        name, eq, _v = piece.partition("=")
        vs = pos + (len(name) + 1 if eq else 0)
        ve = pos + len(piece)
        while vs < ve and value[vs] in " \t":
            vs += 1
        while ve > vs and value[ve - 1] in " \t":
            ve -= 1
        if piece.strip():
            out.append(((name if eq else "").strip(), vs, ve))
        pos += len(piece) + 1
    return out


def _cookie_header(row) -> Optional[tuple[int, str]]:
    """(index in the header list, value) of the request's ONE Cookie header; None when it has none or several."""
    hs = [(n, v) for n, (k, v) in enumerate(_headers_of(row)) if k.lower() == "cookie"]
    return hs[0] if len(hs) == 1 else None


def _cookies_of(row) -> Optional[list[tuple[str, str]]]:
    """[(name, raw value)] of the request's Cookie header, in order; None when the cookies cannot be one parameter
    each (several Cookie headers, a name twice: which value the application reads is not known; a piece without a
    name, a double quote anywhere: a quoted value may hold ';', which parsers split differently)."""
    ch = _cookie_header(row)
    if ch is None:
        return None if any(k.lower() == "cookie" for k, _ in _headers_of(row)) else []
    if '"' in ch[1]:
        return None
    out = [(n, ch[1][s:e]) for n, s, e in _cookie_spans(ch[1])]
    if any(not n for n, _ in out):
        return None
    return out if len({n for n, _ in out}) == len(out) else None


def _cookie_diff(a, b) -> tuple[Optional[list[tuple[str, str, str]]], str]:
    """([(name, raw value in a, raw value in b)] of the cookies whose VALUE differs, "") when every header but Cookie
    is identical and the Cookie headers hold the same cookie names in the same order; else (None, reason)."""
    rest = lambda r: [x for x in _all_headers(r) if x[0] != "cookie"]       # noqa: E731
    if rest(a) != rest(b):
        diff = sorted({k for k, _ in set(rest(a)) ^ set(rest(b))})
        return None, (f"header(s) {', '.join(diff)} differ: the changed value must be in a cookie or in the query / "
                      f"body (all other headers identical, identity headers included)")
    ca, cb = _cookies_of(a), _cookies_of(b)
    if ca is None or cb is None:
        return None, ("the Cookie header is sent several times, names a cookie twice, has a piece without a name or "
                      "a double quote: a cookie value can be the changed parameter only in one Cookie header of plain "
                      "name=value pairs with distinct names")
    if [n for n, _ in ca] != [n for n, _ in cb]:
        return None, "the Cookie headers name other cookies or in another order: only ONE cookie value may change"
    changed = [(n, va, vb) for (n, va), (_m, vb) in zip(ca, cb) if va != vb]
    # every byte of the Cookie header outside the changed value stays (spaces, separators, an empty piece)
    ha, hb = (_cookie_header(a) or (0, None))[1], (_cookie_header(b) or (0, None))[1]
    if len(changed) == 1:
        n = changed[0][0]
        sa = next((x, y) for m, x, y in _cookie_spans(ha) if m == n)
        sb = next((x, y) for m, x, y in _cookie_spans(hb) if m == n)
        same = ha[:sa[0]] == hb[:sb[0]] and ha[sa[1]:] == hb[sb[1]:]
    else:
        same = len(changed) > 1 or ha == hb
    if not same:
        return None, ("the Cookie headers differ outside the changed cookie value (spaces, separators, an empty "
                      "piece): only ONE cookie value may change, every other byte of the header stays")
    return changed, ""


def one_param_variant(a, b, cookies: bool = False) -> tuple[Optional[tuple[str, str, str]], str]:
    """(changed, reason): ``b`` is ``a`` with exactly ONE parameter value changed (same method, URL path, all
    headers identical, same parameter names) -> ((name, value in a, value in b), ""); else (None, reason).
    ``cookies`` (differential / timing only): the one value may also be a cookie's (``cookie:<name>``, the values
    as ``_plain_value`` reads them): every other header and cookie identical, the same cookie names in the same
    order, every query / body parameter identical."""
    sa, sb = _shape(a), _shape(b)
    if (sa["method"], sa["scheme"], sa["host"], sa["port"]) != (sb["method"], sb["scheme"], sb["host"], sb["port"]):
        return None, "method / scheme / host / port differ"
    if sa["segments"] != sb["segments"]:
        return None, "the paths differ (this proof needs the SAME path)"
    ck: list[tuple[str, str, str]] = []
    if _all_headers(a) != _all_headers(b):
        if not cookies:
            return None, "headers differ (this proof needs identical headers, identity headers included)"
        got, why = _cookie_diff(a, b)
        if got is None:
            return None, why
        ck = got
    pa, pb = _params_of(a), _params_of(b)
    if pa.keys() != pb.keys():
        return None, "the parameter names differ"
    changed = [k for k in pa if pa[k] != pb[k]] + ["cookie:" + n for n, _x, _y in ck]
    if len(changed) != 1:
        return None, (f"{len(changed)} parameters differ ({', '.join(changed) or 'none'}): exactly ONE parameter "
                      f"value may change" + (" (in a cookie or in the query / body, not in two places)"
                                             if cookies else ""))
    k = changed[0]
    if ck:
        return (k, _cookie_plain(ck[0][1]), _cookie_plain(ck[0][2])), ""
    return (k, " ".join(pa[k]), " ".join(pb[k])), ""


def _cookie_plain(raw: str) -> str:
    """A cookie value as the application reads it: percent-escapes decoded ONCE (what PHP, Express' cookie-parser,
    Rails, ... do; '+' stays '+', as everywhere but PHP; no second decoding: no framework decodes a cookie twice)."""
    return unquote(raw) if re.search(r"%[0-9A-Fa-f]{2}", raw) else raw


def identity_only_variant(a, b) -> tuple[Optional[str], str]:
    """(description, reason): ``b`` is the same request as ``a`` (method, URL, body byte-identical, same other
    headers) and differs only in Cookie / Authorization / identity headers."""
    if str(a["method"]).upper() != str(b["method"]).upper() or str(a["url"]) != str(b["url"]) \
            or (a["req_body"] or b"") != (b["req_body"] or b""):
        return None, "method, URL and body must be byte-identical (only the identity may differ)"
    ha, hb = _headers_of(a), _headers_of(b)
    rest = lambda h: sorted((k.lower(), v) for k, v in h if k.lower() not in IDENTITY_HEADERS  # noqa: E731
                            and k.lower() not in _DERIVED_HEADERS)
    if rest(ha) != rest(hb):
        return None, "headers other than Cookie / Authorization / identity headers differ"
    ia = {k.lower(): v for k, v in ha if k.lower() in IDENTITY_HEADERS}
    ib = {k.lower(): v for k, v in hb if k.lower() in IDENTITY_HEADERS}
    names = sorted(k for k in set(ia) | set(ib) if ia.get(k) != ib.get(k))
    if not names:
        return None, "the control is the same request as the exploit: it must use another identity (or none)"
    return "identity header(s) differ: " + ", ".join(n.title() for n in names), ""


def describe_diff(proof: dict, rows: dict) -> str:
    """Short text of how the control differs from the exploit request (for proof_result / the report)."""
    if not proof.get("control_flow_id"):
        return "no control: the exploit request carries no session (the owner's view without its session is the check)"
    a, b = rows[proof["flow_id"]], rows[proof["control_flow_id"]]
    ch, _ = one_param_variant(a, b)
    if ch:
        return _scrub(f"parameter {ch[0]}: {ch[1]!r} -> {ch[2]!r}")
    d, _ = identity_only_variant(a, b)
    return _scrub(d or "")


def _decodings(text: str) -> set[str]:
    out = {text}
    cur = text
    for _ in range(3):                                # URL-decoded once, twice, three times (+ and %20 alike)
        cur = unquote_plus(cur)
        out.add(cur)
    for t in list(out):
        out.add(unquote(t))
        try:
            out.add(codecs.decode(t, "unicode_escape"))      # JSON / JS escapes (<, \x3c)
        except (UnicodeDecodeError, ValueError):
            pass
    return out


def _request_variants(r) -> list[str]:
    """The request text in every encoding that is cheap to check, lower-cased."""
    body = (r["req_body"] or b"").decode("utf-8", "replace")
    out: set[str] = set()
    for part in (str(r["url"]), str(r["req_headers"] or ""), body):
        out |= _decodings(part)
    try:
        out.add("\n".join(v for _, v in _json_leaves(json.loads(body))))
        out.add("\n".join(json.loads(v) if v.startswith('"') else v for _, v in _json_leaves(json.loads(body))))
    except (ValueError, TypeError):
        pass
    return [x.lower() for x in out]


def marker_in_request(r, marker: str) -> bool:
    m = marker.lower()
    if any(m in v for v in _request_variants(r)):
        return True
    raw = " ".join([str(r["url"]), str(r["req_headers"] or ""), (r["req_body"] or b"").decode("utf-8", "replace")])
    enc = (base64.b64encode(marker.encode()), base64.urlsafe_b64encode(marker.encode()))
    return any(e.decode().rstrip("=") in raw for e in enc)


def _num_in(value: str, x: float) -> bool:
    """The decimal number ``x`` stands in ``value`` as a number of its own (SLEEP(3), 3, pg_sleep(3.0), not 13 / 3.5)."""
    t = str(int(x)) if x == int(x) else repr(x)
    return re.search(r"(?<![\d.])" + re.escape(t) + r"(?:\.0+)?(?![\d]|\.\d)", value) is not None


def check_proof_flows(proof: dict, rows: dict[int, sqlite3.Row], url: str = "", owner: Optional[str] = None,
                      vuln_class: str = "") -> None:
    """Kind-specific and binding checks against the stored flows. ``owner``: an agent token's ownership key (its
    proof flows must be flows that token / run sent with its own request tools), None for a human. Raises ProofError."""
    ids = proof_flow_ids(proof)
    prim = primary_flow(proof)
    if owner is not None:
        for i in ids:
            o = rows[i]["owner"] if "owner" in rows[i].keys() else None
            src = str(rows[i]["source"])
            if o == owner and src not in _PROOF_SOURCES:
                raise ProofError(f"flow {i} was produced by an automated tool (source {src}), not sent by you with "
                                 f"send_request / run_intruder: resend it")
            if o != owner:
                what = ("captured by the human proxy listener" if o is None and src == "proxy"
                        else "not sent by this agent token / run")
                raise ProofError(f"flow {i} was {what}: a proof may only use flows you sent yourself "
                                 f"(send_request, run_intruder, ...)")
    if url:
        scheme, host, port, path = _origin_of(url)
        r = rows[prim]
        pu = urlsplit(str(r["url"]))
        got = (str(r["scheme"]).lower(), str(r["host"]).lower(), int(r["port"]), pu.path or "/")
        if got != (scheme, host, port, path):
            raise ProofError(f"flow {prim} is {got[0]}://{got[1]}:{got[2]}{got[3]}, the finding is "
                             f"{scheme}://{host}:{port}{path}: the proof must replay the finding's own request")
    kind = proof["kind"]
    if kind in ("timing", "differential"):
        _check_one_param(proof, rows)                # stricter than the binding below, with the reason that fits
    if kind != "state_change":                       # state_change: its own binding (a read is not a variant of a POST)
        # the owner flow of an access proof is the OWNER's own view (another request): bound in _check_marker
        bound = [i for i in ids if i != proof.get("owner_flow_id")]
        for n, a in enumerate(bound):
            for b in bound[n + 1:]:
                if (why := bind_reason(a, rows[a], b, rows[b])):
                    raise ProofError(why)
    if kind == "replay_marker":
        _check_marker(proof, rows, vuln_class, owner)
    elif kind == "state_change":
        _check_state(proof, rows)
    elif kind == "oast":
        r = rows[proof["flow_id"]]
        hay = " ".join([str(r["url"]), str(r["req_headers"] or ""), (r["req_body"] or b"").decode("utf-8", "replace")]).lower()
        if proof["oast_id"].lower() not in hay:
            raise ProofError(f"proof.oast_id {proof['oast_id']} does not appear in the request of flow {proof['flow_id']}")


def _check_one_param(proof: dict, rows: dict) -> None:
    """timing / differential: every variant is the base request with ONE value changed (query, body or a cookie)."""
    kind = proof["kind"]
    if kind == "timing":
        base, d = rows[proof["baseline_flow_id"]], proof["min_delay_s"]
        names = set()
        for key, mult, what in (("flow_id", 1, "payload"), ("double_flow_id", 2, "double-delay payload")):
            ch, why = one_param_variant(base, rows[proof[key]], cookies=True)
            if not ch:
                raise ProofError(f"the {what} flow {proof[key]} must be the baseline flow {proof['baseline_flow_id']} "
                                 f"with ONE parameter value changed: {why}")
            if not _num_in(ch[2], d * mult):
                raise ProofError(f"the changed value of the {what} ({ch[0]} = {_shown(ch[0], ch[2], ch[1])[:80]!r}) must "
                                 f"contain the delay "
                                 f"{d * mult:g} (e.g. SLEEP({d * mult:g})): the claimed delay has to be what was asked for")
            names.add(ch[0])
        if len(names) != 1:
            raise ProofError("the payload and the double-delay payload must change the same parameter")
    elif kind == "differential":
        orig = rows[proof["original_flow_id"]]
        seen: dict[str, str] = {}
        names = set()
        for grp, label in (("true_flow_ids", "true"), ("false_flow_ids", "false")):
            for i in proof[grp]:
                ch, why = one_param_variant(orig, rows[i], cookies=True)
                if not ch:
                    raise ProofError(f"the {label} flow {i} must be the original flow {proof['original_flow_id']} with "
                                     f"ONE parameter value changed: {why}")
                if label == "true" and str(rows[i]["url"]) == str(orig["url"]) and (rows[i]["req_body"] or b"") == (
                        orig["req_body"] or b"") and _headers_of(rows[i]) == _headers_of(orig):
                    raise ProofError(f"the true flow {i} is the original request again: it must differ")
                names.add(ch[0])
                if ch[2] in seen or ch[2] == ch[1]:
                    raise ProofError(f"the {label} flow {i} repeats a value ({_shown(ch[0], ch[2], ch[1])[:60]!r}): the "
                                     f"four variants need four "
                                     f"different values")
                seen[ch[2]] = label
        if len(names) != 1:
            raise ProofError("all four variants must change the same single parameter of the original request")
        _check_boolean(proof, rows, names.pop())


# -- differential: the four values are ONE boolean payload -----------------------------------------------------------
# A differential proves a BOOLEAN injection: the input is evaluated as a condition. So the true and false values must
# be the same payload (the "skeleton") in which only a comparison of two literals flips from evidently true to
# evidently false (1=1 / 1=2, 'a'='a' / 'a'='b', 7*7==49 / 7*7==50): each true value has a false twin that is the same
# text with one evaluable comparison flipped from true to false, and any two of the four values differ in at most
# DIFF_MAX_SPAN characters (after taking away their common start and end). Two different file names, an existing / a
# missing id, an empty / a filled value or a padded payload hold no such comparison, or differ outside it: they
# show only "another value, another page", which any parameter does. The engine evaluates the literals itself, so
# "true" and "false" are what the values say, not what the agent labels them.
DIFF_MAX_SPAN = 24          # characters a true and a false value (or the two trues, the two falses) may differ in
_B_NUM = r"-?\d{1,9}(?:\.\d{1,6})?"
_B_ARITH = rf"{_B_NUM}(?:\s*[-+*]\s*{_B_NUM}){{0,3}}"
_B_STR = r"'[^'\n]{0,32}'|\"[^\"\n]{0,32}\""
# x' OR 'a'='a : the application's own quote closes the last one (at the end of the value, or of an XML text node)
_B_OPEN = r"'[^'\n<]{0,32}(?=$|<)|\"[^\"\n<]{0,32}(?=$|<)"
_B_GAP = r"(?:\s|/\*[^*]{0,20}\*/)*"               # whitespace or short SQL comments around the operator
_B_CMP = re.compile(rf"(?<![\w.'\"\\])(?P<l>{_B_ARITH}|{_B_STR}){_B_GAP}"
                    rf"(?P<op>===|!==|==|!=|<>|<=|>=|=|<|>){_B_GAP}(?P<r>{_B_ARITH}|{_B_STR}|{_B_OPEN})(?![\w.])")
# constant conditions: LDAP absolute true / false filters (RFC 4526), XPath true() / false()
_B_CONST = re.compile(r"\(&\)|\(\|\)|(?<![\w.])(?:true|false)\(\)", re.I)


def _arith(text: str) -> Optional[float]:
    """The value of a literal like 7*7 or 3+4 (numbers and + - * only), None otherwise."""
    import ast
    try:
        node = ast.parse(text.replace(" ", ""), mode="eval").body
    except (SyntaxError, ValueError):
        return None

    def ev(n) -> float:
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)) and not isinstance(n.value, bool):
            return float(n.value)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -ev(n.operand)
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Sub, ast.Mult)):
            a, b = ev(n.left), ev(n.right)
            return a + b if isinstance(n.op, ast.Add) else a - b if isinstance(n.op, ast.Sub) else a * b
        raise ValueError
    try:
        return ev(node)
    except ValueError:
        return None


def _b_truth(left: str, op: str, right: str) -> Optional[bool]:
    """Whether ``left op right`` is evidently true / false whatever the interpreter; None when it depends on one
    (a number against a string, strings equal but for case: a case-insensitive collation)."""
    def val(t: str):
        if t[0] in "'\"":
            return "s", (t[1:-1] if len(t) >= 2 and t[-1] == t[0] else t[1:])
        return "n", _arith(t)
    (ka, a), (kb, b) = val(left), val(right)
    if ka != kb or a is None or b is None:
        return None
    if ka == "s":
        if a != b and a.lower() == b.lower():
            return None
        return {"=": a == b, "==": a == b, "===": a == b, "!=": a != b, "!==": a != b, "<>": a != b}.get(op)
    eq = abs(a - b) < 1e-9
    return {"=": eq, "==": eq, "===": eq, "!=": not eq, "!==": not eq, "<>": not eq,
            "<": a < b and not eq, ">": a > b and not eq, "<=": a < b or eq, ">=": a > b or eq}[op]


def _b_parts(text: str) -> list[tuple[int, int, bool, Optional[re.Match]]]:
    """Every literal comparison (match) and constant condition (match None) of ``text`` the engine can evaluate, in
    order, not overlapping: (start, end, truth, match)."""
    found = [(m.start(), m.end(), _b_truth(m["l"], m["op"], m["r"]), m) for m in _B_CMP.finditer(text)]
    found += [(m.start(), m.end(), m.group().lower() in ("(&)", "true()"), None) for m in _B_CONST.finditer(text)]
    out, pos = [], 0
    for s, e, t, m in sorted(found, key=lambda x: (x[0], x[1])):
        if s < pos or t is None:
            continue
        out.append((s, e, t, m))
        pos = e
    return out


def _b_shape(text: str) -> tuple[str, list[bool]]:
    """(skeleton, truths): ``text`` with every literal comparison the engine can evaluate replaced by one mark, and
    the truth of each, in order. A comparison it cannot evaluate stays text (so it must be identical everywhere)."""
    esc = lambda x: x.replace("\x00", "\x00n")      # noqa: E731 - a NUL of the value never reads as a mark
    out, pos, truths = [], 0, []
    for s, e, t, _m in _b_parts(text):
        out += [esc(text[pos:s]), "\x00c"]
        truths.append(t)
        pos = e
    out.append(esc(text[pos:]))
    return "".join(out), truths


def _plain_value(row, pname: str) -> str:
    """The value of parameter ``pname`` (a name of ``_params_of``, or ``cookie:<name>``) as the application reads it:
    a cookie percent-decoded once (``_cookie_plain``); query / form values
    URL-decoded, a JSON string unquoted, an opaque body (XML, text) with its entities decoded; then percent-escapes
    left in it decoded up to twice (a double-encoded payload)."""
    kind, _, name = pname.partition(":")
    if kind == "cookie":            # see _cookie_plain: decoded once, not up to twice
        return _cookie_plain(next((v for k, v in (_cookies_of(row) or []) if k == name), ""))
    if pname == "body":
        text = html.unescape((row["req_body"] or b"").decode("utf-8", "replace"))
    else:
        vals: list[str] = []
        if kind == "query":
            vals = [v for k, v in parse_qsl(urlsplit(str(row["url"])).query, keep_blank_values=True) if k == name]
        else:
            body = row["req_body"] or b""
            ctype = next((v for k, v in _headers_of(row) if k.lower() == "content-type"), "")
            bkind, _n = _body_params(ctype, body)
            btext = body.decode("utf-8", "replace")
            if bkind == "form":
                vals = [v for k, v in parse_qsl(btext, keep_blank_values=True) if k == name]
            elif bkind == "json":
                for k, v in _json_leaves(json.loads(btext)):
                    if k == name:
                        j = json.loads(v)
                        vals.append(j if isinstance(j, str) else v)
        text = "\n".join(vals)
    for _ in range(2):
        if not re.search(r"%[0-9A-Fa-f]{2}", text):
            break
        text = unquote(text)
    return text


def _span(a: str, b: str) -> int:
    """How many characters two values differ in once their common start and end are taken away (the longer side)."""
    p = 0
    while p < min(len(a), len(b)) and a[p] == b[p]:
        p += 1
    s = 0
    while s < min(len(a), len(b)) - p and a[-1 - s] == b[-1 - s]:
        s += 1
    return max(len(a) - p - s, len(b) - p - s)


BOOLEAN_HOWTO = ("a differential proves a BOOLEAN injection: the four values must be ONE payload in which ONE comparison "
                 "of two literals is evidently true in both trues and evidently false in both falses, each value with "
                 "its own literals, everything else identical, e.g. a' AND 1=1-- / a' AND 2=2-- / a' AND 1=2-- / "
                 "a' AND 2=3-- (numbers, or quoted strings of letters / digits: 'a'='a' / 'a'='b'; 7*7==49 / 7*7==50), "
                 "and an original value without any comparison that each of the four values starts with. The engine "
                 "then sends the same payload again with literals of its own (N=N and N=M; for two single numbers "
                 "also N<M and M<N). A value that only fetches other content (another file, page "
                 "or record) is no condition, and there is no proof kind for that at present (path traversal, file "
                 "include, template include): record it without a proof (a candidate), put what you saw in evidence, "
                 "and a human confirms it")
# LDAP (&) / (|) and XPath true() / false() have no literals the engine could replace with its own
_CONST_NO_PROBE = ("the condition that flips is a constant (LDAP (&) / (|), XPath true() / false()): it has no literals, so "
                   "the engine cannot send the same payload with fresh literals of its own to show that the difference "
                   "follows the truth of the condition, not the characters. XPath: use a literal comparison instead "
                   "(x' or 'a'='a / x' or 'a'='b). LDAP: there is no proof kind for it at present: record it without a "
                   "proof (a candidate), put what you saw in evidence, and a human confirms it")
PROBE_ROUNDS = 3            # the engine's own probes are sent this many times, each round with fresh literals
_rng: Any = random.SystemRandom()       # the literals of the engine's own probe (tests put a seeded Random here)
_PROBE_LABELS = ("engine probe: the comparison with fresh literals that make it TRUE",
                 "engine probe: the comparison with fresh literals that make it FALSE",
                 "engine probe 2: the same two fresh numbers in the order that makes it TRUE",
                 "engine probe 2: the same two fresh numbers in the order that makes it FALSE")


def _shown(pname: str, value: str, orig: Optional[str]) -> str:
    """``value`` for a reason / approval text. A cookie's original value may be a session token: for ``cookie:``
    parameters the start ``value`` shares with the original is shown as '…' (the condition added to it stays)."""
    if pname.startswith("cookie:") and orig:
        n = len(os.path.commonprefix([value, orig]))
        if n:
            return "…" + value[n:]
    return value


def _check_boolean(proof: dict, rows: dict, pname: str) -> dict:
    """The static rule of a differential (above). -> {pname, true, k}: the true flow the engine builds its own probe
    from and the index of its comparison that flips. Raises ProofError."""
    trues, falses = proof["true_flow_ids"], proof["false_flow_ids"]
    vals = {i: _plain_value(rows[i], pname) for i in (*trues, *falses)}
    parts = {i: _b_parts(v) for i, v in vals.items()}
    shapes = {i: _b_shape(v) for i, v in vals.items()}
    oid = proof.get("original_flow_id")
    ov = _plain_value(rows[oid], pname) if oid in rows else None
    q = lambda i: _scrub(repr(_shown(pname, vals[i], ov)))[:70]          # noqa: E731
    qo = _scrub(repr(_shown(pname, ov or "", ov)))[:70]
    name = pname.split(":", 1)[-1]

    def flips(t: int, f: int) -> tuple[Optional[int], str]:
        """(index of THE comparison that flips, "") when the false value is the true one with exactly one comparison
        flipped from true to false and nothing else changed; else (None, what is wrong)."""
        (st, tt), (sf, tf) = shapes[t], shapes[f]
        if st != sf or len(tt) != len(tf):
            return None, "outside"
        ks = [n for n, (a, b) in enumerate(zip(tt, tf)) if a != b]
        if len(ks) > 1:
            return None, "several"
        if len(ks) == 1 and tt[ks[0]] and not tf[ks[0]]:
            return ks[0], ""
        return None, "evidently"

    # each true has its own false twin: the same skeleton, one comparison flipped (t1/f1 and t2/f2, either pairing);
    # the twins may differ from each other in a few characters (below)
    t1, t2 = trues
    f1, f2 = falses
    pairings = (((t1, f1), (t2, f2)), ((t1, f2), (t2, f1)))
    good = next(((x, y) for x, y in pairings if flips(*x)[0] is not None and flips(*y)[0] is not None), None)
    if good is None:
        whys = {flips(t, f)[1] for t in trues for f in falses}
        if "several" in whys and "evidently" not in whys:
            raise ProofError(f"more than one comparison in {name} changes between a true and a false value ({q(t1)}, "
                             f"{q(t2)} vs {q(f1)}, {q(f2)}): exactly ONE comparison may flip from true to false, the "
                             f"others must stay as they are: {BOOLEAN_HOWTO}")
        if "evidently" in whys or "several" in whys:
            raise ProofError(f"no literal comparison in {name} is evidently true in both trues and evidently false in "
                             f"both falses ({q(t1)}, {q(t2)} vs {q(f1)}, {q(f2)}): {BOOLEAN_HOWTO}")
        raise ProofError(f"the true and false values of {name} ({q(t1)}, {q(t2)} vs {q(f1)}, {q(f2)}) differ outside "
                         f"a literal comparison the engine can evaluate: {BOOLEAN_HOWTO}")
    for a, b in [(t, f) for t in trues for f in falses] + [tuple(trues), tuple(falses)]:
        if (w := _span(vals[a], vals[b])) > DIFF_MAX_SPAN:
            raise ProofError(f"the values of {name} in flows {a} and {b} differ in {w} characters (at most "
                             f"{DIFF_MAX_SPAN}: only the condition may change, not the size of the payload): "
                             f"{BOOLEAN_HOWTO}")
    flip = {}
    for t, f in good:
        k = flips(t, f)[0]
        flip[t] = flip[f] = k
    for i in (t1, *falses):
        if parts[i][flip[i]][3] is None:
            raise ProofError(_CONST_NO_PROBE)

    # each value its own literals: 1=1 and 1==1 are the same condition twice (a value read as a number reads 1 both
    # times), so they show nothing the first one did not
    def lits(i: int) -> tuple[str, str]:
        m = parts[i][flip[i]][3]
        return (m["l"].replace(" ", ""), m["r"].replace(" ", "")) if m else ("", "")
    for a, b, what in ((t1, t2, "true"), (f1, f2, "false")):
        if lits(a) == lits(b):
            raise ProofError(f"the two {what} values of {name} ({q(a)}, {q(b)}) compare the same literals "
                             f"{lits(a)[0]!r} and {lits(a)[1]!r}: each value needs its own pair (1=1 and 2=2, "
                             f"1=2 and 2=3), so that the literals themselves cannot be what the page reacts to: "
                             f"{BOOLEAN_HOWTO}")
    # the original value holds no condition: an answer that already reacts to a comparison in it (a filter that
    # blocks 3=3) says nothing about the true / false values built from it
    if ov is not None:
        if _b_parts(ov):
            raise ProofError(f"the original value of {name} ({qo}) already holds a comparison or "
                             f"condition the engine evaluates: the original must be a plain value (the true and "
                             f"false values add the condition to it): {BOOLEAN_HOWTO}")
        # ... and the four values are that original with the condition ADDED: an unrelated original (<script>, a
        # word a filter blocks) says nothing about how the page answers the payload
        if ov and (bad := [i for i in (*trues, *falses) if not vals[i].startswith(ov)]):
            raise ProofError(f"the {'true' if bad[0] in trues else 'false'} value of {name} ({q(bad[0])}) does not start "
                             f"with the original value ({qo}): each of the four values must be the "
                             f"original with the condition added to it (1 / 1 AND 1=1, bob / bob' AND 'a'='a): "
                             f"{BOOLEAN_HOWTO}")
    info = {"pname": pname, "true": t1, "k": flip[t1]}
    _probe_rows(rows, info, None)           # raises when the engine cannot build its own probe from this payload
    return info


def _probe_pieces(m: re.Match, want: bool, rng) -> Optional[list[tuple[int, int, str]]]:
    """The literals of comparison ``m`` (positions in its value) replaced by fresh ones that make it ``want``:
    [(start, end, new text)]. Numbers get random numbers (6 digits; 3 inside a product), quoted strings random
    letters. ``rng`` None: placeholders (NNNNNN / MMMMMM) for the approval text. None when this comparison has no
    literal the engine can replace (an empty string, a decimal, both sides sums)."""
    l, r, op = m["l"], m["r"], m["op"]
    ls, rs = m.start("l"), m.start("r")
    if l[0] in "'\"" or r[0] in "'\"":
        def inner(t: str, s: int) -> Optional[tuple[int, int]]:
            stop = len(t) - 1 if len(t) >= 2 and t[-1] == t[0] else len(t)
            return (s + 1, s + stop) if re.fullmatch(r"[A-Za-z0-9]{1,32}", t[1:stop]) else None
        cl, cr = inner(l, ls), inner(r, rs)
        if not cl or not cr:
            return None
        for _ in range(50):
            a = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(6)) if rng else "nnnnnn"
            b = a if want == (op in ("=", "==", "===")) else (
                "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(6)) if rng else "mmmmmm")
            nl = l[:cl[0] - ls] + a + l[cl[1] - ls:]
            nr = r[:cr[0] - rs] + b + r[cr[1] - rs:]
            if rng is None or _b_truth(nl, op, nr) is want:
                return [(cl[0], cl[1], a), (cr[0], cr[1], b)]
        return None
    if "." in l or "." in r:
        return None
    runs_l = [(ls + x.start(), ls + x.end()) for x in re.finditer(r"\d+", l)]
    runs_r = [(rs + x.start(), rs + x.end()) for x in re.finditer(r"\d+", r)]
    if len(runs_r) == 1:
        free, fixed, fixed_left = runs_l, runs_r[0], False
    elif len(runs_l) == 1:
        free, fixed, fixed_left = runs_r, runs_l[0], True
    else:
        return None
    width = 3 if "*" in l + r else 6
    if rng is None:
        return [(s, e, "N" * width) for s, e in free] + [(fixed[0], fixed[1], ("N" if want else "M") * 6)]
    text, base = m.group(), m.start()

    def put(pieces) -> str:
        out = text
        for s, e, new in sorted(pieces, reverse=True):
            out = out[:s - base] + new + out[e - base:]
        return out
    for _ in range(50):
        pieces = [(s, e, str(rng.randint(10 ** (width - 1), 10 ** width - 1))) for s, e in free]
        mm = _B_CMP.fullmatch(put(pieces))
        v = _arith(mm["r"] if fixed_left else mm["l"]) if mm else None
        if v is None or v != int(v):
            continue
        neg = (l if fixed_left else r).lstrip().startswith("-")
        d = rng.randint(1, 99999)
        for x in (int(v), int(v) + d, int(v) - d):
            if (x < 0) != neg or x == 0 and neg:
                continue
            got = pieces + [(fixed[0], fixed[1], str(abs(x)))]
            mm = _B_CMP.fullmatch(put(got))
            if mm and _b_truth(mm["l"], op, mm["r"]) is want:
                return got
    return None


def _with_value(row, pname: str, plain: str, pieces: list[tuple[int, int, str]]):
    """A copy of ``row`` whose parameter ``pname`` reads ``plain`` with ``pieces`` replaced, every other parameter
    unchanged. The replaced characters are letters and digits, which no URL / JSON / HTML encoding changes, so the same
    characters are replaced in the raw URL / body, at the place that decodes to the right value (tried in turn). None
    when there is none."""
    cur, text = dict(row), plain
    others = {k: v for k, v in _params_of(row).items() if k != pname}
    alnum = re.compile(r"[A-Za-z0-9]+")
    for s, e, new in sorted(pieces, reverse=True):
        old, want = text[s:e], text[:s] + new + text[e:]
        if alnum.fullmatch(old) and alnum.fullmatch(new):
            forms = [(old, new)]
        else:                           # an operator: in the encoding it has in the raw request (an XML body: &lt;)
            encs = _OP_ENCODINGS[::-1] if pname == "body" else _OP_ENCODINGS
            forms = list(dict.fromkeys((f(old), f(new)) for f in encs))
        hit = None
        if pname.startswith("cookie:"):
            hit = _in_cookie(cur, pname, forms, want, others)
            if hit is None:
                return None
            cur, text = hit, want
            continue
        for (fo, fn), field in [(x, y) for x in forms for y in ("url", "req_body")]:
            hay = cur[field]
            if not hay or hit is not None:
                continue
            isb = isinstance(hay, (bytes, bytearray))
            hay = bytes(hay) if isb else str(hay)
            needle, repl = (fo.encode(), fn.encode()) if isb else (fo, fn)
            pos, tries = hay.find(needle), 0
            while pos >= 0 and tries < 500 and hit is None:
                cand = dict(cur, **{field: hay[:pos] + repl + hay[pos + len(needle):]})
                if _plain_value(cand, pname) == want and \
                        {k: v for k, v in _params_of(cand).items() if k != pname} == others:
                    hit = cand
                pos, tries = hay.find(needle, pos + 1), tries + 1
        if hit is None:
            return None
        cur, text = hit, want
    return cur


def _set_cookie(row, name: str, raw: str) -> Optional[dict]:
    """A copy of ``row`` whose cookie ``name`` has the raw value ``raw``: only the characters of that value in the
    Cookie header change; every other cookie, every separator, every other header stays byte for byte."""
    ch = _cookie_header(row)
    if ch is None:
        return None
    idx, value = ch
    span = next(((s, e) for n, s, e in _cookie_spans(value) if n == name), None)
    if span is None:
        return None
    hs = [[k, v] for k, v in _headers_of(row)]
    hs[idx][1] = value[:span[0]] + raw + value[span[1]:]
    return dict(row, req_headers=json.dumps(hs))


def _in_cookie(cur, pname: str, forms: list[tuple[str, str]], want: str, others: dict) -> Optional[dict]:
    """``_with_value``'s step for a cookie parameter: ``forms`` (old, new) replaced in the cookie's raw value at the
    place that makes it read ``want``, nothing else changed (query / body parameters ``others``, every other cookie
    and header). None when there is no such place."""
    name = pname.split(":", 1)[1]
    raw = next((v for k, v in (_cookies_of(cur) or []) if k == name), None)
    if raw is None:
        return None
    for fo, fn in forms:
        pos, tries = raw.find(fo), 0
        while pos >= 0 and tries < 500:
            cand = _set_cookie(cur, name, raw[:pos] + fn + raw[pos + len(fo):])
            if cand is not None and _plain_value(cand, pname) == want and \
                    {k: v for k, v in _params_of(cand).items() if k != pname} == others and \
                    [n for n, _a, _b in (_cookie_diff(cur, cand)[0] or [("?", "", "")])] in ([name], []):
                return cand
            pos, tries = raw.find(fo, pos + 1), tries + 1
    return None


def _order_pieces(m: re.Match, want: bool, rng, nm: tuple[str, str]) -> Optional[list[tuple[int, int, str]]]:
    """The second probe of a comparison of two single numbers: the SAME two fresh numbers ``nm`` (N < M) on both
    probes, only their order swapped, with an ordering operator (the proof's own when it is one, else ``<``):
    ``N<M`` true, ``M<N`` false. Both carry the same tokens, so a page that reacts to how many different terms the
    value holds (a search that lists its distinct terms) answers both alike. None when it cannot read ``want``."""
    l, r, op = m["l"], m["r"], m["op"]
    rl, rr = list(re.finditer(r"\d+", l)), list(re.finditer(r"\d+", r))
    if len(rl) != 1 or len(rr) != 1 or "." in l + r:
        return None
    new_op = op if op in ("<", ">", "<=", ">=") else "<"
    ls, rs = m.start("l"), m.start("r")
    for a, b in (nm, nm[::-1]):
        nl, nr = l[:rl[0].start()] + a + l[rl[0].end():], r[:rr[0].start()] + b + r[rr[0].end():]
        if rng is None and (a, b) == (nm if want else nm[::-1]) or rng is not None and _b_truth(nl, new_op, nr) is want:
            out = [(ls + rl[0].start(), ls + rl[0].end(), a), (rs + rr[0].start(), rs + rr[0].end(), b)]
            if new_op != op:
                out.append((m.start("op"), m.end("op"), new_op))
            return out
    return None


# the encodings an operator character may have in the raw request (tried in turn; the decoded value decides)
_OP_ENCODINGS = (lambda x: x, lambda x: quote(x, safe=""), lambda x: quote(x, safe="").lower(),
                 lambda x: quote(quote(x, safe=""), safe=""), lambda x: quote(quote(x, safe=""), safe="").lower(),
                 lambda x: html.escape(x, quote=False))


def _probe_rows(rows: dict, info: dict, rng) -> list[dict]:
    """The engine's own probe of a differential, built from the first true flow's flipping comparison: (1) fresh
    literals, once true (N=N) and once false (N=M); (2) for a comparison of two single numbers also the same two
    fresh numbers in both orders (N<M true, M<N false). ``rng`` None: placeholders, for the plan / approval text.
    Raises ProofError when it cannot be built."""
    t, pname = info["true"], info["pname"]
    plain = _plain_value(rows[t], pname)
    _s, _e, _t, m = _b_parts(plain)[info["k"]]
    why = (f"the engine cannot build its own probe from the comparison {_scrub(m.group() if m else '')!r} of "
           f"{pname.split(':', 1)[-1]} (it replaces the literals with fresh ones: numbers without decimals, quoted "
           f"strings of letters / digits, one side a single number; two single numbers also in both orders with < "
           f"or the proof's own ordering operator): {BOOLEAN_HOWTO}")
    plans = [(want, label, _probe_pieces(m, want, rng) if m else None) for want, label in zip((True, False), _PROBE_LABELS)]
    numeric = m is not None and m["l"][0] not in "'\"" and m["r"][0] not in "'\""
    if numeric and len(re.findall(r"\d+", m["l"])) == 1 and len(re.findall(r"\d+", m["r"])) == 1:
        if rng is None:
            nm = ("N" * 6, "M" * 6)
        else:
            a, b = sorted(rng.sample(range(100000, 1000000), 2))
            nm = (str(a), str(b))
        plans += [(want, label, _order_pieces(m, want, rng, nm)) for want, label in zip((True, False), _PROBE_LABELS[2:])]
    out = []
    for want, label, pieces in plans:
        row = _with_value(rows[t], pname, plain, pieces) if pieces else None
        if row is None:
            raise ProofError(why)
        row["id"] = -abs(int(rows[t]["id"])) if "id" in row else -t
        row["_label"] = label
        _fit_length(row)
        if rng is not None:                 # the value the target gets reads as intended, and nothing else changed
            st, tt = _b_shape(_plain_value(rows[t], pname))
            sp, tp = _b_shape(_plain_value(row, pname))
            if sp != st or tp != [want if n == info["k"] else x for n, x in enumerate(tt)]:
                raise ProofError(f"the engine's own probe of {pname.split(':', 1)[-1]} did not read as intended")
        out.append(row)
    return out


def _fit_length(row: dict) -> None:
    """A request the engine built with another body: its Content-Length header (if it has one) says the size of
    THAT body, so the approval line and the request agree (the probe's literals have the width of its placeholders,
    so the approval text stays the same for every run)."""
    hs = _headers_of(row)
    if any(k.lower() == "content-length" for k, _ in hs):
        n = str(len(row.get("req_body") or b""))
        row["req_headers"] = json.dumps([[k, n if k.lower() == "content-length" else v] for k, v in hs])


def _diff_info(proof: dict, rows: dict) -> dict:
    """``_check_boolean``'s result for a proof whose flows were already checked."""
    ch, _ = one_param_variant(rows[proof["original_flow_id"]], rows[proof["true_flow_ids"][0]], cookies=True)
    if not ch:
        raise ProofError("the true flow is not the original flow with one parameter value changed")
    return _check_boolean(proof, rows, ch[0])


def _check_marker(proof: dict, rows: dict, vuln_class: str = "", owner_key: Optional[str] = None) -> None:
    fid, cid, marker = proof["flow_id"], proof.get("control_flow_id"), proof["marker"]
    a, b = rows[fid], (rows[cid] if cid else None)
    if proof["reflection"]:
        if "xss" not in (vuln_class or "").lower():
            raise ProofError("proof.reflection is only for XSS findings (vuln_class containing 'xss'): for other "
                             "classes the marker must be text only the response can contain")
        if not marker_in_request(a, marker):
            raise ProofError(f"proof.marker must be the payload that is in the request of flow {fid} (a reflection "
                             f"is an echo of that input)")
        if marker_in_request(b, marker):
            raise ProofError(f"proof.marker appears in the request of control flow {cid}: the control must not send it")
        ch, why = one_param_variant(a, b)
        if not ch:
            raise ProofError(f"the control flow {cid} must be flow {fid} with ONE parameter value changed: {why}")
        return
    oid = proof.get("owner_flow_id")
    mine = _session_identity(a)
    if cid is None and mine:
        raise ProofError(f"proof.control_flow_id is required: flow {fid} carries a session, so the control is the same "
                         f"request sent with another identity that must NOT see the marker")
    for i in [x for x in (fid, cid, oid) if x]:
        if marker_in_request(rows[i], marker):
            raise ProofError(
                f"proof.marker appears in the request of flow {i} (raw, URL-decoded, JSON-unescaped or base64): an "
                f"echo of your own input proves nothing (pick text only the response can contain; for XSS use "
                f"reflection: true)")
    if cid is not None:
        desc, why = identity_only_variant(a, b)
        if not desc:
            raise ProofError(f"the control flow {cid} must be the same request as flow {fid} with another identity: "
                             f"{why}")
    if mine:
        # the control is a THIRD logged-in identity: a guest control only shows the page is closed to guests (a
        # page every member may read would pass), the owner as control can never be "another identity"
        ctl = _session_identity(b)
        if not ctl:
            raise ProofError(f"the control flow {cid} carries no session: the control must be the same request sent "
                             f"with the session of a THIRD logged-in account (neither the exploit identity nor the "
                             f"data owner) that must NOT see the marker; a guest seeing nothing only shows that the page "
                             f"is closed to guests, not that it is closed to other members")
        if ctl == mine:
            raise ProofError(f"the control flow {cid} has the same session as the exploit flow {fid}: the control must "
                             f"be a third logged-in account")
    # Ownership witness: an access bug is "identity A sees data of identity B". Without B's own view of the data
    # the engine cannot tell it from A seeing A's own data (a profile, a debug page showing the caller's session).
    if not oid:
        raise ProofError(OWNER_REQUIRED)
    o = rows[oid]
    if (str(o["scheme"]).lower(), str(o["host"]).lower(), int(o["port"])) != (
            str(a["scheme"]).lower(), str(a["host"]).lower(), int(a["port"])):
        raise ProofError(f"the owner flow {oid} is not on the scheme / host / port of flow {fid}")
    if not plain_read(o):
        raise ProofError(f"the owner flow {oid} is a {o['method']}{' with a body' if o['req_body'] else ''}: it must be "
                         f"a plain read (GET or HEAD without a body), because the engine also sends it with the exploit "
                         f"identity's session. " + OWNER_HOWTO)
    owner = _session_identity(o)
    if not owner:
        raise ProofError(f"the owner flow {oid} carries no session (Cookie / Authorization / identity header): it must "
                         f"be the data owner's own logged-in view of the data. " + OWNER_HOWTO)
    if owner == mine:
        raise ProofError(f"the owner flow {oid} has the same identity as the exploit flow {fid}: this data appears to "
                         f"belong to the identity that requests it. " + OWNER_HOWTO)
    if str(o["method"]).upper() == str(a["method"]).upper() and str(o["url"]) == str(a["url"]) \
            and (o["req_body"] or b"") == (a["req_body"] or b""):
        raise ProofError(f"the owner flow {oid} is the exploit request itself sent with another identity: two "
                         f"identities that both see the data at the same address may share it or be the same user. "
                         + OWNER_HOWTO)
    if cid is not None and _session_identity(b) == owner:
        raise ProofError(f"the control flow {cid} has the session of the data owner (flow {oid}): the owner may see "
                         f"its own data; the control must be a third logged-in account")
    stored = _col(o, "resp_plain")
    if stored is None:
        stored = _col(o, "resp_body")
    if stored is None or marker.encode() not in bytes(stored)[:MAX_BODY]:
        raise ProofError(f"the stored answer of the owner flow {oid} does not contain the marker: the owner's own view "
                         f"must show the data the exploit reveals. " + OWNER_HOWTO)
    # The marker was never SENT to this host (by this token / run; for a human, with an identity of this proof):
    # otherwise the "owner's data" may be text the tester wrote into an account of its own (a second account's
    # profile holding the first account's own session hash)
    sent = marker_sent(marker, a, owner_key, [_session_identity(rows[i]) for i in (fid, cid, oid) if i])
    if sent is not None:
        raise ProofError(f"proof.marker appears in the request of flow {sent}, which was sent to this host "
                         f"{_SENT_BY if owner_key is not None else 'with an identity of this proof'} "
                         f"(raw, URL-decoded, JSON-unescaped or base64): text written to the target by the tester "
                         f"cannot show whose data it is. Pick text of the owner's that was never sent")
    # Nor a PADDED echo of such a write: a value the tester sent (name=zzqq7731 into one account, city=zzqq7731
    # into another), shown back with a little page text around it ("zzqq7731</"), is still the tester's own text.
    written = marker_written(marker, a, owner_key, [_session_identity(rows[i]) for i in (fid, cid, oid) if i])
    if written is not None:
        raise ProofError(f"proof.marker contains {written[1][:40]!r}, a value sent to this host in flow {written[0]} "
                         f"{_SENT_BY if owner_key is not None else 'with an identity of this proof'} (in any cheap "
                         f"encoding): text the tester wrote to the target, with page text around it, cannot show whose "
                         f"data it is. Pick text of the owner's that contains no value you sent")


_SENT_BY = "by this agent token / run (or by a listener that stores no owner: the agent browser, the proxy)"


def _sent_rows(a, owner_key: Optional[str], idents: list, cols: str = "id, url, req_headers, req_body"):
    """The flows to the host / port of ``a`` of ownership key ``owner_key`` (an agent: everything that token / run
    sent, and every flow without an owner, such as the agent listener's), or for a human (None) the flows with one of
    the session identities ``idents``."""
    conn = db.connect()
    try:
        q = f"SELECT {cols} FROM flows WHERE host=? AND port=?"
        args: list = [str(a["host"]).lower(), int(a["port"])]
        if owner_key is not None:
            # with the flows that have no owner: the agent listener (agent browser, a caged agent's curl) stores its
            # traffic without one, so a write the agent made there counts too (this can only refuse more)
            q, args = q + " AND (owner=? OR owner IS NULL)", args + [owner_key]
        for r in conn.execute(q, args):
            if owner_key is None and _session_identity(r) not in idents:
                continue
            yield r
    finally:
        conn.close()


def marker_sent(marker: str, a, owner_key: Optional[str], idents: list) -> Optional[int]:
    """The id of a flow to the host / port of ``a`` whose request carries ``marker`` (``marker_in_request``), among the
    flows of ``_sent_rows``. None when there is none."""
    m = marker.lower()
    b64 = [e.decode().rstrip("=") for e in (base64.b64encode(marker.encode()), base64.urlsafe_b64encode(marker.encode()))]
    for r in _sent_rows(a, owner_key, idents):
        raw = " ".join([str(r["url"]), str(r["req_headers"] or ""),
                        (r["req_body"] or b"").decode("utf-8", "replace")])
        if not any(c in raw for c in "%\\+"):          # nothing to decode: the plain text is every variant
            if m in raw.lower() or any(e in raw for e in b64):
                return int(r["id"])
            continue
        if marker_in_request(r, marker):
            return int(r["id"])
    return None


# Headers whose values are transport / client plumbing, not data a tester writes into an account (the Host name, a
# content type, "keep-alive"): their values would only refuse markers that mention them.
_PLUMBING_HEADERS = frozenset({
    "host", "connection", "content-length", "content-type", "accept", "accept-encoding", "accept-language",
    "cache-control", "pragma", "te", "upgrade-insecure-requests", "priority", "dnt", "keep-alive", "upgrade"})


def _written_values(r) -> list[tuple[str, bool]]:
    """[(value, short pieces count)] of one request: every value the tester may have WRITTEN to the target with it
    (query / form / JSON-leaf values, multipart part contents, the text of an XML / plain body, cookie values, the
    values of non-plumbing headers). Short pieces (1-3 characters, matched as a whole word) count only for a write
    (a method other than GET / HEAD, or a body), and never for header values: a read's page=1 / lang=en writes
    nothing, and a browser's User-Agent is full of short numbers. Path segments are not values (/api/orders/2 would
    refuse every marker with "orders" in it)."""
    write = str(r["method"]).upper() not in ("GET", "HEAD") or bool(r["req_body"])
    out: list[tuple[str, bool]] = []
    for k, vs in _params_of(r).items():
        if k == "body":                                  # an opaque body: its own pieces below
            continue
        for v in vs:
            if k.startswith("body:") and v in ("true", "false", "null"):     # a JSON literal is no written text
                continue
            out.append((v, write))
    headers = _headers_of(r)
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    body = r["req_body"] or b""
    kind = _body_params(ctype, body)[0]
    text = body.decode("utf-8", "replace")
    if kind == "multipart":
        out += [(x, write) for x in re.findall(r"\r?\n\r?\n(.*?)\r?\n--", text, re.S)]
    elif kind == "raw":
        if "<" in text:                                  # XML / HTML: the text nodes and attribute values
            out += [(x, write) for x in re.findall(r">([^<]+)<", text) + re.findall(r'=\s*"([^"]*)"', text)]
        else:
            out.append((text, write))
    for k, v in headers:
        n = k.lower()
        if n == "cookie":
            out += [(v[s:e], write) for _n, s, e in _cookie_spans(v)]
        elif n not in _PLUMBING_HEADERS and not n.startswith("sec-"):
            out.append((v, False))
    return [(v, s) for v, s in out if v.strip()]


def _plain_variants(v: str) -> set[str]:
    """``_value_variants`` without the base64 forms: the readable text the value can show as."""
    out = {v}
    try:
        j = json.loads(v)
        if isinstance(j, str):
            out.add(j)
    except ValueError:
        pass
    for x in list(out):
        out |= _decodings(x)
    return out


_WORD = re.compile(r"[^\W_]+")


class _MarkerText:
    """A marker in every form a value could be found in it: lower-cased, URL / JSON / HTML-decoded, and the set of
    its words (letter / digit runs)."""

    def __init__(self, marker: str) -> None:
        self.forms = {marker.lower(), html.unescape(marker).lower()} | {m.lower() for m in _decodings(marker)}
        self.words = {w for m in self.forms for w in _WORD.findall(m)}

    def echo_of(self, value: Optional[str], short: bool = True) -> Optional[str]:
        """The form of ``value`` that the marker carries, or None: the value (raw, decoded, JSON-unquoted, base64,
        HTML-escaped) of 4+ characters anywhere in the marker; a word of the value as a whole word of the marker
        (4+ characters, or with ``short`` 1-3 characters too: "Profile of zq7" for name=zq7, "zzqq7731</" for
        name="zzqq7731 x")."""
        if value is None:
            return None
        for pv in _value_variants(value):
            for f in {pv, html.escape(pv), html.escape(pv, quote=False)}:
                fl = f.strip().lower()
                if len(fl) >= 4 and any(fl in m for m in self.forms):
                    return f
        for pv in _plain_variants(value):
            for w in _WORD.findall(pv.lower()):
                if (len(w) >= 4 or short) and w in self.words:
                    return w
        return None


def marker_written(marker: str, a, owner_key: Optional[str], idents: list) -> Optional[tuple[int, str]]:
    """(flow id, value) of a value written to the host / port of ``a`` (a flow of ``_sent_rows``) that the marker
    carries (``_MarkerText.echo_of``). None when there is none."""
    mt = _MarkerText(marker)
    for r in _sent_rows(a, owner_key, idents, "id, method, url, req_headers, req_body"):
        for v, short in _written_values(r):
            hit = mt.echo_of(v, short)
            if hit is not None:
                return int(r["id"]), hit
    return None


OWNER_HOWTO = ("Give owner_flow_id: a request you sent with the OWNER's session (another account than the exploit "
               "identity) to a page where the owner sees its OWN data by its session (its profile, its order list, its "
               "default page), whose answer holds the marker; the engine replays it as the owner (marker present) "
               "and with the exploit identity's session (marker must be absent: there the exploit identity sees its "
               "own data, not the owner's)")
OWNER_REQUIRED = ("proof.owner_flow_id is required in access mode: the marker must be shown to be ANOTHER identity's "
                  "data, otherwise this data may belong to the identity that requests it (a page that shows every user "
                  "their own session or profile is not an access bug). " + OWNER_HOWTO)


def _as_identity(row, ident_row, label: str = "") -> dict:
    """A copy of ``row`` sent as the identity of ``ident_row``: its Cookie / Authorization / identity headers replaced
    by those of ``ident_row`` (none when it has none, or when ``ident_row`` is None). Its id is the negative of the
    row's (a derived request with no stored answer of its own)."""
    d = dict(row)
    hs = [[k, v] for k, v in _headers_of(row) if k.lower() not in IDENTITY_HEADERS]
    if ident_row is not None:
        hs += [[k, v] for k, v in _headers_of(ident_row) if k.lower() in IDENTITY_HEADERS]
    d["req_headers"] = json.dumps(hs)
    d["id"] = -abs(int(row["id"]))
    d["_label"] = label or _OWNER_AS_EXPLOIT
    return d


def _owner_rows(proof: dict, rows: dict) -> list:
    """The owner-flow requests of one access verification, in the order of ``schedule``: None for the stored owner
    request itself, else the request the engine builds from it (as the exploit identity; in round 1 with a control
    also as the control identity and without any session)."""
    own, fid, cid = proof["owner_flow_id"], proof["flow_id"], proof.get("control_flow_id")
    oa = _as_identity(rows[own], rows[fid], _OWNER_AS_EXPLOIT)
    first = [None, oa]
    if cid:
        first += [_as_identity(rows[own], rows[cid], _OWNER_AS_CONTROL), _as_identity(rows[own], None, _OWNER_AS_GUEST)]
    return first + [None, oa]


# -- state_change: binding ---------------------------------------------------------------------------------------
# The session identity of a request. CSRF tokens are not part of it (they rotate per page and a read has none).
SESSION_HEADERS = IDENTITY_HEADERS - {"x-csrf-token", "x-xsrf-token"}


def _session_identity(row, without: Optional[str] = None) -> dict[str, Any]:
    """The session headers of a request (a Cookie header as the set of its cookies). ``without``: a cookie left out
    (the cookie a differential / timing proof injects into is its parameter, not its session)."""
    out: dict[str, Any] = {}
    for k, v in _headers_of(row):
        n = k.lower()
        if n in SESSION_HEADERS:
            if n == "cookie":
                cs = frozenset(x.strip() for x in v.split(";") if x.strip()
                               and (without is None or x.split("=", 1)[0].strip() != without))
                if cs or without is None:
                    out[n] = cs
            else:
                out[n] = v
    return out


_TOKEN_PARAM = r"csrf|xsrf|token|nonce|authenticity|state|_wpnonce"


def _value_variants(v: Optional[str]) -> set[str]:
    """A parameter value as the marker could carry it: raw, JSON-unquoted, URL-decoded (up to 3x), JSON-escaped, base64."""
    if v is None:
        return set()
    out = {v}
    try:
        j = json.loads(v)
        if isinstance(j, str):
            out.add(j)
    except ValueError:
        pass
    for x in list(out):
        out |= _decodings(x)
        out |= {base64.b64encode(x.encode()).decode().rstrip("="), base64.urlsafe_b64encode(x.encode()).decode().rstrip("=")}
    return out


def state_param_diff(a, b) -> tuple[Optional[tuple[str, Optional[str], Optional[str]]], str]:
    """(change, reason): ``b`` (the control action) is ``a`` (the exploit action) with exactly ONE parameter value
    changed, or exactly ONE parameter added / removed (mass assignment: the extra parameter is absent in the
    control). Same method, scheme, host, port, the SAME path and ALL headers identical (identity headers
    included). -> ((name, value in a or None when absent, value in b or None when absent), "")."""
    sa, sb = _shape(a), _shape(b)
    if (sa["method"], sa["scheme"], sa["host"], sa["port"]) != (sb["method"], sb["scheme"], sb["host"], sb["port"]):
        return None, "method / scheme / host / port differ"
    if sa["segments"] != sb["segments"]:
        return None, "the paths differ (this proof needs the SAME path)"
    if _all_headers(a) != _all_headers(b):
        return None, "headers differ (this proof needs identical headers, identity headers included)"
    pa, pb = _params_of(a), _params_of(b)
    diff = sorted({k for k in pa.keys() | pb.keys() if pa.get(k) != pb.get(k)})
    if len(diff) != 1:
        return None, (f"{len(diff)} parameters differ ({', '.join(diff) or 'none'}): exactly ONE parameter may change "
                      f"(a value, or the one parameter that is added / removed)")
    k = diff[0]
    return (k, " ".join(pa[k]) if k in pa else None, " ".join(pb[k]) if k in pb else None), ""


def describe_state_diff(a, b) -> str:
    ch, _ = state_param_diff(a, b)
    if not ch:
        return ""
    name, va, vb = ch
    if vb is None:
        return _scrub(f"parameter {name}: only in the exploit action ({va!r}), absent in the control")
    if va is None:
        return _scrub(f"parameter {name}: only in the control, absent in the exploit action")
    return _scrub(f"parameter {name}: {va!r} (exploit) vs {vb!r} (control)")


def _check_state(proof: dict, rows: dict) -> None:
    aid, cid, kid, rid = (proof.get(k) for k in _STATE_KEYS)
    marker = proof["marker"]
    a, c, k = rows[aid], rows[cid], rows[kid]
    for i in (aid, cid):
        ctype = next((v for h, v in _headers_of(rows[i]) if h.lower() == "content-type"), "")
        if _body_params(ctype, rows[i]["req_body"] or b"")[0] in ("multipart", "raw"):
            raise ProofError(f"flow {i} has an opaque body (multipart / XML / text): state_change compares named "
                             f"parameters, and an opaque body is one value that could differ in anything")
    ch, why = state_param_diff(a, c)
    if not ch:
        raise ProofError(f"the control action flow {cid} must be the exploit action flow {aid} with exactly ONE "
                         f"parameter changed, added or removed: {why}")
    # The one differing parameter is no anti-CSRF / state token: a rejected control (403, or a 200 "invalid token"
    # page) would make an ordinary action look like an exploit.
    pname = ch[0].split(":", 1)[-1]
    if re.search(_TOKEN_PARAM, pname, re.I):
        raise ProofError(f"the one differing parameter {pname} looks like a token / nonce / state parameter "
                         f"(csrf, xsrf, token, nonce, authenticity, state): a control that differs in a token is "
                         f"simply rejected, which proves nothing about the action")
    # The read is a plain read: GET, no body, not one of the actions again, SAME identity as the actions
    # (otherwise "act as A, read as B" mixes identities: B may see a marker that A's action never caused).
    # A different identity for the read is refused, not allowed: no case needs it that a same-identity read
    # cannot show, and every exception is a way to read someone else's data and call it a consequence.
    # HEAD has no body, so no marker could ever be found in it.
    if str(k["method"]).upper() != "GET":
        raise ProofError(f"the check flow {kid} is a {k['method']}: the read that shows the consequence must be a "
                         f"GET (a safe read with a body)")
    if k["req_body"]:
        raise ProofError(f"the check flow {kid} has a request body: it must be a plain read")
    for i in (aid, cid):
        if str(rows[i]["method"]).upper() == str(k["method"]).upper() and str(rows[i]["url"]) == str(k["url"]):
            raise ProofError(f"the check flow {kid} is the same request as action flow {i}: it must be a separate read")
    # the read and the reset go to the actions' own origin, and the reset acts as the same identity (L3)
    for i, what in ((kid, "check"), (rid, "reset")):
        if i and (str(rows[i]["scheme"]).lower(), int(rows[i]["port"])) != (str(a["scheme"]).lower(), int(a["port"])):
            raise ProofError(f"the {what} flow {i} is not on the scheme / port of the action flows")
    if _session_identity(k) != _session_identity(a):
        raise ProofError(f"the check flow {kid} uses another identity than the action flows (Cookie / Authorization / "
                         f"identity headers must be the same): the consequence must be read by the identity that "
                         f"acted")
    if rid and _session_identity(rows[rid]) != _session_identity(a):
        raise ProofError(f"the reset flow {rid} uses another identity than the action flows: the reset restores the "
                         f"state of the identity that acted")
    for i in [x for x in (aid, cid, kid, rid) if x]:
        if marker_in_request(rows[i], marker):
            raise ProofError(
                f"proof.marker appears in the request of flow {i} (raw, URL-decoded, JSON-unescaped or base64): the "
                f"marker must be a consequence only a read can show, not an echo of what was sent")
    # The marker is no padded echo either: the value of the differing parameter (4+ characters anywhere, in any
    # cheap encoding; a shorter value or a word of the value as a whole word) may not be inside the marker
    # ("Profile of zzqq77" for name=zzqq77, "Profile of zq7" for name=zq7 are stored values shown back).
    mt = _MarkerText(marker)
    for v in (ch[1], ch[2]):
        pv = mt.echo_of(v)
        if pv is not None:
            raise ProofError(f"proof.marker contains the value of the differing parameter {pname} ({pv[:40]!r}): "
                             f"a stored value shown back is an echo, not a consequence (pick text the change "
                             f"causes, not text derived from the value)")


# -- cost / approval text: the SAME plan the send_request gate makes ------------------------------------------
def request_of(row, timeout: float = REQUEST_TIMEOUT_S, swap: Optional[tuple[str, str]] = None):
    """The RepeaterRequest that re-sends a stored flow (never the global cookie jar). ``swap`` (old, new) replaces a
    token in URL, header values and body (case-insensitive)."""
    from blackwall.web import app as eng
    headers = _headers_of(row)
    url, body = str(row["url"]), row["req_body"]
    if swap:
        rx = re.compile(re.escape(swap[0]), re.I)
        url = rx.sub(swap[1], url)
        headers = [(rx.sub(swap[1], k), rx.sub(swap[1], v)) for k, v in headers]
        if body:
            body = re.sub(re.escape(swap[0].encode()), swap[1].encode(), body, flags=re.I)
    return eng.RepeaterRequest(
        method=row["method"], url=url, headers=headers,
        body_base64=base64.b64encode(body).decode("ascii") if body else None,
        verify_tls=False, follow_redirects=False, timeout=timeout, use_jar=False)


_OWNER_AS_EXPLOIT = "the owner's view sent with the exploit identity's session (built by the engine)"
_OWNER_AS_CONTROL = "the owner's view sent with the control identity's session (built by the engine)"
_OWNER_AS_GUEST = "the owner's view sent without any session (built by the engine)"


def plan(proof: dict, rows: dict[int, sqlite3.Row]) -> dict:
    """``{cost, facts, unsafe_ids, costs}`` of one verification, from ``agentpolicy._plan_send_request`` (the function
    the send_request gate uses): TE / verbatim / method-override flows are unsafe and cost what the gate says. The
    requests the engine builds itself (the owner's view as the exploit identity, a differential's own probe) are
    planned from the request they send and get a line of their own in the approval text."""
    per: dict[int, tuple[int, dict]] = {}
    for fid in dict.fromkeys(schedule(proof)):
        try:
            c, facts, _summ = agentpolicy._plan_send_request(request_of(rows[fid]))
        except agentpolicy.BadArgs as exc:
            raise ProofError(f"flow {fid} cannot be replayed: {exc}")
        per[fid] = (c, facts[0])
    if proof["kind"] == "state_change":
        # Replays that change state are unsafe whatever their HTTP method: they follow unsafe_methods (allow / ask /
        # deny) through the same decision as DELETE / PUT / PATCH. The read must really be a read.
        chk = proof["check_flow_id"]
        if per[chk][1]["unsafe"]:
            raise ProofError(f"the check flow {chk} is not a plain read ({'; '.join(per[chk][1]['why']) or 'unsafe method'})")
        for fid in (proof["action_flow_id"], proof["control_action_flow_id"], proof.get("reset_flow_id")):
            if fid:
                c, f = per[fid]
                per[fid] = (c, dict(f, unsafe=True, why=tuple(dict.fromkeys(
                    (*f["why"], "state_change proof: this replay changes state on the target")))))
    own = proof.get("owner_flow_id") if proof["kind"] == "replay_marker" and not proof.get("reflection") else None
    if own and per[own][1]["unsafe"]:
        # the owner's view is replayed with the exploit identity's session too: it must be a read
        raise ProofError(f"the owner flow {own} is not a plain read ({'; '.join(per[own][1]['why']) or 'unsafe method'})")

    def derived(row, label: str, key: int) -> tuple[int, dict]:
        try:
            c, facts, _summ = agentpolicy._plan_send_request(request_of(row))
        except agentpolicy.BadArgs as exc:
            raise ProofError(f"the request the engine builds from flow {key} cannot be sent: {exc}")
        return c, dict(facts[0], line=agentpolicy.clean_text(f"{facts[0]['line']}  [{label}]", 400))
    sched = schedule(proof)
    out = [per[f] for f in sched]
    if own:                     # the owner requests the engine builds itself (see _owner_rows)
        built = iter(_owner_rows(proof, rows))
        for n, f in enumerate(sched):
            if f == own and (r := next(built)) is not None:
                out[n] = derived(r, r["_label"], own)
    if proof["kind"] == "differential":
        t = proof["true_flow_ids"][0]
        info = _diff_info(proof, rows)
        ov = _plain_value(rows[proof["original_flow_id"]], info["pname"])
        shown = ""
        if info["pname"].startswith("cookie:"):          # the request line does not show the cookie the probe writes
            shown = "; " + info["pname"] + " = "
        probe = []
        for r in _probe_rows(rows, info, None):
            what = shown + _scrub(_shown(info["pname"], _plain_value(r, info["pname"]), ov))[:80] if shown else ""
            probe.append(derived(r, r["_label"] + what + " (shown as NNNNNN / MMMMMM, nnnnnn / mmmmmm in quotes: "
                                 "picked at random when sent)", t))
        out += probe * PROBE_ROUNDS
    return {"cost": sum(c for c, _f in out), "facts": [f for _c, f in out],
            "unsafe_ids": [f for f in per if per[f][1]["unsafe"]], "costs": {f: per[f][0] for f in per}}


def approval_notes(proof: dict, rows: dict) -> list[str]:
    """Extra lines for the approval text of a state_change proof: WHAT changes (the one parameter, control vs exploit
    value) and what the reset does. Scrubbed single lines."""
    if proof["kind"] == "differential":
        return [f"differential: besides the five flows (twice), the engine sends flow {proof['true_flow_ids'][0]} again "
                f"with the flipping comparison's literals replaced by fresh random ones it picks when it sends them "
                f"(true: N=N, false: N=M; for two single numbers also N<M and M<N), {PROBE_ROUNDS} rounds, each with "
                f"literals of its own; the page must follow the truth of the condition every time"]
    if proof["kind"] != "state_change":
        return []
    a, c = rows[proof["action_flow_id"]], rows[proof["control_action_flow_id"]]
    out = [f"state change under test: {describe_state_diff(a, c)}"]
    rid = proof.get("reset_flow_id")
    if rid:
        r = rows[rid]
        out.append(_scrub(f"reset: {str(r['method']).upper()} {r['url']}"))
    else:
        out.append("reset: none (the proof runs once, on fresh state only)")
    return out


# -- concurrency ------------------------------------------------------------------------------------------------
_slot_lock = threading.Lock()
_busy_tokens: dict[str, str] = {}      # token key -> what it is verifying (for the busy message)
_engine_slots = 0


def acquire(key: str, what: str = "") -> Callable[[], None]:
    """Take a verification slot (one per token, a few engine-wide); never waits: raises Busy. Returns the release
    function (call it exactly once, when the verification has finished: a slot is held until then)."""
    global _engine_slots
    with _slot_lock:
        if key in _busy_tokens:
            running = _busy_tokens[key] or "another finding"
            raise Busy(f"verification busy (one verification per token runs at a time): {running} is still being "
                       "verified. Its result will appear in list_findings (status / proof_result) when it is done. "
                       "Keep testing other things meanwhile; do not retry verify_finding or record_finding until "
                       "that result is there.")
        if _engine_slots >= MAX_PARALLEL_ENGINE:
            raise Busy(f"verification busy (the engine is running its maximum of {MAX_PARALLEL_ENGINE} verifications "
                       "for all agents). Keep testing other things meanwhile and call verify_finding again later; "
                       "the finding stays in list_findings.")
        _busy_tokens[key] = what
        _engine_slots += 1
    released = False

    def release() -> None:
        global _engine_slots
        nonlocal released
        with _slot_lock:
            if released:
                return
            released = True
            _busy_tokens.pop(key, None)
            _engine_slots -= 1
    return release


@contextlib.contextmanager
def slot(key: str, what: str = ""):
    """``acquire`` as a context manager."""
    release = acquire(key, what)
    try:
        yield
    finally:
        release()


# -- replays -------------------------------------------------------------------------
class Replayer:
    """Re-sends stored flows through the engine's Repeater endpoint, keeps the evidence, enforces the time cap."""

    def __init__(self, rows: dict[int, sqlite3.Row], send: Optional[Callable] = None, total_cap: float = TOTAL_CAP_S,
                 costs: Optional[dict[int, int]] = None):
        self.rows = rows
        self.send = send or _engine_send
        self.cap = total_cap
        self.deadline = time.monotonic() + total_cap
        self.costs = costs or {}
        self.flow_ids: list[int] = []        # the replays' own flow ids (History), in order
        self.sent = 0                        # replays made
        self.sent_cost = 0                   # requests they cost (what the gate would have charged)

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def replay(self, flow_id: int, timeout: float = REQUEST_TIMEOUT_S, row=None) -> dict:
        left = self.remaining()
        if left < 1.0:
            raise Stop(f"time cap of {self.cap:g} s reached before replay {self.sent + 1}")
        r = row if row is not None else self.rows[flow_id]
        cost = self.costs.get(flow_id, 1)
        try:
            detail = self.send(r, min(timeout, left))
        except Stop:
            raise                                    # refused before anything was sent
        except Exception:
            self.sent_cost += cost                   # it may have gone out: count it
            raise
        self.sent += 1
        self.sent_cost += cost
        if detail.get("id"):
            self.flow_ids.append(int(detail["id"]))
        return detail


def _engine_send(row, timeout: float, swap: Optional[tuple[str, str]] = None) -> dict:
    """The stored request, sent by ``POST /api/repeater/send`` (same function, same scope / netguard rules),
    then relabelled in History (source ``proof``)."""
    from fastapi import HTTPException
    from blackwall.web import app as eng
    from blackwall import hostguard
    req = request_of(row, timeout, swap)
    try:
        # a stored Host naming a host outside the scope is replayed only for this agent's own allow_foreign_host flow
        with hostguard.permitted(hostguard.replay_allow(row)):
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


def _text(detail: dict) -> str:
    """The response BODY (headers are never searched)."""
    return _body(detail)[:MAX_BODY].decode("utf-8", "replace")


def _failed(detail: dict) -> Optional[str]:
    if detail.get("status_code") is None:
        return detail.get("error") or "no response"
    return None


def _fail(reason: str, rp: Replayer) -> dict:
    return {"passed": False, "reason": reason, "replay_flow_ids": rp.flow_ids}


# Internal mark on a failed result: the target answered and the evidence the proof stands on was simply absent
# (marker not in the body, no interaction, no delay, no difference). Only these failures can make a retest "fixed";
# ``run`` drops the mark, so a verification's proof_result is unchanged.
GONE = {"gone": True}


def _ok(reason: str, rp: Replayer, **extra) -> dict:
    return {"passed": True, "reason": reason, "replay_flow_ids": rp.flow_ids, **extra}


# -- the four proofs -----------------------------------------------------------------
def _is_html(d: dict) -> bool:
    """The answer declares a markup type a browser runs scripts in and is drawn at all, not a redirect or a download
    (both rules are shared with the active scanner)."""
    hs = d.get("resp_headers") or []
    return (any(str(k).lower() == "content-type" and active.html_type(str(v)) for k, v in hs)
            and not active.not_rendered(d.get("status_code"), hs))


def _no_breakout(text: str, marker: str) -> str:
    """Why the verbatim echo of ``marker`` proves no XSS ("" if it does): none of its occurrences changes how
    the page is parsed where it lands (shared with the active scanner's context parser)."""
    broke, ctxs = active.reflection_breaks_out(text, marker)
    if broke or not ctxs:
        return ""
    where = "; ".join(f"{active.describe_xss_context(c)} (e.g. a marker ending in {active.xss_breakout_hint(c)!r})"
                      for c in ctxs)
    return (f"the marker came back verbatim, but where it lands none of its characters changes how the page is "
            f"parsed, so the echo is not XSS: it lands in {where}. A quote only counts inside a value or a JS string "
            f"opened with the same quote (and not escaped with \\); < only where a tag can start (not in <textarea>, "
            f"<title>, <style>, a comment or a JS string). Use a marker that leaves the context it lands in")


def _replay_marker(p: dict, rp: Replayer) -> dict:
    fid, cid, marker = p["flow_id"], p.get("control_flow_id"), p["marker"]
    oid = None if p["reflection"] else p.get("owner_flow_id")
    refl = p["reflection"]
    mode = "reflection" if refl else "access"
    diff = describe_diff(p, rp.rows)
    extra = {"mode": mode, "diff": diff}
    if not refl and not oid:                      # an old stored proof reaches here only past the checks: never
        return _fail(OWNER_REQUIRED, rp) | extra
    if refl and not cid:
        return _fail("proof.control_flow_id is required", rp) | extra
    if oid:
        extra["owner_flow_id"] = oid
    anon = not _session_identity(rp.rows[fid])
    built = _owner_rows(p, rp.rows) if oid else []
    for n in (1, 2):
        d = rp.replay(fid)
        if (err := _failed(d)):
            return _fail(f"replay {n} of flow {fid} got no response: {err}", rp) | extra
        if marker not in _text(d):
            return _fail(f"marker not found in the response body of replay {n} of flow {fid}", rp) | extra | GONE
        if refl and active.not_rendered(d.get("status_code"), d.get("resp_headers")):
            return _fail(f"the response of flow {fid} is a redirect (3xx with Location) or a download (Content-Disposition: "
                         f"attachment): a browser never renders that body, so an echo in it is not XSS", rp) | extra
        if refl and not _is_html(d):
            return _fail(f"the response of flow {fid} is not text/html: an echo in JSON / plain text is not XSS", rp) | extra
        if refl and (why := _no_breakout(_text(d), marker)):
            return _fail(f"replay {n} of flow {fid}: {why}", rp) | extra
        if cid:
            c = rp.replay(cid)
            if (err := _failed(c)):
                return _fail(f"control replay {n} of flow {cid} got no response: {err}", rp) | extra
            if marker in _text(c):
                if refl:
                    return _fail(f"marker also found in the control flow {cid} replay {n}: it does not depend on the "
                                 f"payload", rp) | extra
                return _fail(f"marker also found in the control flow {cid} replay {n}: the control identity sees this "
                             f"data too. Either every logged-in user sees it (then there is no access bug to prove: "
                             f"it stays a candidate) or the control is an account that is meant to see it (the "
                             f"owner, an admin, a member of the same team): give a control identity that must not "
                             f"see it", rp) | extra
            if d["status_code"] // 100 != c["status_code"] // 100:
                return _fail(f"exploit and control answered {d['status_code']} and {c['status_code']}: a control must "
                             f"be the same kind of answer (a missing object or a login page proves nothing)", rp) | extra
        if oid:
            # (1) the marker is the OWNER's data: the owner's own view shows it; (3) it is not the exploit
            # identity's own data: the same view, asked with the exploit identity's session, does not show it
            o = rp.replay(oid)
            if (err := _failed(o)):
                return _fail(f"owner replay {n} of flow {oid} got no response: {err}", rp) | extra
            if marker not in _text(o):
                return _fail(f"marker not found in replay {n} of the owner flow {oid}: the owner's own view must show "
                             f"the data the exploit reveals. " + OWNER_HOWTO, rp) | extra
            oa = rp.replay(oid, row=built[1])
            if (err := _failed(oa)):
                return _fail(f"the owner flow {oid} sent with the exploit identity (round {n}) got no response: "
                             f"{err}", rp) | extra
            if marker in _text(oa):
                return _fail(f"the owner flow {oid} sent with the exploit identity's session (round {n}) shows the "
                             f"marker too: this data appears to belong to the identity that requests it (its own view "
                             f"shows it), so seeing it is no access bug. " + OWNER_HOWTO, rp) | extra
            if not anon and oa["status_code"] // 100 != o["status_code"] // 100:
                return _fail(f"the owner flow {oid} answered the owner {o['status_code']} and the exploit identity "
                             f"{oa['status_code']} (round {n}): the exploit identity's own view must be the same kind "
                             f"of answer (a refusal or a login page shows nothing about whose data it is). "
                             + OWNER_HOWTO, rp) | extra
            if n == 1 and cid:
                # Session witness: a session header is not a session (sid=doesnotexist, Bearer x). The owner's view
                # asked as the control identity must be a page of its own (2xx, without the marker) and not the
                # page a visitor without any session gets; the same for the exploit identity.
                oc = rp.replay(oid, row=built[2])
                on = rp.replay(oid, row=built[3])
                for what, x in (("the control identity", oc), ("no session", on)):
                    if (err := _failed(x)):
                        return _fail(f"the owner flow {oid} sent with {what} got no response: {err}", rp) | extra
                if oc["status_code"] // 100 != 2:
                    return _fail(f"the owner flow {oid} sent with the control identity's session answered "
                                 f"{oc['status_code']}: " + CONTROL_NOT_LOGGED_IN, rp) | extra
                if marker in _text(oc):
                    return _fail(f"the owner flow {oid} sent with the control identity's session shows the marker: the "
                                 f"control identity sees this data as its own; the control must be a third account",
                                 rp) | extra
                if _same_answer(oc, on):
                    return _fail(f"the owner flow {oid} answers the control identity's session as it answers a "
                                 f"request without any session: " + CONTROL_NOT_LOGGED_IN, rp) | extra
                if not anon and _same_answer(oa, on):
                    return _fail(f"the owner flow {oid} answers the exploit identity's session as it answers a request "
                                 f"without any session: the exploit identity does not appear to be logged in, so "
                                 f"its access shows nothing a visitor without a session would not get", rp) | extra
    if refl:
        return _ok(f"marker came back verbatim (unencoded, text/html) in both replays of flow {fid} and is absent from "
                   f"control flow {cid} ({diff})", rp, **extra)
    if anon:
        # Without a session there is no "other identity" the data is kept from: a public page (a blog naming its
        # author) shows the owner's data to everyone by design. The replay is recorded, the verdict stays a candidate.
        return _fail(f"the replay held (the marker came back without a session in both replays of flow {fid}, the "
                     f"owner's own view (flow {oid}) shows it and that view without a session does not), but this is "
                     f"access without a session: whether the data is meant to be public the engine cannot decide, a "
                     f"human confirms it. Not proven", rp) | extra | {"replay_held": True}
    return _ok(f"marker seen by this identity in both replays of flow {fid}, absent for the control identity of flow "
               f"{cid} ({diff}); it is the owner's data: shown by the owner's own view (flow {oid}) and absent from "
               f"that view asked with the exploit identity's session; whether that data is private is for a human to "
               f"judge", rp, **extra)


CONTROL_NOT_LOGGED_IN = ("the control identity does not appear to be logged in (its session header is not a valid "
                         "session there). Give a control flow sent with the session of a valid THIRD account (neither "
                         "the exploit identity nor the data owner)")


def _same_answer(a: dict, b: dict) -> bool:
    """Two answers are the same page: the same status class and at least ``WITNESS_SIMILARITY`` of their pieces in
    common once dynamic values are masked (``_page_similarity``)."""
    return a["status_code"] // 100 == b["status_code"] // 100 and _page_similarity(_body(a), _body(b)) >= WITNESS_SIMILARITY


def _oast_hit(fresh: str, since: float) -> Optional[dict]:
    from blackwall.web import app as eng
    for i in list(eng.OAST_STATE["interactions"]):
        ts = i.get("received_at")
        if ts is not None and ts < since:
            continue
        for k in ("full_id", "unique_id"):
            x = str(i.get(k) or "").lower()
            if x and (x == fresh or x.endswith("." + fresh)):
                return i
    return None


def _oast(p: dict, rp: Replayer, wait_s: float = OAST_WAIT_S, poll_s: float = 0.5, any_label: bool = False) -> dict:
    """``any_label`` (retest only): the stored label may come from an earlier OAST session; it is swapped for a
    fresh label of the running session all the same (the proof was proven with it)."""
    from blackwall.web import app as eng
    st = eng.OAST_STATE
    client = st["client"]
    if client is None:
        return _fail("no active OAST session: a human must start one in Blackwall's OAST tab (an agent cannot "
                     "start it)", rp)
    if not st["polling"]:
        return _fail("the OAST session is paused (not polling); resume it and verify again", rp)
    fid, mine = p["flow_id"], p["oast_id"].lower()
    if not any_label and mine not in {str(u.get("label", "")).lower() for u in st["urls"]}:
        return _fail(f"oast_id {mine} is not a payload label issued by the running OAST session (take the first DNS "
                     f"label of a URL from check_oast)", rp)
    rec = eng._oast_url_record(client, f"proof verification (flow {fid})", secret=True)
    eng._oast_add_url(rec)
    fresh = str(rec["label"]).lower()
    st.setdefault("hidden", set()).add(fresh)          # the agent cannot read the label off check_oast meanwhile
    try:
        row = dict(rp.rows[fid])
        if not _swap_label(row, mine, fresh):
            return _fail(f"oast_id {mine} does not appear in the request of flow {fid}", rp)
        since = time.time()
        d = rp.replay(fid, row=row)
        note = f" (replay got no response: {_failed(d)})" if _failed(d) else ""
        end = min(time.monotonic() + wait_s, rp.deadline)
        while True:
            hit = _oast_hit(fresh, since)
            if hit:
                proto = str(hit.get("protocol", "?"))
                dns = " (DNS only: a resolver or WAF may have looked the name up without the target fetching it)" \
                    if proto.lower() == "dns" else ""
                return _ok(f"OAST interaction ({proto}) for this verification's own fresh label received after "
                           f"re-sending flow {fid}{dns}", rp, protocol=proto)
            if st["client"] is not client:
                return _fail("the OAST session was restarted during the verification", rp)
            if time.monotonic() >= end:
                break
            time.sleep(poll_s)
        return _fail(f"no OAST interaction for the fresh label within {wait_s:g} s of re-sending flow {fid}{note}",
                     rp) | ({} if note else GONE)
    finally:
        st["hidden"].discard(fresh)


def _swap_label(row: dict, old: str, new: str) -> bool:
    """Replace ``old`` by ``new`` in url / headers / body of a row copy; False when it was nowhere."""
    rx = re.compile(re.escape(old), re.I)
    hit = False
    url, n = rx.subn(new, str(row["url"]))
    hit |= n > 0
    headers, out = _headers_of(row), []
    for k, v in headers:
        v2, n = rx.subn(new, v)
        hit |= n > 0
        out.append([k, v2])
    body = row["req_body"]
    if body:
        body, n = re.subn(re.escape(old.encode()), new.encode(), body, flags=re.I)
        hit |= n > 0
    row.update(url=url, req_headers=json.dumps(out), req_body=body)
    return hit


def _timing(p: dict, rp: Replayer) -> dict:
    fid, did, bid, delay = p["flow_id"], p["double_flow_id"], p["baseline_flow_id"], p["min_delay_s"]
    tmo = 2 * delay + 5
    base: list[float] = []
    pay: list[float] = []
    dbl: list[float] = []
    codes: dict[int, set] = {bid: set(), fid: set(), did: set()}
    for n in (1, 2, 3):
        for name, flow, acc in (("baseline", bid, base), ("payload", fid, pay), ("double-delay payload", did, dbl)):
            d = rp.replay(flow, tmo)
            if (err := _failed(d)):
                return _fail(f"{name} replay {n} of flow {flow} got no response ({err}): a timeout or an error is "
                             f"never counted as a delay", rp)
            acc.append((d.get("duration_ms") or 0.0) / 1000.0)
            codes[flow].add(d.get("status_code"))
            if name == "baseline" and acc[-1] >= delay:
                return _fail(f"baseline too slow: flow {bid} took {acc[-1]:.2f} s, not below the claimed delay of "
                             f"{delay:g} s", rp)
    # the same kind of answer throughout: a slow error / login page for the payload is another code path, not a delay
    if len(set().union(*codes.values())) != 1:
        return _fail("the baseline, payload and double-delay replays answered different status codes ("
                     + ", ".join(f"flow {f}: {'/'.join(str(c) for c in sorted(codes[f], key=str))}" for f in (bid, fid, did))
                     + "): a delay is compared only between answers of the same kind", rp)
    slow = max(base)
    gap1, gap2 = min(pay) - slow, min(dbl) - slow
    if gap1 < 0.8 * delay:
        return _fail(f"payload not slow enough: fastest payload {min(pay):.2f} s - slowest baseline {slow:.2f} s = "
                     f"{gap1:.2f} s, needs >= {0.8 * delay:.2f} s (0.8 x {delay:g} s)", rp) | GONE
    if gap2 < 1.6 * delay:
        return _fail(f"double-delay payload not slow enough: fastest {min(dbl):.2f} s - slowest baseline {slow:.2f} s "
                     f"= {gap2:.2f} s, needs >= {1.6 * delay:.2f} s (1.6 x {delay:g} s): the delay must scale with "
                     f"the payload", rp) | GONE
    # ... and the double delay is really LONGER than the single one: a fixed penalty (a tarpit for an unknown session,
    # a slow lookup of any unknown value) makes both payloads equally slow, whatever delay they ask for. Not GONE:
    # the payloads ARE slow, so a retest must not read this as "fixed"
    step = min(dbl) - max(pay)
    if step < 0.5 * delay:
        return _fail(f"the delay does not grow with the requested time: fastest double-delay payload {min(dbl):.2f} s - "
                     f"slowest payload {max(pay):.2f} s = {step:.2f} s, needs >= {0.5 * delay:.2f} s (0.5 x {delay:g} "
                     f"s): it looks like a fixed penalty / delay for any unusual value, not the delay that was asked "
                     f"for", rp)
    return _ok(f"payload +{gap1:.2f} s and double-delay payload +{gap2:.2f} s over the slowest baseline "
               f"({slow:.2f} s), double-delay +{step:.2f} s over the slowest payload; needed >= {0.8 * delay:.2f} s, "
               f">= {1.6 * delay:.2f} s and >= {0.5 * delay:.2f} s", rp)


def _echo_forms(value: str) -> list[str]:
    """``value`` as a page may echo it: raw, URL-decoded / -encoded, HTML-escaped (every quote style), JSON-escaped.
    The order is fixed so that the n-th form of two values is the same encoding."""
    out = []
    for v in (value, unquote_plus(value)):
        h = html.escape(v)
        out += [v, h, html.escape(v, quote=False), h.replace("&#x27;", "&#39;"),
                h.replace("&quot;", "&#34;").replace("&#x27;", "&#39;"), h.replace("&quot;", "&#x22;"),
                json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1],
                quote(v, safe=""), quote_plus(v, safe="")]
    return out


def _uninject(body: str, value: str, orig_value: str, orig_body: str) -> tuple[str, bool]:
    """``body`` with every known encoding of the injected ``value`` put back to the same encoding of
    ``orig_value``: a page that only echoes the value then reads exactly like the original. -> (body, ambiguous);
    ambiguous: an echo form that also occurs in the original body was left as is (it cannot be told apart)."""
    if not value or value == orig_value:
        return body, False
    pairs = {}
    for fx, fo in zip(_echo_forms(value), _echo_forms(orig_value)):
        if fx and fx != fo:
            pairs.setdefault(fx, fo)
    ambiguous = False
    for fx in sorted(pairs, key=len, reverse=True):
        if fx not in body:
            continue
        if fx in orig_body:
            ambiguous = True
            continue
        body = body.replace(fx, pairs[fx])
    return body, ambiguous


def _len_close(a: int, b: int, tol: float) -> bool:
    return abs(a - b) <= tol * max(a, b)


def _differs(a: list, b: list, content: bool) -> Optional[str]:
    """How two stable sides differ: body length > 5 %, or (``content``: both byte-stable, echo-free, the trues equal to
    the original) the body itself. Bodies are compared with the echo of the injected value undone. The status is
    never a difference."""
    la, lb = len(a[0][1]), len(b[0][1])
    if not _len_close(la, lb, 0.05):
        return f"length {la} vs {lb}"
    if content and a[0][1] == a[1][1] and b[0][1] == b[1][1] and a[0][1] != b[0][1]:
        return f"content (same length class {la} vs {lb}, different body)"
    return None


def _differential(p: dict, rp: Replayer) -> dict:
    oid, tids, fids = p["original_flow_id"], p["true_flow_ids"], p["false_flow_ids"]
    names = [("original", oid)] + [("true", i) for i in tids] + [("false", i) for i in fids]
    # per flow and replay: (status, body with the echo of the injected value undone)
    sides: dict[int, list] = {i: [] for _, i in names}
    ambiguous = False
    for n in (1, 2):
        orig_body = ""
        for side, flow in names:
            d = rp.replay(flow)
            if (err := _failed(d)):
                return _fail(f"{side} replay {n} of flow {flow} got no response: {err}", rp)
            body = _body(d).decode("utf-8", "replace")
            if flow == oid:
                orig_body = body
            else:
                ch, _ = one_param_variant(rp.rows[oid], rp.rows[flow], cookies=True)
                if ch:
                    body, amb = _uninject(body, ch[2], ch[1], orig_body)
                    ambiguous |= amb
            sides[flow].append((d.get("status_code"), body))
    for side, flow in names:
        a, b = sides[flow]
        if a[0] != b[0]:
            return _fail(f"{side} side unstable: flow {flow} answered {a[0]} then {b[0]}", rp)
        if not _len_close(len(a[1]), len(b[1]), 0.02):
            return _fail(f"{side} side unstable: flow {flow} body length {len(a[1])} then {len(b[1])} (more than 2 % "
                         f"apart)", rp)
    codes = {sides[i][0][0] for _, i in names}
    if len(codes) != 1:
        return _fail(f"the five answers have different status codes ({', '.join(str(c) for c in sorted(codes))}): a "
                     f"status difference alone is never proof (an error page is not a false condition)", rp)
    o = sides[oid]
    for i in tids:
        if not _len_close(len(sides[i][0][1]), len(o[0][1]), 0.02):
            return _fail(f"the true flow {i} does not match the original flow {oid} (length {len(sides[i][0][1])} vs "
                         f"{len(o[0][1])}): a boolean test needs original ~ true", rp)
    f1, f2 = sides[fids[0]], sides[fids[1]]
    if not _len_close(len(f1[0][1]), len(f2[0][1]), 0.02):
        return _fail(f"the two false flows {fids[0]} and {fids[1]} do not answer alike (length {len(f1[0][1])} vs "
                     f"{len(f2[0][1])})", rp)
    # A content difference counts only when the echo could be undone everywhere and the trues then read exactly
    # like the (byte-stable) original: otherwise any changed value, echoed in some form, "differs".
    content = not ambiguous and all(s[0][1] == s[1][1] == o[0][1] for s in (o, *(sides[i] for i in tids)))
    for i in fids:
        if not _differs(sides[i], o, content) or any(not _differs(sides[i], sides[t], content) for t in tids):
            return _fail(f"no difference: the false flow {i} answers like the original flow {oid} (status "
                         f"{o[0][0]}, same length +-5 %, same content once the echo of the value is removed)", rp) | GONE
    # The engine's own probe: the same payload with literals it picks now (N=N, N=M). The page must follow the TRUTH
    # of the condition, not the characters the agent chose (a number read loosely, a search for the tokens, a filter
    # that blocks 3=3): the true probe answers like the trues, the false probe like the falses.
    # PROBE_ROUNDS times, each round with literals of its own: a safe page that splits values into two buckets by
    # some property of the text (a hash of the cookie, an A/B test) agrees with one round by chance (1 in 4 per pair)
    try:
        info = _diff_info(p, rp.rows)
        probes = [(n, r) for n in range(1, PROBE_ROUNDS + 1) for r in _probe_rows(rp.rows, info, _rng)]
    except ProofError as exc:
        return _fail(str(exc), rp)
    ov = _plain_value(rp.rows[oid], info["pname"])
    for (rnd, row), want in zip(probes, (True, False) * (2 * PROBE_ROUNDS)):
        d = rp.replay(tids[0], row=row)
        what = "true" if want else "false"
        if (err := _failed(d)):
            return _fail(f"the engine's own {what} probe (flow {tids[0]} with fresh literals) got no response: {err}", rp)
        body = _body(d).decode("utf-8", "replace")
        ch, _ = one_param_variant(rp.rows[oid], row, cookies=True)
        if ch:
            body, _amb = _uninject(body, ch[2], ch[1], orig_body)
        got = [(d.get("status_code"), body)] * 2
        like = (got[0][0] == o[0][0] and not _differs(got, o, content) and _len_close(len(body), len(o[0][1]), 0.02)
                if want else
                got[0][0] == o[0][0] and bool(_differs(got, o, content)) and _len_close(len(body), len(f1[0][1]), 0.02))
        if not like:
            return _fail(f"the engine's own {what} probe, round {rnd} of {PROBE_ROUNDS} ({row['_label'].split(':')[0]}: "
                         f"the same payload with fresh literals, "
                         f"{_scrub(repr(_shown(info['pname'], _plain_value(row, info['pname']), ov)))[:60]}) answered status "
                         f"{got[0][0]}, length {len(body)}, not like the {what} values (status {o[0][0]}, length "
                         f"~{len((o if want else f1)[0][1])}): the difference comes from the literal values themselves, "
                         f"not from whether the condition is true", rp)
    return _ok(f"two true variants ~ original (status {o[0][0]}, length ~{len(o[0][1])}), two false variants alike and "
               f"different from it: {_differs(sides[fids[0]], o, content)}; the engine's own probe with fresh "
               f"literals (true and false, {PROBE_ROUNDS} rounds) answered the same way", rp)


def _state_change(p: dict, rp: Replayer) -> dict:
    aid, cid, kid, rid = (p.get(k) for k in _STATE_KEYS)
    marker = p["marker"]
    extra: dict[str, Any] = {"mode": "state_change", "diff": describe_state_diff(rp.rows[aid], rp.rows[cid]),
                             "reset": bool(rid), "check_statuses": [], "marker_in_exploit_response": False,
                             "order_checked": bool(rid)}

    def act(flow: int, what: str):
        d = rp.replay(flow)                              # never retried: an action is sent once
        if (err := _failed(d)):
            return None, _fail(f"the {what} action (flow {flow}) got no response: {err}", rp) | extra
        return d, None

    def read(n: int):
        d = rp.replay(kid)
        if (err := _failed(d)):
            return None, _fail(f"check {n} (flow {kid}) got no response: {err}", rp) | extra
        extra["check_statuses"].append(d["status_code"])
        if d["status_code"] // 100 != 2:
            return None, _fail(f"check {n} answered {d['status_code']}: the consequence must be shown by a successful "
                               f"read (and every read must answer the same kind of answer: 2xx)", rp) | extra
        return d, None

    if rid:
        _d, bad = act(rid, "reset")
        if bad:
            return bad
    d1, bad = read(1)
    if bad:
        return bad
    first_reads = [_text(d1), ""]
    if marker in _text(d1):
        if rid:
            return _fail(f"the marker is already in the page after the reset flow {rid}: the reset did not restore "
                         f"the state", rp) | extra
        return _fail("state already changed; give a reset_flow_id or record fresh flows (the marker is already in "
                     "the check before any action: an earlier run changed the state, or the page always shows it)",
                     rp) | extra
    ctl, bad = act(cid, "control")
    if bad:
        return bad
    extra["action_statuses"] = {"control": ctl["status_code"]}
    # The control's own answer must not hold the marker either: then the action path itself prints it, with or
    # without the exploit parameter.
    if marker in _text(ctl):
        return _fail(f"the marker is in the response of the control action (flow {cid}): it does not depend on "
                     f"the exploit parameter", rp) | extra
    d2, bad = read(2)
    if bad:
        return bad
    first_reads[1] = _text(d2)
    if marker in _text(d2):
        return _fail(f"the control action (flow {cid}) also produces the marker: the read after it already shows it "
                     f"({extra['diff']})", rp) | extra
    exp, bad = act(aid, "exploit")
    if bad:
        return bad
    extra["action_statuses"]["exploit"] = exp["status_code"]
    if exp["status_code"] // 100 != ctl["status_code"] // 100:
        return _fail(f"the control action answered {ctl['status_code']} and the exploit {exp['status_code']}: a rejected "
                     f"control is no control (it must be the same kind of answer)", rp) | extra
    # Allowed, but recorded: the marker is not in any request (checked before), so it is not an echo of the input;
    # an exploit that answers with the new state (a profile JSON with the admin flag) is normal. The proof stands
    # on the separate reads below, and the human sees the flag.
    extra["marker_in_exploit_response"] = marker in _text(exp)
    for n in (3, 4):
        d, bad = read(n)
        if bad:
            return bad
        if marker not in _text(d):
            return _fail(f"marker not found in check {n} (flow {kid}) after the exploit action (flow {aid})"
                         + ("" if n == 3 else ": the change is not stable (it showed in check 3 only)"), rp) | extra | (
                GONE if n == 3 else {})
    if rid:
        # Round 2, other order, to kill pages that follow the request COUNT or ORDER (a counter, a captcha after N
        # requests): reset -> read: gone -> exploit as the FIRST action -> read: back.
        _d, bad = act(rid, "reset (2nd round)")
        if bad:
            return bad
        d, bad = read(5)
        if bad:
            return bad
        if marker in _text(d):
            return _fail(f"the marker is still there after the second reset (check 5): it is not caused by the exploit "
                         f"(a reset that does not undo it, or a page that follows time / request count)", rp) | extra
        e2, bad = act(aid, "exploit (2nd round)")
        if bad:
            return bad
        if e2["status_code"] // 100 != exp["status_code"] // 100:
            return _fail("the exploit answered another kind of answer in the second round", rp) | extra
        d, bad = read(6)
        if bad:
            return bad
        if marker not in _text(d):
            return _fail("the marker does not come back when the exploit is sent first (check 6): it follows the "
                         "request count / order, not the exploit", rp) | extra
    else:
        # One round only: a marker with digits ("have 2 saved", a time) may follow how many requests came before.
        norm = lambda t: re.sub(r"\d+", "#", t)      # noqa: E731
        nm = norm(marker)
        if "#" in nm and (nm in norm(first_reads[0]) or nm in norm(first_reads[1])):
            return _fail("the marker is a count or a time (its digits change, the rest of it is already on the page "
                         "before the exploit): give a reset_flow_id so the proof runs in a second order, or pick text "
                         "without numbers", rp) | extra
    note = " (the exploit action's own answer also holds the marker)" if extra["marker_in_exploit_response"] else ""
    return _ok(f"marker absent before and after the control action, present in two reads after the exploit action "
               f"{'and again in a second round in the other order ' if rid else ''}({extra['diff']}); checks answered {extra['check_statuses']}{note}; whether this change should have "
               f"been possible is for a human to judge", rp, **extra)


_RUN = {"replay_marker": _replay_marker, "oast": _oast, "timing": _timing, "differential": _differential,
        "state_change": _state_change}


def run(proof: dict, rows: dict[int, sqlite3.Row], send: Optional[Callable] = None,
        total_cap: Optional[float] = None, costs: Optional[dict[int, int]] = None) -> dict:
    """Execute a normalized proof against flows that were already checked. Returns
    {passed, reason, replay_flow_ids, requests_sent}; never raises for an expected failure (it is a candidate with a
    reason). An unexpected error is a failed proof too, with the requests it already cost counted."""
    rp = Replayer(rows, send, total_cap if total_cap is not None else cap_for(proof), costs)
    try:
        res = _RUN[proof["kind"]](proof, rp)
    except Stop as exc:
        res = {"passed": False, "reason": str(exc), "replay_flow_ids": rp.flow_ids}
    except Exception as exc:  # noqa: BLE001 — counted, refunded and audited by the caller, never a 500
        res = {"passed": False, "replay_flow_ids": rp.flow_ids,
               "reason": f"verification failed unexpectedly ({type(exc).__name__}); nothing was concluded"}
    res.pop("gone", None)
    res["requests_sent"] = rp.sent_cost
    return res


# -- retest: replay a PROVEN finding's proof after a fix ------------------------------------------------------------
# Three verdicts. ``still_vulnerable``: the proof passes again. ``fixed`` needs all three of: (1) every replay answered
# with the status class its stored flow got (no error, no 5xx, no new 401 / 403, no redirect where there was a page, a
# redirect to the same place where there was one, no truncated answer); (2) the evidence the proof stands on cleanly
# gone, confirmed by a second observation (``_confirm``); (3) a WITNESS: a replay of a flow the fix does not touch that
# answers as it did when it was stored (same status, body length within 5 %, same Location, and the same page: at least
# ``WITNESS_SIMILARITY`` of its pieces once dynamic values are masked), so the session is alive and no login / WAF /
# rate-limit page stands in for the target (``_witness_problem``). No witness, no "fixed".
# ``inconclusive``: anything else. "fixed" means only that THIS proof no longer passes, not that the vulnerability
# class is closed on the target.
VERDICTS = ("still_vulnerable", "fixed", "inconclusive")
WITNESS_TOL = 0.05          # a witness's body length may differ this much from its stored answer (tokens, dates)
# ... and its body must be the same page: the share of pieces (``active.chunks``: tags, text runs, lines, JSON items)
# both bodies have once dynamic values (tokens, numbers, timestamps) are masked (``active.mask_dynamic``), the
# masking the scanner and the authz test already use. A login / WAF page of about the same size shares little more
# than the site's frame with the page it stands in for; the same page answered again shares nearly every piece.
WITNESS_SIMILARITY = 0.8
_NOTE_SESSION = ("the stored requests carry the session of the day the finding was proven; pass session_from_flow_id "
                 "(a fresh flow of the same origin whose Cookie / Authorization / CSRF headers replace the finding's "
                 "own session) and retest again")
_AUTH = ("cookie", "authorization")


def _col(row, key: str):
    try:
        return row[key]
    except (KeyError, IndexError):
        return None


def retest_schedule(proof: dict) -> list[int]:
    """The most replays one retest sends: the proof's schedule, twice for ``oast`` (two fresh-label rounds). The
    confirmations of the other kinds fit inside their schedule (the proof stops early when the evidence is gone);
    a session witness (``needs_session_witness``) is planned by the caller on top."""
    return schedule(proof) * (2 if proof["kind"] == "oast" else 1)


def needs_session_witness(proof: dict, rows: dict) -> bool:
    """The proof has no flow of the finding's own identity that a fix leaves alone (an access-mode replay_marker, an
    oast) and that identity carries a session: the session flow of ``session_from_flow_id`` is the only witness."""
    k = proof["kind"]
    return (k == "oast" or (k == "replay_marker" and not proof.get("reflection"))) and bool(
        _session_identity(rows[primary_flow(proof)]))


def plain_read(row) -> bool:
    """A GET / HEAD without a body: safe to replay once as a witness."""
    return str(row["method"]).upper() in ("GET", "HEAD") and not row["req_body"]


def _changed_param(proof: dict, rows: dict) -> Optional[str]:
    """The one parameter a differential / timing proof changes (``query:id``, ``cookie:TrackingId``, ...), None for
    other kinds or when its flows no longer differ in exactly one value."""
    k = proof["kind"]
    if k == "differential":
        a, b = proof["original_flow_id"], proof["true_flow_ids"][0]
    elif k == "timing":
        a, b = proof["baseline_flow_id"], proof["flow_id"]
    else:
        return None
    ch, _ = one_param_variant(rows[a], rows[b], cookies=True)
    return ch[0] if ch else None


def _still_one_param(proof: dict, rows: dict) -> Optional[str]:
    """Why the flows of a differential / timing proof are no longer the base request with ONE value changed (a
    session replaced in a way that dropped the payload would make every variant the same request: the evidence
    would look gone, a false "fixed"). None when they are, or for other kinds."""
    k = proof["kind"]
    if k == "differential":
        base, others = proof["original_flow_id"], [*proof["true_flow_ids"], *proof["false_flow_ids"]]
    elif k == "timing":
        base, others = proof["baseline_flow_id"], [proof["flow_id"], proof["double_flow_id"]]
    else:
        return None
    names = set()
    for i in others:
        ch, why = one_param_variant(rows[base], rows[i], cookies=True)
        if not ch:
            return f"flow {i} is no longer flow {base} with one value changed ({why})"
        names.add(ch[0])
    return None if len(names) == 1 else "the variants no longer change the same parameter"


def with_session(proof: dict, rows: dict, sess_row) -> tuple[dict, list[str]]:
    """``rows`` (copies) with a fresh session: every proof flow whose session identity is the primary flow's (the
    identity that showed the bug) gets the session headers of ``sess_row`` (Cookie, Authorization, CSRF/XSRF: the
    rule of send_request's / run_authz's session_from_flow_id) in place of ALL its own session headers. A flow of
    another identity (the control of an access proof) keeps its own. -> (rows, header names; never values).
    ``sess_row`` must be on the primary flow's origin (checked by the caller). Raises ProofError when it carries no
    Cookie / Authorization, when the finding's own request has no session to refresh, when it is the session of
    another identity of this proof (a control), or when it lacks a Cookie / Authorization the finding's requests
    carry (an old and a new session would be mixed)."""
    from blackwall import authz
    sid = _col(sess_row, "id")
    got = authz.extract_session_headers(_headers_of(sess_row))
    names = {k.lower() for k, _ in got}
    if not names & set(_AUTH):
        raise ProofError(f"session_from_flow_id={sid}: the flow carries no Cookie/Authorization header")
    # a differential / timing proof whose value is a COOKIE: that cookie is the parameter under test, not part of
    # the session. Every flow keeps its own value of it (else the payload is gone, all variants are the same request
    # and the evidence looks gone: a false "fixed"); only the other session headers / cookies are refreshed
    pc = _changed_param(proof, rows)
    inj = pc.split(":", 1)[1] if pc and pc.startswith("cookie:") else None
    ident = _session_identity(rows[primary_flow(proof)], inj)
    if not ident:
        raise ProofError("the finding's own request carries no session (no Cookie / Authorization / identity header"
                         + (f" besides the cookie {inj} the payload is in" if inj else "") +
                         "): there is no session to refresh, retest without session_from_flow_id")
    mine = _session_identity(sess_row, inj)
    if inj and _cookies_of(sess_row) is None:
        raise ProofError(f"session_from_flow_id={sid}: its Cookie header cannot be split into plain name=value pairs "
                         f"(several Cookie headers, a cookie named twice, a piece without a name or a quoted value): "
                         f"the engine would have to rewrite it to keep the injected cookie {inj} in it. Give a flow "
                         f"with a plain Cookie header")
    if inj and not mine:
        raise ProofError(f"session_from_flow_id={sid} carries no session besides the cookie {inj}, which is the "
                         f"parameter this proof injects into (each flow keeps its own value of it): there is nothing "
                         f"to refresh, retest without session_from_flow_id")
    for i, r in rows.items():
        other = _session_identity(r, inj)
        if other != ident and other and other == mine:
            raise ProofError(f"session_from_flow_id={sid} carries the session of flow {i}, another identity of this "
                             f"proof (the control or the data owner): a retest as that identity would always look "
                             f"fixed. Give a flow of the identity that showed the bug")
    out = {}
    for i, r in rows.items():
        d = dict(r)
        if _session_identity(r, inj) == ident:
            own = authz.extract_session_headers(_headers_of(r))
            lack = sorted({k for k, _ in own if k.lower() in _AUTH and k.lower() not in names}, key=str.lower)
            if lack:
                raise ProofError(f"the finding's requests carry {', '.join(lack)} but session_from_flow_id={sid} does "
                                 f"not: an old and a new session would be mixed. Give a flow with the same session "
                                 f"headers")
            drop = {k.lower() for k, _ in own}
            hs = [[k, v] for k, v in _headers_of(r) if k.lower() not in drop and k.lower() not in names]
            new = [[k, v] for k, v in got]
            if inj:
                mine_val = next((v for k, v in (_cookies_of(r) or []) if k == inj), None)
                ck = [n for n, (k, _v) in enumerate(new) if k.lower() == "cookie"]
                if mine_val is None or len(ck) != 1:
                    raise ProofError(f"flow {i} or session_from_flow_id={sid} has no single Cookie header to keep "
                                     f"the injected cookie {inj} in")
                fresh = _set_cookie({"req_headers": json.dumps(new)}, inj, mine_val)
                new = json.loads(fresh["req_headers"]) if fresh else \
                    [[k, (v + "; " if v.strip() else "") + f"{inj}={mine_val}" if n == ck[0] else v]
                     for n, (k, v) in enumerate(new)]
            d["req_headers"] = json.dumps(hs + new)
        out[i] = d
    if (why := _still_one_param(proof, out)):
        raise ProofError(f"with the session of session_from_flow_id={sid} the proof would not test the same "
                         f"payload any more ({why}): retest without session_from_flow_id")
    return out, sorted(names)


def _cls(code) -> Optional[int]:
    return None if code is None else int(code) // 100


def _location(headers) -> Optional[str]:
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except ValueError:
            headers = []
    for kv in headers or []:
        if len(kv) == 2 and str(kv[0]).lower() == "location":
            return urlsplit(str(kv[1])).path or "/"
    return None


def _answer_problem(seen: list[tuple[int, dict]], rows: dict, fresh_session: bool) -> Optional[str]:
    """Why the replays do not show a target that answered as it did when the finding was proven (None: they do).
    Compared per flow with the status its stored request got."""
    for fid, d in seen:
        code = d.get("status_code")
        if code is None:
            return (f"the replay of flow {fid} got no response ({_scrub(str(d.get('error') or 'no response'))}): the "
                    f"target was not reached, so nothing can be said about a fix")
        notes = [n for n in (d.get("session_notes") or []) if isinstance(n, str)]
        if any("truncated" in n or "still open" in n for n in notes):
            return f"the answer to the replay of flow {fid} was cut short (truncated): a partial body says nothing about a fix"
        if fid < 0:
            continue        # a request the proof builds itself (the owner's view as the exploit identity): no stored
                            # answer; the proof judges it (no response or another kind of answer is a failure there)
        before = _col(rows[fid], "status_code")
        if before is None:
            return (f"the stored request of flow {fid} has no answer to compare with: the engine cannot tell whether the "
                    f"target answers as it did")
        if code >= 500:
            return f"the replay of flow {fid} answered {code} (server error): an error page is not a fix"
        if code in (401, 403) and before not in (401, 403):
            if fresh_session:
                return (f"the replay of flow {fid} answered {code} even with the session of session_from_flow_id (the "
                        f"proven request got {before}): either access is now refused (a possible fix) or that session "
                        f"/ its CSRF token is not valid either; the engine does not tell these apart, check the replay "
                        f"by hand")
            return f"the replay of flow {fid} answered {code} (the proven request got {before}): " + _NOTE_SESSION
        if _cls(code) != _cls(before):
            what = "a redirect (often to a login page)" if _cls(code) == 3 else "another kind of answer"
            return (f"the replay of flow {fid} answered {code} where the proven request got {before}: {what} cannot be "
                    f"told apart from a fix (a changed or expired session, a WAF, another page); check the replay by "
                    f"hand" + ("" if fresh_session else ", or pass session_from_flow_id when the session may be stale"))
        if _cls(code) == 3:
            now, then = _location(d.get("resp_headers")), _location(_col(rows[fid], "resp_headers"))
            if now != then:
                return (f"the replay of flow {fid} redirects to {_scrub(str(now))} where the proven request redirected "
                        f"to {_scrub(str(then))}: another redirect (often a login page) cannot be told apart from a fix")
    return None


def _like_stored(d: dict, row) -> Optional[str]:
    """None when the replay answers as the stored flow did: same status, same Location for a redirect, body length
    within ``WITNESS_TOL``. Else what differs."""
    before = _col(row, "status_code")
    if before is None:
        return "has no stored answer"
    if d.get("status_code") != before:
        return f"answered {d.get('status_code')}, stored {before}"
    if _cls(before) == 3 and _location(d.get("resp_headers")) != _location(_col(row, "resp_headers")):
        return "redirects elsewhere than stored"
    stored = _col(row, "resp_plain")
    if stored is None:
        stored = _col(row, "resp_body")
    if stored is None:
        return "has no stored body to compare with"
    body = _body(d)
    a, b = len(body), len(stored)
    if not _len_close(a, b, WITNESS_TOL):
        return f"answered {a} bytes where it stored {b} (more than {WITNESS_TOL:.0%} apart)"
    sim = _page_similarity(body, stored)
    if sim < WITNESS_SIMILARITY:
        return (f"answered a body of about the stored size but another page: {sim:.0%} of its pieces match the stored "
                f"answer (at least {WITNESS_SIMILARITY:.0%} needed; a login / WAF page can have the same size)")
    return None


def _page_similarity(a, b) -> float:
    """Share (0..1, Dice) of the pieces two bodies have in common once dynamic values are masked: ``active.chunks``
    of ``active.mask_dynamic`` (the authz test's "missing content" pieces). Two empty bodies are the same page."""
    def pieces(x) -> dict[str, int]:
        text = x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else str(x)
        out: dict[str, int] = {}
        for t in active.chunks(active.mask_dynamic(text)):
            out[t] = out.get(t, 0) + 1
        return out
    pa, pb = pieces(a), pieces(b)
    total = sum(pa.values()) + sum(pb.values())
    if not total:
        return 1.0
    return 2 * sum(min(n, pb.get(t, 0)) for t, n in pa.items()) / total


def _witness_flows(p: dict) -> tuple[list[tuple[int, bool]], bool]:
    """([(flow, first replay only)], any one suffices) of the proof flows a fix does not touch (when the finding's
    identity needs no session witness, see ``needs_session_witness``)."""
    k = p["kind"]
    if k == "timing":
        return [(p["baseline_flow_id"], False)], False
    if k == "differential":
        return [(p["original_flow_id"], False)], False
    if k == "state_change":                     # the first read (before any action) or the control action
        return [(p["check_flow_id"], True), (p["control_action_flow_id"], False)], True
    if k == "replay_marker":                     # reflection: the benign control; access without a session: the
        if p.get("control_flow_id"):             # control, or (no control given) the owner's own view
            return [(p["control_flow_id"], False)], False
        return [(p["owner_flow_id"], False)], False
    return [(p["flow_id"], False)], False        # oast without a session: its own request answers as before


def _replay_witness(p: dict, rows: dict, rp: Replayer, seen: list, sess_row) -> None:
    """Replay the witness once when the proof stopped before it (inside the planned cost: the proof's schedule has
    it, the session flow is planned by the caller)."""
    if needs_session_witness(p, rows):
        if sess_row is not None and plain_read(sess_row):
            rp.replay(int(sess_row["id"]), row=sess_row)
        return
    done = {i for i, _d in seen}
    for fid, _first in _witness_flows(p)[0]:
        if fid not in done:
            rp.replay(fid)


def _witness_problem(p: dict, rows: dict, seen: list, sess_row) -> Optional[str]:
    """None when a flow the fix does not touch answered as it did when it was stored (see the table in
    docs/plans/proof.md). Else why there is no witness."""
    k = p["kind"]
    pre = "no witness that the target still answers this identity as before (a login, WAF or rate-limit page "
    pre += "looks just like a fix): "
    if needs_session_witness(p, rows):
        if sess_row is None:
            return pre + ("this proof has no request of the finding's identity that a fix leaves alone; pass "
                          "session_from_flow_id (a fresh GET of the same user made with send_request) so the engine "
                          "can replay it as the witness")
        sid = int(sess_row["id"])
        ds = [d for i, d in seen if i == sid]
        if not ds:
            return pre + f"session_from_flow_id={sid} is not a GET without a body, so it is not replayed as a witness"
        why = _like_stored(ds[0], sess_row)
        return pre + f"the session flow {sid} {why}" if why else None
    flows, any_of = _witness_flows(p)
    whys = []
    for fid, first in flows:
        ds = [d for i, d in seen if i == fid][:1 if first else None]
        if not ds:
            whys.append(f"flow {fid} was not replayed")
            continue
        why = next((w for d in ds if (w := _like_stored(d, rows[fid]))), None)
        whys.append(f"flow {fid} {why}" if why else None)
    ok = any(w is None for w in whys) if any_of else all(w is None for w in whys)
    return None if ok else pre + "; ".join(w for w in whys if w)


def _oast_unpolled(since: float) -> Optional[str]:
    """Why no interaction could have been seen after ``since`` (the poll failed or did not run), else None."""
    from blackwall.web import app as eng
    st = eng.OAST_STATE
    if st.get("error"):
        return (f"the OAST session's poll reports an error ({_scrub(str(st['error']))}): an interaction could not have "
                f"been seen, so no interaction proves nothing")
    if (st.get("last_ok") or 0.0) < since:
        return "the OAST session has not polled successfully since the replay: no interaction proves nothing"
    return None


def _confirm(p: dict, rp: Replayer, seen: list, res: dict) -> tuple[str, str]:
    """The evidence was gone in the proof run: confirm it with a second observation of the same kind.
    -> (verdict, reason)."""
    kind = p["kind"]
    if kind == "replay_marker":
        fid, marker = p["flow_id"], p["marker"]
        if sum(1 for i, _d in seen if i == fid) < 2:
            rp.replay(fid)                                     # the proof stopped at the first miss: look once more
        mine = [d for i, d in seen if i == fid]
        if any(d.get("status_code") is not None and marker in _text(d) for d in mine):
            return "inconclusive", (f"the marker was in {sum(marker in _text(d) for d in mine)} of {len(mine)} replays "
                                    f"of flow {fid}: unstable, neither proven nor gone")
        what = "verbatim (unencoded) " if p["reflection"] else ""
        oid = None if p["reflection"] else p.get("owner_flow_id")
        if oid:
            # the marker is the owner's data: it may simply have changed (a new secret, a renamed order). Only when
            # the owner still sees it can its absence for the exploit identity mean a fix
            own = [d for i, d in seen if i == oid] or [rp.replay(oid)]
            o = own[-1]
            if o.get("status_code") is None or marker not in _text(o):
                return "inconclusive", (f"the marker is no longer in the replays of flow {fid}, but the owner's own view "
                                        f"(flow {oid}) does not show it either: the owner's data changed (or the target "
                                        f"no longer answers the owner as before), the marker is no longer valid, so its "
                                        f"absence says nothing about a fix (record a new proof with the owner's current "
                                        f"data)")
        return "fixed", f"the marker is no longer {what}in the response body of {len(mine)} replays of flow {fid}"
    if kind == "oast":
        if (why := _oast_unpolled(seen[-1][1].get("_sent_at", 0.0))):
            return "inconclusive", why
        again = _RUN["oast"](p, rp, any_label=True)            # a second round with its own fresh label
        if again.get("passed"):
            return "still_vulnerable", ("an OAST interaction came for the second round's fresh label (none in the "
                                        f"first): {again['reason']}")
        if not again.get("gone"):
            return "inconclusive", f"second OAST round: {again['reason']}"
        if (why := _oast_unpolled(seen[-1][1].get("_sent_at", 0.0))):
            return "inconclusive", why
        return "fixed", (f"no OAST interaction in two rounds, each with its own fresh label, after re-sending flow "
                         f"{p['flow_id']} (it answered both times)")
    if kind == "timing":
        dur = lambda fid: [(d.get("duration_ms") or 0.0) / 1000.0 for i, d in seen if i == fid]   # noqa: E731
        base, pay = dur(p["baseline_flow_id"]), dur(p["flow_id"]) + dur(p["double_flow_id"])
        d = p["min_delay_s"]
        if len(base) < 3 or len(pay) < 6:
            return "inconclusive", res["reason"]
        gap = max(pay) - max(base)
        if gap >= 0.5 * d:
            return "inconclusive", (f"the slowest payload replay was {gap:.2f} s over the slowest baseline (proven needs "
                                    f">= {0.8 * d:.2f} s on every one, gone needs < {0.5 * d:.2f} s on every one): "
                                    f"unstable, neither proven nor gone")
        return "fixed", (f"none of the 6 payload / double-delay replays (3 rounds) was delayed: the slowest was "
                         f"{gap:+.2f} s against the slowest baseline ({max(base):.2f} s), under {0.5 * d:.2f} s "
                         f"(0.5 x {d:g} s)")
    if kind == "differential":
        return "fixed", ("two stable rounds: the false variants now answer like the original and the true ones "
                         f"({res['reason']})")
    # state_change: the exploit action did not produce the marker on read 3; read once more
    kid = p["check_flow_id"]
    d = rp.replay(kid)
    if d.get("status_code") is not None and p["marker"] in _text(d):
        return "inconclusive", ("the marker was not in the first read after the exploit action but showed in the next: "
                                "a late consequence, neither proven nor gone")
    return "fixed", (f"after the control action and the exploit action (flow {p['action_flow_id']}) two reads of flow "
                     f"{kid} do not show the marker")


def _summary(seen: list[tuple[int, dict]]) -> list[dict]:
    """A short, value-free summary of what the target answered: per replay the stored flow it re-sent, its own
    History flow id, the status, the body size and the time. No headers, no bodies."""
    out = []
    for fid, d in seen[:30]:
        e = {"of": abs(fid), "flow_id": d.get("id"), "status": d.get("status_code"),
             "bytes": len(_body(d)), "ms": round(float(d.get("duration_ms") or 0.0))}
        if fid < 0:                 # a request the engine built from that flow (not the stored request itself)
            e["built"] = d.get("_label") or "a request the engine built from this flow"
        out.append(e)
    return out


def retest(proof: dict, rows: dict, send: Optional[Callable] = None, costs: Optional[dict[int, int]] = None,
           fresh_session: bool = False, sess_row=None) -> dict:
    """Replay a proven finding's proof (``rows``: already checked, a fresh session already in them) and judge it.
    ``sess_row``: the session_from_flow_id flow (replayed once as the witness when the proof needs it).
    -> {verdict, reason, replay_flow_ids, responses, requests_sent}. Never raises for an expected failure."""
    seen: list[tuple[int, dict]] = []
    inner = send or _engine_send

    def rec(row, timeout):
        t = time.time()
        d = inner(row, timeout)
        d["_sent_at"] = t
        if isinstance(row, dict) and row.get("_label"):
            d["_label"] = row["_label"]
        seen.append((int(row["id"]), d))
        return d

    look = dict(rows)
    if sess_row is not None:
        look.setdefault(int(sess_row["id"]), sess_row)
    cap = cap_for(proof) + (OAST_WAIT_S + REQUEST_TIMEOUT_S if proof["kind"] == "oast" else 0)
    rp = Replayer(rows, rec, cap, costs)
    if (why := _still_one_param(proof, rows)):           # never replay a proof whose payload is gone: false "fixed"
        return {"verdict": "inconclusive", "reason": f"the proof's flows no longer carry its payload: {why}",
                "replay_flow_ids": [], "responses": [], "requests_sent": 0}
    try:
        res = _RUN[proof["kind"]](proof, rp, **({"any_label": True} if proof["kind"] == "oast" else {}))
        if res.get("passed"):
            verdict, reason = "still_vulnerable", f"the proof passes again: {res['reason']}"
        elif (why := _answer_problem(seen, look, fresh_session)):
            verdict, reason = "inconclusive", why
        elif not res.get("gone"):
            verdict, reason = "inconclusive", f"the proof did not pass, but not because its evidence is gone: {res['reason']}"
        else:
            verdict, reason = _confirm(proof, rp, seen, res)
            if verdict == "fixed":
                _replay_witness(proof, rows, rp, seen, sess_row)
            if verdict != "still_vulnerable" and (why := _answer_problem(seen, look, fresh_session)):
                verdict, reason = "inconclusive", why
            elif verdict == "fixed" and (why := _witness_problem(proof, rows, seen, sess_row)):
                verdict, reason = "inconclusive", why
    except Stop as exc:
        verdict, reason = "inconclusive", f"the retest could not run to the end: {exc}"
    except Exception as exc:  # noqa: BLE001 — counted, refunded and audited by the caller, never a 500
        verdict, reason = "inconclusive", f"the retest failed unexpectedly ({type(exc).__name__}); nothing was concluded"
    if verdict == "fixed":
        if sess_row is not None:
            reason += (f"; the verdict rests on flow {sess_row['id']} (session_from_flow_id) belonging to the same user "
                       f"as the finding's own requests: the engine cannot tell users apart")
        reason += ("; this proof no longer passes, which does not mean the vulnerability class is closed on the "
                   "target (another parameter, path or payload may still work)")
    return {"verdict": verdict, "reason": reason, "replay_flow_ids": rp.flow_ids, "responses": _summary(seen),
            "requests_sent": rp.sent_cost}
