"""Proven findings: the ENGINE re-runs the proof an agent claims for a finding (docs/plans/proof.md).

A finding an agent reports is a *candidate* until this module has reproduced its proof with the engine's own
re-send path (``POST /api/repeater/send``: the replays land in History with source ``proof``). Four kinds:

``replay_marker``  flow_id, control_flow_id, marker, reflection?   proof request replayed twice, control twice: the
                                                                    marker (>= 6 chars, plain text) is in both proof
                                                                    BODIES, in neither control body, and in neither
                                                                    REQUEST (reflection: true allows XSS-style echo)
``oast``           flow_id, oast_id                                 the engine swaps oast_id for a FRESH label of the
                                                                    running OAST session and needs that label back
``timing``         flow_id, double_flow_id, baseline_flow_id,       alternating 3x; payload >= 0.8 d and double
                   min_delay_s (1..8)                               >= 1.6 d slower than the slowest baseline; a
                                                                    timeout / error is never a delay
``differential``   original_flow_id, true_flow_id, false_flow_id    2x each; each side stable, true ~ original,
                                                                    false differs from both

Binding (every kind): the proof flows are bound to the finding URL (same scheme/host/port/path as the primary flow)
and to each other (same method, same parameter NAMES, at most one path segment and the values of parameters /
Cookie / Authorization / identity headers differ). Agents may only use flows their own token sent. Everything is
bounded: a per-request timeout, a fixed number of replays per kind, a total time cap, a concurrency slot. The result is
``{passed, reason, replay_flow_ids}`` with a specific reason. Also here: the ``agent_findings`` table.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from blackwall import agentpolicy, db

KINDS = ("replay_marker", "oast", "timing", "differential")
TOTAL_CAP_S = 60.0          # all replays of one verification (timing: see cap_for)
REQUEST_TIMEOUT_S = 15.0    # one replay (timing: 2 d + 5)
OAST_WAIT_S = 20.0
MIN_MARKER = 6
MAX_MARKER = 300
MIN_DELAY_S = 1.0
MAX_DELAY_S = 8.0
MAX_BODY = 2_000_000        # response bytes looked at for a marker
MAX_FINDINGS_PER_TOKEN = 100
MAX_PARALLEL_PER_TOKEN = 1
MAX_PARALLEL_ENGINE = 4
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


def count_for(token_id: str) -> int:
    conn = _connect()
    try:
        return int(conn.execute("SELECT COUNT(*) FROM agent_findings WHERE token_id = ?", (token_id,)).fetchone()[0])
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
        out["control_flow_id"] = _flow_id(proof, "control_flow_id")
        marker = proof.get("marker")
        if not isinstance(marker, str) or not MIN_MARKER <= len(marker) <= MAX_MARKER:
            raise ProofError(f"proof.marker must be a string of {MIN_MARKER} to {MAX_MARKER} characters")
        refl = proof.get("reflection", False)
        if not isinstance(refl, bool):
            raise ProofError("proof.reflection must be true or false")
        if refl and not any(c in marker for c in REFLECTION_CHARS):
            raise ProofError("proof.reflection needs a marker with at least one of < > \" ' "
                             "(an echo only proves something when markup characters come back unencoded)")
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
    else:
        for k in ("original_flow_id", "true_flow_id", "false_flow_id"):
            out[k] = _flow_id(proof, k)
        if len({out["original_flow_id"], out["true_flow_id"], out["false_flow_id"]}) != 3:
            raise ProofError("proof.original_flow_id, true_flow_id and false_flow_id must be three different flows")
    return out


_ID_KEYS = ("flow_id", "control_flow_id", "baseline_flow_id", "double_flow_id", "original_flow_id",
            "true_flow_id", "false_flow_id")


def proof_flow_ids(proof: dict) -> list[int]:
    return list(dict.fromkeys(proof[k] for k in _ID_KEYS if proof.get(k)))


def primary_flow(proof: dict) -> int:
    return proof["original_flow_id"] if proof["kind"] == "differential" else proof["flow_id"]


def schedule(proof: dict) -> list[int]:
    """The flows of one verification in the order they are replayed (one entry per request)."""
    k = proof["kind"]
    if k == "replay_marker":
        return [proof["flow_id"], proof["control_flow_id"]] * 2
    if k == "oast":
        return [proof["flow_id"]]
    if k == "timing":
        return [proof["baseline_flow_id"], proof["flow_id"], proof["double_flow_id"]] * 3
    return [proof["original_flow_id"], proof["true_flow_id"], proof["false_flow_id"]] * 2


def cap_for(proof: dict) -> float:
    """Wall-clock cap of one verification. Timing replays are legitimately slow (3 x (d + 2 d + base)), so the cap
    follows the claimed delay; the per-request timeout (2 d + 5) always fits inside it."""
    if proof["kind"] == "timing":
        return min(100.0, 12 * proof["min_delay_s"] + 15)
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


def check_proof_flows(proof: dict, rows: dict[int, sqlite3.Row], url: str = "", owner: Optional[str] = None) -> None:
    """Kind-specific and binding checks against the stored flows. ``owner``: an agent token id (its proof flows
    must be flows that token sent), None for a human. Raises ProofError."""
    ids = proof_flow_ids(proof)
    prim = primary_flow(proof)
    if owner is not None:
        for i in ids:
            o = rows[i]["owner"] if "owner" in rows[i].keys() else None
            if o != owner:
                what = ("captured by the human proxy listener" if o is None and rows[i]["source"] == "proxy"
                        else "not sent by this agent token")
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
    for n, a in enumerate(ids):
        for b in ids[n + 1:]:
            if (why := bind_reason(a, rows[a], b, rows[b])):
                raise ProofError(why)
    if proof["kind"] == "replay_marker":
        _check_marker(proof, rows)
    elif proof["kind"] == "oast":
        r = rows[proof["flow_id"]]
        hay = " ".join([str(r["url"]), str(r["req_headers"] or ""), (r["req_body"] or b"").decode("utf-8", "replace")]).lower()
        if proof["oast_id"].lower() not in hay:
            raise ProofError(f"proof.oast_id {proof['oast_id']} does not appear in the request of flow {proof['flow_id']}")


def _request_text(r) -> str:
    """Everything of a request a marker could be hiding in: URL, headers, body, also decoded."""
    url = str(r["url"])
    body = (r["req_body"] or b"").decode("utf-8", "replace")
    head = str(r["req_headers"] or "")
    return "\n".join([url, unquote_plus(url), head, body, unquote_plus(body)]).lower()


def _check_marker(proof: dict, rows: dict) -> None:
    m = proof["marker"].lower()
    if proof["reflection"]:
        return
    for fid in (proof["flow_id"], proof["control_flow_id"]):
        if m in _request_text(rows[fid]):
            raise ProofError(
                f"proof.marker appears in the request of flow {fid}: an echo of your own input proves nothing "
                f"(pick text only the response can contain; for XSS-style reflection use reflection: true)")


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


def plan(proof: dict, rows: dict[int, sqlite3.Row]) -> dict:
    """``{cost, facts, unsafe_ids, costs}`` of one verification, from ``agentpolicy._plan_send_request`` (the function
    the send_request gate uses): TE / verbatim / method-override flows are unsafe and cost what the gate says."""
    per: dict[int, tuple[int, dict]] = {}
    for fid in dict.fromkeys(schedule(proof)):
        try:
            c, facts, _summ = agentpolicy._plan_send_request(request_of(rows[fid]))
        except agentpolicy.BadArgs as exc:
            raise ProofError(f"flow {fid} cannot be replayed: {exc}")
        per[fid] = (c, facts[0])
    sched = schedule(proof)
    return {"cost": sum(per[f][0] for f in sched), "facts": [per[f][1] for f in sched],
            "unsafe_ids": [f for f in per if per[f][1]["unsafe"]], "costs": {f: per[f][0] for f in per}}


# -- concurrency ------------------------------------------------------------------------------------------------
_slot_lock = threading.Lock()
_busy_tokens: set[str] = set()
_engine_slots = 0


@contextlib.contextmanager
def slot(key: str):
    """One verification at a time per token, a few engine-wide. Never waits: raises Busy."""
    global _engine_slots
    with _slot_lock:
        if key in _busy_tokens:
            raise Busy("verification busy, retry: one verification per token runs at a time")
        if _engine_slots >= MAX_PARALLEL_ENGINE:
            raise Busy("verification busy, retry: the engine is running its maximum of "
                       f"{MAX_PARALLEL_ENGINE} verifications")
        _busy_tokens.add(key)
        _engine_slots += 1
    try:
        yield
    finally:
        with _slot_lock:
            _busy_tokens.discard(key)
            _engine_slots -= 1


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
    req = request_of(row, timeout, swap)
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


def _text(detail: dict) -> str:
    """The response BODY (headers are never searched)."""
    return _body(detail)[:MAX_BODY].decode("utf-8", "replace")


def _failed(detail: dict) -> Optional[str]:
    if detail.get("status_code") is None:
        return detail.get("error") or "no response"
    return None


def _fail(reason: str, rp: Replayer) -> dict:
    return {"passed": False, "reason": reason, "replay_flow_ids": rp.flow_ids}


def _ok(reason: str, rp: Replayer, **extra) -> dict:
    return {"passed": True, "reason": reason, "replay_flow_ids": rp.flow_ids, **extra}


# -- the four proofs -----------------------------------------------------------------
def _replay_marker(p: dict, rp: Replayer) -> dict:
    fid, cid, marker = p["flow_id"], p["control_flow_id"], p["marker"]
    refl = p["reflection"]
    mode = "reflection" if refl else "marker"
    for n in (1, 2):
        d = rp.replay(fid)
        if (err := _failed(d)):
            return _fail(f"replay {n} of flow {fid} got no response: {err}", rp)
        if marker not in _text(d):
            return _fail(f"marker not found in the response body of replay {n} of flow {fid}", rp)
        c = rp.replay(cid)
        if (err := _failed(c)):
            return _fail(f"control replay {n} of flow {cid} got no response: {err}", rp)
        if marker in _text(c):
            return _fail(f"marker also found in the control flow {cid} replay {n}: it does not depend on the "
                         f"payload", rp)
    if refl:
        return _ok(f"marker came back verbatim (unencoded) in both replays of flow {fid} and is absent from control "
                   f"flow {cid}", rp, mode=mode)
    return _ok(f"marker found in both replays of flow {fid} and absent from both replays of control flow {cid}",
               rp, mode=mode)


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


def _oast(p: dict, rp: Replayer, wait_s: float = OAST_WAIT_S, poll_s: float = 0.5) -> dict:
    from blackwall.web import app as eng
    st = eng.OAST_STATE
    client = st["client"]
    if client is None:
        return _fail("no active OAST session: a human must start one in Blackwall's OAST tab (an agent cannot "
                     "start it)", rp)
    if not st["polling"]:
        return _fail("the OAST session is paused (not polling); resume it and verify again", rp)
    fid, mine = p["flow_id"], p["oast_id"].lower()
    if mine not in {str(u.get("label", "")).lower() for u in st["urls"]}:
        return _fail(f"oast_id {mine} is not a payload label issued by the running OAST session (take the first DNS "
                     f"label of a URL from check_oast)", rp)
    rec = eng._oast_url_record(client, f"proof verification (flow {fid})")
    st["urls"].append(rec)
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
                return _ok(f"OAST interaction ({hit.get('protocol', '?')}) for this verification's own fresh label "
                           f"received after re-sending flow {fid}", rp)
            if st["client"] is not client:
                return _fail("the OAST session was restarted during the verification", rp)
            if time.monotonic() >= end:
                break
            time.sleep(poll_s)
        return _fail(f"no OAST interaction for the fresh label within {wait_s:g} s of re-sending flow {fid}{note}", rp)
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
    for n in (1, 2, 3):
        for name, flow, acc in (("baseline", bid, base), ("payload", fid, pay), ("double-delay payload", did, dbl)):
            d = rp.replay(flow, tmo)
            if (err := _failed(d)):
                return _fail(f"{name} replay {n} of flow {flow} got no response ({err}): a timeout or an error is "
                             f"never counted as a delay", rp)
            acc.append((d.get("duration_ms") or 0.0) / 1000.0)
            if name == "baseline" and acc[-1] >= delay:
                return _fail(f"baseline too slow: flow {bid} took {acc[-1]:.2f} s, not below the claimed delay of "
                             f"{delay:g} s", rp)
    slow = max(base)
    gap1, gap2 = min(pay) - slow, min(dbl) - slow
    if gap1 < 0.8 * delay:
        return _fail(f"payload not slow enough: fastest payload {min(pay):.2f} s - slowest baseline {slow:.2f} s = "
                     f"{gap1:.2f} s, needs >= {0.8 * delay:.2f} s (0.8 x {delay:g} s)", rp)
    if gap2 < 1.6 * delay:
        return _fail(f"double-delay payload not slow enough: fastest {min(dbl):.2f} s - slowest baseline {slow:.2f} s "
                     f"= {gap2:.2f} s, needs >= {1.6 * delay:.2f} s (1.6 x {delay:g} s): the delay must scale with "
                     f"the payload", rp)
    return _ok(f"payload +{gap1:.2f} s and double-delay payload +{gap2:.2f} s over the slowest baseline "
               f"({slow:.2f} s); needed >= {0.8 * delay:.2f} s and >= {1.6 * delay:.2f} s", rp)


def _sig(d: dict) -> tuple[Any, int, str]:
    body = _body(d)
    return d.get("status_code"), len(body), hashlib.sha256(body).hexdigest()


def _len_close(a: int, b: int, tol: float) -> bool:
    return abs(a - b) <= tol * max(a, b)


def _differs(a: list, b: list, same_path: bool) -> Optional[str]:
    """How two stable sides differ (status, length > 5 %, or body hash when both are hash-stable and the two
    flows are the same path: another page differing in content proves nothing)."""
    if a[0][0] != b[0][0]:
        return f"status {a[0][0]} vs {b[0][0]}"
    if not _len_close(a[0][1], b[0][1], 0.05):
        return f"length {a[0][1]} vs {b[0][1]}"
    if same_path and a[0][2] == a[1][2] and b[0][2] == b[1][2] and a[0][2] != b[0][2]:
        return f"content (same status, length {a[0][1]} vs {b[0][1]}, different body)"
    return None


def _differential(p: dict, rp: Replayer) -> dict:
    oid, tid, fid = p["original_flow_id"], p["true_flow_id"], p["false_flow_id"]
    names = (("original", oid), ("true", tid), ("false", fid))
    sides: dict[str, list] = {n: [] for n, _ in names}
    for n in (1, 2):
        for side, flow in names:
            d = rp.replay(flow)
            if (err := _failed(d)):
                return _fail(f"{side} replay {n} of flow {flow} got no response: {err}", rp)
            sides[side].append(_sig(d))
    for side, flow in names:
        a, b = sides[side]
        if a[0] != b[0]:
            return _fail(f"{side} side unstable: flow {flow} answered {a[0]} then {b[0]}", rp)
        if not _len_close(a[1], b[1], 0.02):
            return _fail(f"{side} side unstable: flow {flow} body length {a[1]} then {b[1]} (more than 2 % apart)", rp)
    o, t = sides["original"][0], sides["true"][0]
    if o[0] != t[0] or not _len_close(o[1], t[1], 0.02):
        return _fail(f"the true flow {tid} does not match the original flow {oid} (status {t[0]} vs {o[0]}, length "
                     f"{t[1]} vs {o[1]}): a boolean test needs original ~ true", rp)
    path = lambda i: urlsplit(str(rp.rows[i]["url"])).path  # noqa: E731
    d1 = _differs(sides["false"], sides["original"], path(fid) == path(oid))
    d2 = _differs(sides["false"], sides["true"], path(fid) == path(tid))
    if d1 and d2:
        return _ok(f"original and true agree (status {o[0]}, length ~{o[1]}); false (flow {fid}) differs from both: "
                   f"{d1}", rp)
    return _fail(f"no difference: the false flow {fid} answers like the original/true flows (status {o[0]}, same "
                 f"length +-5 %, same content)", rp)


_RUN = {"replay_marker": _replay_marker, "oast": _oast, "timing": _timing, "differential": _differential}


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
    res["requests_sent"] = rp.sent_cost
    return res
