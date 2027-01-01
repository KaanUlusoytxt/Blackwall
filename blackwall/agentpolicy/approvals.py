"""The approvals: pending ones, a human's decision, when they end; and the status of a token (budget, approvals)."""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Optional

from blackwall.agentpolicy.accounts import held
from blackwall.agentpolicy.base import APPROVAL_TTL, MAX_APPROVALS
from blackwall.agentpolicy.runs import _approvals, _lock, _running_jobs, _runs, effective_budget, get_run


def status(key: str) -> dict:
    _sweep()
    p = effective_budget(key)
    run = get_run(key)
    with _lock:
        elapsed = int(time.time() - run.started)
        out = {
            "run_id": run.id,
            "label": run.label,
            "requests": {"used": run.requests, "limit": p["max_requests"] or None},
            "duration_s": {"used": elapsed, "limit": p["max_duration_s"] or None},
            "concurrent_jobs": {"used": _running_jobs(run), "limit": p["max_concurrent_jobs"] or None},
            "blocked": run.blocked,
            "rules": {c: dict(n) for c, n in run.rules.items() if any(n.values())},
            "note": "limit null = unlimited. A human raises limits in Blackwall's Agent and approvals screen (a token's own "
                    "budget can only be tighter than the policy).",
        }
        if run.jobs:                    # (what runs now: ``_running_jobs`` has just dropped the others)
            out["running_jobs"] = [{"kind": k, "id": j} for k, j in run.jobs]
        out["approvals"] = [_public(a) for a in _approvals.values() if a["key"] == key]
    if accounts := held(key):
        out["accounts"] = [a.state() for a in accounts]
    return out


def all_runs() -> list[dict]:
    with _lock:
        ids = list(_runs)
    return [status(r) for r in ids if r in _runs]


def fingerprint(method: str, path: str, body: bytes, canon: Any = None) -> str:
    """Identity of a call for approvals. ``canon`` is the VALIDATED request model (defaults filled in, unknown
    keys dropped), so two bodies that are identical on the wire are the same call; without a model, the raw JSON."""
    try:
        data = canon if canon is not None else (json.loads(body) if body else None)
        canon_b = b"" if data is None else json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    except ValueError:
        canon_b = body or b""
    return hashlib.sha256(method.encode() + b" " + path.encode() + b"\n" + canon_b).hexdigest()


def _public(a: dict) -> dict:
    return {k: a[k] for k in ("id", "key", "run_id", "tool", "what", "why", "status", "created", "decided",
                              "expires", "categories") if k in a}


def _sweep(now: Optional[float] = None) -> None:
    """Pending and granted approvals older than ``APPROVAL_TTL`` become 'expired'."""
    now = now or time.time()
    with _lock:
        for a in _approvals.values():
            if a["status"] in ("pending", "approved") and now > a.get("expires", now + 1):
                a["status"] = "expired"
                a["decided"] = a["decided"] or now
                a.pop("view", None)


def list_approvals(status_filter: Optional[str] = None, details: bool = False) -> list[dict]:
    """``details``: a pending row gets ``request_details`` (``approvalview.view``: header values and body). For the
    human's endpoint only; ``status`` (what an agent reads), the audit log and the messages never carry it."""
    _sweep()
    with _lock:
        rows = [_public(a) | ({"request_details": a["view"]} if details and a.get("view") else {})
                for a in _approvals.values() if not status_filter or a["status"] == status_filter]
    return sorted(rows, key=lambda r: r["created"], reverse=True)


def decide(approval_id: str, approve: bool) -> Optional[dict]:
    """Human decision on a pending approval. None = unknown id; ValueError = not pending."""
    _sweep()
    with _lock:
        a = _approvals.get(approval_id)
        if a is None:
            return None
        if a["status"] != "pending":
            raise ValueError(f"approval {approval_id} is already {a['status']}")
        a["status"] = "approved" if approve else "denied"
        a["decided"] = time.time()
        a.pop("view", None)             # only a pending request keeps its bytes in memory
        if approve:
            a["expires"] = a["decided"] + APPROVAL_TTL      # the grant is good for 30 minutes, once
        return _public(a)


def forget_project() -> None:
    """Another project is live. A call names requests and findings by id, and the ids start again: what a human allowed
    (or is still looking at) for request 1 of the old project would send request 1 of the new one. A denial stays."""
    now = time.time()
    with _lock:
        for a in _approvals.values():
            a["gone"] = True            # a call that is under way must not get it back (gate.gate)
            if a["status"] in ("pending", "approved"):
                a.update(status="expired", decided=a["decided"] or now)
                a.pop("view", None)


def _approval_for(key: str, fp: str) -> Optional[dict]:
    """The approval of this TOKEN for this exact call (denied is sticky per token + fingerprint)."""
    with _lock:
        mine = [a for a in _approvals.values() if a["key"] == key and a["fp"] == fp]
    for want in ("denied", "approved", "pending"):          # denied wins, then a usable approval
        for a in mine:
            if a["status"] == want:
                return a
    return None


def _prune_approvals() -> None:
    """Keep the table bounded: finished approvals go first (oldest first), then approved-but-unused,
    then the oldest denied; a pending one is never dropped here (it is capped per token instead)."""
    with _lock:
        extra = len(_approvals) - MAX_APPROVALS
        if extra <= 0:
            return
        for want in ("used", "expired", "approved", "denied"):
            for a in sorted((a for a in _approvals.values() if a["status"] == want), key=lambda a: a["created"]):
                if extra <= 0:
                    return
                del _approvals[a["id"]]
                extra -= 1
