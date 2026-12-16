"""HTTP API of the agent policy (see blackwall/agentpolicy.py).

Human only: the agent token is refused on everything here except ``GET /api/agent/status``
(the gate in agentpolicy.route() lists what an agent may call). Approving or denying, editing
the policy and reading the audit log are therefore impossible for an agent.
"""
from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from blackwall import agentpolicy, config

router = APIRouter()


def _run_of(request: Request) -> str:
    return agentpolicy.clean_run_id(request.headers.get(agentpolicy.RUN_HEADER, ""))


@router.get("/api/agent/status")
def api_agent_status(request: Request, run: Optional[str] = None):
    """Budget usage (used/limit), approvals and policy of a run: the agent's own (run header) by default."""
    return agentpolicy.status(agentpolicy.clean_run_id(run) if run else _run_of(request)) | {
        "policy": agentpolicy.policy()}


@router.get("/api/agent/runs")
def api_agent_runs():
    return {"runs": agentpolicy.all_runs()}


@router.post("/api/agent/runs/{run_id}/reset")
def api_agent_run_reset(run_id: str):
    """Start the run's budget (requests, clock) from zero."""
    return {"ok": agentpolicy.reset_run(run_id)}


@router.get("/api/agent/policy")
def api_agent_policy_get():
    return agentpolicy.policy()


@router.post("/api/agent/policy")
def api_agent_policy_set(body: dict):
    data = dict(config.load())
    cur = agentpolicy.policy()
    merged = {"budget": dict(cur["budget"], **(body.get("budget") or {})),
              "approval": dict(cur["approval"], **(body.get("approval") or {}))}
    data["agent_policy"] = merged
    return config.save(data)["agent_policy"]


@router.get("/api/agent/approvals")
def api_agent_approvals(status: Optional[str] = None):
    return {"approvals": agentpolicy.list_approvals(status)}


def _decide(approval_id: str, approve: bool) -> dict:
    try:
        r = agentpolicy.decide(approval_id, approve)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if r is None:
        raise HTTPException(404, "Approval not found")
    return r


@router.post("/api/agent/approvals/{approval_id}/approve")
def api_agent_approve(approval_id: str):
    return _decide(approval_id, True)


@router.post("/api/agent/approvals/{approval_id}/deny")
def api_agent_deny(approval_id: str):
    return _decide(approval_id, False)


@router.get("/api/agent/audit")
def api_agent_audit(limit: int = 200, run: Optional[str] = None, decision: Optional[str] = None,
                    format: str = "json"):
    """Audit rows, newest first. ``format=jsonl`` downloads one JSON object per line (oldest first)."""
    rows = agentpolicy.audit_rows(limit, run, decision)
    if format == "jsonl":
        text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in reversed(rows))
        return Response(text, media_type="application/x-ndjson",
                        headers={"content-disposition": 'attachment; filename="blackwall-agent-audit.jsonl"'})
    return {"audit": rows}
