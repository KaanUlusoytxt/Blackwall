"""HTTP API of the agent policy (see blackwall/agentpolicy.py).

Human only: the agent token is refused on everything here except ``GET /api/agent/status``
(the gate in agentpolicy.route() lists what an agent may call). Approving or denying, editing
the policy, minting tokens and reading the audit log are therefore impossible for an agent.
"""
from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from blackwall import agentpolicy, config, security

router = APIRouter()


def _headers(request: Request) -> dict:
    return {k.lower(): v for k, v in request.headers.items()}


@router.get("/api/agent/status")
def api_agent_status(request: Request, run: Optional[str] = None):
    """Budget usage (used/limit), approvals and policy. An agent sees ONLY its own token's run (``run`` is
    ignored); a human may pass ``run=<run id from /api/agent/runs>``."""
    headers = _headers(request)
    if security.principal(headers, dict(request.cookies)) == "agent":
        key = security.agent_identity(headers)[0]
    else:
        key = run or security.MAIN_AGENT_KEY
    return agentpolicy.status(key) | {"policy": agentpolicy.policy()}


class BudgetIn(BaseModel):
    """Per-token limits; an omitted key inherits the global policy, 0 = unlimited. Can only tighten."""
    max_requests: Optional[int] = Field(None, ge=0)
    max_duration_s: Optional[int] = Field(None, ge=0)
    max_concurrent_jobs: Optional[int] = Field(None, ge=0)


class TokenIn(BaseModel):
    label: str = ""
    budget: Optional[BudgetIn] = None


@router.post("/api/agent/tokens")
def api_agent_token_mint(body: TokenIn):
    """Human only. Mint an additional agent token with its OWN budget and approvals (the run id is the
    token's ``id``). ``blackwall cage`` uses one per cage. The token is returned once. An optional ``budget``
    ({max_requests, max_duration_s, max_concurrent_jobs}) can only tighten the global policy for this token."""
    try:
        budget = body.budget.model_dump(exclude_none=True) if body.budget else {}
        t = security.mint_agent_token(body.label, budget)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return t | {"run_id": t["id"], "budget": agentpolicy.effective_budget(t["id"])}


@router.get("/api/agent/tokens")
def api_agent_tokens():
    """Minted tokens (no secrets): id, label, created."""
    return {"tokens": security.list_minted()}


@router.delete("/api/agent/tokens/{token_id}")
def api_agent_token_revoke(token_id: str):
    ok = security.revoke_minted(token_id)      # also cancels the token's running jobs and drops its budget
    return {"ok": ok}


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
