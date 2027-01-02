"""HTTP API of the agent policy (see blackwall/agentpolicy/).

Human only: the agent token is refused on everything here except ``GET /api/agent/status``
(the gate in agentpolicy.route() lists what an agent may call). Approving or denying, editing
the policy, minting tokens and reading the audit log are therefore impossible for an agent.
"""
from __future__ import annotations

import contextvars
import json
import logging
import threading
import time
from typing import Any, Literal, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from blackwall import agentpolicy, config, db, hostguard, hunt_login, netguard, project, proof, security
from blackwall.web.common import TwoLanguageError, _agent_may_read_flow, _url_host, other_project

router = APIRouter()

VERIFYING = "verifying"                 # state / status of a proof that still runs on the engine (background)
BACKGROUND_KINDS = ("timing", "smuggling", "script_run")  # proof kinds that wait: too slow to hold an HTTP request open
VERIFY_WAIT_S = 25.0                    # how long a request waits for a background proof (HTTP_TIMEOUT of the MCP is 150 s)


def _headers(request: Request) -> dict:
    return {k.lower(): v for k, v in request.headers.items()}


@router.get("/api/agent/status")
def api_agent_status(request: Request, run: Optional[str] = None, report: bool = False, last_look: bool = False):
    """Budget usage (used/limit), approvals and policy. An agent sees ONLY its own token's run (``run`` is
    ignored); a human may pass ``run=<run id from /api/agent/runs>``. ``report=true`` adds what a
    hunt's report needs: ``refused_names`` (what the scope refused to this run, from the audit log) and ``goal`` (the
    operator's goal and what the engine decided). ``last_look=true``, for the hunt's own token: the site is asked first
    whether the accounts of the hunt are still logged in."""
    headers = _headers(request)
    if security.principal(headers, dict(request.cookies)) == "agent":
        key = security.agent_identity(headers)[0]
        if last_look:
            hunt_login.last_look()
    else:
        key = run or security.MAIN_AGENT_KEY
    return agentpolicy.status(key) | {"policy": agentpolicy.policy()} \
        | ({"refused_names": agentpolicy.refused_names(key), "goal": agentpolicy.goals.goal(key)} if report else {})


class BudgetIn(BaseModel):
    """Per-token limits; an omitted key inherits the global policy, 0 = unlimited. Can only tighten."""
    max_requests: Optional[int] = Field(None, ge=0)
    max_duration_s: Optional[int] = Field(None, ge=0)
    max_concurrent_jobs: Optional[int] = Field(None, ge=0)


class GoalSpec(BaseModel):
    """What ``blackwall hunt --goal`` lets the engine decide (blackwall/proof/goal.py)."""
    target: str = Field(..., min_length=1, max_length=2000)
    pattern: Optional[str] = Field(None, max_length=2000)


class SessionFlow(BaseModel):
    name: str = Field(..., pattern=r"^[A-Za-z0-9_-]{1,20}$")
    flow_id: int = Field(..., ge=1)


class SessionSpec(BaseModel):
    """What ``blackwall hunt --session`` binds to its token (agentpolicy/accounts.py). An empty list: a hunt without one."""
    target: str = Field(..., min_length=1, max_length=2000)
    accounts: list[SessionFlow] = Field(default_factory=list, max_length=agentpolicy.accounts.MAX_ACCOUNTS)


class TokenIn(BaseModel):
    label: str = ""
    budget: Optional[BudgetIn] = None
    goal: Optional[GoalSpec] = None
    sessions: Optional[SessionSpec] = None


def _bind_sessions(key: str, label: str, spec: SessionSpec) -> None:
    """Check the sessions as the token itself: in its scope, on its budget, in its audit log. ValueError, BudgetExceeded: why not."""
    def work():
        netguard.agent_ctx.set(True)
        db.flow_owner.set(agentpolicy.owner_key(key, label))
        agentpolicy.current.set((key, label))
        hostguard.begin_call()
        with project.bound():
            hunt_login.bind(key, spec.target, [(a.name, a.flow_id) for a in spec.accounts])
    contextvars.copy_context().run(work)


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
    if body.goal:
        agentpolicy.goals.set_goal(t["id"], body.goal.target, body.goal.pattern)
    bound = {}
    if body.sessions:
        agentpolicy.accounts.close(t["id"])
        try:
            _bind_sessions(t["id"], t["id"], body.sessions)
        except BaseException as exc:
            security.revoke_minted(t["id"])
            if isinstance(exc, (ValueError, agentpolicy.BudgetExceeded)):
                raise HTTPException(400, str(exc))
            raise
        bound = {"sessions": [a.model_dump() for a in body.sessions.accounts]}
    return t | {"run_id": t["id"], "budget": agentpolicy.effective_budget(t["id"])} | bound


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
    """A value that cannot be read is a 400 and changes nothing: silently replaced, it could loosen a stored limit."""
    known = agentpolicy.DEFAULT_POLICY
    for k in ("budget", "approval"):
        if body.get(k) is not None and not isinstance(body[k], dict):
            raise HTTPException(400, f"{k} must be an object")
    unknown = [k for k in body if k not in known] + [f"{k}.{x}" for k in known for x in body.get(k) or () if x not in known[k]]
    if unknown:
        raise HTTPException(400, f"unknown policy setting: {', '.join(map(str, unknown))[:200]}")
    for k in known:
        for name, v in (body.get(k) or {}).items():
            if isinstance(known[k][name], str):
                if str(v).lower() not in agentpolicy.MODES:
                    raise HTTPException(400, f"{k}.{name} must be one of {', '.join(agentpolicy.MODES)}")
            elif not agentpolicy.whole(v):      # never read as 0, which is "unlimited"
                raise TwoLanguageError(400, f"'{name}' sıfır ya da daha büyük bir tam sayı olmalı; hiçbir şey kaydedilmedi",
                                       f"'{name}' must be a whole number, zero or more; nothing was saved")

    def change(d: dict) -> dict:
        cur = agentpolicy.policy()
        return dict(d, agent_policy={k: dict(cur[k], **(body.get(k) or {})) for k in ("budget", "approval")})
    return config.update(change)["agent_policy"]


@router.get("/api/agent/approvals")
def api_agent_approvals(status: Optional[str] = None):
    """Human only. A pending approval carries ``request_details``: what exactly will be sent (``approvalview``)."""
    return {"approvals": agentpolicy.list_approvals(status, details=True)}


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


# ---------------------------------------------------------------------------
# Proven findings (blackwall/proof/, docs/plans/proof.md). An agent reports a finding; the ENGINE re-runs
# its proof. Agents see and verify only the findings of their own token; the status override is human-only.
# ---------------------------------------------------------------------------
class FindingIn(BaseModel):
    title: str = Field(..., min_length=1, max_length=300)
    vuln_class: str = Field(..., min_length=1, max_length=100)
    url: str = Field(..., min_length=1, max_length=2000)
    flow_ids: list[int] = Field(default_factory=list, max_length=100)
    evidence: str = Field(..., max_length=20000)
    confidence: Literal["low", "medium", "high"]
    impact: Optional[str] = Field(None, max_length=5000)
    reproduction: Optional[str] = Field(None, max_length=10000)
    proof: Optional[dict] = None


class FindingStatusIn(BaseModel):
    status: Literal["false_positive", "open"]


def _caller(request: Request) -> tuple[bool, str, str]:
    """(is agent, token id, run label). A human's findings belong to 'human'."""
    who, key, label = agentpolicy.classify(_headers(request), dict(request.cookies))
    return (who == "agent"), (key if who == "agent" else "human"), (label if who == "agent" else "human")


def _eng():
    from blackwall.web import app as eng        # lazy: the web app imports this module
    return eng


def _result(finding_id: int, status: str, res: dict) -> dict:
    if project.changed():               # nothing was stored, and the id and the replays' ids name something else now
        return {"id": None, "status": "candidate", "project_changed": True,
                "proof_result": _candidate("another project was opened meanwhile: the finding and its result are not in it")}
    return {"id": finding_id, "status": status, "proof_result": res}


# marks a proof_result of a verification the engine did not start for a reason that says nothing about the proof
# (approval, budget, policy, another run's flows, scope, the limit, flows gone from History, no OAST session), or whose
# requests a session rule changed on their way: never stored over a proven finding's evidence
NOT_RUN = proof.NOT_RUN


def _store_result(f: dict, status: str, res: dict) -> None:
    """``proof.update_result``, unless the row with this id is no longer finding ``f``: opening or creating a project
    during a verification restarts the ids, and the verdict would land on an unrelated finding."""
    if not proof.update_result(f, status, res):
        logging.getLogger("blackwall.proof").warning(
            "finding #%s: the project changed while it was verified; the result was dropped", f["id"])


def _shown(pl: dict) -> dict:
    return {"shown": pl["shown"]} if "shown" in pl else {}


def _candidate(reason: str, ids: Optional[list[int]] = None) -> dict:
    return {"passed": False, "reason": reason, "replay_flow_ids": ids or []}


def _check_replay_host(rows: dict, ids: list[int], host: str) -> None:
    """The proof's flows are replayed to their URL's host, which a proxied request's Host header names;
    ``proof.check_flows`` judged the ``host`` column, the connected host. Both must be the finding's host. Raises
    ProofError; the message does not tell the other name."""
    for i in ids:
        if config.canon_host(_url_host(rows[i]["url"])) != config.canon_host(host):
            raise proof.ProofError(f"flow {i} was sent to {host} but its URL names another host: a replay would go "
                                   f"there, not to the finding's host")


def _check_ids(ids: list[int], host: str, in_scope):
    try:
        return proof.check_flows(ids, host, in_scope)
    except proof.ProofError as exc:
        raise HTTPException(400, str(exc))


def _verify_counted(f: dict, agent: bool, key: str, label: str) -> dict:
    """``_verify`` with the per-finding limit: an agent may have the engine replay a finding's proof at most
    ``proof.MAX_VERIFICATIONS`` times (the record is the first), whatever the kind: re-running a flaky proof until a
    random page shows the marker would change the target each time. Only verifications that sent a request count, also
    one given up at the time cap before its first answer
    (a pending approval, a refusal or a busy slot did not). The count lives in ``proof_result.attempts``."""
    prev = int((f.get("proof_result") or {}).get("attempts") or 0)
    if agent and f.get("proof") and prev >= proof.MAX_VERIFICATIONS:
        return _candidate(f"verification limit reached: this finding was verified {prev} times by an agent (at most "
                          f"{proof.MAX_VERIFICATIONS}); record fresh flows as a new finding") | {"attempts": prev} | NOT_RUN
    res = _verify(f, agent, key, label)
    if not f.get("proof"):
        return res
    sent = res.pop("requests_sent", 0)
    return res | {"attempts": prev + (1 if agent and (sent or res.get("state") == VERIFYING) else 0)}


def _verify(f: dict, agent: bool, key: str, label: str) -> dict:
    """Run the finding's proof; returns the proof_result. Never raises for an expected failure: the finding
    stays a candidate with the reason (no proof, bad parameters, budget, approval, busy, a failing proof)."""
    if not f.get("proof"):
        return _candidate("no proof given")
    in_scope = _eng()._in_scope
    # whose flows the proof may use: the reporting token (and run, on a shared token); a human verifying: its author's
    if agent:
        owner = agentpolicy.owner_key(key, label)
    else:
        owner = agentpolicy.owner_key(f["token_id"], f["run_label"]) if f["token_id"] != "human" else None
    rows: dict = {}
    ids: list[int] = []
    try:
        p = proof.normalize(f["proof"])
        ids = proof.proof_flow_ids(p)
        rows = proof.check_flows(ids, f["host"], in_scope)
        _check_replay_host(rows, ids, f["host"])
        proof.check_proof_flows(p, rows, f["url"], owner, f["vuln_class"], again=not agent)
        pl = proof.plan(p, rows)
    except proof.ProofError as exc:
        # the caller may not replay these flows (another run's, or the scope changed), or they are gone from History
        # (check_flows gave no rows): nothing is said about the proof
        not_mine = bool(ids) and not rows or owner is not None and any(r["owner"] != owner for r in rows.values())
        if isinstance(exc, proof.NoControl) and f["status"] == "proven":       # the rule is newer than the finding: that is no failed proof
            return _candidate(f"this finding was proven before a bare delay needed a control, so it cannot be verified again as it is. Use "
                              f"retest to see whether the site still waits, or record it anew. {exc}") | NOT_RUN
        return _candidate(str(exc)) | (NOT_RUN if not_mine or not in_scope(f["host"]) else {})
    if agent and (why := agentpolicy.accounts.closed_for(rows.values())):
        return _candidate(f"not replayed: {why}") | NOT_RUN
    slot_key = agentpolicy.owner_key(key, label) if agent else key
    what = f"finding #{f['id']} ({p['kind']} proof)"
    try:
        release = proof.acquire(slot_key, what)
    except proof.Busy as exc:
        return _candidate(str(exc)) | {"busy": True}      # nothing ran: callers must not persist this over
                                                           # the finding's real (possibly "verifying") state
    if not (agent and p["kind"] in BACKGROUND_KINDS):
        try:
            return _charge_and_run(f, agent, key, label, p, ids, rows, pl)
        finally:
            release()
    return _run_in_background(f, key, label, p, ids, rows, pl, release)


def _run_in_background(f: dict, key: str, label: str, p: dict, ids: list[int], rows: dict, pl: dict, release) -> dict:
    """Slow proofs (timing: minutes of sleeping replays) run in a thread that holds the verification slot until it
    ends. The caller waits at most ``VERIFY_WAIT_S`` (far below the MCP client's HTTP timeout, which would drop the
    connection and leave the agent with a busy slot it cannot explain): a proof that finishes in time is returned as
    usual, a longer one returns state ``verifying`` at once and the thread stores the final result, which then shows
    in list_findings. Nothing is weakened: same charge, same replays, same audit, same slot lifetime."""
    fid = f["id"]
    prev = int((f.get("proof_result") or {}).get("attempts") or 0)
    lock = threading.Lock()
    done = threading.Event()
    box: dict[str, Any] = {"res": None, "detached": False}

    def work() -> None:
        try:
            res = _charge_and_run(f, True, key, label, p, ids, rows, pl)
        except Exception as exc:  # noqa: BLE001 - never leave a finding stuck in "verifying"
            logging.getLogger("blackwall.proof").exception("verification of finding #%s failed unexpectedly", fid)
            res = _candidate(f"verification failed unexpectedly ({type(exc).__name__}); nothing was concluded")
        try:
            with lock:
                if not box["detached"]:
                    box["res"] = res
                    done.set()
                    return
            attempts = prev + (1 if res.pop("requests_sent", 0) else 0)
            res = res | {"attempts": attempts}
            status = "proven" if res["passed"] else "candidate"
            if res.pop("not_run", None) and f["status"] == "proven":
                status, res = "proven", f["proof_result"] | {"attempts": attempts}
            for i in range(3):                                      # before the slot frees; retried
                try:
                    _store_result(f, status, res)
                    break
                except Exception:  # noqa: BLE001 - e.g. a locked database
                    if i == 2:
                        _write_interrupted(f, attempts)
                    else:
                        time.sleep(0.2 * (i + 1))
        finally:
            release()

    try:
        # The thread runs in a COPY of this call's context: the agent flag (netguard's internal-address guard and the
        # strict scope), the flow owner and the budget key must follow the replays, as they do for to_thread.
        threading.Thread(target=contextvars.copy_context().run, args=(work,), name=f"verify-{fid}",
                         daemon=True).start()
    except BaseException:                                        # the thread never ran: free the slot again
        release()
        raise
    done.wait(VERIFY_WAIT_S)
    with lock:
        if box["res"] is not None:
            return box["res"]
        box["detached"] = True
        res = {"passed": False, "state": VERIFYING, "replay_flow_ids": [],
               "reason": (f"verifying: the {p['kind']} proof of finding #{fid} takes a while and runs on the engine in "
                          "the background. Its result (proven, or candidate with the reason) will appear in "
                          "list_findings (wait_s=45 waits for it). "
                          + ("Send the site nothing until then: a request of yours can spoil the proof. "
                             if p["kind"] == "smuggling" else "Keep testing meanwhile. ")
                          + "Do not call verify_finding or record_finding for it again until then.")}
        # a proven finding keeps its evidence in the row: a verification that is interrupted gives it back
        kept = {"previous": f["proof_result"]} if f["status"] == "proven" else {}
        _store_result(f, "candidate", res | {"attempts": prev + 1} | kept)
        return res


def _write_interrupted(f: dict, attempts: int) -> None:
    """Last resort when the final result cannot be stored: never leave the row "verifying"."""
    fid = f["id"]
    res = _candidate("verification interrupted: the result could not be stored; call verify_finding again") | {
        "attempts": attempts}
    status = "candidate"
    if f["status"] == "proven":                         # an interruption says nothing about the proof it had
        status, res = "proven", f["proof_result"] | {"attempts": attempts}
    for i in range(3):
        try:
            _store_result(f, status, res)
            return
        except Exception as exc:  # noqa: BLE001
            if i == 2:
                logging.getLogger("blackwall.proof").error(
                    "finding #%s: its verification result could not be stored (%s: %s); the row may still say "
                    "'verifying'", fid, type(exc).__name__, exc)
            time.sleep(0.2 * (i + 1))


def _charge_and_run(f: dict, agent: bool, key: str, label: str, p: dict, ids: list[int], rows: dict, pl: dict) -> dict:
    cost, approval_id = pl["cost"], None
    charged_at = time.time()
    if agent:
        decision, reason, approval_id = agentpolicy.charge_verification(key, label, f["id"], p, ids, cost, pl["facts"],
                                                                        proof.approval_notes(p, rows), **_shown(pl))
        if decision == "pending":
            return _candidate(f"verification needs approval {approval_id}") | NOT_RUN
        if decision != "allowed":
            return _candidate(reason or f"verification refused ({decision})") | NOT_RUN
    sent, res = cost, None                             # a run that breaks off: how much it sent is unknown
    try:
        res = proof.run(p, rows, costs=pl["costs"], **({"built": pl["built"]} if "built" in pl else {}), **({"stopped": lambda: agentpolicy.over(key)} if agent else {}))
        sent = res.get("requests_sent", 0)             # stays in res: the callers count the attempt by it
    finally:
        if agent:                                      # pay for what was sent, give the rest back
            agentpolicy.refund(key, cost - sent, charged_at)
            agentpolicy.audit_replays(key, label, f["id"], p["kind"], bool(res and res["passed"]), sent, approval_id)
    return res


@router.post("/api/agent/findings")
def api_finding_record(body: dict, request: Request):
    """Record a finding. It is ``proven`` only when its proof was reproduced by the engine, else ``candidate``
    (reason in ``proof_result``). Invalid input -> 400 with the reason."""
    with project.bound():
        return _record(body, request)


def _record(body: dict, request: Request) -> dict:
    try:
        m = FindingIn.model_validate(body)
    except Exception as exc:  # noqa: BLE001 — pydantic.ValidationError
        errs = getattr(exc, "errors", None)
        msg = "; ".join(f"{'.'.join(str(x) for x in e.get('loc', ()))}: {e.get('msg', 'invalid')}"
                        for e in errs()[:5]) if callable(errs) else "invalid finding"
        raise HTTPException(400, msg)
    agent, key, label = _caller(request)
    shared = agentpolicy.owner_key(key, label) != key
    if agent and proof.count_for(key, label if shared else None) >= proof.MAX_FINDINGS_PER_TOKEN:
        raise HTTPException(429, f"finding limit reached: at most {proof.MAX_FINDINGS_PER_TOKEN} findings per agent "
                                 f"token (merge duplicates; nothing was recorded)")
    host = proof.host_of(m.url)
    in_scope = _eng()._in_scope
    p = None
    if m.proof is not None:
        try:
            p = proof.normalize(m.proof)
        except proof.ProofError as exc:
            raise HTTPException(400, str(exc))
    ids = list(dict.fromkeys(m.flow_ids + (proof.proof_flow_ids(p) if p else [])))
    rows = _check_ids(ids, host, in_scope)
    if p:
        try:
            _check_replay_host(rows, proof.proof_flow_ids(p), host)
            proof.check_proof_flows(p, rows, m.url, agentpolicy.owner_key(key, label) if agent else None, m.vuln_class)
        except proof.ProofError as exc:
            raise HTTPException(400, str(exc))
    f = {**m.model_dump(), "host": host, "proof": p}
    fid = proof.insert(key, label, f, "candidate", _candidate("no proof given" if not p else "not verified yet"),
                       since=project.begun())
    stored = proof.get(fid) if fid is not None else None
    if stored is None or project.changed():             # the flows it names were checked in the project before
        raise other_project()
    res = _verify_counted(stored, agent, key, label)
    res.pop("not_run", None)
    if res.get("state") == VERIFYING:                  # the background thread owns the stored result now
        return _result(fid, VERIFYING, res)
    if res.get("busy"):                                 # nothing ran: leave the freshly inserted row as is
        return _result(fid, "candidate", res)
    status = "proven" if res["passed"] else "candidate"
    _store_result(stored, status, res)
    return _result(fid, status, res)


@router.get("/api/agent/findings")
def api_findings(request: Request, run: Optional[str] = None, status: Optional[str] = None):
    """An agent sees only its own token's findings; a human may filter by token id. An agent on a SHARED token
    (the main / human-as-agent key, whose findings of earlier runs pile up under one id) passes ``run`` (its
    run id) to see only that run's findings; a minted token is already one run. Reading findings sends nothing:
    it is exempt from the run's budget and duration limits."""
    if status and status not in ("proven", "candidate", "false_positive"):
        raise HTTPException(400, "status must be proven, candidate or false_positive")
    agent, key, _label = _caller(request)
    if not agent:
        return {"findings": proof.list_findings(run, status)}
    labels = None
    if run and key in (security.MAIN_AGENT_KEY, security.HUMAN_AS_AGENT_KEY):
        rid = agentpolicy.clean_run_id(run)
        labels = [f"main:{rid}", f"human-token:{rid}"]
    return {"findings": proof.list_findings(key, status, run_labels=labels)}


class GoalIn(BaseModel):
    target: str = Field(..., min_length=1, max_length=2000)
    text: str = Field(..., min_length=1, max_length=proof.goal.MAX_TEXT)
    flow_ids: list[int] = Field(..., min_length=1, max_length=proof.goal.MAX_INFERRED_FLOWS)
    pattern: Optional[str] = Field(None, max_length=2000)
    inferred: bool = False


@router.post("/api/agent/goal")
def api_goal_check(body: GoalIn, request: Request):
    """Does History show that this run reached its goal (blackwall/proof/goal.py)? Reads only: nothing is sent or
    charged. ``ok`` with ``inferred`` means that the claim may be reported as a claim, never that it is true. The target
    and pattern are the ones the operator set with the token; the outcome is kept for ``GET /api/agent/status?report=true``.
    A token without a goal is judged by the target and pattern of the call, and nothing is kept."""
    agent, key, label = _caller(request)
    if not agent:
        raise HTTPException(400, "a goal is checked for an agent's run")
    goals, owner = agentpolicy.goals, agentpolicy.owner_key(key, label)
    spec = goals.goal(key) or {"target": body.target, "pattern": body.pattern}
    target, pattern = spec["target"], spec["pattern"]
    ok, core = False, None
    with project.bound():
        try:
            if not goals.count_check(key):
                raise proof.ProofError(f"this run has used its {goals.MAX_CHECKS} goal checks")
            if goals.busy(key):
                raise proof.ProofError("a request or job of this run is still going on: wait for it (or stop a crawl / content "
                                       "discovery with cancel_target_job), then ask again")
            if body.inferred:
                why = proof.goal.check_inferred(target, body.flow_ids, body.text, pattern, owner)
            else:
                core, why = proof.goal.check(target, body.flow_ids[0], body.text, pattern, owner,
                                             lambda end: goals.unstored(key, owner, end))
            ok = True
        except proof.ProofError as exc:
            why = str(exc)
        if project.changed():
            ok, why = False, "another project was opened meanwhile"
    if ok and not body.inferred:
        goals.reached(key, body.flow_ids[0], core or body.text, why)
    else:
        goals.claimed(key, body.text, body.flow_ids, why, inferred=ok, fits=proof.goal.fits(body.text, pattern))
    return {"ok": ok, "reason": why}


def _own(finding_id: int, agent: bool, key: str) -> dict:
    f = proof.get(finding_id)
    if f is None or (agent and f["token_id"] != key):
        raise HTTPException(404, "Finding not found")
    return f


@router.post("/api/agent/findings/{finding_id}/verify")
def api_finding_verify(finding_id: int, request: Request):
    """Re-run the proof (e.g. after an approval, or after the agent fixed the flows). Agents: own findings only. A
    proven finding whose verification could not start or says nothing (``NOT_RUN``) keeps its status and evidence."""
    with project.bound():
        return _verify_again(finding_id, request)


def _verify_again(finding_id: int, request: Request) -> dict:
    agent, key, label = _caller(request)
    f = _own(finding_id, agent, key)
    if f["status"] == "false_positive":
        raise HTTPException(409, "Finding is marked false_positive; a human must reopen it first")
    res = _verify_counted(f, agent, key, label if agent else "human")
    if res.get("state") == VERIFYING:
        return _result(finding_id, VERIFYING, res)
    if res.get("busy"):                                 # nothing ran: do not overwrite the finding's real state
        return _result(finding_id, f["status"], res)
    if res.pop("not_run", False) and f["status"] == "proven":
        old = f["proof_result"] or {}
        if res.get("attempts", 0) > (old.get("attempts") or 0):      # requests went out: they count
            _store_result(f, "proven", old | {"attempts": res["attempts"]})
        res["reason"] += (" (" + ("" if res["replay_flow_ids"] else "nothing was replayed: ") +
                          "the finding stays proven by its stored proof)")
        return _result(finding_id, "proven", res)
    status = "proven" if res["passed"] else "candidate"
    _store_result(f, status, res)
    return _result(finding_id, status, res)


# ---------------------------------------------------------------------------
# Retest (proof.retest): after the owner fixed a PROVEN finding, the engine replays the same proof and says
# still_vulnerable / fixed / inconclusive. The finding's status and proof_result are never touched; each retest that
# ran is appended to its ``retests`` history. Same checks as a verification (scope, ownership, budget charged up front,
# approval policy, one slot per token, audit), through the same functions.
# ---------------------------------------------------------------------------
class RetestIn(BaseModel):
    session_from_flow_id: Optional[int] = Field(None, ge=1)


def _inconclusive(reason: str) -> dict:
    return {"verdict": "inconclusive", "reason": reason, "replay_flow_ids": [], "responses": []}


def _session_row(fid: int, f: dict, prim, in_scope):
    """The History flow a retest takes its fresh session from: it exists, its host is in scope (for an agent an
    out-of-scope flow is as absent as an unknown id) and it is on the origin of the finding's own request."""
    r = agentpolicy.accounts.session_row(fid, proof.load_flows([fid]).get(fid))
    if r is None or not in_scope(str(r["host"]).lower()) or not _agent_may_read_flow(dict(r)):
        raise HTTPException(404, f"session_from_flow_id={fid}: no such flow in History")
    want = (str(prim["scheme"]).lower(), str(prim["host"]).lower(), int(prim["port"]))
    got = (str(r["scheme"]).lower(), str(r["host"]).lower(), int(r["port"]))
    if got != want:
        raise HTTPException(400, f"session_from_flow_id={fid} is on another origin ({got[0]}://{got[1]}:{got[2]}) than "
                                 f"the finding ({want[0]}://{want[1]}:{want[2]}): a session is never sent to another host")
    if config.canon_host(_url_host(r["url"])) != config.canon_host(want[1]):    # the name its cookies belong to
        raise HTTPException(400, f"session_from_flow_id={fid} was sent to {want[1]} but its URL names another host: "
                                 "a session is never sent to another host")
    return r


# A human retests from the Agent and approvals screen, not with the agent's tools: the reasons the proof package writes for an agent
# ("pass session_from_flow_id", "made with send_request") are told the UI way instead. Text only.
_HUMAN_FLOW = ("enter in this finding's retest 'flow #' box (Agent and approvals screen) the number of a fresh History flow on the "
               "finding's origin")
_FOR_HUMAN = (
    ("pass session_from_flow_id (a fresh GET of the same user made with send_request)",
     _HUMAN_FLOW + " (session_from_flow_id): a GET without a body that the same user made after logging in again "
                   "(e.g. in Blackwall's Open Browser window or Repeater),"),
    ("pass session_from_flow_id", _HUMAN_FLOW + " (session_from_flow_id)"),
)


def _for_human(text: str) -> str:
    for old, new in _FOR_HUMAN:
        text = text.replace(old, new)
    return text


def _agent_retests(f: dict) -> int:
    """Retests an agent made of this finding that sent requests (the per-finding limit counts only these)."""
    return sum(1 for e in f["retests"] if e.get("by") == "agent" and (e.get("requests_sent") or e.get("replay_flow_ids")))


def _limit_reached() -> HTTPException:
    return HTTPException(429, f"retest limit reached: an agent may retest a finding at most {proof.MAX_RETESTS} "
                              f"times; a human can retest it from Blackwall's Agent and approvals screen")


def _retest(f: dict, agent: bool, key: str, label: str, sess_id: Optional[int]) -> dict:
    """Run one retest and return its entry plus ``recorded``. Only a retest that really sent requests is stored (and
    counts against an agent's limit); the count and the store happen while the verification slot is held."""
    in_scope = _eng()._in_scope
    owner = agentpolicy.owner_key(key, label) if agent else (
        agentpolicy.owner_key(f["token_id"], f["run_label"]) if f["token_id"] != "human" else None)
    base = {"at": time.time(), "by": "agent" if agent else "human", "kind": f["proof"]["kind"]}
    if agent:
        base["run"] = label
    try:
        p = proof.normalize(f["proof"])
        ids = proof.proof_flow_ids(p)
        rows = proof.check_flows(ids, f["host"], in_scope)
        _check_replay_host(rows, ids, f["host"])
        proof.check_proof_flows(p, rows, f["url"], owner, f["vuln_class"], again=not agent, recorded=True)
    except proof.ProofError as exc:
        return base | _inconclusive(f"the proof cannot be replayed now: {exc}") | {"recorded": False}
    names: list[str] = []
    sess = None
    if sess_id is not None:
        sess = _session_row(sess_id, f, rows[proof.primary_flow(p)], in_scope)
        try:
            rows, names = proof.with_session(p, rows, sess)
        except proof.ProofError as exc:
            raise HTTPException(400, str(exc))
    try:
        sched = proof.retest_schedule(p)
        pl = proof.plan(p, rows)
        mult = len(sched) // len(proof.schedule(p))           # oast: two rounds
        cost, facts, costs = pl["cost"] * mult, pl["facts"] * mult, dict(pl["costs"])
        if sess is not None and proof.needs_session_witness(p, rows) and proof.plain_read(sess):
            c, fx, _summ = agentpolicy._plan_send_request(proof.request_of(sess))   # the witness replay
            cost, facts, costs[int(sess["id"])] = cost + c, facts + [fx[0]], c
    except (proof.ProofError, agentpolicy.BadArgs) as exc:
        return base | _inconclusive(f"the proof cannot be replayed now: {exc}") | {"recorded": False}
    try:
        release = proof.acquire(agentpolicy.owner_key(key, label) if agent else key, f"finding #{f['id']} (retest)")
    except proof.Busy as exc:
        return base | _inconclusive(str(exc).replace("verify_finding", "retest_finding")) | {"recorded": False}
    approval_id, charged_at = None, time.time()
    try:
        if agent and _agent_retests(proof.get(f["id"]) or f) >= proof.MAX_RETESTS:
            raise _limit_reached()
        if agent:
            extra = {"session_from_flow_id": sess_id} if sess_id is not None else {}
            decision, reason, approval_id = agentpolicy.charge_verification(
                key, label, f["id"], p, ids, cost, facts, proof.approval_notes(p, rows), tool="retest_finding",
                extra=extra, **_shown(pl))
            if decision == "pending":
                return base | _inconclusive(f"the retest needs approval {approval_id}: a human must approve it in "
                                            f"Blackwall's Agent and approvals screen, then call retest_finding again; nothing was "
                                            f"sent") | {"recorded": False}
            if decision != "allowed":
                return base | _inconclusive(reason or f"retest refused ({decision}); nothing was sent") | {
                    "recorded": False}
        res = None
        try:
            res = proof.retest(p, rows, costs=costs, fresh_session=sess_id is not None, sess_row=sess, **({"built": pl["built"]} if "built" in pl else {}),
                               stopped=(lambda: agentpolicy.over(key)) if agent else None, proven=f["proof_result"])
        finally:
            if agent:
                sent = res["requests_sent"] if res else cost
                agentpolicy.refund(key, cost - sent, charged_at)
                agentpolicy.audit_replays(key, label, f["id"], p["kind"], bool(res and res["verdict"] == "still_vulnerable"),
                                          sent, approval_id, verdict=res["verdict"] if res else "inconclusive")
        if not agent and isinstance(res.get("reason"), str):
            res["reason"] = _for_human(res["reason"])      # stored too: the Agent and approvals screen shows it
        if sess_id is not None:
            res["session_from_flow_id"], res["session_headers"] = sess_id, names
        entry = base | res
        # nothing went out (no OAST session, ...), or the project (and what this id means) changed: not stored
        recorded = res["requests_sent"] > 0 and proof.add_retest(f, entry)
        return entry | {"recorded": recorded}
    finally:
        release()


@router.post("/api/agent/findings/{finding_id}/retest")
def api_finding_retest(finding_id: int, request: Request, body: Optional[RetestIn] = None):
    """Retest a PROVEN finding after a fix: replay its proof and answer ``{id, status, verdict, reason, ...}``
    (verdict still_vulnerable | fixed | inconclusive). The finding's status and proof result stay as proven; a retest
    that sent requests is appended to ``retests``. Agents: own findings only, at most ``proof.MAX_RETESTS`` per finding."""
    with project.bound():
        return _retest_again(finding_id, request, body)


def _retest_again(finding_id: int, request: Request, body: Optional[RetestIn]) -> dict:
    agent, key, label = _caller(request)
    f = _own(finding_id, agent, key)
    if f["status"] != "proven":
        raise HTTPException(409, f"only a proven finding can be retested; this one is {f['status']}"
                                 + (": prove it first (verify_finding)" if f["status"] == "candidate" else ""))
    if agent and _agent_retests(f) >= proof.MAX_RETESTS:
        raise _limit_reached()
    entry = _retest(f, agent, key, label if agent else "human", body.session_from_flow_id if body else None)
    if not agent and isinstance(entry.get("reason"), str):
        entry["reason"] = _for_human(entry["reason"])
    if project.changed():                               # the ids name other requests now
        return {"id": None, "status": f["status"], **entry, "recorded": False, "replay_flow_ids": [], "responses": [],
                "project_changed": True}
    return {"id": finding_id, "status": f["status"], **entry}


@router.post("/api/agent/findings/{finding_id}/status")
def api_finding_status(finding_id: int, body: FindingStatusIn, request: Request):
    """Human only (the agent gate refuses it; checked here as well). ``open`` restores proven/candidate
    from the stored proof result."""
    agent, key, _label = _caller(request)
    if agent:
        raise HTTPException(403, "Only a human may change a finding's status")
    f = _own(finding_id, False, key)
    new = "false_positive" if body.status == "false_positive" else (
        "proven" if (f.get("proof_result") or {}).get("passed") else "candidate")
    proof.set_status(finding_id, new)
    return {"id": finding_id, "status": new}
