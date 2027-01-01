"""The gate: ``handle`` takes every ``/api`` call of an agent, ``_decide`` is the one place that says allowed, pending,
denied or over the budget."""
from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
import uuid
from typing import Any, Optional
from urllib.parse import urlsplit

from blackwall import config, project, security
from blackwall.agentpolicy.accounts import held, hidden
from blackwall.agentpolicy.approvals import _approval_for, _prune_approvals, _sweep, fingerprint
from blackwall.agentpolicy.audit import _audit_insert, _audit_update
from blackwall.agentpolicy.base import APPROVAL_TTL, BadArgs, CATEGORIES, MAX_PENDING_PER_TOKEN, OUT_OF_SCOPE, RuleRefused, clean_text, policy
from blackwall.agentpolicy.conduct import over_limit
from blackwall.agentpolicy.describing import describe
from blackwall.agentpolicy.facts import _json
from blackwall.agentpolicy.goals import note_call, sending
from blackwall.agentpolicy.masking import redact
from blackwall.agentpolicy.routes import _CANCEL_ID, _JOB_TOOLS, _READ_JOB_ID, _READ_JOB_TOOLS, _TARGET_JOB_ID, route
from blackwall.agentpolicy.runs import (
    MAX_OWNED, Run, _approvals, _cancel, _ended, _lock, _running_jobs, _runs, authz_judged, current, effective_budget,
    get_run, note, noted, owner_key, refund, take_back,
)


def _refuse(status_code: int, detail: str, **extra):
    from fastapi.responses import JSONResponse
    return JSONResponse(status_code=status_code, content={"detail": detail, **extra})


def _short(text: str, n: int = 1200) -> str:
    """The message an agent gets back is short; the human sees the whole text in the approvals table."""
    return text if len(text) <= n else text[:n] + " ... (full text in the Agent and approvals screen)"


def _out_of_scope(facts) -> Optional[str]:
    """The scope refusal for a call none of whose requests goes to a host in the agent's strict scope; None when one
    does or no target is known (the send paths check every request again)."""
    hosts = set()
    for connect in {f["connect"] for f in facts}:
        try:
            hosts.add(urlsplit(connect).hostname or "")
        except ValueError:
            return None
    if not hosts or hosts & {"", "?"} or any(config.host_in_strict_scope(h) for h in hosts):
        return None
    host = clean_text(sorted(hosts)[0], 200)
    return (f"{config.BLOCKED_REASON}: {host}{config.out_of_scope_note(host)}"
            + ("" if config.scope_defined() else " (agent calls need a defined scope containing the host)"))


def _more_budget(key: str, limit: str) -> str:
    """What helps against a used-up budget. It belongs to the token: a new run id on a shared token changes nothing."""
    shared = key in (security.MAIN_AGENT_KEY, security.HUMAN_AS_AGENT_KEY)
    return (f"Raise agent_policy.budget.{limit} in Blackwall's Agent and approvals screen (0 = unlimited) or "
            + ("have a human press Reset budget in the runs table there (a new run id does not reset it)." if shared
               else "start a new agent run."))


def stop_overdue() -> int:
    """Cancel the running jobs of every token whose time budget is over (the app calls it regularly): a job does not
    go on sending after the agent was stopped. The token itself goes on, so a reset or a higher limit helps."""
    now, n = time.time(), 0
    with _lock:
        runs = [(r.id, r.label, r.started, dict(r.owned)) for r in _runs.values() if r.owned]
    for key, label, started, owned in runs:
        limit = effective_budget(key)["max_duration_s"]
        if not limit or now - started <= limit:
            continue
        why = f"cancelled: the agent's time budget is over (max_duration_s={limit})"
        stopped = _cancel(key, owned, why)
        if stopped:
            n += stopped
            _audit_insert({"ts": now, "run_id": label, "tool": "time_limit", "method": "", "path": "",
                           "summary": {"token": key, "jobs_cancelled": stopped}, "decision": "blocked-budget",
                           "reason": why})
    return n


def _decide(run: Run, tool: str, d: dict, fp: str) -> tuple[str, Any, Optional[str], Optional[str]]:
    """(decision, refusal response or None, reason, approval id). Charges the budget when allowed."""
    # the run that makes this call; ``run.label`` is the last one seen, and several runs can share a token
    label = (current.get() or ("", ""))[1]
    pol = policy()
    bud, appr = effective_budget(run.id, pol), pol["approval"]
    with _lock:
        # 0. the token was revoked / expired while this call was in progress
        if run.id in _ended:
            run.blocked += 1
            msg = "This agent token has ended (revoked or expired). Nothing was sent."
            return "denied", _refuse(401, msg), msg, None
        # 1. wall clock: a finished run can only look at its status and at what its own jobs found
        elapsed = time.time() - run.started
        if bud["max_duration_s"] and elapsed > bud["max_duration_s"] and tool not in ("get_agent_status", "list_findings", "goal_check", "target_job", *_READ_JOB_TOOLS) \
                and not tool.endswith("_cancel"):
            run.blocked += 1
            msg = (f"Agent budget exceeded: max_duration_s={bud['max_duration_s']} (run {run.id} is "
                   f"{int(elapsed)} s old). {_more_budget(run.id, 'max_duration_s')}")
            return "blocked-budget", _refuse(429, msg, limit="max_duration_s"), msg, None
        # 2. request budget
        cost = d["cost"]
        if cost and bud["max_requests"] and run.requests + cost > bud["max_requests"]:
            run.blocked += 1
            msg = (f"Agent budget exceeded: max_requests={bud['max_requests']} (used {run.requests}, this call "
                   f"needs {cost}). {_more_budget(run.id, 'max_requests')}")
            return "blocked-budget", _refuse(429, msg, limit="max_requests", used=run.requests, needed=cost), msg, None
        # 3. concurrent jobs
        if d["job"] and bud["max_concurrent_jobs"] and _running_jobs(run) >= bud["max_concurrent_jobs"]:
            run.blocked += 1
            msg = (f"Agent budget exceeded: max_concurrent_jobs={bud['max_concurrent_jobs']} jobs are already "
                   f"running for run {run.id}. Wait for one to finish (or cancel it), or raise "
                   f"agent_policy.budget.max_concurrent_jobs in Blackwall's Agent and approvals screen (0 = unlimited).")
            return "blocked-budget", _refuse(429, msg, limit="max_concurrent_jobs"), msg, None
        # 4. approval policy; how many passwords / codes were tried is known only here, under the lock
        now = time.time()
        over = over_limit(run.tried, d.get("guesses") or frozenset(), appr["password_guess_threshold"], now)
        if over:
            d["categories"] = list(dict.fromkeys([*d["categories"], "password_guess"]))
            d["detail"] = [f"PASSWORD / CODE GUESSING: {new} new value(s) for {clean_text(redact(login, 200))}, {old} tried in the "
                           f"last hour (asked above {appr['password_guess_threshold']})" for login, old, new in over[:20]] \
                + list(d.get("detail") or ())
        modes = {c: appr[CATEGORIES[c][0]] for c in d["categories"]}
        worst = "deny" if "deny" in modes.values() else "ask" if "ask" in modes.values() else "allow"
        if worst == "deny":
            run.blocked += 1
            cats = [c for c, m in modes.items() if m == "deny"]
            note(run, cats, "refused")
            msg = (f"Denied by agent policy: {', '.join(CATEGORIES[c][1] for c in cats)}. "
                   f"A human can change agent_policy.approval in Blackwall's Agent and approvals screen.")
            return "denied", _refuse(403, msg, categories=cats), msg, None
        approval_id = None
        if worst == "ask":
            _sweep()
            existing = _approval_for(run.id, fp)       # run.id is the token's budget key
            cats = [c for c, m in modes.items() if m == "ask"]
            # (probe_hosts shows only its first hosts, and the engine skips the ones out of scope one by one)
            out = _out_of_scope(d.get("shown") or ()) if tool != "probe_hosts" else None
            out = out or d.get("refused")
            if out:                     # the engine would refuse it anyway: do not have a human approve it first
                run.blocked += 1
                note(run, [OUT_OF_SCOPE, *modes], "refused")
                return "blocked-scope", _refuse(403, out), out, None
            if existing and existing["status"] == "approved" and existing.get("project") != project.generation():
                existing["status"] = "expired"          # another project is being opened right now: see forget_project
                existing = _approval_for(run.id, fp)
            if existing and existing["status"] == "approved" and not set(cats) <= set(existing.get("categories", ())):
                # granted for a call that needed fewer approvals (e.g. host-mode authz, History has since gained
                # DELETE flows): it does not cover this one
                existing["status"] = "expired"
                existing = _approval_for(run.id, fp)
            if existing and existing["status"] == "denied":
                run.blocked += 1
                note(run, cats, "refused")
                msg = f"Approval {existing['id']} was denied by a human; this action stays denied."
                return "denied", _refuse(403, msg, approval_id=existing["id"]), msg, existing["id"]
            if existing and existing["status"] == "approved":
                existing["status"] = "used"              # one execution per approval
                approval_id = existing["id"]
            elif existing and existing["status"] == "pending":
                msg = (f"pending approval {existing['id']}: {_short(existing['what'])}. A human must approve it in "
                       f"Blackwall's Agent and approvals screen; then call the same tool again with the same arguments.")
                return "pending", _refuse(428, msg, approval_id=existing["id"], status="pending"), msg, existing["id"]
            else:
                if sum(1 for a in _approvals.values() if a["key"] == run.id and a["status"] == "pending") \
                        >= MAX_PENDING_PER_TOKEN:
                    run.blocked += 1
                    note(run, cats, "refused")
                    msg = (f"Too many open approvals ({MAX_PENDING_PER_TOKEN}) for this agent token: a human must "
                           f"decide some of them in Blackwall's Agent and approvals screen first. Nothing was sent.")
                    return "denied", _refuse(429, msg, limit="pending_approvals"), msg, None
                why = "; ".join(CATEGORIES[c][1] for c in cats)
                aid = uuid.uuid4().hex[:8]
                _prune_approvals()
                note(run, cats, "asked")
                # what the human sees: built from the concrete requests the engine will send (state-changing ones
                # first, never cut), the real connect target, payload count ...
                what = f"{tool} {clean_text(json.dumps(d['summary'], ensure_ascii=False))}"
                if d.get("detail"):
                    what += "\n" + "\n".join(d["detail"])
                from blackwall import approvalview
                _approvals[aid] = {"id": aid, "key": run.id, "run_id": label or run.label, "tool": tool, "fp": fp,
                                   "view": approvalview.view(d["shown"], d["count"], cost),
                                   "status": "pending", "what": what, "why": why, "categories": cats,
                                   "created": now, "decided": None, "expires": now + APPROVAL_TTL,
                                   "project": project.generation()}
                msg = (f"pending approval {aid}: {tool} needs human approval ({why}). Ask the user to approve it "
                       f"in Blackwall's Agent and approvals screen; then call the same tool again with the same arguments. "
                       f"Nothing was sent.")
                return "pending", _refuse(428, msg, approval_id=aid, status="pending"), msg, aid
        # allowed: charge
        run.requests += cost
        note(run, modes, "allowed")
        if d.get("guesses"):
            d["tried"] = (now, d["guesses"])
            run.tried.append(d["tried"])
        if d["job"]:
            run.starting += 1
        return "allowed", None, None, approval_id


def _nothing_sent(tool: str, status_code: int, detail: Any) -> bool:
    """Did the engine refuse the call before any request went out, so its charge is given back? Certain only: 403 /
    404 (scope, an unknown id) and a job's 400 always come first. ``send_request`` / ``exploit_server`` had their
    arguments checked in ``describe``, so their 400 can follow a sent request (an answer the engine could not read),
    like the app-wide "invalid URL" 400 and "integer out of range" 422. When in doubt the charge stays."""
    if status_code == 400:
        return tool not in ("send_request", "exploit_server") and not str(detail or "").startswith("invalid URL")
    return status_code in (403, 404)


class Busy(BadArgs):
    """The token has another large call that is still being judged."""

    def __init__(self) -> None:
        super().__init__("Another large call of this token is still being judged: send large requests one after the other, then "
                         "call again.")


class Reading:
    """What taking in and judging one call costs. A large one takes the interpreter from everybody, so a token has one at a
    time, from its arrival until it is judged."""

    def __init__(self, run) -> None:
        self.run, self.size, self.held, self.started, self.over = run, 0, False, False, False

    def __call__(self, size: int) -> None:
        """``size`` more bytes are read for this call. Raises ``Busy`` at once when that makes it the second large one."""
        from blackwall import hostguard
        self.size += size
        if self.size > hostguard.LARGE and not self.held and not self.over:
            if not self.run.reading.acquire(blocking=False):
                raise Busy()
            self.held = True

    def release(self) -> None:
        self.over = True
        with _lock:
            held, self.held = self.held, False
        if held:
            self.run.reading.release()

    def describe(self, tool: str, method: str, path: str, query: str, body: bytes) -> dict:
        """In its thread to the end, also when the caller has hung up."""
        self.started = True
        try:
            self(len(body or b""))
            return describe(tool, method, path, query, body)
        finally:
            self.release()


async def handle(request, call_next, key: str, label: str = ""):
    """Policy gate for one agent call; the app's middleware calls this instead of ``call_next``.
    ``key`` is the token's budget key; ``label`` (the run header) only names the call in the audit log."""
    from fastapi.responses import Response
    method, path = request.method.upper(), request.url.path
    t0 = time.time()
    label = label or key
    run = get_run(key, label)
    current.set((key, label))
    from blackwall import hostguard
    hostguard.begin_call()
    noted.set(set())
    r = route(method, path) if path.startswith("/api") else None
    if r is None:
        run.blocked += 1
        msg = f"The agent token may not call {method} {path} (agents cannot change scope, policy or approvals)."
        row = {"ts": t0, "run_id": label, "tool": "forbidden", "method": method, "path": path,
               "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 403}
        await asyncio.to_thread(_audit_insert, row)
        return _refuse(403, msg)
    tool, quiet = r
    if tool.startswith("browser_") and held(key) is not None:          # its profiles hold what the user logged in to
        run.blocked += 1
        msg = ("The shared browser windows are not open to a hunt: they can hold the user's sessions. Use browse_page. Nothing was "
               "sent.")
        row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path, "summary": {"token": key},
               "decision": "denied", "reason": msg, "status": 403}
        await asyncio.to_thread(_audit_insert, row)
        return _refuse(403, msg)
    quiet = quiet or (tool == "get_history" and request.url.query == "limit=1")   # MCP health check
    async def busy():
        msg = f"{Busy()} Nothing was sent."
        row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path, "summary": {"token": key},
               "decision": "denied", "reason": msg, "status": 429}
        await asyncio.to_thread(_audit_insert, row)
        return _refuse(429, msg, limit="reading")
    if tool.endswith("_cancel"):
        m = _CANCEL_ID.fullmatch(path.rstrip("/"))
        jid = next((g for g in (m.groups() if m else ()) if g), "")
        if jid not in run.owned:                    # an agent stops only the jobs its own token started
            run.blocked += 1
            msg = "An agent token may cancel only the jobs it started itself. Nothing was cancelled."
            row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
                   "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 403}
            await asyncio.to_thread(_audit_insert, row)
            return _refuse(403, msg)
    if tool in ("target_job", "target_job_cancel"):
        m = _TARGET_JOB_ID.fullmatch(path.rstrip("/"))
        if not m or run.owned.get(m.group(1)) != "target":    # someone else's job and an unknown id: same answer
            run.blocked += 1
            msg = "An agent token may read or cancel only the crawl / discovery jobs it started itself."
            row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
                   "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 403}
            await asyncio.to_thread(_audit_insert, row)
            return _refuse(403, msg)
    if tool in _READ_JOB_TOOLS:
        m = _READ_JOB_ID.fullmatch(path.rstrip("/"))
        jid = next((g for g in (m.groups() if m else ()) if g), "")
        if jid not in run.owned:                    # someone else's job and an unknown id: same answer
            run.blocked += 1
            msg = "An agent token may read only the jobs it started itself."
            row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
                   "summary": {"token": key}, "decision": "denied", "reason": msg, "status": 403}
            await asyncio.to_thread(_audit_insert, row)
            return _refuse(403, msg)
    reading = Reading(run)
    hostguard.spend.set(reading)
    said = request.headers.get("content-length") or ""
    try:
        if said.isdecimal() and len(said) < 19 and int(said) > hostguard.LARGE:
            reading(int(said))              # before the body of a call is taken in that would be refused anyway
        body = await request.body() if method not in ("GET", "HEAD") else b""
        d = await asyncio.to_thread(reading.describe, tool, method, path, request.url.query, body)
    except Busy:
        return await busy()
    except BadArgs as exc:
        rule = isinstance(exc, RuleRefused)      # only this one was stopped; the others are typing errors, not "blocked"
        if rule:
            run.blocked += 1
        msg = f"Invalid argument: {exc}. Nothing was sent."
        row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
               "summary": {"token": key, **({"rule": True} if rule else {})}, "decision": "denied", "reason": msg, "status": 400}
        await asyncio.to_thread(_audit_insert, row)
        return _refuse(400, msg)
    finally:
        if not reading.started:             # (else its thread does it)
            reading.release()
    fp = await asyncio.to_thread(fingerprint, method, path, body, d.get("canon"))
    charged_at = time.time()
    decision, refusal, reason, approval_id = _decide(run, tool, d, fp)
    row = {"ts": t0, "run_id": label, "tool": tool, "method": method, "path": path,
           "summary": {**d["summary"], "token": key, **({"categories": d["categories"]} if d["categories"] else {})},
           "decision": decision, "reason": reason, "approval_id": approval_id,
           "requests": d["cost"] if decision == "allowed" else 0}
    if refusal is not None:
        row["status"] = refusal.status_code
        await asyncio.to_thread(_audit_insert, row)
        return refusal
    try:
        row_id = await asyncio.to_thread(_audit_insert, row) if not quiet else None
    except BaseException:           # no audit row: nothing is sent, so the charge, the job slot and the approval go back
        refund(key, d["cost"], charged_at)
        take_back(run, d)
        with _lock:
            if d["job"]:
                run.starting -= 1
            used = _approvals.get(approval_id or "")
            if used and used["status"] == "used" and not used.get("gone"):
                used["status"] = "approved"
        raise
    if d.get("outside"):
        note(run, [OUT_OF_SCOPE], "refused")
    authz_judged.set(d.get("authz_judged"))
    note_call(key, owner_key(key, label), tool, body)
    sending(key, 1 if d["cost"] else 0)
    try:
        try:
            resp = await call_next(request)
        finally:
            sending(key, -1 if d["cost"] else 0)
        if resp.status_code >= 400 or d["job"] or tool == "find_subdomains":
            chunks = [c async for c in resp.body_iterator]          # small JSON; needed to read job id / reason
            data = b"".join(c if isinstance(c, bytes) else c.encode() for c in chunks)
            resp = Response(content=data, status_code=resp.status_code, headers=dict(resp.headers),
                            media_type=resp.media_type)
            resp.headers["content-length"] = str(len(data))
        else:
            data = b""
    except BaseException:           # requests may have gone out: the charge stays
        with _lock:
            if d["job"]:
                run.starting -= 1
        raise
    final, why = "allowed", None
    late: dict[str, str] = {}       # a job that started although its token ended meanwhile
    with _lock:
        if d["job"]:
            run.starting -= 1
        # find_subdomains is not a target job, but only its owner reads it
        kind = _JOB_TOOLS[tool] if d["job"] else "tool" if tool == "find_subdomains" else None
        jid = str(_json(data).get("job_id") or "") if kind and resp.status_code < 400 else ""
        if jid and run.id in _ended:
            late[jid] = kind
        elif jid:
            if d["job"]:
                run.jobs.append((kind, jid))
            run.owned[jid] = kind
            while len(run.owned) > MAX_OWNED:
                run.owned.pop(next(iter(run.owned)))
    if late:
        _cancel(key, late)
        why = "the agent token ended while this job was starting: the job was cancelled"
    if resp.status_code >= 400 and _nothing_sent(tool, resp.status_code, _json(data).get("detail")):
        refund(key, d["cost"], charged_at)
        take_back(run, d)
        row["requests"] = 0
        with _lock:                 # nor was the approval used: the same call is refused again without a new question
            used = _approvals.get(approval_id or "")
            if used and used["status"] == "used" and key not in _ended and not used.get("gone"):
                used["status"] = "approved"
    if resp.status_code == 403:
        final = "blocked-scope"
        if d["cost"]:               # (a refused read sends nothing: no request out of the scope)
            note(run, [OUT_OF_SCOPE, *d["categories"]], "refused")
        why = redact(_json(data).get("detail", "forbidden by engine (scope)"), 300)
    elif resp.status_code >= 400:
        why = redact(_json(data).get("detail", f"HTTP {resp.status_code}"), 300)
    why = hidden(held(key), why)
    try:
        if row_id is None and final != "allowed":
            row_id = await asyncio.to_thread(_audit_insert, row)
        if row_id is not None:
            await asyncio.to_thread(_audit_update, row_id, final, why, resp.status_code, row["requests"])
    except sqlite3.Error as exc:    # (its row was written before anything went out) the answer must not be lost
        logging.getLogger("blackwall.agentpolicy").warning("audit row %s: the outcome was not written: %s", row_id, exc)
    return resp
