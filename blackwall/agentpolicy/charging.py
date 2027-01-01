"""What is charged outside ``handle``: the replays of a proof and the extra requests of a call (login macros)."""
from __future__ import annotations

import hashlib
import time
from typing import Callable, Optional

from blackwall.agentpolicy.approvals import fingerprint
from blackwall.agentpolicy.audit import _audit_insert
from blackwall.agentpolicy.base import clean_text
from blackwall.agentpolicy.conduct import internal
from blackwall.agentpolicy.masking import _url_summary
from blackwall.agentpolicy.describing import describe
from blackwall.agentpolicy.facts import _render, changing
from blackwall.agentpolicy.gate import _decide
from blackwall.agentpolicy.runs import current, get_run, refund, take_back


def charge_verification(key: str, label: str, finding_id: int, proof: dict, flow_ids: list[int], cost: int,
                        facts: list[dict], notes: Optional[list[str]] = None, tool: str = "verify_finding",
                        extra: Optional[dict] = None, shown: Optional[list[dict]] = None) -> tuple[str, Optional[str], Optional[str]]:
    """Charge the replays of a proof to the token's budget and apply the approval policy when a replayed
    request is state-changing / non-standard. ``facts``: one ``_fact`` per request the verification will send,
    from ``_plan_send_request`` (the send_request gate's own plan), so the cost, the unsafe decision and the
    approval text (method + full target + framing of every request) come from the same rule as a direct call.
    Returns (decision, reason, approval id): decision 'allowed' (``cost`` charged), 'pending' (needs approval),
    'denied' or 'blocked-budget'. The same ``_decide`` as every other call, so the budget, the pending-approval
    table and the audit see one rule. An audit row is written for a refusal. ``tool`` is ``retest_finding`` for a
    retest (its own approvals); ``extra`` (ids only, e.g. the session flow) joins the summary and the fingerprint.
    ``shown``: the cards of a proof that sends raw bytes (each with all bytes of one connection); it needs the ``raw``
    approval as well, like send_raw."""
    action = "retest" if tool == "retest_finding" else "verify"
    lines, summ = _render(facts)
    unsafe = summ["unsafe_requests"]
    detail = [f"{tool} {finding_id}: the engine will send these {len(facts)} request(s) "
              f"({proof.get('kind')} proof, {cost} counted against the budget):"] + lines
    if proof.get("kind") == "state_change":
        # one entry per state-changing request, in the order they are sent (exploit and control hit the same URL
        # with different bodies: both are listed, never folded)
        changes = [f"{f['method']} {f['connect']}{(str(f['line']).split() + ['', ''])[1]} \u00d71"
                   for f in facts if f["unsafe"]]
        detail.insert(0, "this proof will change state on the target: " + ", ".join(changes))
        for n, line in enumerate(notes or ()):          # what changes (parameter, control vs exploit value), the reset
            detail.insert(1 + n, clean_text(line, 300))
    else:                                               # e.g. the requests the engine builds itself (differential)
        detail[1:1] = [clean_text(line, 300) for line in notes or ()]
    inside = internal(facts)
    if inside:
        detail.insert(0, f"INTERNAL ADDRESS: {'; '.join(inside[:20])}")
    does, kinds = changing(facts)
    if does:
        detail.insert(0, f"ACCOUNT CHANGE: {'; '.join(does[:20])}")
    unread = any(f["found"].unread for f in facts)
    d = {"cost": cost, "categories": ["raw"] * bool(shown) + ["unsafe_method"] * bool(unsafe) + ["password_guess"] * unread + ["internal_address"] * bool(inside or unread)
         + ["account_change"] * bool(does),
         "guesses": frozenset().union(*(f["found"].guesses for f in facts)), "job": False, "detail": detail,
         "shown": shown or facts, "count": len(shown or facts),
         "summary": {"finding": finding_id, "proof_kind": proof.get("kind"), "flows": flow_ids[:10],
                     "requests": cost, "unsafe_requests": unsafe, "methods": summ["methods"], **({"account_change": kinds} if does else {}), **(extra or {})}}
    # the ids alone do not name the requests: another project gives them to other flows
    from blackwall import approvalview
    fp = fingerprint("POST", f"/api/agent/findings/{finding_id}/{action}", b"",
                     {"proof": proof, "flows": flow_ids, "plan": lines,
                      "wire": [approvalview.digest(f) for f in facts],
                      **({"bytes": [hashlib.sha256(p).hexdigest() for f in shown for p in f["wire"]]} if shown else {}), **(extra or {})})
    run = get_run(key, label)
    decision, refusal, reason, approval_id = _decide(run, tool, d, fp)
    if decision != "allowed":
        _audit_insert({"ts": time.time(), "run_id": label or key, "tool": tool, "method": "POST",
                       "path": f"/api/agent/findings/{finding_id}/{action}",
                       "summary": {**d["summary"], "token": key}, "decision": decision, "reason": reason,
                       "approval_id": approval_id, "status": refusal.status_code if refusal is not None else None})
    return decision, reason, approval_id


PAGE_REQUEST = "/api/agent/browse/request"        # what an approval of a page's request is for (no route has this path)


def charge_page_request(body: bytes) -> tuple[Optional[str], Callable[[], None]]:
    """One request a page wants to make in the headless browser (``body``: its RepeaterRequest as JSON), judged and charged
    like a ``send_request`` of the agent call in progress: time, budget, unsafe methods, passwords tried, internal addresses, changes of the account.
    Returns (why it may not be sent or None, what gives the charge back when it was not sent after all). A refusal, and a
    request that needed a category's leave, get an audit row; the others are counted in one row by ``audit_page``."""
    cur = current.get()
    if cur is None:                 # a person's call
        return None, lambda: None
    key, label = cur
    d = describe("send_request", "POST", "/api/repeater/send", "", body)
    run, at = get_run(key, label), time.time()
    decision, refusal, reason, aid = _decide(run, "browse_page", d, fingerprint("POST", PAGE_REQUEST, body, d.get("canon")))
    if decision != "allowed" or d["categories"]:
        _audit_insert({"ts": at, "run_id": label or key, "tool": "page_request", "method": "POST", "path": PAGE_REQUEST,
                       "summary": {**d["summary"], "token": key, **({"categories": d["categories"]} if d["categories"] else {})},
                       "decision": decision, "reason": reason, "approval_id": aid, "requests": 0,
                       "status": refusal.status_code if refusal is not None else None})

    def give_back() -> None:
        refund(key, d["cost"], at)
        take_back(run, d)
    return (reason or decision) if decision != "allowed" else None, give_back


def audit_page(url: str, sent: int) -> None:
    """One audit row with the number of requests a page made (each is in History)."""
    if (cur := current.get()) is not None and sent:
        _audit_insert({"ts": time.time(), "run_id": cur[1] or cur[0], "tool": "page_request", "method": "-", "path": "-",
                       "summary": {"page": _url_summary(url), "token": cur[0]}, "decision": "allowed", "requests": sent})


class BudgetExceeded(RuntimeError):
    """An extra request of an agent call (``charge_extra``) did not fit the budget: it was not sent."""


def charge_extra(tool: str) -> None:
    """Charge ONE request the engine is about to send for the current agent call outside the call's own plan (a
    session rule's macro step, each redirect hop included). The same ``_decide`` as every call (wall clock, request
    budget), so these requests count like the agent's own. Raises ``BudgetExceeded`` when the request does not fit
    or no agent call is known (an agent request that cannot be counted is not sent)."""
    cur = current.get()
    if cur is None:
        raise BudgetExceeded(f"{tool}: no agent budget to charge this request to; it was not sent")
    key = cur[0]
    d = {"cost": 1, "categories": [], "job": False, "summary": {}}
    decision, _refusal, reason, _aid = _decide(get_run(key), tool, d, "")
    if decision != "allowed":
        raise BudgetExceeded(f"{reason} This {tool} request was not sent.")


def refund_unsent() -> None:
    """Give back ONE request of the current agent call: a tool request that the call's up-front cost already
    covered and that is not sent after all (a session rule's login macro before it was refused by the budget,
    ``session.send_sync``). Only for a request that is certainly not sent; when in doubt nothing is given back,
    so the counter may count high, never low."""
    cur = current.get()
    if cur is not None:
        refund(cur[0], 1)
