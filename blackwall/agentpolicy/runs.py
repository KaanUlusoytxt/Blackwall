"""Who is calling, and the state of each agent token: budget used, jobs, whether it has ended.

``_job_state`` / ``_job_cancel`` are set by the web app (``set_job_lookup`` / ``set_job_canceller``): read them here,
a name imported into another module would keep the old value."""
from __future__ import annotations

import contextvars
import logging
import re
import threading
import time
from typing import Callable, Optional

from blackwall.agentpolicy.base import DEFAULT_RUN, MAX_RUNS, RUN_HEADER, _nonneg, policy


def classify(headers: dict, cookies: dict) -> tuple[str, str, str]:
    """('human' | 'agent' | '', budget key, label). The single decision point agent-vs-human.

    The budget key comes from the TOKEN (``security.agent_identity``); the run header is only
    the label (a minted token carries its own label)."""
    from blackwall import security
    who = security.principal(headers, cookies)
    if who != "agent":
        return who, "", ""
    key, label = security.agent_identity(headers)
    if label in (security.MAIN_AGENT_KEY, security.HUMAN_AS_AGENT_KEY):
        # The run header is chosen by the agent: it is shown only behind a prefix of ours, so it can never
        # pass for a minted token's own label / id (``run-1a2b3c4d``).
        label = f"{'main' if label == security.MAIN_AGENT_KEY else 'human-token'}:{clean_run_id(headers.get(RUN_HEADER, ''))}"
    return who, key, label


def owner_key(key: str, label: str) -> str:
    """Who owns what an agent call writes (flows) and what counts against it (finding cap, verification slot):
    the token; for the SHARED tokens (every run uses the same id) the token plus the run label."""
    from blackwall import security
    return f"{key}|{label}" if key in (security.MAIN_AGENT_KEY, security.HUMAN_AS_AGENT_KEY) else key


def note(run: Optional[Run], categories, outcome: str) -> None:
    """Count one call under each of its categories: ``allowed`` (it ran), ``asked`` (a person was asked) or ``refused``.
    Once per call and outcome."""
    seen = noted.get()
    with _lock:
        for c in categories if run else ():
            if seen is not None:
                if (c, outcome) in seen:
                    continue
                seen.add((c, outcome))
            n = run.rules.setdefault(c, {"allowed": 0, "asked": 0, "refused": 0})
            n[outcome] += 1


def take_back(run: Run, d: dict) -> None:
    """An admitted call that certainly sent nothing (``gate``): what it was going to try was not tried."""
    with _lock:
        run.tried[:] = [t for t in run.tried if t is not d.get("tried")]
        for c in d["categories"]:
            if run.rules.get(c, {}).get("allowed"):
                run.rules[c]["allowed"] -= 1


def _tighter(a: int, b: int) -> int:
    """The stricter of two limits; 0 means unlimited, so tighter(0, x) = x."""
    return max(a, b) if not (a and b) else min(a, b)


def effective_budget(key: str, pol: Optional[dict] = None) -> dict:
    """The budget that applies to a token: the global policy, tightened by the limits stored with a
    minted token (``security.mint_agent_token(budget=...)``). A token budget can never loosen the policy."""
    from blackwall import security      # (lazy: security loads first in some processes)
    base = dict((pol or policy())["budget"])
    for k, v in security.minted_budget(key).items():
        if k in base:
            base[k] = _tighter(base[k], _nonneg(v, 0))
    return base


def clean_run_id(raw: str) -> str:
    raw = (raw or "").strip()
    return raw if re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", raw) else DEFAULT_RUN


class Run:
    def __init__(self, key: str, label: str = "") -> None:
        self.id = key                           # the budget key (token identity)
        self.label = label or key               # last label the client sent (display only)
        self.started = time.time()
        self.requests = 0
        self.starting = 0                       # job-starting calls admitted, id not known yet
        self.jobs: list[tuple[str, str]] = []   # (kind, job_id) of the jobs still running
        self.owned: dict[str, str] = {}         # every job id this token started -> kind (an agent may cancel only these)
        self.blocked = 0
        self.rules: dict[str, dict[str, int]] = {}      # category -> {allowed, asked, refused} (``note``)
        self.tried: list[tuple[float, frozenset]] = []  # passwords / codes of the admitted calls (``conduct.over_limit``)
        self.reading = threading.Lock()         # held while a large call is judged (``gate.Reading``)
        self.goal_checks = 0                    # goal checks asked for (goals.MAX_CHECKS)


_lock = threading.RLock()
_runs: dict[str, Run] = {}
# The token of the agent call in progress, (budget key, audit label): ``handle`` sets it; like ``netguard.agent_ctx``
# it follows tasks and ``to_thread``, so a request the engine sends for the call beyond its planned cost (a session
# rule's login macro) is charged to the same budget (``charge_extra``).
current: contextvars.ContextVar[Optional[tuple[str, str]]] = contextvars.ContextVar("blackwall_agent_budget",
                                                                                     default=None)
# The run_authz call in progress: the state-changing History requests the policy judged (``authz_write_key``) and how
# many flows it charged. The engine selects again when the job starts, replays no other state-changing request (a
# DELETE recorded in between was never approved) and no more flows than were charged.
authz_judged: contextvars.ContextVar[Optional[tuple[frozenset, int]]] = contextvars.ContextVar("blackwall_authz_judged", default=None)
# What was counted for the agent call in progress: a job that is refused a hundred times is one call of the agent.
noted: contextvars.ContextVar[Optional[set]] = contextvars.ContextVar("blackwall_agent_noted", default=None)
_approvals: dict[str, dict] = {}
_ended: dict[str, None] = {}        # minted tokens that ended (revoked / expired), oldest first: a call still in
MAX_ENDED = 4096                    # progress may start nothing more. Token ids are random and never used again.
_job_state: Callable[[str, str], Optional[str]] = lambda kind, job_id: None
_job_cancel: Callable[[str, str], None] = lambda kind, job_id: None
MAX_OWNED = 2000


def set_job_lookup(fn: Callable[[str, str], Optional[str]]) -> None:
    """The app registers how to read a job's state ('running', ...) by (kind, id)."""
    global _job_state
    _job_state = fn


def set_job_canceller(fn: Callable[[str, str], None]) -> None:
    """The app registers how to stop a running job by (kind, id)."""
    global _job_cancel
    _job_cancel = fn


def _mark_ended(key: str) -> None:
    """The token ended: ``_decide`` admits nothing more for it (caller holds ``_lock``). The shared tokens never end."""
    from blackwall import security
    if key not in (security.MAIN_AGENT_KEY, security.HUMAN_AS_AGENT_KEY):
        _ended[key] = None
        while len(_ended) > MAX_ENDED:
            _ended.pop(next(iter(_ended)))


def over(key: str) -> str:
    """Why nothing more may be sent for this token's running work ("" = it may): it was revoked or expired, or its time
    budget is over."""
    with _lock:
        if key in _ended:
            return "the agent token has ended (revoked or expired)"
        run = _runs.get(key)
        limit = effective_budget(key)["max_duration_s"]
        if run and limit and time.time() - run.started > limit:
            return f"the agent's time budget is over (max_duration_s={limit})"
    return ""


def cancel_jobs(key: str) -> int:
    """Stop every job the token started (its token was revoked or expired). Returns how many were running. A job that
    is just being started is not known here yet: ``handle`` cancels it as soon as it is (``_ended``)."""
    with _lock:
        _mark_ended(key)
        run = _runs.get(key)
        owned = dict(run.owned) if run else {}
    return _cancel(key, owned)


def _cancel(key: str, owned: dict[str, str], why: str = "") -> int:
    """``why``: shown on the job, when it is not simply the token's end."""
    n = 0
    for jid, kind in owned.items():
        try:        # one job that cannot be stopped must not leave the token's OTHER jobs running
            if _job_state(kind, jid) == "running":
                _job_cancel(kind, jid, *((why,) if why else ()))
                n += 1
        except Exception as exc:  # noqa: BLE001 - logged; the remaining jobs are still cancelled
            logging.getLogger("blackwall.agentpolicy").error(
                "token %s ended but its %s job %s could not be cancelled: %s: %s", key, kind, jid,
                type(exc).__name__, exc)
    return n


def get_run(key: str, label: str = "") -> Run:
    with _lock:
        run = _runs.get(key)
        if run is None and key in _ended:       # a call that outlived its token: it is refused, not given a new budget
            return Run(key, label)
        if run is None:
            if len(_runs) >= MAX_RUNS:          # keep the table bounded: drop the idlest run
                idle = min(_runs.values(), key=lambda r: (_running_jobs(r) > 0, r.requests, r.started))
                _runs.pop(idle.id, None)
            run = _runs[key] = Run(key, label)
        if label:
            run.label = label
        return run


def reset_run(key: str) -> bool:
    """Start the token's budget (requests, clock) from zero. The jobs it started stay its own."""
    with _lock:
        run = _runs.get(key)
        if run is None:
            return False
        run.requests, run.started, run.blocked, run.rules = 0, time.time(), 0, {}      # (what it tried is not forgotten)
        return True


def drop_run(key: str) -> bool:
    """Forget the token's run altogether (the token ended). No agent can use its open approvals any more: expired."""
    with _lock:
        _mark_ended(key)
        for a in _approvals.values() if key in _ended else ():
            if a["key"] == key and a["status"] in ("pending", "approved"):
                a["status"], a["decided"] = "expired", time.time()
                a.pop("view", None)
        return _runs.pop(key, None) is not None


def _running_jobs(run: Run) -> int:
    run.jobs = [(k, j) for k, j in run.jobs if _job_state(k, j) == "running"]
    return len(run.jobs) + run.starting


def refund(key: str, n: int, charged_at: Optional[float] = None) -> None:
    """Give back requests that were charged but certainly never sent. ``charged_at``: when they were charged; if a
    human reset the run since then, that charge is already gone and nothing is given back."""
    if n > 0:
        with _lock:
            run = _runs.get(key)
            if run and (charged_at is None or run.started <= charged_at):
                run.requests = max(0, run.requests - n)
