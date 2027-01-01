"""Agent policy: budget, approval and audit for AI agents driving Blackwall (MCP).

Control lives in the ENGINE (the FastAPI app), not in the MCP process or the model's
obedience. Every ``/api`` call made by an agent passes ``handle()`` (called from the
app's HTTP middleware) which

* allows only the endpoints an agent needs (anything else — scope, policy, approvals,
  project, plugins, network ... — is refused: an agent cannot widen its own limits),
* enforces the budget of its run (target requests, wall-clock time, concurrent jobs),
* applies the approval policy (``allow`` / ``ask`` / ``deny`` per category; ``ask``
  creates a pending approval a human decides in the UI/API, the call is NOT executed),
* writes an audit row for the action (secrets redacted).

Who is an agent (see ``security.principal``): a call authenticated with the per-launch
AGENT token (file ``blackwall_agent_token``, env ``BLACKWALL_AGENT_TOKEN``), which the MCP
server uses; a per-run agent token minted by a human (``POST /api/agent/tokens``); or a call
that carries the run header ``X-Blackwall-Agent-Run``.

Budget and approvals belong to the TOKEN (``security.agent_identity``), never to the run id the
client sends: that header is only a label shown in the audit log. A human mints one token per
run (e.g. per ``blackwall cage``) to give it a budget of its own.

COST AND APPROVAL TEXT come from the engine, not from a second implementation: the body is validated with
the engine's own request model (``web.app.AGENT_MODELS``; a wrong type is a 400 + audit row), then the
policy asks the engine for the concrete requests it will send (Repeater plan, Intruder cases, Race request
list and copies, ``resolve_url`` for the connect target) and charges / shows exactly those.

SCOPE OF THE POLICY: it covers calls to the engine API (MCP tools, curl against /api). Traffic a
caged agent sends through the proxy listener gets scope enforcement in the addon, but no budget,
approval or audit row from here. The one rule the addon also enforces there is ``unsafe_methods``: with
``deny`` or ``ask`` it refuses DELETE/PUT/PATCH (``method_is_unsafe``; the listener cannot wait for an approval).

LIMITATION: the policy binds whoever holds the agent token / sends the run header. A client
that holds the human token (file ``blackwall_token``) and omits the run header is a human UI
call and is not limited. Making the agent unable to read the human token or reach the engine
by any other route is the job of the sandbox around the agent (the "cage"). Hook for it:
``classify()`` is the single place that decides agent vs human.

Budgets and approvals live in memory (they reset when the engine restarts); the audit log is
a SQLite table in the current project database.
"""
# ruff: noqa: F401
from __future__ import annotations

# This package is used as ``from blackwall import agentpolicy``; the names below live in its modules. Not re-exported,
# because their value is replaced while the engine or a test runs and a copy here would not follow:
# ``runs._job_state``, ``runs._job_cancel``. For the same reason, replacing any name here changes nothing inside the
# package: patch the module that uses it.
# fastapi is imported inside functions only: config loads this package in the proxy too.
from blackwall.agentpolicy.base import (
    _METHOD_TOKEN, OVERRIDE_HEADERS, method_is_unsafe, override_unsafe,
    RUN_HEADER, DEFAULT_RUN, MODES, MAX_RUNS, MAX_PENDING_PER_TOKEN, MAX_APPROVALS, APPROVAL_TTL, CATEGORIES,
    OUT_OF_SCOPE, UNSAFE_METHODS, DEFAULT_POLICY, _nonneg, whole, normalize, policy, BadArgs, RuleRefused, _BAD_CHARS, clean_text,
)
from blackwall.agentpolicy.masking import (
    _SECRET_HEADERS, _SECRET_LINE, _SECRET_QS, _BEARER, redact, MASK, PASSWORD_FIELDS, _JSON_PAIR_RE,
    _JSON_KEY_RE, _PART_NAME_RE, is_password_field, _mask_multipart, _too_deep, mask_passwords,
    mask_named, mask_query, mask_url, mask_url_fields, URL_HEADERS, mask_header_urls, mask_raw_head_urls,
    mask_raw_request,
    mask_rows_url, search_headers, search_text, _mask_body, mask_flow, mask_flow_url, mask_ws_message,
    _url_summary,
)
from blackwall.agentpolicy.routes import (
    _ROUTES, _CANCEL_ID, _JOB_TOOLS, _TARGET_JOB_ID, _READ_JOB_ID, _READ_JOB_TOOLS, route,
)
from blackwall.agentpolicy.runs import (
    classify, owner_key, _tighter, effective_budget, clean_run_id, Run, _lock, _runs, current, authz_judged,
    _approvals, _ended, MAX_ENDED, MAX_OWNED, set_job_lookup, set_job_canceller, _mark_ended, cancel_jobs,
    _cancel, get_run, reset_run, drop_run, _running_jobs, refund, over, note, take_back,
)
from blackwall.agentpolicy.conduct import GUESS_WINDOW_S, concealed, guessable, inspect, internal, over_limit, secrets_of
from blackwall.agentpolicy.facts import (
    _engine, _json, _int, _read_model, _FRAMING, _fact, _as_sent, _split_breaks, _fact_from_text, _full_url, _connect, _url_target, account_change, _MAX_SAFE_GROUPS,
    _MAX_UNSAFE_GROUPS, _render, _hops,
)
from blackwall.agentpolicy.authz_plan import (
    _authz_flows, _authz_fact, authz_account, authz_write_key, _authz_sessions, _with_headers, _plan_authz,
)
from blackwall.agentpolicy.send_plan import (
    _FOLDED, _reason, _plan_send_request, _REQUEST_LINE, _BODY_START, AGENT_MAX_RANGE, _plan_intruder,
    _plan_race, AGENT_MAX_RACE, AGENT_MAX_RACE_TIMEOUT, AGENT_MAX_RACE_IDLE, AGENT_MAX_DELAY_MS, _Extras, name_refusal,
    _plan_raw, AGENT_MAX_RAW_WRITES, AGENT_MAX_RAW_BYTES, AGENT_MAX_RAW_REQUESTS, AGENT_MAX_RAW_SECONDS,
)
from blackwall.agentpolicy.discovery import (
    AGENT_MAX_CRAWL_PAGES, AGENT_MAX_DISCOVERY, AGENT_MAX_EXTRA_WORDS, AGENT_MAX_WORD_LEN,
    AGENT_MAX_EXCLUDE_TERMS, _EXCLUDE_TERM, agent_crawl_exclude, _delay_refusal, crawl_refusal, crawl_cost,
    discover_refusal, page_refusal, _plan_target,
)
from blackwall.agentpolicy.describing import (
    _check_exploit, _exploit_fact, _describe, describe,
)
from blackwall.agentpolicy.approvals import (
    status, all_runs, fingerprint, _public, _sweep, list_approvals, decide, forget_project, _approval_for, _prune_approvals,
)
from blackwall.agentpolicy.audit import (
    audit_extra, audit_host, audit_replays, note_out_of_scope, AUDIT_SCHEMA, _schema_ready, _ensure_schema, _audit_insert,
    _insert_row, _audit_update, audit_rows, refused_names,
)
from blackwall.agentpolicy import accounts, goals
from blackwall.agentpolicy.gate import (
    _refuse, _short, _out_of_scope, _more_budget, stop_overdue, _decide, _nothing_sent, handle,
)
from blackwall.agentpolicy.charging import (
    charge_verification, BudgetExceeded, charge_extra, refund_unsent, charge_page_request, audit_page,
)
