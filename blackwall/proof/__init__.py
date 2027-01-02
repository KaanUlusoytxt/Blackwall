"""Proven findings: the ENGINE re-runs the proof an agent claims for a finding (docs/plans/proof.md).

A finding an agent reports is a *candidate* until this module has reproduced its proof with the engine's own
re-send path (``POST /api/repeater/send``: the replays land in History with source ``proof``). Seven kinds:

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
                                                                    slowest baseline; a timeout is never a delay. Then
                   control_flow_id?                                 2d without the payload must NOT wait (delay.py): the
                                                                    engine sends the number alone in its place, or,
                                                                    when the delay is a bare number, control_flow_id
                                                                    (d kept, ONE OTHER value changed)
``differential``   original_flow_id, true_flow_ids[2],              the same request, ONE parameter value changed to
                   false_flow_ids[2]                                four different values; same status everywhere;
                                                                    trues ~ original, falses alike and different
``state_change``   action_flow_id, control_action_flow_id,          reset? -> read -> control action -> read ->
                   check_flow_id, marker, reset_flow_id?            exploit action -> read -> read: the marker (a
                                                                    CONSEQUENCE, in no request) shows up only after
                                                                    the exploit, on a separate read of the same
                                                                    identity; the control differs in ONE parameter
``smuggling``      flow_id (send_raw), followup_flow_id?            the only kind that takes a raw flow, and it does not
                                                                    replay it: the engine keeps the attack's head and
                                                                    framing and hides its own GET in it; the
                                                                    request behind it on the same connection must
                                                                    get the hidden one's answer, both ways round
                                                                    (smuggling.py: the bytes, smuggle_run.py: the run)
``file_read``      flow_id, control_flow_id?                        the request names a known harmless file; the engine puts
                                                                    others of its own choice in that place (fileread.py: the
                                                                    requests and the files, fileread_run.py: the run)
``script_run``     flow_id, number, view_flow_id? | fragment?       XSS: the payload calls alert(number); the engine puts a
                                                                    random number there, opens the page in an empty browser
                                                                    of its own and must see the call in the page's origin
                                                                    (scriptrun.py: the requests, scriptrun_run.py: the run)

Binding (every kind): the proof flows are bound to the finding URL (same scheme/host/port/path as the primary flow)
and to each other (same method, same parameter NAMES, headers; see the kind). Agents may only use flows their own
token AND run sent with send_request / run_intruder / run_race. Everything is
bounded: a per-request timeout, a fixed number of replays per kind, a total time cap, a concurrency slot. The result is
``{passed, reason, replay_flow_ids}`` with a specific reason. Also here: the ``agent_findings`` table.
"""
# ruff: noqa: F401
from __future__ import annotations

# This package is used as ``from blackwall import proof``; the names below live in its modules. Not re-exported,
# because their value is replaced while the engine or a test runs and a copy here would not follow:
# ``kinds._rng``, ``replay._engine_send``, ``slots._engine_slots``. For the same reason, replacing any name here
# changes nothing inside the package: patch the module that uses it.
from blackwall.proof.base import (
    KINDS, TOTAL_CAP_S, REQUEST_TIMEOUT_S, OAST_WAIT_S, MIN_MARKER, MAX_MARKER, MIN_DELAY_S, MAX_DELAY_S, MAX_BODY,
    SMUGGLING_CAP_S, SMUGGLING_RETEST_CAP_S, MAX_FINDINGS_PER_TOKEN, MAX_VERIFICATIONS, MAX_PARALLEL_ENGINE, MAX_RETESTS, MAX_RETEST_HISTORY,
    REFLECTION_CHARS, ProofError, NoControl, Stop, Busy,
)
from blackwall.proof.store import (
    SCHEMA, _schema_ready, _connect, init, _row, insert, get, count_for, list_findings, update_result,
    fail_stale_verifying, add_retest, set_status,
)
from blackwall.proof.spec import (
    _flow_id, _OAST_LABEL, normalize, _STATE_KEYS, _ID_KEYS, proof_flow_ids, primary_flow, schedule, cap_for,
)
from blackwall.proof.flows import (
    host_of, _origin_of, load_flows, check_flows, IDENTITY_HEADERS, _DERIVED_HEADERS, _headers_of, _json_keys,
    _body_params, _shape, bind_reason, _scrub, _params_of, _json_leaves, _all_headers, _cookie_spans,
    _cookie_header, _cookies_of, _cookie_diff, one_param_variant, _cookie_plain, identity_only_variant,
    describe_diff, _plain_value, _shown, _set_cookie, SESSION_HEADERS, _session_identity, state_param_diff,
    describe_state_diff, _col, plain_read,
)
from blackwall.proof.slots import _slot_lock, _busy_tokens, acquire, slot
from blackwall.proof.markers import (
    _decodings, _request_variants, marker_elsewhere, marker_in_request, _SENT_BY, _sent_rows, marker_sent, _PLUMBING_HEADERS,
    _written_values, _plain_variants, _WORD, _MarkerText, marker_written, _value_variants,
)
from blackwall.proof.boolean import (
    DIFF_MAX_SPAN, _B_NUM, _B_ARITH, _B_STR, _B_OPEN, _B_GAP, _B_CMP, _B_CONST, _arith, _b_truth, _b_parts,
    _b_shape, _span, SSTI_EXAMPLE, TRUE_ADDS_NOTHING, BOOLEAN_HOWTO, _CONST_NO_PROBE, PROBE_ROUNDS, _PROBE_LABELS, _check_boolean, _probe_pieces,
    _with_value, _in_cookie, _order_pieces, _OP_ENCODINGS, _probe_rows, _fit_length, _diff_info,
)
from blackwall.proof import delay, smuggling, smuggle_run, fileread, fileread_run, scriptrun, scriptrun_run
from blackwall.proof.checks import (
    _PROOF_SOURCES, _num_in, check_proof_flows, _check_one_param, _check_marker, OWNER_HOWTO, OWNER_REQUIRED,
    _TOKEN_PARAM, _check_state,
)
from blackwall.proof.planning import (
    _as_identity, _owner_rows, request_of, _OWNER_AS_EXPLOIT, _OWNER_AS_CONTROL, _OWNER_AS_GUEST, _WITNESS_AS_GUEST, plan,
    approval_notes,
)
from blackwall.proof.replay import (
    Replayer, _body, _text, _failed, _fail, GONE, NOT_RUN, _ok, _len_close, WITNESS_SIMILARITY, _page_similarity,
)
from blackwall.proof.kinds import (
    _is_html, _no_breakout, _replay_marker, CONTROL_NOT_LOGGED_IN, _same_answer, _oast_hit, _oast, _swap_label,
    _timing, _echo_forms, _uninject, _differs, _differential, _state_change, _RUN, run,
)
from blackwall.proof import goal
from blackwall.proof.retesting import (
    VERDICTS, WITNESS_TOL, _NOTE_SESSION, _AUTH, retest_schedule, needs_session_witness, _changed_param,
    _still_one_param, with_session, _cls, _location, _answer_problem, _like_stored, _stale_token, _witness_flows,
    _replay_witness, _witness_problem, _oast_unpolled, _confirm, _summary, retest,
)
