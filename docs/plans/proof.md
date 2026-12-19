# Plan: proven findings (roadmap step 5)

Rule: a finding an agent reports is a **candidate** until the ENGINE (code, not the model) has reproduced its proof.
Only proven findings count as findings (reports, hunt summary, benchmarks). Candidates stay visible, marked unverified.

## Proof kinds (verified by the engine, budget charged to the reporting agent's token)
| kind | params | proven when |
|---|---|---|
| `replay_marker` | `flow_id`, `control_flow_id` (required), `marker` (plain text, 6-300 chars; no regex), `reflection` (bool, xss only) | exploit and control are re-sent twice, alternating. **Access mode** (default, `mode: access`): the control is the SAME request (method, URL, body byte-identical) differing only in Cookie / Authorization / identity headers, and exploit and control replays answer with the same status class (a missing id or a login page is no control). The marker is in the response BODY (never headers) of both exploit replays, in neither control body and in neither request (raw, URL-decoded up to 3x, JSON-unescaped, base64). **Reflection mode** (`mode: reflection`): only for vuln_class containing `xss`; the marker is the payload that is in the exploit request (contains one of `< > " '`), the control is the same request with ONE parameter value changed (marker not in it), and the marker comes back verbatim, unencoded, in a `text/html` response and is absent from the control |
| `oast` | `flow_id`, `oast_id` (a full payload label of the running OAST session: first DNS label of a URL from `check_oast`) | the engine issues a FRESH label from the session, swaps it for `oast_id` in url / headers / body of the replayed request (fails if `oast_id` is nowhere in it) and only an interaction whose full id equals the fresh label (or ends with `.<label>`) that arrived after the replay counts; `proof_result.protocol` says dns / http / ... (DNS-only is flagged). While the verification runs the fresh label is hidden from the agent: `/api/oast/status` and its History (`/api/flows`, `/api/flows/{id}`). A human must have started the OAST session: an agent cannot |
| `timing` | `flow_id` (payload asking delay d), `double_flow_id` (asking 2 d), `baseline_flow_id`, `min_delay_s` d (1 to 8) | the three flows are the same request (same path, identical headers) with exactly ONE parameter value changed: the payload's value contains the number d (`SLEEP(3)`), the double's contains 2 d (`SLEEP(6)`), same parameter. Baseline / payload / double replayed 3x in rounds. Any timeout or error is a failure, never a delay. min(payload) - max(baseline) >= 0.8 d and min(double) - max(baseline) >= 1.6 d; each baseline must be below d. Per-request timeout 2 d + 5; total cap 12 d + 21 s (117 s at d = 8; the MCP client waits 150 s) |
| `differential` | `original_flow_id`, `true_flow_ids` [a, b], `false_flow_ids` [c, d] | all five flows are the same request (same path, identical headers) and differ only in ONE parameter value (four different values; the trues differ from the original byte-wise). Each re-sent 2x and stable (same status, length within 2 %). All answers have the SAME status (a status difference alone is never proof: a validation error is not a false condition). Both trues ~ original (length within 2 %), both falses alike (within 2 %) and different from the original (length > 5 %, or a different body when both are byte-stable AND the page does not just echo the changed value) |
| `state_change` | `action_flow_id` (exploit), `control_action_flow_id`, `check_flow_id`, `marker` (6-300 chars), `reset_flow_id` (optional) | **Round 1:** reset (if given) -> read -> control action -> read -> exploit action -> read -> read. Proven when the marker is absent from reads 1 and 2 and present in reads 3 and 4 (bodies only) and every read answered 2xx. **Round 2 (only with a reset, other order):** reset -> read (marker gone) -> exploit as the FIRST action -> read (marker back): a page that follows the request count or order (a counter, a captcha after N requests) fails here. **Without a reset** there is one round: a marker with digits whose text (digits normalised to `#`) is already on the page in read 1 or 2 is a candidate ("a count or a time"), and `proof_result.order_checked` is `false` (shown in the report). Control and exploit actions must answer the same status class ("a rejected control is no control"). The control is the exploit action with ONE parameter changed, added or removed (mass assignment: the extra parameter is absent in the control): same method, path and ALL headers (identity included); named parameters only (multipart / XML / text bodies are refused); the one parameter may not look like a token (case-insensitive substring `csrf`, `xsrf`, `token`, `nonce`, `authenticity`, `state`, `_wpnonce`: refused at record time). The read is a GET with no body (HEAD has no body to search), not an action again, on the actions' scheme / host / port, with the SAME session identity as the actions (Cookie / Authorization / identity headers; CSRF tokens excepted); the reset has the same identity and origin. The marker must be a CONSEQUENCE: it may not appear (raw, URL-decoded up to 3x, JSON-unescaped, base64) in the check, either action or the reset request, nor in the control action's answer, and it may not CONTAIN the value (4+ characters, same encodings, either side) of the one differing parameter (a stored value shown back inside page text is an echo: refused at record time). In the exploit action's answer the marker is allowed (it is in no request, so it is not an echo; an exploit that answers with the new state is normal) and reported as `marker_in_exploit_response`. Not idempotent: when read 1 already shows the marker the finding is a candidate "state already changed; give a reset_flow_id or record fresh flows" (with a reset: "the reset did not restore the state"). No retries. `proof_result`: `mode: state_change`, `diff` (the one parameter, shown in the report), `check_statuses`, `action_statuses`, `reset`, `order_checked`, `marker_in_exploit_response` |

### Binding (every kind)
(`state_change` has its own binding, see its row: a read is not a variant of a POST, so the generic same-method / same-parameter-names check among all its flows does not apply; the control binds to the exploit action, the read to their identity.)
- The primary flow (`flow_id`, `original_flow_id`) has the same scheme, host, **port** and path as the finding URL.
- All flows of one proof have the same method, the same query / body parameter NAMES (form, JSON key paths, multipart
  names; any other body is one opaque value) and the same headers; Cookie / Authorization / identity header values
  (`x-api-key`, `x-auth-token`, `x-csrf-token`, ...) and one path segment may differ in the generic check, then each
  kind narrows it as above. Refusals (HTTP 400 at record time, a candidate reason at verify time) name the difference.
- Ownership (agent callers): every proof flow is a flow the agent's own token sent in this run (`flows.owner` = token id;
  for the shared tokens `token|run label`, so runs do not borrow each other's flows), written by the repeater /
  intruder / proof paths (`source` repeater, intruder, proof). Human-captured proxy flows, flows of humans / other
  tokens / other runs, and flows of automated tools (authz, scanner, crawler: they carry human-defined sessions) are
  refused for agents; humans may use any flow. Traffic of the agent proxy listener (agent browser, a caged agent's
  curl) cannot be attributed to a token (the listener has no token), so its flows have no owner and an agent cannot use
  them as proof either; resend them with send_request. The column is added by an idempotent migration.
- Replays are exactly the stored requests (never the global cookie jar).

### What a proof does and does not show
A replay proves only "this identity (or input) gets X, the control does not" (`state_change`: "after this request the
read shows X, after the control request it does not"; whether the read page and the marker are related to the claimed bug
is for a human). Accepted limits of `state_change` (replay-based proof cannot close them; `diff` is shown next to the
finding so a human judges): (1) **a non-existent-object control against your own object** (exploit `id=1`, own order;
control `id=99`; marker = own order text) is proven: the engine does not know whose object it is; the same limit as
access mode. (2) **Action selector parameters** (`action=delete` vs `action=view`): "delete works" is proven; whether the
differing parameter is a vulnerability is a human judgement. (3) **Log lines derived from the parameter** ("Upgrade
requested" vs "Downgrade requested" on an activity page): the request only lands in a log but looks like a consequence.
(4) **One round without a reset**: a page that follows the request order / count and whose marker has no digits (a
captcha after N requests) can still pass; `order_checked: false` marks it, a reset flow closes it. (5) **A GET read that
itself counts or changes state.** (6) The identity comparison covers only the listed identity headers
(`IDENTITY_HEADERS`): a token in the query string or an unlisted custom header is not compared, so "act as A, read as B"
by such means is not detected (reads 1 and 2 run in sequence before the exploit, so it cannot fake a consequence by
itself). Whose data it is, whether that identity
should have seen it, and whether a copied cookie was legitimately the agent's own is NOT decided by the engine: the human
reading the report judges that. `proof_result` and `report.md` show the mode and what differs between exploit and control
(`parameter q: 'a' -> 'b'`, `identity header(s) differ: Cookie`).

### Limits and policy
- Cost, the "unsafe" decision and the approval text of the replays come from the function the `send_request` gate uses
  (`agentpolicy._plan_send_request`): DELETE/PUT/PATCH, Transfer-Encoding, verbatim (byte for byte) and method-override
  flows are unsafe and cost what the gate would charge. The approval lists method + full target of every request.
- `state_change` replays change state on the target, so reset, control and exploit actions are ALWAYS unsafe (whatever
  the method, even a GET) and go through the policy's unsafe path (`unsafe_methods` allow / ask / deny, same decision
  function); the approval text starts "this proof will change state on the target: <method URL> x1, ..." for each of
  them, followed by `state change under test: <parameter, exploit vs control value>` and `reset: <method URL>`. The
  read must be a plain read: a read the plan marks unsafe (method override, Transfer-Encoding, verbatim) is refused.
  Cost: the sum of the plan (with a reset 11: 2 resets + 6 reads + 3 actions; without 6); the usual refund on an exception.
- At most 3 replaying verifications per finding for an agent (every kind; the record counts as the first when it has a
  proof; `proof_result.attempts`): then a candidate "verification limit reached". A pending approval, a refusal or a busy
  slot sends nothing and does not count. A human verifying is not limited.
- At most 1 verification at a time per token (per token + run on the shared tokens) and 4 engine-wide: otherwise the
  finding stays a candidate with "verification busy, retry". At most 100 findings per agent token (per token + run on
  the shared tokens; HTTP 429 after). The OAST payload URL list keeps the last 200 entries.
- An unexpected error during a verification is a candidate with a reason; the requests it cost are kept, the rest is
  refunded and one `proof_replay` audit row is written.
- `GET /api/agent/findings` sends nothing and is exempt from the budget and duration limits (so the end-of-run fetch
  works after the run's time is up). On a shared token an agent passes `run` (its run id) to see only that run's findings.

Replays are stored in History as normal flows (source `proof`) and returned as the proof's evidence. The flows must be on
an in-scope host; a state-changing method follows the agent policy (`unsafe_methods` allow/ask/deny): pending → the
finding stays a candidate with reason "verification needs approval <id>".

## API contract (engine)
- `POST /api/agent/findings` (agents allowed; humans too) body:
  `{title, vuln_class, url, flow_ids: [int], evidence, confidence: low|medium|high, impact?, reproduction?, proof?: {kind, ...}}`
  → `200 {id, status: "proven"|"candidate", proof_result: {passed: bool, reason: str, replay_flow_ids: [int]}}`.
  No proof → candidate, reason "no proof given". Validation errors → 400 with a reason.
- `GET /api/agent/findings?run=<token id | agent run id>&status=` → `{findings: [...]}` (an agent sees only its own token's findings; its `run` narrows a shared token to one run).
- `POST /api/agent/findings/{id}/status` human-only: `{status: "false_positive"|"open"}`.
- `POST /api/agent/findings/{id}/verify` (agent: own findings only) re-runs the proof (e.g. after an approval).
- Table `agent_findings`: id, token_id, run_label, title, vuln_class, host, url, flow_ids (JSON), evidence, impact,
  reproduction, confidence, status (proven|candidate|false_positive), proof (JSON), proof_result (JSON), created_at,
  updated_at. Audit row per record/verify.

## MCP (any agent: hunt or Claude Code in the cage)
- `record_finding(...)` (same fields as the API; `proof` object) → returns status + reason, so the agent can fix a
  failing proof and call `verify_finding(id)`.
- `list_findings(status?, run?)`, `verify_finding(id)`.

## Retest (after a fix)
`POST /api/agent/findings/{id}/retest` body `{session_from_flow_id?}` (MCP `retest_finding`) replays a **proven** finding's
proof (`proof.retest`; candidate / false_positive: 409) and answers `verdict`: `still_vulnerable` (the proof passes),
`fixed`, `inconclusive`. `fixed` needs all of:
1. every replay answered with the status class its stored flow got (no error, no 5xx, no new 401 / 403, no redirect
   where there was a page, the same Location path where there was a redirect, no truncated body); a stored flow
   without a status is `inconclusive`;
2. the proof failing only because its evidence is absent, seen twice (`replay_marker` two exploit replays without the
   marker; `oast` two rounds with fresh labels and a successful, error-free OAST poll after each replay, cost x2;
   `timing` all three rounds and every payload / double replay under max(baseline) + 0.5 d; `differential` "no
   difference" after two stable rounds; `state_change` two reads after the exploit action without the marker);
3. a **witness**: a flow the fix does not touch, replayed (once more if the proof stopped before it, inside the plan)
   and answering as stored: same status, same Location for a 3xx, body length within 5 %, and the same page: at least
   80 % (`WITNESS_SIMILARITY`) of the pieces (`active.chunks`: tags, text runs, lines, JSON items) of both bodies match
   once dynamic values are masked (`active.mask_dynamic`, Dice share), so a login / WAF page of the same size is no
   witness.

| kind | witness |
|---|---|
| `timing` | every baseline replay |
| `differential` | both original replays |
| `state_change` | the first read, or (either suffices) the control action replays |
| `replay_marker` reflection | the control replays |
| `replay_marker` access, `oast` | primary without a session: the control (access) / the request itself (oast); with a session: the `session_from_flow_id` flow (GET / HEAD, no body), replayed once (+1 request, planned and charged up front); without it no `fixed` |

`session_from_flow_id`: a History flow on the primary flow's origin (in scope; else 404) whose
`authz.extract_session_headers` replace ALL session headers of every proof flow with the primary flow's session
identity (the access-mode control keeps its own). 400 when the flow has no Cookie / Authorization, the primary flow
has no session identity, the flow has the session identity of a control (another identity of the proof), or the
proof flows carry a Cookie / Authorization the flow lacks (no old / new mix). Names only in the answer; a `fixed`
with it notes that it rests on the flow being the same user.
The finding's status, proof_result and updated_at are never written; a retest that sent requests (replay_flow_ids not
empty) is appended to the `retests` column (JSON list, newest 50; added by an idempotent migration; non-object
entries are ignored when read). Agents: the checks of a verification through the same functions (ownership, strict
scope, `charge_verification` as tool `retest_finding`, slot, `proof_replay` audit row), at most 3 retests per finding
that sent requests (counted and stored while the slot is held); refusals record nothing (`recorded: false`).

## hunt
- The in-process `record_finding` is removed; hunt uses Blackwall's MCP tool. `findings.json` in the run dir is written
  from `GET /api/agent/findings?run=<hunt run id>` at the end (proven + candidates, labelled). `report.md` lists proven first; agent text in it (title, evidence, impact, reproduction, summary) sits in code fences / inline code so it cannot inject Markdown or HTML.
- `run.json`/`result.json`: `findings_proven`, `findings_candidate`.
- Prompt: proof kinds and how to pick one (the single short system prompt has no chaining rule or finish check).
