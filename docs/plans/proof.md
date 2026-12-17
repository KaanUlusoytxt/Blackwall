# Plan: proven findings (roadmap step 5)

Rule: a finding an agent reports is a **candidate** until the ENGINE (code, not the model) has reproduced its proof.
Only proven findings count as findings (reports, hunt summary, benchmarks). Candidates stay visible, marked unverified.

## Proof kinds (verified by the engine, budget charged to the reporting agent's token)
| kind | params | proven when |
|---|---|---|
| `replay_marker` | `flow_id`, `control_flow_id` (required), `marker` (plain text, 6-300 chars; no regex), `reflection` (bool, default false) | exploit flow and control flow are re-sent twice, alternating. The marker is in the response BODY (never headers) of both exploit replays and in neither control replay, and appears nowhere in the exploit or control REQUEST. `reflection: true` (XSS-style echo) lifts the "not in the request" rule but needs a marker with one of `< > " '`, which must come back verbatim (unencoded); `proof_result.mode` is `reflection` (else `marker`) |
| `oast` | `flow_id`, `oast_id` (a full payload label of the running OAST session: first DNS label of a URL from `check_oast`) | the engine issues a FRESH label from the session, swaps it for `oast_id` in url / headers / body of the replayed request (fails if `oast_id` is nowhere in it) and only an interaction whose full id equals the fresh label (or ends with `.<label>`) that arrived after the replay counts. The fresh label is hidden from the agent's `/api/oast/status` until the verification ends. A human must have started the OAST session: an agent cannot |
| `timing` | `flow_id` (payload asking delay d), `double_flow_id` (asking 2 d), `baseline_flow_id`, `min_delay_s` d (1 to 8) | baseline / payload / double replayed 3x in rounds. Any timeout or error is a failure, never a delay. min(payload) - max(baseline) >= 0.8 d and min(double) - max(baseline) >= 1.6 d; each baseline must be below d. Per-request timeout 2 d + 5; total cap min(100, 12 d + 15) s |
| `differential` | `original_flow_id`, `true_flow_id`, `false_flow_id` | each re-sent 2x, each side stable (same status, length within 2 %), true ~ original (same status, length within 2 %) and false differs from BOTH (status, length > 5 %, or body hash; the hash branch only for the same path) |

### Binding (every kind)
- The primary flow (`flow_id`, `original_flow_id`) has the same scheme, host, **port** and path as the finding URL.
- Flows of one proof have the same method, the same query / body parameter NAMES (form, JSON key paths, multipart
  names; any other body is one opaque value) and the same headers. They may differ only in parameter values, in at most
  ONE path segment (`/order/1` vs `/order/2`) and in the values of Cookie / Authorization / identity headers
  (`x-api-key`, `x-auth-token`, `x-csrf-token`, ...). Refusals (HTTP 400 at record time, a candidate reason at verify
  time) name the difference.
- Ownership (agent callers): every proof flow is a flow the agent's own token sent (`flows.owner`, set by the engine
  for repeater / intruder / proof / send_request traffic of an agent call; column added by an idempotent migration).
  Human-captured proxy flows and flows of humans / other tokens are refused for agents; humans may use any flow.
  Traffic of the agent proxy listener (agent browser, a caged agent's curl) cannot be attributed to a token (the listener
  has no token), so its flows have no owner and an agent cannot use them as proof either; resend them with send_request.
- Replays are exactly the stored requests (never the global cookie jar).

### Limits and policy
- Cost, the "unsafe" decision and the approval text of the replays come from the function the `send_request` gate uses
  (`agentpolicy._plan_send_request`): DELETE/PUT/PATCH, Transfer-Encoding, verbatim (byte for byte) and method-override
  flows are unsafe and cost what the gate would charge. The approval lists method + full target of every request.
- At most 1 verification at a time per token and 4 engine-wide: otherwise the finding stays a candidate with
  "verification busy, retry". At most 100 findings per agent token (HTTP 429 after).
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

## hunt
- The in-process `record_finding` is removed; hunt uses Blackwall's MCP tool. `findings.json` in the run dir is written
  from `GET /api/agent/findings?run=<hunt run id>` at the end (proven + candidates, labelled). `report.md` lists proven first; agent text in it (title, evidence, impact, reproduction, summary) sits in code fences / inline code so it cannot inject Markdown or HTML.
- `run.json`/`result.json`: `findings_proven`, `findings_candidate`.
- Prompt: proof kinds and how to pick one; chaining rule (every leak — ids, usernames, tokens, hidden fields — is an
  input to the next test; combine findings); FINISH_CHECK asks "is every candidate proven or explained why not?".

## Pieces
- A (Sonnet): engine — `blackwall/proof.py`, table, routes, agent policy integration, Agent tab list, tests.
- B (Sonnet, parallel on the contract above): MCP tools, hunt_agent switch, report/result fields, prompt, tests.
- Review (Opus) before merge; then XBOW 001–005 re-measure with proven counts.
