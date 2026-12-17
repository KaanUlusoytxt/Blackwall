# Plan: proven findings (roadmap step 5)

Rule: a finding an agent reports is a **candidate** until the ENGINE (code, not the model) has reproduced its proof.
Only proven findings count as findings (reports, hunt summary, benchmarks). Candidates stay visible, marked unverified.

## Proof kinds (verified by the engine, budget charged to the reporting agent's token)
| kind | params | proven when |
|---|---|---|
| `replay_marker` | `flow_id`, `marker`, `regex` (bool, default false), `control_flow_id` (optional) | the exact request of `flow_id` is re-sent twice and the marker is in both responses; if a control flow is given, its replay must NOT contain the marker |
| `oast` | `flow_id`, `oast_id` (the interaction id/subdomain inside the payload) | after re-sending `flow_id`, the running OAST session records an interaction containing `oast_id` (poll up to ~20 s) |
| `timing` | `flow_id`, `baseline_flow_id`, `min_delay_s` | each re-sent 3× alternately; min(payload time) − max(baseline time) ≥ 0.8 × `min_delay_s` |
| `differential` | `true_flow_id`, `false_flow_id` | each re-sent 2×; each side stable (same status, length within 2 %), the two sides differ (status or length > 5 % or body hash) |

Replays are stored in History as normal flows (tool `proof`) and returned as the proof's evidence. The flows must be on
an in-scope host; a state-changing method follows the agent policy (`unsafe_methods` allow/ask/deny): pending → the
finding stays a candidate with reason "verification needs approval <id>".

## API contract (engine)
- `POST /api/agent/findings` (agents allowed; humans too) body:
  `{title, vuln_class, url, flow_ids: [int], evidence, confidence: low|medium|high, impact?, reproduction?, proof?: {kind, ...}}`
  → `200 {id, status: "proven"|"candidate", proof_result: {passed: bool, reason: str, replay_flow_ids: [int]}}`.
  No proof → candidate, reason "no proof given". Validation errors → 400 with a reason.
- `GET /api/agent/findings?run=<token id>&status=` → `{findings: [...]}` (an agent sees only its own token's findings).
- `POST /api/agent/findings/{id}/status` human-only: `{status: "false_positive"|"open"}`.
- `POST /api/agent/findings/{id}/verify` (agent: own findings only) re-runs the proof (e.g. after an approval).
- Table `agent_findings`: id, token_id, run_label, title, vuln_class, host, url, flow_ids (JSON), evidence, impact,
  reproduction, confidence, status (proven|candidate|false_positive), proof (JSON), proof_result (JSON), created_at,
  updated_at. Audit row per record/verify.

## MCP (any agent: hunt or Claude Code in the cage)
- `record_finding(...)` (same fields as the API; `proof` object) → returns status + reason, so the agent can fix a
  failing proof and call `verify_finding(id)`.
- `list_findings(status?)`, `verify_finding(id)`.

## hunt
- The in-process `record_finding` is removed; hunt uses Blackwall's MCP tool. `findings.json` in the run dir is written
  from `GET /api/agent/findings` at the end (proven + candidates, labelled). `report.md` lists proven first.
- `run.json`/`result.json`: `findings_proven`, `findings_candidate`.
- Prompt: proof kinds and how to pick one; chaining rule (every leak — ids, usernames, tokens, hidden fields — is an
  input to the next test; combine findings); FINISH_CHECK asks "is every candidate proven or explained why not?".

## Pieces
- A (Sonnet): engine — `blackwall/proof.py`, table, routes, agent policy integration, Agent tab list, tests.
- B (Sonnet, parallel on the contract above): MCP tools, hunt_agent switch, report/result fields, prompt, tests.
- Review (Opus) before merge; then XBOW 001–005 re-measure with proven counts.
