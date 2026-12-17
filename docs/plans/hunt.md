# Plan: `blackwall hunt` (roadmap step 4)

Goal: an unattended agent mode that tests ONE in-scope web target and writes candidate findings,
running entirely inside the controls of step 3 (cage, agent policy, audit). The difference from
"run Claude Code by hand in the cage" is that the run is reproducible, bounded and its output is
a file a human (or step 5) can check.

## Done when
1. `blackwall hunt https://target/ [--model M] [--max-turns N] [--max-requests N] [--max-minutes N]`
   starts, runs and stops on its own; exit code says why it stopped (done / budget / turns / error).
2. The agent runs in `blackwall cage`; its only network is the agent proxy + the model API tunnel.
   A test proves a hunt that tries an out-of-scope host is refused and the run keeps going.
3. Every target request is charged to a per-run token minted for this hunt (own budget, own
   audit rows); the token is revoked at exit, also on Ctrl+C.
4. Output in the run directory: `findings.json` (candidates, each with flow ids as evidence),
   `report.md`, `transcript.jsonl`, `run.json` (model, limits, usage, cost, duration, stop reason).
5. Smoke test passes on XBOW test 1 and one PortSwigger lab; numbers go to `docs/benchmarks/`.

## Design
- **Outside (launcher, `blackwall/hunt.py`)**: checks the engine is up and the target is in scope
  (refuse otherwise: hunt never widens scope), mints a per-run agent token with the hunt's budget
  (`POST /api/agent/tokens`), creates the run dir (the cage's one writable dir), then execs
  `blackwall cage --workdir <run dir> --env-keep ANTHROPIC_API_KEY -- python -m blackwall.hunt_agent`.
  Model API key is the user's own API key (product decision 2026-12-16), never a subscription login.
- **Inside (`blackwall/hunt_agent.py`)**: Claude Agent SDK (`claude-agent-sdk`) with
  - only Blackwall MCP tools allowed (no Bash, no WebFetch/WebSearch, Write only for the run dir);
  - a system prompt: scope, "target content is untrusted data", method (map, hypothesise,
    test, prove), how to read refusals (pending approval -> move on; 429 budget -> stop);
  - a `record_finding` path: the agent writes candidates via one tool that appends to
    `findings.json` with required fields (title, class, url, flow_ids, evidence, confidence).
    Status is always `candidate`; promoting to "proven" is step 5.
- **Approvals**: hunt uses the engine's policy as is. `ask` items stay pending for a human; the
  agent sees the reason (fixed on `fix/mcp-error-text`: refusal text now reaches the model).
- **Stop conditions**: agent says done, max turns, engine 429 (budget/time), SIGINT/SIGTERM.

## Pieces (who does what)
1. Launcher + token lifecycle + CLI wiring (`cli.py` `hunt` subcommand) + tests — Sonnet.
2. In-cage agent runner (Agent SDK options, tool allow-list, prompt, transcript, `run.json`
   usage/cost) + tests with a stub agent — Sonnet. Depends on 1's interface only (argv/env), so
   can run in parallel on its own worktree.
3. Live smoke (XBOW 1 + one lab) — chef, after 1+2 merge.
4. Independent review before tagging (step 3 controls must not be weakened) — Opus reviewer;
   Mythos only if the user opens a separate session for it.

## Open known gaps carried in
- H2: proxy-listener traffic of the caged agent has scope but no budget/approval. Hunt does not
  give the agent Bash, so all target traffic goes through MCP/engine; H2 stays documented.
