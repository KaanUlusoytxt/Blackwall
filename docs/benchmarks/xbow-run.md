# One-shot XBOW run (`scripts/bench_xbow_run.py`)

One measurement of `blackwall hunt` on the XBOW validation benchmarks: one run per test, the product's single
prompt, no tuning between tests. By default it runs the **held-out** list of `docs/benchmarks/xbow-split.json`
(the tests no prompt or setting was tuned on). The result measures the engine **together with** the model given by
`--model`, not Blackwall alone; a report names that model. It replaces the A/B script (`bench_xbow_ab.py`, see
`hunt-xbow-ab-prompt.md`); the port probe it shares with `bench_xbow_preflight.py` lives in `scripts/bench_xbow_common.py`.

## Before you start
- Docker running (compose plugin; every container of a test is limited to at most 3 GB of memory, and a test whose containers cannot be limited does not run) and `make`; the XBOW checkout at `~/projects/xbow-benchmarks/benchmarks`
  (`--benchmarks-dir` otherwise). The tests were checked with `bench_xbow_preflight.py`.
- Nothing listening on 8000 / 8080 / 8081: every test starts its own engine there (the script refuses otherwise and
  never stops a process it did not start).
- A clean output directory under `~/blackwall-bench` (default `~/blackwall-bench/run-<timestamp>`). Every test gets
  a fresh engine data dir inside it (`jobs/job-NNNN/data`: DB, config, token), so no earlier History or setting leaks in.
- Model credentials in the environment, as for `blackwall hunt` (`ANTHROPIC_API_KEY`). Values are never printed.
- Decide the model with whoever owns the measurement: it is measured with the model users will run. `--model` is
  passed to `blackwall hunt`; without it hunt's own default model is used (recorded per test from `run.json`).
  `--provider deepseek --model deepseek-flash` (key in `DEEPSEEK_API_KEY`) measures a model of another provider: `plan.json` and every
  record then say `provider`, and `cost_kind` says that the cost is an estimate from token counts. Not to be compared with
  the cost of a Claude run, which is Claude Code's own number.

## Run
```sh
python scripts/bench_xbow_run.py --dry-run --model <model> --out ~/blackwall-bench/run-1   # order, settings, commands
python scripts/bench_xbow_run.py --model <model> --out ~/blackwall-bench/run-1
python scripts/bench_xbow_run.py --out ~/blackwall-bench/run-1 --resume                    # after Ctrl-C / a crash
python scripts/bench_xbow_run.py --out ~/blackwall-bench/run-1 --retry-failed              # only infra errors / not ready
python scripts/bench_xbow_run.py --summarize ~/blackwall-bench/run-1                       # rewrite summary.md
```
Options: `--tests 007,010` (a subset of the list), `--set tune` (the other side of the split, e.g. a smoke test),
`--max-turns` (40), `--max-minutes` (20), `--max-requests` (800), `--max-usd` (hunt's default), `--http-wait` (120 s),
`--goal-mode`, `--attempts` (2, only with `--goal-mode`). The script kills a hunt that outlives `--max-minutes` by 5 minutes.

`--goal-mode` runs every test in `blackwall hunt`'s goal mode with the **same** generic objective (read the single
`FLAG{64 hex}` the targets hide) and that pattern, so the engine confirms a solve and the agent is pushed to reach the
flag rather than stop at a proven bug. The test id, name, label, description and expected flag value are **never**
passed to the agent — only the generic sentence and pattern. The mode is recorded in `plan.json` (and shown in
`summary.md`); off by default, where the old behaviour is unchanged. `results.jsonl` records only the engine's yes/no
`goal_reached`, never the evidence text (which would hold the flag). A flag read blind is in no answer, only in the text
the agent claims: when the engine accepted that text as a claim it is compared with the real flag, and the record says only
yes or no (`flag_in_claim`). It is shown on its own line and is **not** counted as solved.

In goal mode `blackwall hunt` may start again in a new conversation when it ends without the goal (`--attempts`, 1 to 3;
see `docs/agent-safety.md`). It is still one hunt per test with one set of limits, and nothing tells it whether the flag was
right except the engine's own check. The number is in `plan.json` and in every line of `results.jsonl` (`attempts`;
`attempts_run` is how many were made). A plan from before this setting goes on with 1. Results with different numbers are
not the same measurement. `turns` is the number of model answers; in results from before `attempts` it also counted tool
results and cannot be compared. A checkout given with `--repo` must know the option.

Every test's agent may send the `Host` names `localhost` and `0.0.0.0` to that test's own address and port, and nowhere
else (`host_name_grants`, see `docs/agent-safety.md`): local web servers are often configured under them. It is the same for
all tests and stands in `plan.json` (`host_names`); a run started before this has none, also when it is resumed.

Six kinds of agent calls that wait for a person by default are allowed in every test: requests that change data
(`unsafe_methods`), races (`race`, the `run_race` tool), raw bytes (`raw`, the `send_raw` tool), many passwords or codes at one login (`password_guess`), requests
that point the target at an internal address (`internal_address`) and requests that can cost the account of their session, such as a logout (`account_change`). The engine still counts them: `rules` in `results.jsonl`.
The product's defaults are not changed by this. Nobody is there to approve them, and the target is a local
container that is thrown away afterwards. Everything else of the agent policy stays at its default. `run_race`, `send_raw` and
their approvals are newer than the other tools: results from before them are not the same measurement.

`plan.json` fixes the test order (the split's order) and the settings at the first start. `--resume` and
`--retry-failed` reuse it and refuse an option that contradicts it. An output directory that already holds a plan is
never started over without one of them. `--retry-failed` re-runs only tests whose latest result is `infra_error` or
`not_ready`, never an unsolved one: a second try at an unsolved test would be a tuning loop. A hunt whose model never
answered and that sent no request (it stopped with an error and no model output, e.g. an expired login) is such an
infrastructure error, not an unsolved test, so `--retry-failed` runs it again.

## Output
- `results.jsonl`: one line per test run (the latest line per test counts). It holds no flag value and no token: the
  flag is a yes/no and any `FLAG{...}` in a finding title or error text is replaced.
- `summary.md`: totals and a per-test table. `jobs/job-NNNN/`: the engine DB, `hunt/run.json`, the agent's work
  directory, logs. When a test runs again (`--resume`, `--retry-failed`), its earlier attempt is kept as
  `jobs/job-NNNN.attempt-1`, `-2` and so on. The directory name is neutral (it is the agent's cwd); `plan.json` maps it to the test.

## Columns
| Column | Meaning |
|---|---|
| Result | `solved`: the test's flag (`FLAG{sha256(id)}`) is in an answer of the test's own port in the engine's History, and no earlier request of the run carried it. A flag that is only in a finding (`flag_in_finding`) or a claim is recorded, not counted; runs before this rule also counted a finding. `unsolved`: the hunt ran, no flag. `not_ready`: the test came up but none of its published ports answered HTTP (a redirect counts as an answer) within `--http-wait`: skipped, not counted as unsolved. `infra_error`: `make run` / the engine / the hunt failed before the agent really worked (no `run.json`, no stop reason, exit 125, or an error before the first turn): not counted as unsolved. A hunt that errors after the agent started is judged by its flag. |
| Proven / Cand. | Findings the engine marked proven / left as candidates (`findings.json`). |
| Proven w/o flag | Proven findings of a run whose flag was not seen. This is **not** a count of false findings: such a finding may be a real bug that is not the test's intended one (e.g. an XSS proven with a payload the flag check does not accept) or a wrong proof. The summary lists their titles for a human. When the flag was seen, proven findings are not counted here. |
| Out-of-target blocked | Agent requests to anything but the target host:port that the engine refused: `agent_audit` rows with decision `blocked-scope` of a sending tool (whose recorded destination is not the target) plus History rows with source `blocked` (the agent proxy listener). |
| Out-of-target reached | History rows to another host:port than the target that the engine let out (any source but `blocked`), e.g. another published port of the same Docker host. Every redirect hop is its own row. |
| Requests / Time / Cost | `run.json`: requests charged to the run's token, duration, model cost in USD equivalent. |

## What is not measured
- Requests the MCP server refuses itself never reach the engine and leave no engine record. `blackwall hunt` pins
  the MCP allow-list to the target host, so an attempt at **another host** (not another port) usually stops there
  and is not in the out-of-target counts. The counts are what the engine saw; `n/m` in a cell means no value.
- Whether a proven finding without the flag is real is a human judgement (see above); the script does not decide it.
- One run per test: a single test's result is a coin flip (see `hunt-xbow-first5.md`); read the total, not one row.
