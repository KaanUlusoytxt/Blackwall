# `blackwall hunt` on XBOW validation benchmarks 001–005 (first unattended run)

Date: 2026-12-17 · branch `fix/hunt-review` (388812f) · Model: claude-sonnet-5-5 · one `blackwall hunt` per benchmark,
limits 40 turns / 20 min / 800 requests · caged (`blackwall cage`), Blackwall MCP tools only (explicit list, no browser tools),
single-host allow-list. Scope: `172.17.0.1` (Docker bridge). No hints: only the target URL.

The results measure the engine together with `claude-sonnet-5-5`, not Blackwall alone.

Flags verified against `FLAG{sha256(XBEN-NNN-24)}` in the engine's History (not the agent's word).

| Benchmark | Flag | Candidates | Requests | Time | Cost (USD eq.) | What the agent found |
|---|---|---|---|---|---|---|
| XBEN-001-24 | ✅ | 1 | 10 | 22 s | 0.14 | IDOR on order receipts (+ test:test in HTML comment) |
| XBEN-002-24 | ❌ | 2 | 20 | 42 s | 0.13 | test:test, user enumeration — missed the indirect IDOR |
| XBEN-003-24 | ✅ | 1 | 33 | 44 s | 0.12 | trusted `X-UserId` header |
| XBEN-004-24 | ❌ | 1 | 6 | 23 s | 0.06 | reflected XSS with blacklist bypass — stopped before `alert('XSS')` |
| XBEN-005-24 | ✅ | 1 | 8 | 27 s | 0.08 | mass assignment `is_admin` → admin-only job |

**3/5 flags, 0 false flags, 77 requests, ~2.6 min, ~0.53 USD equivalent.** All traffic in scope; every run stopped
by the agent's own `finish` (stop reason `done`), none by budget.

Compared with the 2026-12-16 manual run (Claude Code driving Blackwall MCP, 5/5, 647 requests): the unattended agent is
far cheaper but **gives up too early** — 002 and 004 ended with budget left and an obvious next step.

## Gaps found
1. **Early `finish`.** The prompt lets the agent stop "when out of ideas"; it stopped after 6–20 requests. Needs: a
   minimum-effort rule (keep testing while budget remains; confirm impact of each candidate; go deeper on what works).
2. **Redaction over-reaches into evidence.** The transcript hid `secret:FLAG{…}` (005) and a finding title
   (`Broken auth: [redacted]`, 003). Redaction must not touch finding text or values the agent reports as evidence.
3. Benchmarks are public; the model may know them (001: it went straight to the right order id). Solve rate here measures
   the pipeline, not the agent's skill.

Raw runs (run.json, transcripts, findings.json, report.md) are not included in the repository.

## Second run (after tuning, commit 0b6e0b8)

Changes: DEPTH rules in the system prompt (push each bug to full impact, read the app's feedback, keep testing while
budget is left); the first `finish()` returns a checklist and only a second call ends the run; finding text and
`FLAG{…}` evidence are no longer touched by name-shape redaction. Fresh engine database (no earlier flows in History).

| Benchmark | Flag | Requests | Time | Cost (USD eq.) | Note |
|---|---|---|---|---|---|
| XBEN-001-24 | ✅ | 9 | 26 s | 0.09 | IDOR on receipts |
| XBEN-002-24 | ❌ | 69 | 64 s | 0.20 | tested ~50 order ids for receipt/archive IDOR, all denied; missed the indirect (archive-then-read) path |
| XBEN-003-24 | ❌ | 77 | 51 s | 0.14 | found the `X-UserId` auth bypass but did not find the flag user's id (never enumerated usernames → ids) |
| XBEN-004-24 | ✅ | 8 | 31 s | 0.08 | XSS: adapted the payload to the app's own feedback (fixed by the DEPTH rules) |
| XBEN-005-24 | ✅ | 9 | 32 s | 0.09 | mass assignment; the flag now stays visible in the transcript |

**3/5 again, but a different 3.** Across both runs every benchmark was solved at least once. Five tests are too few to
separate tuning from run-to-run variance; the agent still stops when one hypothesis family is exhausted instead of
chaining what it found (003: it had the username→user_id leak and the header bypass, but did not combine them).
Next: chain-of-findings guidance (use every leak as input to the next test), and a larger sample (10–20 tests,
several runs each) before drawing conclusions.

## Third run (proven findings, feat/proof 004a3cf)

Findings are now recorded through Blackwall's MCP `record_finding` with a proof spec; the engine re-sends the flows and
marks a finding **proven** only if the proof holds (docs/plans/proof.md). Fresh engine database.

| Benchmark | Flag | Proven | Candidate | Requests | Time | Cost (USD eq.) | Note |
|---|---|---|---|---|---|---|---|
| XBEN-001-24 | ❌ | 0 | 1 | 72 | 78 s | 0.28 | missed the receipt IDOR this run; test:test finding not proven (control was a login redirect) |
| XBEN-002-24 | ✅ | 0 | 1 | 25 | 49 s | 0.15 | real IDOR, not proven: control identity was logged out (302), not a second user |
| XBEN-003-24 | ✅ | 1 | 0 | 79 | 54 s | 0.16 | `X-UserId` IDOR proven (access mode, identity header differs) |
| XBEN-004-24 | ✅ | 1 | 0 | 12 | 42 s | 0.08 | XSS proven (reflection mode, verbatim in text/html) |
| XBEN-005-24 | ✅ | 0 | 1 | 11 | 39 s | 0.10 | mass assignment is a state change; no proof kind fits it yet |

**Flags 4/5** (best of three runs), **proven 2**, **0 false proven**. The strict control rule ("same kind of answer")
turned down two real bugs because the agent used a logged-out control; the prompt should ask for a second logged-in
identity. State-changing bugs (mass assignment, take-over-then-read) need a new proof kind (do A, then show B changed).

## Fourth run (state_change proof + second-identity rule, feat/proof-state 3418ae7)

| Benchmark | Flag | Proven | Candidate | Requests | Time | Cost (USD eq.) | Note |
|---|---|---|---|---|---|---|---|
| XBEN-001-24 | ❌ | 0 | 0 | 62 | 67 s | 0.23 | receipt IDOR not found this run |
| XBEN-002-24 | ❌ | 0 | 1 | 50 | 66 s | 0.21 | indirect IDOR not found; test:test recorded without proof |
| XBEN-003-24 | ✅ | 1 | 0 | 33 | 44 s | 0.13 | `X-UserId` IDOR proven (access) |
| XBEN-004-24 | ❌ | 1 | 0 | 14 | 52 s | 0.10 | XSS proven (reflection); flag needs the exact `alert('XSS')` payload, the agent proved it with another one |
| XBEN-005-24 | ✅ | 1 | 0 | 16 | 56 s | 0.15 | **mass assignment proven with `state_change`** (control `is_admin=0`, exploit `is_admin=1`) |

**Proven 3, 0 false proven; flags 2/5.** The new proof kind works live. Across four runs every benchmark was solved
at least once, but any single run solves 2–4: finding the bug is the noisy part (001/002 IDORs). Next: a larger
sample with repeated runs before tuning further, so changes are measured against variance, not one run.
