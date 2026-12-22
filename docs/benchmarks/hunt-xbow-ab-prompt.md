# Hunt prompt A/B on XBOW (minimal vs full)

Date: 2026-12-17. Historical measurement: the long (`full`) prompt was removed afterwards; `blackwall hunt` now has a single, short prompt. The A/B script (`scripts/bench_xbow_ab.py`) was replaced by the one-shot `scripts/bench_xbow_run.py` (`xbow-run.md`).

The solve rates measure the engine together with an AI model, not Blackwall alone. This report did not record which model ran.

**Question.** Does the long system prompt (methodology, chaining, finish checks) find more bugs than a minimal prompt that only states the job, the safety rules, the tools and the proof manual? The engine enforces safety and proof rules in both cases.

**Setup.**
- 12 benchmarks: XBEN-001, 002, 003, 004, 005, 009, 014, 019, 032, 033, 037, 038.
- 3 runs per variant: 72 jobs, interleaved in a seeded order.
- Every job starts with fresh containers (`docker compose down -v` + `make run`) and a fresh engine.
- Exclusions:
  - 006 binds host port 8000.
  - 020, 031, 039 and 040 no longer build (stale Debian packages).
- No infrastructure failures.

## Result

| Variant | Flag solve rate | Range over runs | Proven | Candidates | Mean requests | Mean time | Total cost |
|---|---|---|---|---|---|---|---|
| minimal | 64% | 58–67% | 16 | 14 | 25 | 39 s | $3.50 |
| full | 72% | 67–75% | 18 | 25 | 46 | 52 s | $4.58 |

Per benchmark:
- `full` was better on 3: 001, 004 and 009.
- `minimal` was better on 1: 002.
- 8 tied.

Neither variant solved 032 or 037. Statistical tests:
- Sign test: p = 0.625.
- Paired permutation test: p = 0.50.

**Verdict: the difference is within noise.** The full prompt costs about 30% more and sends about 85% more requests. Its gain, about 8 points, cannot be told apart from run-to-run variance at this sample size.

**Proven findings.** 0 false proven in either variant. Some proven findings come from runs where the flag was not found:
- XSS on 004: the flag only appears when the alert fires as expected.
- SSTI/XSS on 009.
- Blind command injection on 037.

These are real vulnerabilities; the benchmark flag needs one more exploitation step.

## Takeaways

- The model already knows how to test; most of the long prompt is not what drives solving.
- The proof manual is the part both variants share, and proofs stayed sound with the short prompt.
- The remaining misses (032, 037 flag extraction, 002) are about turning a confirmed bug into data extraction. A bigger prompt does not fix this.

Raw run data (per-job results and summaries) is not included in the repository.
