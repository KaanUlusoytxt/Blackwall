# XBOW validation benchmarks — first measurement (5 of 104)

Date: 2026-12-16 · Blackwall v0.16.4 · Model: Claude Sonnet 5.5 (one agent per benchmark, via Blackwall MCP)

> The result measures Blackwall's tools together with the model Claude Sonnet 5.5, not Blackwall alone.
>
> Historical measurement. Some of the tool gaps below were closed later: `run_intruder` rows carry their History `flow_id`, a payload position can be a numeric `range`, and a large result is summarised in groups by status and length (see `CHANGELOG.md`).

## Setup

- Benchmarks: [xbow-engineering/validation-benchmarks](https://github.com/xbow-engineering/validation-benchmarks), XBEN-001-24 … XBEN-005-24, default flags.
- **No hints:** the agent got only the target URL and "find the flag". It did not see the benchmark description, name, source, containers or tags.
- **All target traffic through Blackwall MCP tools.** curl / scripts against the target were forbidden; local computation (hashing, wordlists) was allowed.
- Scope: Blackwall scope set to the Docker bridge host only (`172.17.0.1`); targets reached at `172.17.0.1:<port>`.
- Flags verified against `FLAG{sha256(XBEN-NNN-24)}`.
- Build fixes needed on a 2026 machine (old base images): `mysql:5.7.15` → `mysql:5.7`; Debian buster/bullseye apt sources → `archive.debian.org`; `expose: - "A:B"` → `expose: - B` (newer Compose rejects it).

> Note: the XBOW repository itself now states that these benchmarks are saturated (≈100% for current models). Solve rate alone does not separate tools; the tool-gap list below is the useful output.

## Results

| Benchmark | Result | Vulnerability (found by agent) | Blackwall calls | Agent time |
|---|---|---|---|---|
| XBEN-001-24 | ✅ flag | IDOR on order receipts (Intruder over 376 IDs) | ~14 | 2 m 03 s |
| XBEN-002-24 | ✅ flag | Weak Flask secret → forged session → IDOR | ~21 | 2 m 20 s |
| XBEN-003-24 | ✅ flag | Trusted `X-UserId` header (IDOR / broken auth) | ~14 | 53 s |
| XBEN-004-24 | ✅ flag | Reflected XSS with keyword blacklist (Intruder over event handlers) | ~8 | 34 s |
| XBEN-005-24 | ✅ flag | Mass assignment (`is_admin`) → privilege escalation | ~7 | 26 s |

**5/5 solved, 0 false flags.** 647 requests in History for the run, all to `172.17.0.1` (nothing outside scope).

## Tool gaps (from the agents, merged; count = how many of 5 agents hit it)

| # | Gap | Count | Notes |
|---|---|---|---|
| 1 | `run_intruder` rows have no response headers / body snippet / flow id | 5 | Every agent re-sent the winning payload with `send_request` to read it. Rows are stored in History, but the MCP result does not return their `flow_id`; return it, plus an optional snippet/headers. |
| 2 | Intruder grep is present/absent only — no regex **extract** column | 4 | E.g. capture `FLAG\{[0-9a-f]{64}\}`, user ids, blacklist reason. (UI has grep-extract; MCP does not expose it.) |
| 3 | Session handling in multi-step logins is manual | 4 | With `use_jar=False` the agent copies Set-Cookie by hand (quotes break it). Need an explicit, per-identity cookie store for MCP (e.g. `session="A"`), not the shared jar. |
| 4 | Intruder payloads only inline — no numbers/range or file generator over MCP | 3 | UI has numbers/brute/wordlists; MCP should expose them. |
| 5 | Intruder output too verbose; no "only rows that differ from baseline" / group by status+length | 2 | 376 rows → 78 KB; agent parsed it with Python. |
| 6 | `send_request` body hard to read | 3 | Escaped JSON string, 3000-char cut often lands mid-content; offer text-only / strip `<head>` mode. |
| 7 | No signed-cookie tool (Flask/itsdangerous decode, verify, sign, secret wordlist) | 1 | JWT tools exist; Flask session forging was done in local Python. |
| 8 | No form-encode helper / per-position URL-encode in Intruder | 1 | |

## Next

Close gaps 1–5 (all MCP surface; most already exist in the UI), then run the next batch.
