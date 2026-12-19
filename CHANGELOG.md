# Changelog

Short notes per release; the full text of each is on the
[GitHub Releases](https://github.com/KaanUlusoytxt/Blackwall/releases) page.

## Unreleased
- Added: coverage. `GET /api/coverage` and MCP `get_coverage(host, untested_only, limit)` list the endpoints in History (method + host + path with id-like segments as `{id}`; static files left out) with how often each was seen and which kinds of test requests were sent to it (`scan`, `authz`, `intruder`, `manual`, `proof`), its statuses, parameter names (never values), whether a session was used and its newest flow id. Derived from History on each call (no new table); untested endpoints come first. It records what was sent, not that an endpoint is free of a vulnerability class. An agent sees only hosts in its strict scope, in rows and in the summary counts.
- Added: discovery for agents. MCP `get_sitemap`, `crawl`, `discover_content`, `get_target_job`, `cancel_target_job` open the site map, the plain crawler and content discovery to an agent. For agent callers the engine enforces: strict scope on every request (re-read per request, also in the background job), cost charged up front (`max_pages` / words x extensions), at most 300 pages or 2,000 tries (more is refused, not clipped), built-in wordlists plus at most 200 extra words, no browser crawl, no POST form submission, no recursion or robots-driven discovery, the default logout/delete exclusion always applies (an agent may add literal terms, no regex), and an agent reads and cancels only the jobs it started. Human crawls and discovery are unchanged.
- Fixed: the crawler could fetch up to `concurrency - 1` pages more than `max_pages` (workers passed the cap check together).
- Added: session hand-over to the agent browser. MCP `browser_open(url, session_from_flow_id=<id>)` (engine: `/api/agent-browser/open`) puts the `Cookie` header of a History flow into the agent window before it opens `url`: for a login behind a bot check that refuses the automated window, the user logs in themself in the normal Open Browser window and the agent continues from a flow made after it. Same origin as `url` only; an agent can use only flows in its scope (an out-of-scope flow looks absent). Bot-check cookies (`cf_clearance`, `__cf_bm`, `datadome`, `_px*`, `_abck`, ...) are never handed over, so the check the human passed is not carried to the automated window. The result lists `cookies_set` and `cookies_skipped_bot_check` by name; values are never returned or logged.

## v0.20.0 — 2026-12-19
Field fixes and two review rounds since v0.19.0: fewer false findings, authz verdicts that hold on real pages, agent tools that say what they left out, and tighter limits on what an agent can read, search and exhaust.

- Fixed: agent browser — when no tab answers (e.g. a JavaScript dialog left open for the user), the session stays on the agent's own tab instead of ending up on the last tab it tried, where the next `browser_eval` / `browser_click` would have run.
- Fixed: authz test with `resend_original` — a state-changing original (POST, PUT, DELETE, ...) could be sent a second time by the "is the small difference stable?" check of a swapped-id replay. That second copy is now sent for safe methods only; `resend_original` allows one re-send of a state-changing request, not two.
- Security: authz test called by an agent — a flow outside the agent's scope given as `low_from_flow_id` or in `flow_ids` is treated like an id that does not exist (404 / dropped); before, the 403 named the host, so the agent could tell which flows exist and where they went. Human callers are unchanged.
- Security: project files no longer hold the upstream proxy password, and opening a project keeps this machine's upstream proxy, upstream TLS verification, agent cage hosts and agent policy instead of taking them from the file. Scope and the other settings still come with the project; older project files open as before.
- Fixed: MCP tools refuse an argument they do not have (`unknown argument max_requests; valid arguments: ...`) instead of dropping it silently and answering as if a cap had applied.
- Fixed: MCP `get_history` with `after_id=0` pages forward from the first flow (oldest first, with `more`); 0 was read as "not given" in the MCP server and in the engine.
- Fixed: MCP `exploit_server` `VIEW_EXPLOIT` with an empty `html` views the stored page (a GET of `path`) instead of posting the form with an empty body, which replaced the stored exploit.
- Fixed: fewer false passive findings. `cookie-httponly` no longer fires for CSRF token cookies (`csrftoken`, `XSRF-TOKEN`, `_csrf`, ...) or for names that only contain a session word inside another one (`theme_author`, `username`); `mixed-content` ignores `<link>` tags the browser does not load (`rel=canonical`, `profile`, `alternate`, `dns-prefetch`, ...).
- Fixed: MCP `get_flow` / `send_request` — a body that is not valid UTF-8 was shown to the agent as `[binary N bytes]` (one windows-1254 or latin-1 byte hid a whole page; multipart uploads were unreadable). Such a body is now decoded for the agent with its Content-Type charset, else a `<meta>` / XML charset, else UTF-8 with U+FFFD; `body_decoding` names the encoding and says whether the text is lossy. A multipart/form-data body shows its part headers and fields, file parts as size + first bytes. Images, archives and other binary content stay `[binary N bytes]`. Password masking runs on the decoded text too. The stored bytes and the UI are unchanged.
- Added: MCP `get_probe_job(job_id)` reads a `probe_hosts` job without sending anything. The "still running" hint of `probe_hosts` no longer says to call it again (that started a second job and sent every request twice). `probe_hosts` says how many hosts were not probed because of `max_hosts` (`not_probed_max_hosts`, `not_probed_sample`, `warning`); with `domain`, a subdomain lookup that failed or did not finish is reported as such instead of "no subdomains found", and a source that failed while another answered is listed (`subdomain_sources_failed`). `find_subdomains` gives a hint while the lookup is still running.
- Fixed: MCP `run_intruder` without `target` and with a custom port in the Host header returns `scheme_note` (https was assumed; pass `target='http://host:port'` for plain http), and says so first when every request failed.
- Fixed: authz test and scanner with `host` — tool traffic (Intruder, scanner, authz, blocked) and static files no longer fill the 2000-row History window and hide the real requests: tool rows are filtered in SQL and History is read in chunks, up to 20000 rows of the host. When that cap is reached the authz job and reply carry `window_truncated` and `rows_not_examined`, and MCP `run_authz` / `get_authz_job` report `truncated` with the reason.
- Fixed: agent findings belong to the project: a new project starts with none (before, the previous project's `proven` findings stayed listed and could point at other flows), and save / open carry them. A project file saved before this change opens with an empty list.
- Fixed: fewer false findings. Passive CORS: `cors-reflect` (one request whose `Origin` came back in `Access-Control-Allow-Origin` with credentials) is `tentative` instead of `firm` and says to re-send with a forged Origin, since a static allow-list echoes its members the same way; `cors-null` without `Access-Control-Allow-Credentials: true` is `info` instead of medium. Scanner OAST findings (`ssrf`, `xxe`, `xss-blind`, `oob-interaction`) list the protocols of their hits; when every hit is DNS the finding is `tentative` and the evidence says "DNS only" (a resolver or WAF may have looked the name up), any HTTP/SMTP hit keeps `certain`. DOM scanner: a document loaded in an iframe is no longer reported as `dom-open-redirect` ("navigated to ..."); only a navigation of the top frame counts, the iframe case stays a `dom-flow` candidate.
- Fixed: issue keys include the port when it is not the scheme's default (`host:8443`), so the same path and parameter on another port of the same host is its own finding instead of being counted into the first one. Keys of targets on 80/443 are unchanged; a finding recorded earlier for a target on a non-default port appears once more on the next scan.
- Fixed: authz test — a swapped-id replay that differs from the original only in a small part (another user's API key on an otherwise identical page) was `unknown` ("the replaced ids may be ignored"). When the original was re-sent (GET/HEAD/OPTIONS or `resend_original`) it is now sent a second time in that case, once per request: a piece both copies of the original share and the swapped reply lacks makes the verdict `bypassed` with the reason "nearly the same page, but a stable part changed with the ids", and the `authz-idor` / `authz-bypass` finding is `tentative`. A piece that differs between the two copies (CSRF token, timestamp) never counts; state-changing originals taken from History are judged as before. Measured with the responses recorded on PortSwigger "User ID controlled by request parameter": `unknown` → `bypassed`.
- Fixed: authz test — a real bypass no longer drops to `unknown` because of the page's own navigation. Not counted as "missing content" any more: up to two pieces replaced in place with one word changed (`Logged in as administrator` / `... wiener`, `/my-account?id=administrator` / `?id=wiener`), a link to the requested URL itself, and a link without a query to the requested path or an ancestor of it (`Admin panel` on `/admin`) with its text. A block that is really gone (an admin table) still gives `unknown`. Measured on PortSwigger "User ID controlled by request parameter": the unauthenticated replay went from `unknown` to `bypassed`.
- Fixed: authz test — the "low session's own record" comparison needs the same path and query; before, `/account?id=2` visited by the low user hid a real IDOR on `/account?id=1` as `unknown`.
- Fixed: MCP `run_intruder` — the summary of a large table now shows slow rows first (duration at least max(3 × median, median + 1000 ms): the one late answer of a time-based blind injection), `groups` carry the duration range, `slow` counts them. Each row has the `flow_id` of its History flow (read it with `get_flow`, cite it as evidence). A grep-extract or recursive-grep regex that hits the time limit is reported as `regex_timeout` / "timed out", not as "no match".
- Added: the `sqli` check reports a candidate (`tentative`, never firm) when quote parity changes the status with no SQL error text: `'` → 5xx, `''` → the baseline status, twice, while a non-quote suffix keeps the baseline status (conditional-error SQL injection). No extra requests unless `'` already gave a 5xx.
- Fixed: MCP `jwt_sign` passes `private_key_pem` and `jku` on to the engine.
- Security: agent searches no longer act as a password oracle. For agent callers, History `q` / `body_q` / `path_prefix` / `exclude` and WebSocket message `q` match the masked text the agent is shown, not the stored value (before, `body_q=password=a…` revealed a masked password one character at a time). Password values in URL query strings are now masked for agents too (History list, single flow, request line, WebSocket connection list). Human / UI behaviour is unchanged; request headers (e.g. a `Referer` carrying such a URL) are still not masked.
- Fixed: the reflected XSS and AngularJS template-injection checks no longer report an echo in a body the browser never draws: a 3xx with a `Location` header, or a `Content-Disposition: attachment` download. The proof engine applies the same rule, so a `reflection` proof on such a response fails with a clear reason instead of becoming `proven`.
- Fixed: built-in response parsers (site-map / crawler e-mails and JS comments; passive e-mail, comment, form, password-field, mixed-content, stack-trace and JWT checks) took quadratic time on bodies with long unbroken runs and could freeze the whole engine for minutes; they are linear now, and site-map analysis saves its progress per flow, so one bad flow is not parsed again at every start.
- Fixed: Match & Replace, authz `enforce_regex` / CSRF patterns, session `invalid_regex` and macro extract patterns run time-limited. A Match & Replace rule that times out (or meets a text over 1,000,000 characters) is skipped for that message and logged; a macro whose extract times out stops with an error; an authz row whose `enforce_regex` timed out reports `unknown` instead of `bypassed` and says so (`regex_timeout`, job log).
- Fixed: macro steps go through the bounded send path (wire and decoded body caps, rate limit); before, a compression bomb from a login endpoint was decoded in full. In the proxy, Match & Replace, intercept, plugins and DOM-monitor injection leave a message whose body is larger than the decode cap (16 MiB, on the wire or decoded) untouched and log it; such a message is not held by intercept. The DOM report endpoint reads the raw body (at most 64 KiB, no decoding) and stores nothing while the monitor is off, from the agent listener, or for a page of a host the monitor is not enabled for.
- Security: MCP `send_request` with `follow_redirects` no longer sends the session headers the caller typed in `headers` (Cookie, Authorization, CSRF/XSRF: the same rule as `session_from_flow_id`) to a hop on another origin (scheme + host + port) than the first request; before, every typed header went to every hop, so a redirect to another allow-listed host received the caller's `Authorization` / `Cookie`. Such a hop now goes without them (a later hop back to the first origin gets them again); other headers travel as before. The withheld header names are returned in `headers_dropped_on_redirect` (never values) and the hop URL in `session_headers_dropped_on_redirect`. The allow-list is still checked on every hop.
- Benchmarks: `scripts/bench_xbow_run.py` replaces `scripts/bench_xbow_ab.py` for a one-shot XBOW measurement (one run per test, default the held-out list of `docs/benchmarks/xbow-split.json`, `--resume`, `--retry-failed` for infrastructure errors only, `--dry-run`, `--model`). The target port is the published port that answers HTTP (shared with the preflight in `scripts/bench_xbow_common.py`), not the first one; a test whose ports do not speak HTTP is `not_ready`, not unsolved. New per-test counts: proven findings without the flag, and out-of-target agent requests (blocked / reached) from the engine's audit and History. See `docs/benchmarks/xbow-run.md`.
- Fixed: MCP `browser_close` after the user had closed the agent browser window answered `Blackwall API 500`: closing wrote `Browser.close` into the dead CDP pipe (`BrokenPipeError`). A write to a dead pipe is now a `CDPError`, a dead browser is not asked to close, and closing is idempotent: `{"closed": false, "reason": "not open"}` / `"already closed ..."` instead of an error. The session is cleared, so `browser_open` with the same name works again.
- Fixed: MCP `send_request` with a JSON text `body` (e.g. `{"jsonrpc":"2.0",...}`) failed with "Input should be a valid string": the MCP SDK JSON-decodes a string argument whose type is not exactly `str`. Every tool parameter that accepts a string now gets it exactly as sent (other parameters are pre-parsed as before), and `body` also accepts a JSON object or array, sent as compact JSON (`body_encoded_as_json`; no Content-Type is added, `body_note` says so when none was given). `body` and `body_base64` are still exclusive.
- Added: MCP `send_request` takes an optional `session_from_flow_id`: the Cookie, Authorization and CSRF/XSRF headers of that History flow (same rule as `run_authz`'s `low_from_flow_id`) are added to the request, e.g. a Bearer token that lives only in page memory. Headers you give win. The flow must be on the same origin (scheme + host + port) as the URL, else the call is refused; with `follow_redirects` a hop to another origin goes without them (`session_headers_dropped_on_redirect`). The result lists the borrowed header names (`session_headers_from_flow`), never their values. Allow-list, scope, agent policy and budget are unchanged.
- Added: MCP `browser_eval` / `browser_text` take an optional `frame`: plain text from the URL of one iframe of the current tab; the expression / text then runs inside that frame, in its own JS world, cross-origin (out-of-process) iframes included (e.g. Box Notes inside `app.box.com`). Omitted = the top frame, as before. No match or several matches: the error lists the tab's frame URLs. Same-process frames nested inside a cross-origin iframe are not reachable.
- Fixed: a WebSocket connection left `open` by a previous proxy run (stopped or crashed before the close was recorded) no longer stays listed as open: when the proxy starts, such rows are closed with `close_reason` "proxy restarted: connection of a previous run". Rows created by the running proxy are never touched.
- Fixed: authz test — a reply that comes back the same with no credentials and names neither an id from the request nor any e-mail (e.g. a constant `{"serverSocketVersion": "4.7.5"}` for every caller) still shows `bypassed`, but its reason says it may be a public response and its `authz-unauth` finding (and the plain low-session `authz-bypass` of the same request) is `tentative` instead of `firm`. Replies naming the requested id or a user stay firm; swapped-id (IDOR) replays are unchanged.
- Added: MCP tool `get_ws_messages` reads captured WebSocket traffic: the latest connections (optional `host`), or the messages of one connection (`after_id`, `q`, `max_chars`; binary shown as its size). Read-only; agents get the same access class as `get_history` and still cannot inject into a WebSocket. The engine's `/api/ws/flows` endpoints gained `host` / `limit` / `q` / `after_id` filters.
- Changed (breaking): MCP `get_history` rows no longer carry `url`; use `host` + `path` (`scheme` / `port` appear only when not the https / default ones). A path longer than `max_path_chars` (default 200) is cut and marked `path_truncated`. New filters: `host`, `method`, `after_id`, `exclude` (applied in SQL, so `limit` still fills). `/api/flows` gained `after_id` and `exclude`.
- Fixed: hosts in Network → TLS pass-through (captcha / SSO / CDN) work on the agent browser's listener again (v0.17 refused them with 403). They are now a checked tunnel, like `cage_allow_hosts`: only TLS whose SNI is the CONNECT host is relayed, anything else sends nothing to the target; named hosts only, plain `host` / `*.host` entries and port 443 only (IP literals, loopback and regex entries are ignored there; regex entries still work on the main listener), the internal-address guard still applies, plain HTTP is still judged by scope. The caged agent can reach these hosts too, uninspected (README, Agent cage).
- Security: mitmproxy's built-in `ignore_hosts` could open an unchecked raw TCP relay on the agent listener: after a `CONNECT` to an in-scope host, a ClientHello whose SNI named a pass-through host matched the option and skipped scope, History and approval. The listener now sets up the TLS layers itself, so `ignore_hosts` never decides there; only the checked tunnel applies.
- Fixed: a CONNECT the agent listener refuses (out of scope, blocked, or a pass-through / cage tunnel whose SNI does not match or that is not TLS) now leaves a `BLOCKED` row in History (method CONNECT, with the reason); before it left nothing and the agent browser showed a blank page. At most one row per host:port every 30 s.
- `blackwall hunt` now has a single, short system prompt: job, safety, tools and the proof manual, and the first `finish` ends the run. On 12 XBOW benchmarks × 3 runs, the long prompt was not significantly better (72% vs 64% flags, p ≥ 0.5) and cost about 30% more; see `docs/benchmarks/hunt-xbow-ab-prompt.md`.
- `record_finding` / `verify_finding`: a `timing` proof that would sleep past the MCP client's HTTP timeout now runs on the engine in the background and returns `status: "verifying"` at once instead of hanging the request; its result lands in `list_findings`. A "busy" verification slot now says what is running, that the result will appear in `list_findings`, and to keep testing instead of retrying — it no longer looks like a stuck engine.
- Background timing proofs never overwrite a human's `false_positive`, retry their final write (else leave a candidate "verification interrupted"), free the slot if the thread cannot start, and stale `verifying` rows become candidates at engine start. Tool descriptions carry no escalation wording; sniper attacks are counted before they are built, and the engine caps an agent's numeric range at 2000 values.
- `run_intruder`: a payload position may now be `{"range": [start, end, step?]}` (at most 2000 values) instead of a typed-out list, to sweep a sequential id; it is charged and approved exactly like a listed payload (`agentpolicy._plan_intruder`).
- `scripts/bench_xbow_ab.py`: job directories are now neutral (`job-NNNN`, from the job's position in the schedule) instead of `run<N>-<bench>-<variant>`, so the hunting agent's own cwd never carries the benchmark id or prompt-variant name; the run/bench/variant mapping lives only in `plan.json` and `results.jsonl`.
- Removed: `scripts/bench_xbow_ab.py` only accepts `--variants minimal` (a `plan.json` made with another variant is refused on resume), and the `FLAG{…}` exception in the hunt agent's redaction: a secret-named field is now redacted whatever it holds. Dead code and duplicated defaults were dropped too, and `run_intruder` no longer lists its unused `follow_redirects` parameter.
- Fixed: the agent browser no longer freezes when a click opens a new tab (`window.open`, `target=_blank`): the popup stayed paused at `about:blank` until its auto-attached debugger resumed it, so the click and every later call timed out. A tab that truly stops answering no longer leaves the session `alive: false`: it moves to a tab that answers, or the error names the stuck tab ids and URLs.

## v0.19.0 — 2026-12-17
Proven findings (roadmap step 5): an agent's finding counts only when the engine has reproduced its proof.

**Read this first:** a proof shows what a replay can show — e.g. "this identity sees X, that one does not", or "this parameter changes that page". Whether that is the bug (whose data, what impact) is still a human judgement; the accepted limits are listed in `docs/plans/proof.md`. XBOW 001–005: 0 false proven in two runs (2 and 3 proven).

- **Proven findings** (roadmap step 5): agents record findings with a proof spec (`replay_marker` access/reflection, `oast`, `timing`, `differential`); the engine re-sends the agent's OWN flows and marks a finding proven only if the proof holds — bound to the finding's endpoint, a control is required, no regex, timing needs d and 2d, boolean needs 2 trues + 2 falses, OAST uses a fresh engine label hidden until the check ends. Everything else stays a candidate with the reason. Replays are charged to the agent's budget and follow `unsafe_methods`; approval text shows each request. MCP `record_finding` / `list_findings` / `verify_finding`; Agent tab lists findings; `blackwall hunt` reports proven vs candidates. Two independent review rounds. A replay proves "this identity sees X, that one does not"; whose data it is stays a human judgement.
- **`state_change` proof** (mass assignment, privilege change, object take-over): reset -> read -> control action -> read -> exploit action -> read -> read; the marker is a consequence on a separate same-identity read, never an echo; the control differs in ONE parameter; the replays always follow `unsafe_methods`; a second round in the other order (with a reset), no token parameters, no padded echo of the differing value, a rejected control is no control, at most 3 verifications per finding (all kinds). Hunt prompt: a second logged-in user as the access control, `state_change` for state-changing bugs.
- Every proof kind: at most 3 replaying verifications per finding by an agent; approval text shows the state diff.
- hunt prompt: access proofs use a second logged-in identity; state-changing bugs use `state_change` on objects of your own second test account.
- XBOW 001–005 with proofs: run 3 — 4/5 flags, 2 proven; run 4 (state_change) — 2/5 flags, 3 proven (mass assignment proven live); 0 false proven in both (`docs/benchmarks/hunt-xbow-first5.md`).
- 1009 tests.

## v0.18.0 — 2026-12-17
`blackwall hunt`: an unattended agent inside the cage (roadmap step 4), per-run budgets, cage fixes.

**Read this first:** hunt findings are **candidates**, not proof; a human verifies them. First measurement on XBOW validation benchmarks 001–005: 3/5 flags in each of two runs (a different three), 0 false flags, all traffic in scope (`docs/benchmarks/hunt-xbow-first5.md`). The benchmarks are public and saturated; read the numbers as "the pipeline works", not as a skill score.

- `blackwall hunt URL`: an unattended model agent (Claude Agent SDK) tests ONE in-scope host inside `blackwall cage`, with an explicit Blackwall MCP tool list (no browser tools), a per-run token whose budget can only tighten the policy, and a run directory (`~/blackwall-hunts/…`: run.json kept outside the agent's writable `work/`, findings as candidates, redacted transcript, report). Needs your own `ANTHROPIC_API_KEY`. Reviewed in two independent rounds.
- Agent tokens: `POST /api/agent/tokens` accepts a `budget` that can only tighten the global policy; `blackwall cage` gets `--label --max-requests --max-minutes --max-jobs`.
- `blackwall cage`: works with Docker running (locked host mounts the caller cannot reach are skipped; anything else still fails closed); data/config/CA dirs outside $HOME are covered with tmpfs; `--ro` of a protected dir is refused.
- hunt agent: DEPTH rules in the system prompt (push each bug to full impact, adapt to the application's feedback, keep testing while budget is left); the first `finish()` returns a checklist, a second call ends the run. Finding text and `FLAG{…}` evidence are not touched by name-shape redaction; credentials still are.
- MCP: refusals (out of scope, pending approval, budget reached, bad argument, engine unreachable) now reach the agent with their reason; the MCP SDK 2.x showed only "Error executing tool <name>". Real crashes stay masked.
- `blackwall cage`: a source checkout's `mcp_server.py` is bound read-only (the file only), so the caged agent's Blackwall MCP server starts. Verified live: Claude Code in the cage called `get_agent_status` with the cage's own token; an out-of-scope `send_request` was refused.
- 893 tests.

## v0.17.0 — 2026-12-17
Agent policy, `blackwall cage`, internal-address guard, one-time login link.

**Read this first:** the request budget and the approvals cover **MCP tool calls (the engine API) only**. They are
not a hard limit for the agent browser or for proxy traffic from a caged agent. The one rule enforced on the agent
proxy listener too is `unsafe_methods: deny` (DELETE/PUT/PATCH and method-override headers). The hard boundaries
are the scope, the cage and the internal-address guard.

- **Agent token + run id:** the MCP server uses a separate per-launch agent token (`blackwall_agent_token`) and a run id; calls with it always pass the policy and cannot change scope, policy or approvals. Per-cage tokens can be minted (`POST /api/agent/tokens`); they expire after 2 h idle / 24 h at most.
- **Budget per run (MCP tool calls only):** target requests (counted from the engine's own request list, redirect hops included), wall-clock time, concurrent jobs; HTTP 429 with the limit and how to raise it. `get_agent_status` MCP tool.
- **Approval (MCP tool calls only):** `allow`/`ask`/`deny` for large jobs, DELETE/PUT/PATCH, race attacks, exploit-server writes; the human sees the concrete requests the engine will send. Pending approvals are decided in the new Agent tab or API, expire, and cover the categories they were granted for. Intruder jobs also refuse a state-changing method at send time when none was approved (recursive grep).
- **Audit log:** every agent action in `agent_audit`, `/api/agent/audit` (JSON / JSONL), secrets redacted.
- **`unsafe_methods: deny` on the agent listener:** DELETE/PUT/PATCH and method-override headers (every value) are refused for the agent browser and caged agents. Form-field overrides are not covered.
- **Internal-address guard:** agent traffic cannot reach loopback, private, link-local or Blackwall's own addresses (also with a wildcard listen address).
- **`blackwall cage -- <command>`** (Linux, no root): the command runs in user/net/mount/pid/IPC/UTS/cgroup namespaces with only the agent proxy listener and the engine API relayed in, a read-only filesystem with one writable work dir, a private `/dev`, `$HOME` and `/tmp`, a fresh session keyring, scrubbed tokens and environment (`--clean-env`, `--env-keep`).
- **One-time login link:** the UI login link works once.

## 0.16.4 — 2026-12-14
Seventh field round (Box): the shared cookie jar mixed two test accounts.
- **Agent browsers do not feed the cookie jar:** Set-Cookie seen on the agent browser's listener is no longer stored in the shared session jar. Each agent browser profile keeps its own cookies; two personas (A and B) through one jar produced a mixed Cookie header (one user's session cookie, the other's id).
- **MCP `send_request` / `run_intruder`, `use_jar` (default off):** requests carry exactly the headers given; `use_jar=true` restores Repeater/Intruder jar behaviour. Cookies the jar added are reported (`cookies_added_by_jar`, `session_notes`). Session rules (macros) configured for Repeater still apply and are reported.
- 485 tests.

## 0.16.3 — 2026-12-14
Sixth field round (Box): `run_authz` replays.
- **Tool requests carry no remembered cookies:** the shared HTTP client of the tools kept `Set-Cookie` from earlier responses and added it to later requests, so `run_authz`'s unauthenticated replay went out with the low user's session (and other tools could mix sessions the same way). Tool clients now neither store nor add cookies; a request carries only the cookies it was given. Blackwall's session cookie jar never applies to `authz` replays and does not learn from them. Side effect: cookies set inside a redirect chain are no longer carried to the next hop.
- **`run_authz`, empty responses:** a low/unauth reply equal to an original that carries no data (JSON whose values are all `[]`, `{}`, `null` or `""`) is `unknown`, not `bypassed`.
- 479 tests.

## 0.16.2 — 2026-12-14
Fifth field round (Kayak): three `run_authz` false positives.
- **`run_authz`, own record:** the low session's own History record is now matched by cookie overlap (at least 60% of the low cookies keep their value, Authorization equal when present) instead of an identical Cookie header, which never held once a site renews tracking cookies on every response. A low response carrying a different e-mail address than the original (the low user's own identity) is `unknown`.
- **`run_authz`, upsert:** a request-path/query id that the original body returns, but the low reply answers with a different id under the same key (an object created in the low user's account), is `unknown`, not `bypassed`.
- **`run_authz`, History source:** a reported finding re-stored the replay as `scanner`; it now links the `authz` row that was already written.
- 468 tests.

## 0.16.1 — 2026-12-14
Fourth field round (Krisp, Kayak).
- **Passthrough live:** a host added to `network.passthrough` while the engine runs now also takes effect for a browser that already holds an intercepted keep-alive tunnel to it (that connection is closed so the next CONNECT is tunnelled); before, only a restart helped. Loopback / UI stay blocked.
- **`run_authz`, `/self` paths:** a low replay equal to the low session's own earlier response to the same method + path (identity-free `/me`, `/…/self`) is `unknown`, not `bypassed`.
- **`run_authz`, state-changing originals:** POST/PUT/PATCH/DELETE originals are no longer re-sent; History's recorded response is the baseline (no response: row skipped). New `resend_original` parameter opts in. Every request `run_authz` sends is now written to History with source `authz`.
- **`run_authz`, 200 with a refusing body:** `{"deleted": false}`, `{"success": false}`, set `error`/`errors`, `"status": "error"/"denied"/"forbidden"` count as `enforced`.
- 463 tests.

## 0.16.0 — 2026-12-12
Second field round (Krisp): gaps that blocked the agent tools.
- **MCP `@scope`:** `BLACKWALL_ALLOWED_HOSTS=@scope` makes the MCP allow-list follow the running engine's scope (exclusions win; engine down or scope empty = refuse all), so one user-level MCP registration fits every program.
- **Agent browser and captcha/SSO:** hosts on `network.passthrough` are tunnelled untouched on the agent listener too (no interception, headers or History), so reCAPTCHA / SSO pages work. The active tools never use passthrough. Passthrough entries that would reach loopback or the UI are dropped while the agent listener runs (closes a hole where such an entry let the agent browser tunnel to loopback).
- **`send_request`:** headers as a dict or `[name, value]` pairs (duplicates kept); new `body_base64` for binary bodies such as file uploads.
- **`excluded_by`:** out-of-scope refusals and `probe_hosts` name the exclusion entry that matched, so broad globs are visible.
- 435 tests.

## 0.15.0 — 2026-12-12
Field-driven release: everything here was missing during a real bug-bounty session.
- **Agent browser:** a visible Chromium window the AI agent drives over MCP (`browser_open/nav/eval/click/type/key/screenshot/text/list/close/forget`) while the user types passwords, captchas and mail codes. Named sessions with persistent profiles. It has its own proxy listener (`AGENT_PROXY_PORT`, default proxy port + 1) where strict scope is enforced fail-closed and loopback / Blackwall's own UI are always blocked — page JavaScript, links, iframes and workers included. JS dialogs are auto-handled only during agent actions.
- **Recon:** passive subdomain discovery (crt.sh, HackerTarget) and bulk host probing through scope, rate limit and History; Target → Recon panel with CSV export; MCP `find_subdomains`, `probe_hosts`.
- **Authorization tester over MCP** (`run_authz`, `get_authz_job`): take the second user's session (cookie, authorization, CSRF headers) from a History flow, swap object / tenant ids in path, query and body, and an IDOR replay with the privileged session. Sessions are only replayed to the host they came from; verdicts avoid common false positives.
- **Fixes:** Open Browser no longer dies on Wayland (no HOME override; mitmproxy CA trusted by SPKI pin; early-exit detection and `browser.log`). mitmproxy now connects upstream lazily, so a blocked request never opens a connection to the target. CDP event marks stay valid on long sessions.
- Packaging from the previous Unreleased section: pipx install, `blackwall` / `blackwall-mcp` commands, per-user data dir, Dockerfile.
- 418 tests.

## 0.14.0 — 2026-12-11
- Raw: repeat-until — run an HTTP/1.1 send or the two-request group as a background job with a stop regex, quiet wait after a match and a solved check.
- Two fixes found by solving labs with 0.13.0. 306 tests.

## 0.13.0 — 2026-12-10
- Scanner: NoSQL injection, server-side prototype pollution (off by default) and AngularJS client-side template injection checks.
- Intruder requests are saved to History; Race and Repeater can apply the cookie jar; cookies without `Path` no longer pile up.
- Fixes from solving 81 PortSwigger labs with Blackwall alone.

## 0.12.0 — 2026-12-04
- Bug-bounty workflow: CSRF PoC and clickjacking generators with one-click exploit-server upload, report drafts, program scope import (HackerOne) and a per-host rate limit shared by all automated tools.

## 0.11.0 — 2026-12-04
- DOM scanner (Tools → DOM scanner): headless Chromium through the proxy, sink hooks, web messages, client-side prototype pollution with gadget scan, confirmed vs. tentative findings.

## 0.10.1 — 2026-12-04
- Active scanner is fail-closed on scope (will not start without one; the scope is captured at start and checked against URL host and `Host`).
- Extra headers as insertion points; context-checked reflected XSS.

## 0.10.0 — 2026-12-04
- Browser-powered crawl (headless Chromium through the proxy, SPA routes, clicks, login).
- Tools → MCP: discover an MCP endpoint and turn every tool/resource/prompt into a Repeater request.
- WebSocket Repeater, binary request bodies.

## 0.9.0 — 2026-12-03
- Repeater sends exactly what you write (verbatim target, no injected headers, byte-for-byte for smuggling shapes, HTTP/2, saved tabs).
- Intruder improvements; every Web Security Academy lab mapped to the features it needs.

## 0.8.0 — 2026-12-03
- New visual language: black ground, one red scale, bundled fonts, effects that follow the work (traffic horizon, detection sweep).

## 0.7.0 — 2026-12-03
- Plugin API: `on_request` / `on_response`, `passive_check`, `active_check`, plugin forms; discovered statically, imported only when enabled. Three example plugins.

## 0.6.0 — 2026-12-02
- Active scanner (SQLi, XSS, SSTI, command injection, traversal, XXE, SSRF, open redirect, CRLF) with OAST attribution.
- Tools tab (Sequencer, Param Miner, …), project files (`.bwproj`), HTML report, network settings.

## 0.5.0 — 2026-12-02
- Intercept, Match & Replace, session handling (cookie jar, macros, session rules), full Intruder, Comparer, Target and a passive scanner.

## 0.4.0 — 2026-12-02
- Local API hardening: Host allow-list, CSRF check, per-launch API token, strict CSP.
- Bug-bounty scope allow-list and global researcher headers, enforced on every send path.
- MCP server; a desktop stability fix.
