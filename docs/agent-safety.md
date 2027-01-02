# Agent safety

What the engine enforces on an AI agent, in full: the policy, the cage, unattended hunts and how a finding becomes proven.

## What the engine enforces

Four checks are code in the engine (the web app), not instructions to a model. The details are in the sections below.

- **Scope.** Your allow-list (hosts, `*.domain` wildcards, IP networks) and the out-of-scope list, which wins over it, are checked, once the scope is on, on every send path (proxy, Repeater, Intruder, Raw, Race, WebSocket Repeater and injection) and on every redirect hop; blocked requests show as `BLOCKED (out of scope)` in History. The active and DOM scanners do not start without a scope. For an agent the scope is **strict**: scope off or empty means nothing goes out; the address actually dialled is checked at connect time, so loopback, private, link-local and cloud-metadata addresses are refused unless listed explicitly (`blackwall/netguard.py`); and `blackwall cage` takes the network away from a shell agent so the proxy is its only way out.
- **Budget.** Each agent token has a request, wall-clock and concurrent-job budget (defaults 5000 requests, 7200 s, 4 jobs). The cost is taken from the concrete requests the engine will send, redirect hops included, and charged before sending; over the limit the engine answers `429`. The budget covers engine API calls (the MCP tools); the shared agent window and a caged agent's proxy traffic are held to the scope but not counted ([what the policy does not cover](#agent-policy)).
- **Approval.** Large jobs, `DELETE` / `PUT` / `PATCH`, race attacks, raw bytes, exploit-server writes, many passwords or codes at one login, requests that point the target at an internal address and requests that can cost the account of their own session (logout, a new password) are `allow`, `ask` or `deny` per category ([conduct rules](#conduct-rules)). With `ask` the engine sends nothing until a human approves the exact call on the Agent and approvals screen; there is no MCP tool to approve, and the agent token cannot change scope, policy or approvals. Every agent action is written to an audit log.
- **Evidence.** An agent's finding is a candidate until the engine itself replays the stored requests and the proof holds (`blackwall/proof/`: marker vs. control, out-of-band, timing, boolean differential, state change, files read, script run in the engine's own browser). The model cannot mark a finding proven. A proof shows what a replay shows; whether it is a reportable vulnerability is a human judgement ([Proven findings](#proven-findings)).

## Agent policy

When an AI agent drives Blackwall through MCP, its limits are enforced by the **engine** (the
web app), not by the MCP process or the model's obedience. The MCP server authenticates with a
separate per-launch **agent token** (`blackwall_agent_token` next to the DB, mode 0600, or
`BLACKWALL_AGENT_TOKEN`) and sends a run id (`X-Blackwall-Agent-Run`, random per MCP process,
override with `BLACKWALL_AGENT_RUN`). Every call made with the agent token (or carrying the run
header) goes through the policy; the agent token can only reach the endpoints an agent needs and
can **not** change scope, the policy or approvals. Configure it on the **Agent and approvals** screen
(config key `agent_policy` in `blackwall_config.json`; the agent can never modify it):

- **Budget per agent token** (`0` = unlimited; only a written `0` is one: anything that is not a whole number is refused, not saved as `0`): the budget and the approvals belong to the *token*, not to the run id: the `X-Blackwall-Agent-Run` header is only a label in the audit log (shown as `main:<id>`, so it can never pass for a minted token's `run-xxxxxxxx`), so rotating it gains nothing. Target requests (default 5000; counts Repeater, every Intruder payload, every Race request and copy, every request that can be read in raw bytes, authz replays, probe hosts, exploit-server calls and agent-browser navigations), wall-clock seconds (default 7200) and concurrent jobs (default 4). **The cost is taken from the concrete requests the engine will send**, not re-derived: the policy validates the body with the engine's own request model, then builds the same Intruder case list (payload generation included), the same Race request list and copies, the same Repeater plan, and charges that. Redirects are charged too: with `follow_redirects` a send costs 1 + 5 and the agent's HTTP clients are limited to 5 hops (`netguard.AGENT_MAX_REDIRECTS`), and a hop that would repeat a state-changing request (a 307 / 308 after a `DELETE`) is not followed unless `unsafe_methods` is `allow`, nor one that would log the session out or change its account unless `account_change` is `allow`: it needs a call and an approval of its own. The MCP tool `send_request` follows up to 10 hops itself, each a separate call that is checked and charged on its own; an exploit-server `DELIVER_TO_VICTIM` / `VIEW_EXPLOIT` costs 5. Requests are charged when a call is admitted, as a conservative upper bound (authz: 5 per selected flow, 6 with `replace`; calls rejected before sending are refunded). At most 25 approvals may be pending per token. To give a run its own budget, a human mints an extra token (below). Over the limit the engine answers `429` naming the limit and how to raise it, and records it. A wrong argument type is `400` and an audit row, never a `500`; a call that an agent rule refuses (such as a crawl of a logout page) is `400` too, but counts as blocked and has `rule` in its audit summary. `get_agent_status` (MCP) shows used/limit.
- **Approval** per category, `allow` / `ask` / `deny`: large Intruder / probe / authz job above N requests (default `ask`, N = 1000), state-changing requests (default `ask`: `DELETE`/`PUT`/`PATCH`, a method-override header asking for one, requests whose framing, raw path or a line break inside a header may carry more than they show, `run_authz` when it replays such a request or has `resend_original`, and `state_change` proofs; a plain `POST` is **not** in this category, one that says itself that it deletes is ([conduct rules](#conduct-rules)). A settings file without `"agent_policy_rev": 2` is from an older version, where `allow` was the default: its `allow` is read as `ask`), race attacks (default `ask`; `run_race`, at most 30 requests at once, all to one host and port: when one of them is refused, by a rule, by the HTTP/2 library or because the server takes fewer HTTP/2 requests at once, none is sent and none is charged; a race whose connection fails stays charged, as with the other tools. `timeout` is at most 30 s, `read_idle` 10 s, `prefix_delay_ms` 5000. When the token or its time budget ends while the first parts wait for the last bytes, those are not sent, and History marks the requests as sent in part), raw bytes (default `ask`; `send_raw`, [its own rules](#raw-bytes)), exploit-server writes (`STORE`, `VIEW_EXPLOIT`, `DELIVER_TO_VICTIM`; default `allow`). With `ask` the engine creates a pending approval and sends nothing; the tool answers "pending approval <id>". A human approves or denies on the Agent and approvals screen or via `POST /api/agent/approvals/<id>/approve|deny`; the agent then repeats the same call and it runs once. An approval of `run_authz` lists the state-changing flows it will replay and covers exactly those: one recorded later asks again. An approval covers exactly that call (identified by the validated request, so adding an unknown key or an explicit default changes nothing; a denied call stays denied for that token), only for the categories it was granted for, and **expires after 30 minutes**. The card also names what the engine adds when it sends: global headers, cookies of the cookie jar (names), session rules with their macros, plugins and followed redirects. A call the engine would refuse anyway (scope, a refused `Host` name, a `run_authz` session flow that is missing or has no session) is refused without asking, and one it refuses after the approval without sending anything does not use the approval up. The approval text is built from the concrete requests the engine will send: state-changing or non-standard requests **first and never cut** (identical ones folded into `[Nx]`), then the others; each line shows the request line, the real connect target (`resolve_url`, so an absolute-form request line is shown where it really goes), body size and the framing headers; control and bidi characters are removed. For the human only, a pending row of `GET /api/agent/approvals` also carries `request_details`: method, URL, header values and body of up to 20 distinct requests (secrets masked; what is masked or cut is marked), in memory until the decision. The method is read with the same parser the engine sends with (tabs and other whitespace, an Intruder position on the method, every race group, authz replays of recorded `DELETE`/`PUT`/`PATCH` flows). For agent calls any request that goes down Repeater's **verbatim** path (it could carry a second, pipelined request), carries `Transfer-Encoding`, or whose `Content-Length` is left as written counts as state-changing and is marked as such. There is no MCP tool to approve.
- **Audit log**: every agent action (tool, argument summary without header/cookie/body values and query values, decision `allowed` / `blocked-scope` / `blocked-budget` / `pending` / `denied`, request count, time, run id) goes to the `agent_audit` table. `GET /api/agent/audit` (JSON) or `?format=jsonl` (export), also shown on the Agent and approvals screen. Status polling is not logged unless blocked.

- **Internal-address guard** (`blackwall/netguard.py`): scope is decided by host *name*, so for agent traffic only (agent token / run header through the engine, and the agent proxy listener) the address actually dialled is checked at connect time. Loopback, link-local, private (RFC 1918, ULA, CGNAT), unspecified, multicast, reserved and the cloud metadata addresses are refused, in any spelling (`2130706433`, `0x7f.1`, `0177.0.0.1`, `::ffff:127.0.0.1`, NAT64/6to4 forms), including a scoped name that resolves to one (DNS rebinding). The name is resolved once, checked, and that IP is the one connected to. **Exception:** an IP or network listed explicitly in the scope (`172.17.0.1`, `10.10.0.0/16`) is allowed, so local labs still work; a glob such as `10.*` or `*` is not an explicit entry, and exclusions still win. Covers Repeater, Intruder, authz, probe, Race and raw sockets in the engine, and the listener's resolver. Human UI traffic is unchanged. With an upstream proxy configured, the hop to the proxy is exempt (the proxy resolves the target; only the name is scope-checked). `find_subdomains` / `probe_hosts` with a `domain` need that domain in a defined scope. The agent token gets no UI cookie and `GET /api/scope` hides the upstream proxy credentials.

- **Strict scope for agent calls:** an agent call through the engine needs a *defined* scope that contains the host (scope off or empty means nothing is in scope for an agent; the human UI is unchanged). It is checked on every send path at connect time too, so redirect hops and jobs are covered. Agent calls can never connect to Blackwall itself: the engine's own listen address + port and both proxy listener ports and the reverse listener ports are refused (address *and* port), even with `127.0.0.1` in the scope. An agent cannot keep Intruder traffic out of History (`save_history` is forced on).
- **Host header, request line, `:authority` and SNI on the agent listener:** the agent proxy listener (agent browser, a caged agent's `HTTP_PROXY`) judges every name a request *addresses*, not only the host it dials: each `Host` header, an absolute-form request line inside a `CONNECT` tunnel (`GET http://other/`), the HTTP/2 `:authority` and the client's TLS SNI must pass the same rules as the dialled host (strict scope, out-of-scope list, loopback / Blackwall's own UI, internal IP literals). Otherwise the answer is `403`, nothing goes upstream and History gets a `blocked` row. Two different in-scope names are allowed (virtual-host testing; History keeps the dialled `host` and the addressed name in `url`); an empty or malformed `Host` is refused. An agent reads a History / WebSocket row only when both its `host` and its URL's host are in its strict scope. The human listener is unchanged.
- **Host header on the engine's agent send paths:** every request an AGENT makes the engine send (`send_request` / Repeater, structured and verbatim; `run_intruder`, per request, so a payload in the `Host` header is judged each time; race; `run_authz` replays; evidence replays of `record_finding` / `verify_finding` / `retest_finding`; session-rule macros; crawl, content discovery, probe and exploit-server requests) has the names it *addresses* judged, not only the host it dials: each `Host` header, an absolute-form request line (`GET http://other/`) or `CONNECT` target, the HTTP/2 `:authority` and a race's TLS SNI. The check runs right before the bytes go out (in httpcore's connection pool for every httpx client, and on the raw socket paths), so a `Host` added by a global header, a Match & Replace rule or a plugin is judged too; the endpoints check first, so a refusal is a `403` with nothing sent. Every name is judged in its canonical spelling (IDNA / full-width forms, case, trailing dot). **(a)** A name that is excluded (`excluded_hosts`), `localhost` / a loopback address, one of Blackwall's own UI names or listener ports, or an internal IP literal (private, link-local, cloud metadata; unless that IP is listed in the scope, as for the dialled address) is **always refused**: nothing goes upstream and no parameter opens it. **(b)** A name **outside the scope** is refused unless the call passes **`allow_foreign_host=True`** (send_request, run_intruder, run_race): then the request goes to the in-scope address, the agent audit log gets a `host_header` row (`summary.foreign_host`, `connect`), and the result says `foreign_host` with a `host_note`. Use it to test the target's own handling of `Host` (reflection, password-reset poisoning, routing); on a shared front end (CDN, reverse proxy with virtual hosts) the answer may come from another site. The agent policy has an approval category for it, **`foreign_host`** (default `allow`: the parameter is enough, every use is audited; `ask` makes each call with the parameter wait for a human, `deny` refuses it). **(c)** Another name **in** the scope goes (virtual-host testing); the result names it in `virtual_host`. **(d)** A value is **well-formed** only when it is strictly `host[:port]`: ASCII, `[IPv6]` or a name of dot-separated `[a-z0-9_-]` labels (none empty), then optionally `:` and 1–5 digits. Anything else (`Host: a, b`, `a@b`, `a/b`, `a:1:b`, `a;b`, `%61dmin`, whitespace, a Unicode name, an empty value) is **malformed**. Repeated and malformed values are test techniques (request smuggling, Host header attacks) and are not refused as such, but a front end can read a host out of them in many ways (up to the first or last `:`, the first or last comma piece, after `@`, percent-decoded, NFKC / IDNA-mapped, leading dots dropped, separators deleted …): **every such reading must pass (a)**, and a malformed value counts as outside the scope for (b) (`allow_foreign_host`, audited with the name-like pieces it contains, the agent policy's `foreign_host` applies), since which reading the server routes by is unknown. A digit-only piece of 1–5 digits (not `0`) is a port, not an IP literal (`2130706433`, `127.1`, `0x7f.1` are still IPs). The agent listener refuses a malformed value outright (it has no `allow_foreign_host`). **The whole bytes are judged:** every `Host` line (any case, `\r\n`, `\n` or a lone `\r` line end, folded continuations) and every absolute-form / `CONNECT` request line ANYWHERE in what an agent sends — a pipelined second request after `Content-Length: 0`, a chunked body ending early (TE.CL), an HTTP/2 body (downgrade smuggling), plain body text — is judged as above, as sent and after chunk and gzip / deflate decoding (verbatim Repeater, Raw, race last-byte and single-packet, and the body of every httpx send). Body text that merely looks like a header (`host: other` in a form) therefore needs `allow_foreign_host` when the name is outside the scope; the refusal says why. A foreign value's key (report, audit, replay permission) is the whole value, or a prefix plus a SHA-256 of the whole value for a long one. A third-party lookup the engine itself makes for an agent (`find_subdomains`' crt.sh / HackerTarget) addresses only the host it dials, and only that one name is exempt from (b). Limits: a name only DNS maps to an internal address is judged as a name; other body encodings (brotli, zstd, application-level base64) are searched as sent only, and a decoded body only in its first 8 MiB. A missing `Host` is fine. **Replays of stored flows** (authz, evidence): a recorded `Host` naming a host outside the scope is re-sent only when the same agent sent that flow with `allow_foreign_host` (History keeps that mark) and the policy still says `allow`; a human's flow, another agent's, or one recorded before this rule is refused; (a) names never. The human paths (UI Repeater / Intruder / Raw, the human token) are unchanged.
- **A second request inside the first (all agent sends):** when it is clear where a request ends (a well-formed head, no `Transfer-Encoding`, one `Content-Length` that fits the body), a line of the body is judged only when it is a `Host:` line or a request line as a whole ([details](#requests-inside-a-body)). Text such as `{"log": "GET http://other/ HTTP/1.1"}` in an ordinary JSON, form or multipart body goes out. When it is not clear (`Transfer-Encoding`, a wrong or repeated length, a malformed head), a server can begin the next request anywhere, also in the middle of a line (`x=1GET http://other/ HTTP/1.1`): then every such place is judged, and the same text is refused unless the call passes `allow_foreign_host=True`. `send_request` also charges each of these places as a request. This holds for `run_authz`, proof replays and session macros too, whoever recorded the request. Your own requests are not judged.
- **One Host name for one address (`host_name_grants`):** some apps answer only to the name they are configured under, such as `localhost`. A person can allow that name in the `Host` header for one IP address and port: `POST /api/scope` with the UI token and `{"host_name_grants": [{"name": "localhost", "to": "172.17.0.1:8080"}]}` (exact names, an IP with a port, at most 20; `[]` takes them back; not shown in the UI yet). The connection still goes to that address and only the header is free. It does not hold for another port or address, a target dialled by a DNS name, a redirect elsewhere, a request line, HTTP/2 race `:authority`, SNI, a repeated or malformed `Host`, names in a body, an excluded name, Blackwall's own names and ports, or behind an upstream proxy, and it does not put the name in the scope. An agent cannot set it, a project file does not bring it, and the agent proxy listener ignores it.
- **Agent jobs:** an agent token can cancel only the jobs it started itself; revoking (or the expiry of) a minted token cancels its running jobs, ends a proof that is still being replayed before its next request, and expires its open approvals. Opening or creating a project expires every pending and unused approval: a call names requests and findings by id, and the ids belong to the project. When a token's wall-clock budget is over its running jobs are cancelled as well (within a few seconds, audit tool `time_limit`); the agent can still read their status and results.
- **Per-run agent tokens (human only):** `POST /api/agent/tokens` with the human token and `{"label": "cage-1"}` returns `{"id": "run-ab12cd34", "run_id": "run-ab12cd34", "label": "cage-1", "token": "<secret, shown once>", "created": ...}`. Use the token as `X-Blackwall-Token`; it is an agent token with its own budget and approvals (status: `GET /api/agent/status`, human view `?run=<id>`). `GET /api/agent/tokens` lists them without secrets, `DELETE /api/agent/tokens/<id>` revokes one (and cancels its running jobs); at most 32 live, in memory only. A minted token **expires** after 2 hours without use (every call renews it) and after 24 hours at the latest (`security.MINT_IDLE_TTL` / `MINT_MAX_AGE`); an expired token answers `401` and frees its slot, so a killed launcher cannot leave one behind for long. The agent token itself cannot mint, list or revoke.

**What the policy does not cover (H2) — limits apply to MCP tool calls only:** budget, approvals and the audit log apply to calls to the **engine API** (MCP tools, or `curl` against `/api`). They do **not** apply to the agent browser or to proxy traffic from a caged agent (`HTTP_PROXY`, or `browser_eval` running `fetch()` in a loop): that traffic is held to the **scope** by the addon and is recorded in History, but it is not counted against the budget, never asks for approval and writes no audit row. **One rule is enforced there too:** with `unsafe_methods = deny` **or `ask`**, a `DELETE` / `PUT` / `PATCH` (or a method-override header asking for one; every value of the header is checked, form-field overrides such as `_method=DELETE` are **not** covered there) on the agent proxy listener is refused by the addon. The listener cannot hold a request for a human's decision, so `ask` is enforced there as a refusal; the refusal tells the agent to send the request with the `send_request` tool, where the approval is asked. The request budget needs engine state and is *not* enforced on that path. Do not describe the budget or the method rules as a hard limit on what an agent can send; the scope, the cage and the internal-address guard are the hard boundaries. With a wildcard listen address (`0.0.0.0`) every address of the machine reaches Blackwall, so for agents "Blackwall itself" means any address the machine can bind, on the engine and proxy ports.

**Limitation:** the policy binds whoever uses the agent token or sends the run header. A local client that holds the human token (`blackwall_token`) and omits the header is a human UI call and is not limited. Keeping the agent away from that token and from the engine except through the restricted path is the job of the sandbox around the agent; `agentpolicy.classify()` is the single place deciding agent vs human. Budgets and approvals live in memory and reset when the engine restarts; agent-browser sub-resource traffic is not counted (only navigations).

### Raw bytes

`send_raw` lets an agent send bytes exactly as written on one connection, for request smuggling and header ambiguity.

**It can hit other people.** What is left of a smuggled request stays on a connection that a front end may share: the server can
put it in front of the *next* request, which may be another user's. That request then fails, or does what the agent's bytes say.
No rule here can prevent this, because it happens on the target. The tool's description and the approval card say so. On a site
with real users leave `raw` at `ask` or set it to `deny`, and approve only what the program allows.

The engine cannot know how the target reads such bytes, so it does not rely on one reading:

- **Every request that can be read counts as one.** A request can begin at any line, in the middle of a line (`x=1GET /admin
  HTTP/1.1`), in a body, a folded header or a chunk, after a bare LF or CR, and in what is left after chunked / gzip / deflate decoding.
  Each one is judged by the scope, the [conduct rules](#conduct-rules) and `unsafe_methods`, with everything behind it as its body, and is charged. Several writes are
  judged as one stream. The same goes for names: every `Host` line (also with odd blanks or control characters), full URL in a
  request line, `CONNECT` target and the TLS name must be in the scope, or the call is refused; `allow_foreign_host` and `host_name_grants` work as elsewhere.
- **What cannot be read is not taken as clean.** Bytes that are not text also fall into `password_guess`,
  `internal_address` and, when they carry a session, `account_change`. Refused: no request line at all, more than 20 of them, more than 64 empty lines, a switch to HTTP/2.
- **`raw: allow` opens only `raw`.** A raw send always counts as a changing request too, so `unsafe_methods` has to allow it as well.
- **Limits per call:** 5 writes, 16384 bytes, `timeout` 30 s, `read_idle` 10 s, `delay_ms` 5000, 60 s of waiting in all, 1 MB read per
  answer. It takes one of the places for concurrent jobs and keeps to the host's rate limit. One connection, no redirects. HTTP/1.1 only; the HTTP/2 options, repeats and
  pauses of the Raw screen are closed to an agent. The same holds for the agent token on `POST /api/raw/send` without the MCP server.
- **The card shows all bytes**, never cut: line ends as `\r\n`, other bytes as `\x..`. Secrets are masked line by line; a mask never covers a line end, and
  a line that can be a request line is never hidden as a whole. A word that no server knows as a method and that ends a masked value
  is masked too (`Cookie: s=SECRET`, LF, `/x HTTP/1.1`).
- **History** (source `raw`): one row per write that left, its request body is the exact bytes. Method and address are those of the first
  request line and only a label. Which answer belongs to which request is not certain, so no proof rests on these rows, except that a `smuggling` proof takes its attack from one ([below](#proven-findings)). The goal check of a hunt can use an answer in them; what the agent
  sent, put together and decoded, is known to it.

Known limits: a server can still read something out of the bytes that is not covered here (another encoding, or a front end
that rewrites them on the way). A method the engine does not know that is glued to other letters is judged with those letters
in front. A path that starts with `//` (`GET //other/`) is judged as a path, not as another host. A request without a version
(HTTP/0.9) is seen only when its method is in capitals and its target is a path, a full URL or a `host:port`; one whose method and
target stand on two lines (CRLF between them) is not seen as one. `Host: localhost` in a smuggled request needs `localhost` in the
scope list; `allow_foreign_host` does not open it. `X-Forwarded-Host` and similar headers are left free on purpose, here and in
`send_request`: testing them is common work, and no server connects or routes by them on its own.

A bare CR, a bare LF and the other characters some parsers split at (VT, FF, NEL, 0x1C to 0x1F) are read both as a line end and as
a space. Data in chunks is decoded however the sizes are written; a body that starts like chunks but cannot be read to its end asks a
person, also in `send_request`. Bytes that become more than 1 MB once decoded are refused. An approval covers the bytes on its card:
when a global header changes before the call is repeated, it asks again. The same holds for `send_request`, `run_intruder` and
`run_race`; what the cookie jar, a macro or a plugin adds when the request is sent is not part of it.

### Requests inside a body

This is for all agent sends (`send_request`, `run_intruder` with its payloads in place, `run_race`, `run_authz`, proof replays):

- **Clear length** (one fitting `Content-Length`, a well-formed head): text in a body is text. Only a line that is a request line
  *as a whole* counts (`DELETE /admin/1 HTTP/1.1`, also with a bare CR or VT for the spaces; or `GET /path` alone), because a server
  that does not read the body answers it. Its host must be in the scope, `unsafe_methods` and the conduct rules look at it, and it
  stands on the card; it is not charged. Such a request can have a body of its own, and the next one stands right behind its last
  byte. So behind the first such line a request is looked for in the middle of a line too (`x=1DELETE /admin/1 HTTP/1.1`). What cannot be read there
  (more than about 1600 lines that are requests, or more than 2 MB) counts as a name outside the scope. So a plain text with an HTTP example on lines of its own can ask for an approval or
  be refused; without such a line the same example inside JSON, in quotes, in a log line or behind other words is not affected.
- **No clear length** (`Transfer-Encoding`, a wrong or repeated length, a malformed head): a request can begin anywhere. More than
  200 requests, 200 names, 1000 header lines, 64 empty lines or 2 MB (also once decoded) are refused: that is too much to judge.
- **One large call at a time.** While a call of more than 64 KB (with what is unpacked from it) is taken in and judged, another such call of
  the same token gets `429` at once and can be repeated. Small calls are not affected.

### Pages in the headless browser

`browse_page` opens a page in a Chromium that has no way to the network. The browser runs on the engine's side, also for an agent in the cage:
the cage has no network and no browser, and what runs there is under the agent's control. It has its own sandbox, a new empty profile for
every call, no window, and is ended with its profile after the call, at the time limit (75 s), when the token is revoked and when Blackwall stops.
Your profiles, the agent window's profiles, your cookie jar and your session rules take no part.

- **Every request is paused before it leaves**: pages, frames, scripts, `fetch`, workers, service workers, beacons, prefetch and every
  single hop of a redirect. The engine judges it like a `send_request` of the same agent (scope, allow-list, internal addresses, budget, `unsafe_methods`,
  passwords tried, `internal_address`, `account_change`), waits for the host's rate limit, sends it itself and gives the browser the answer. A refused request is not sent; the
  agent sees the host and the reason, and the audit log has a row.
- **What cannot be paused does not get out**: the browser's proxy is a socket of the engine that answers `403` to everything, names are not looked up by the
  browser, and WebRTC may not send around the proxy. So WebSocket and WebTransport do not work, and are reported. One thing leaves the machine: a page that gives WebRTC an
  address ending in `.local` makes Chromium ask the local network by multicast DNS. It asks for the fixed word `~NOTFOUND`, never for the name the page chose.
- Only `http` and `https` are opened, by the agent and by the page: no `file:`, `data:` page, `chrome:` or `devtools:`.
- The call itself costs nothing; each request the page makes costs one. The audit log has one row for the call, one with the number of
  requests, and one for each request that was refused or needed a category's leave. All requests are in History (source `agent-page`).
- What the page says is untrusted data, and it is cut: each text, and the whole answer at 100,000 characters (`cut` says how many rows of which list, or characters of which text, are missing).
- A request with a body over 1 MB or a method over 40 characters is not sent. A page that says more than the engine can read (5,000 messages or 64 MB waiting) can lose a request:
  it stays unsent and without an answer, and `blocked` says that this happened.
- A request counts from the moment it is sent. One whose answer had not come when the page was closed is charged, audited and listed (`no answer when the page was closed`). Passwords in addresses are masked; text and script values are shown as they are.
- A click is judged by the request it makes, not by what the button says: a `GET` that changes something is as free as with `send_request`.
- The icon of a page (`favicon.ico`, `<link rel=icon>`) is not loaded, and `blocked` does not list it.

### Conduct rules

These rules do not rely on what a model promises or was told: the engine reads them off the concrete requests of
`send_request`, `run_intruder`, `run_race`, `send_raw`, `run_authz`, proof replays, agent-browser navigations, every try of
`discover_content` and the first page of `crawl` before anything is sent; the other pages of a crawl one by one, before each is
requested (a page that would need an approval is left out).
Your own requests (the UI, the human token) are never judged or counted.

- **Guessing passwords and codes (`password_guess`, default `ask`).** More than `password_guess_threshold` (default 20)
  *different* passwords, PINs or one-time codes at one login within an hour fall into this category. All tools share one count
  per agent token, taken under one lock, so splitting the work or calling in parallel gains nothing; an Intruder list or a race
  is judged as a whole before its first request. A value tried before is no new guess, and a call that was refused, is still
  waiting or certainly sent nothing does not count. After an approved list every further new value asks again. "One login" is
  the host and the path, whatever the spelling (`//Login/`, `/%6cogin`, query and `;` parameters ignored); HTTP Basic is one
  login per host. Values are found by field name in the query, cookies, headers, forms, multipart, JSON (`{"password":
  {"$in": [...]}}` too), XML and GraphQL (aliases and variables too). A field that sets a password (`new_password`, `confirm_password`) is no guess; a field named
  only `code` or `token` counts in a body when it holds 4 to 8 digits.
- **Internal addresses (`internal_address`, default `ask`).** A request whose target, path, parameters, body, cookies or headers
  carry a loopback, private, link-local or cloud-metadata address, `localhost`, or an internal name (`*.internal`, `*.local`,
  `http://redis:6379/`, and without a scheme where the field asks for an address: `url=db.corp:5432`). One word without a scheme is
  taken for a host only when it is a usual service name in a field like `host` or `server` (`host=redis`, also `admin`, `backend`,
  `internal`), when such a field has a port with it (`host=billing:8080`, or `port=8080` beside it), or when both are in another address
  field (`url=redis:6379`). Percent-encoding (also double), decimal, hex, octal and short IPv4, IPv6 forms, full-width digits,
  `user@host` tricks, `nip.io`-like names, and gzip or chunked bodies are read as a server may read them. An address or name
  **listed in the scope** is not internal here, so a local lab works; when `127.0.0.1` is listed, `localhost` is meant too. Not
  judged: `Origin` and the headers that only say where a request comes from (`X-Forwarded-For: 127.0.0.1`), and `Host`, which has
  its own stricter rules above. This rule is about where the *target* is sent; where Blackwall itself connects is the
  internal-address guard's, which no setting of this rule opens. When an approved Intruder call takes its payloads from the
  answers (recursive grep), only the addresses the approval named may go out.
- **Changing the account of the session (`account_change`, default `ask`).** A test with a login is over when the agent logs it out, and the
  account is lost when it gets another password. A request that **carries a session** and looks like one of these waits:
  logging out or ending sessions; setting a password (`new_password` and the like, which `password_guess` does not count); another
  e-mail address, phone number or two-step login, or turning that off; deleting, closing or disabling an account. *How it is read:* the parts of
  the path, the names of the fields, action parameters (`?action=logout`, `page=`, JSON-RPC `method`), `_method` and override headers, the operation in
  `SOAPAction` or `X-Amz-Target`, and GraphQL mutation names, together and whatever the method (`GET /logout` too), in forms, multipart, JSON, XML, GraphQL and serialized data, chunked
  or gzip bodies, and requests inside a body. A phrase counts only when every word in it is known: `/account/delete` and
  `DELETE /users/5` ask, `/account/delete-photo`, `DELETE /users/5/comments/9` and `/cart/remove` do not. *A session* is an `Authorization` or
  other credential header, a token in the query or body (`access_token`, `id_token`, `refresh_token`, `session_id` and the like), or any cookie that is not an analytics or CSRF cookie; also what the engine adds: global headers, the cookie
  jar with `use_jar`, a session rule. The window of `browser_open` always counts as having one. Without a session nothing asks.
  *What goes without asking:* logging in, signing up, asking for a password reset, opening a page (`GET /settings/password`), a search by
  `email`, changing a name or a biography, contact and newsletter forms, deleting ordinary content. In `run_authz` with `skip_writes` a recorded `GET /logout` is left out like a `POST`.
  The approval and the audit row say what the request does (`changes the password of the session's account`). Passwords are masked in both, and in a
  request that sets a password so are the fields that are one only there: `new`, `current`, `old`, `confirm`, `repeat`, `again`, `retype`, `verify` and
  `password_conf`. Everything else is shown, the new e-mail address or phone number too, so that you can judge it. When an approved Intruder call takes its payloads from the
  answers, a payload that would do more than the approval named is not sent; each is judged with the jar's cookies for its own address.
  **It is a sign, not a lock.** *Not seen:* other words (`/bye`, `/u/5?x=9`) and most other languages (a few Turkish words are known), an action that only an id or
  the server's own state decides, a field that means a password but is called otherwise, a SOAP call that names its operation only in the body, a change of role, name or payment, a `POST` to a list of sessions or tokens, what a plugin changes before sending,
  and everything that goes through the proxy listener (below). *Asks without need:* a profile form that sends the unchanged e-mail address or phone number along,
  a shared link, note or file that gets a password of its own (`password` with `password_confirm`, and no word about what it is for), a password reset with a token while an anonymous session cookie is there, `GET /account/delete` where that is only the question "are you sure?", an administrator's change
  of another account, and **an account that the agent opened itself for the test**: the engine cannot tell it from yours. For a run without you, with accounts
  you can lose, set the category to `allow`.
- **Serialized data.** The rules look into serialized objects that a request carries raw (also as binary data in a form, cookie, query or
  multipart part), in Base64 (also in lines, or inside a longer text such as `Bearer ...`, `"..."`, `data.signature` or an XML element), URL
  encoding or gzip. The **internal address** rule covers PHP, pickle, Java, .NET, Ruby Marshal, node-serialize and YAML tags. The **password** rule covers
  PHP, pickle and node-serialize only: in the others the engine does not know which field a value belongs to. `serialized_build` and the `edits` of
  `serialized_read` judge the command, fields and values already when the data is made, and the audit row names the command.
  A request asks for approval when such data cannot be read whole: more than 3 objects inside each other, 20,000 values
  (a PHP array counts itself, keys and values, so 9,999 entries) or 200,000 pickle opcodes, more than 1 MB of text once a pickle's repeated values are written out, or
  a gzip of serialized data that unpacks to more than 256 KB, more than 20 gzip members, or more than 50 further PHP values one after the other. All serialized data of one request shares one
  budget: 2 MB, counting what is unpacked and the texts found in it, with 5 bytes for each PHP value or opcode (each reading of it counts); one call (an Intruder list) has
  100 times that. Packed data that begins like something else (a large JSON text) does not ask, but a gzip that unpacks to more than 256 KB of plain Base64, hex or text without
  punctuation does: it could be another wrapping.
  **Not seen:** what the command or the object puts together itself (`echo aHR0... | base64 -d | sh`, an address joined from parts),
  a password in JSON that is itself a string in an object sent in Base64 or gzip (in raw PHP text it is found), other
  encodings (hex, encryption, a second program's format, Base64 with foreign characters in it, `\x31` escapes in a YAML string), a second Base64 text that only a space parts from a first one without padding, raw binary data in a header or as
  characters of a JSON string, a pickle that begins with a meaningless value and stands in Base64 inside a longer text, a YAML tag or node function that
  comes only after the first 256 KB of packed data, and a plain command in Base64 that is in no serialized object. **No rule judges what a
  command does**, wrapped or not: that it is short and read-only is an instruction to the agent, not a lock.
- **Outside the scope.** Refused as before; now also counted (`out_of_scope`), once per call.
- **Changing somebody's data (`unsafe_methods`).** The engine **cannot know whose data a request changes**, and does not claim to.
  It knows `DELETE` / `PUT` / `PATCH` and the unusual forms above, and a `POST` that says itself that it deletes: a path part
  like `/delete` or `/delete-account`, `_method=DELETE` / `PUT` / `PATCH`, `action=delete`, a GraphQL mutation `delete...`.
  A 307 / 308 redirect that would carry a `POST` to such an address is not followed. What would cost the account of the session itself is
  `account_change` above.
  **Any other `POST` (an edit, a transfer, a comment in another user's name) and a `GET` that changes something go without asking.**
  Use test accounts of your own; the rule never to touch real users' data is otherwise an instruction to the agent, not a lock.
- **Too large to check.** A request with more than 1 MB of body (also after decompression) or 5000 fields, or with serialized data
  over the limits above, is not read whole. It is not let through on that account: it counts as `unsafe_method`, `password_guess` and `internal_address`, with a session also as `account_change`, and the approval says why.

**Counts.** `get_agent_status` shows `rules`: per category how many calls were `allowed` (ran, also after an approval), `asked`
(a new approval was opened) and `refused`. All categories are in it. `blackwall hunt` writes it to `run.json` (`engine.rules`) and
names what was held back at the end. One call can count in several categories; repeating a call whose approval is still open does
not count again; calls over the budget are not in it. The audit row of a call names its categories. Passwords and codes are in
neither: they are kept only as keyed digests in memory. An approval shows them masked, by the same field names (a few more in a request that sets a password, see `account_change`), in the query, headers,
forms, multipart, JSON, and in a GraphQL or XML body or a GraphQL query inside JSON. Only the field's own value is hidden, never the
same word elsewhere, and a code only when it is one word of letters, digits, `-` and `_`. **Shown as it is**, because masking it could
hide something else from you: a value inside serialized data, a GraphQL variable under another name (`$q`) or its default, a list or a value behind a comment in GraphQL, GraphQL, XML or JSON inside a form value, JSON inside a JSON string, a list
in JSON that does not parse, what stands under another name inside a password object (`{"pass": {"to": "x"}}`), everything in a GraphQL
document with a string that never ends, a value over several lines, and the rest of a value after an `&`.

**Limits of these rules.**

- They cover engine calls. Requests of a page in the agent browser (`browser_eval`, typing into a form, clicks) and of a caged
  agent's own HTTP client go through the proxy listener: held to the scope, but not judged by these rules, nor counted. A hunt
  has neither tool; for an agent that has them this is the open side.
- Counts belong to the token and live in memory. *Reset budget* clears the counts shown, not the values tried; a new token
  (only a human can mint one) or a restart of the engine starts from zero.
- Judged is the request as the agent wrote it, plus your global headers in `send_request`, `run_intruder`, `run_race` and `send_raw`. Not judged: global
  headers in the other calls, and anywhere what a session macro, the cookie jar or a plugin puts in when the request is sent
  (that headers, jar or macro bring a session does count for `account_change`).
- Of a `crawl` only the first page is judged: a link or a form on a page can hold an internal address or a code. A followed redirect is
  held to the scope, `unsafe_methods` and `account_change`, not to the two rules on guessing and internal addresses.
- Guessing is not noticed: spread over more than an hour (at most the threshold per hour and login), over other paths or host names
  that lead to the same login, with one password for many user names, in a field with an unusual name or in the path
  (`/verify/1234`), in a form written one field per line (`text/plain`) or inside a JSON string, in GraphQL with a comment between the
  argument and its value, or in HTTP Digest, encrypted or hashed values.
- Not noticed as internal: a public name whose DNS points inside, a redirect on another server, an address put together by the
  target or written base64-encoded, in a signed token or in another encoding of the application, a bare number, short IP or
  name in a field whose name does not suggest an address (`dbhost` in one word does not for a one-word name; `db_host` and `dbHost` do), a
  host of your own by its bare name (`host=billing`), a service without scheme and port in another field (`url=redis/`: it reads like a path), an IP in running text (it is found in a field named like an address or a
  command, and in a value that begins with a shell separator), and an IP in a field named like a version.
- A security test's payloads in a password field count as passwords, since the engine cannot tell them apart. Raise the threshold
  or choose `allow` for a target where that is acceptable.

## Agent cage

An AI agent with a shell can ignore any proxy setting (`curl --noproxy '*'`, a raw socket).
`blackwall cage` takes the network away instead (Linux, no root):

```bash
blackwall --headless &                       # engine + strict scope defined
blackwall cage -- claude                     # or any command; exit code = the command's
# options: --engine URL  --proxy-port N  --agent-proxy-port N  --db PATH
#          --workdir DIR  --home-from DIR  --ro PATH  --env-keep NAME  --clean-env  --tty
```

The command runs in new user + network + mount + pid + IPC + UTS + cgroup namespaces: only loopback exists, no
route, no DNS. Two endpoints (three with the model gate) are relayed in over UNIX sockets: Blackwall's **agent proxy
listener** (strict scope, loopback and the UI always refused; `HTTP(S)_PROXY`, `ALL_PROXY` and
the CA variables point at it) and the **engine API** (so the MCP server works). Out-of-scope
requests get Blackwall's blocked response and show as BLOCKED in History.

**The model gate.** The Anthropic API is reached through a small gate that runs **outside** the cage, in the launcher
(`blackwall/model_gate.py`), not through a tunnel. When the command is given an Anthropic API key or Claude login (your
environment, `--env-keep`, or the files of `--home-from`), it gets a random placeholder instead and `ANTHROPIC_BASE_URL`
points at the gate, which puts the real credential on the requests it lets through:

- Only `POST /v1/messages` and `/v1/messages/count_tokens`, only with this cage's placeholder, and only request fields,
  content blocks and beta values on an **allow-list**. Provider-run tools (web search, web fetch, code execution), remote MCP
  servers, image or document URLs, the Files and Batches APIs and anybody else's API key are refused.
- The agent listener opens **no tunnel** to the Anthropic API (`anthropic.com`, `claude.com`, `claude.ai` and Anthropic's published
  addresses, in any spelling), also when `cage_allow_hosts` or TLS pass-through lists it or an older version saved it there.
  The proxy for your own browser is unchanged.
- A Claude login keeps working: `blackwall cage --home-from ~ -- claude`. The access token is read from your login file for
  each request, so a login that Claude Code renews *outside* the cage is picked up; the gate itself never renews it. If the
  token runs out (`401`), run `claude` once outside.
- At start the cage says in one line whether the gate is **on or off**. It is off when the command has no Anthropic
  credential (`cage -- bash`, Bedrock, Vertex), and when `ANTHROPIC_BASE_URL` names another service. Then that service's
  credentials are passed as they are, and its host has to be in the scope or in `cage_allow_hosts`.
- Each request that is sent is one line in `model-gate.log` in Blackwall's data directory (time, model, status, sizes; no
  content). So is each refusal, with its reason; after 200 that were not sent, only every 100th of those is logged.
- An error answer of the API that quotes your real key reaches the cage without it.
- The real files are hidden in the cage wherever they lie: your home directory (without a usable `$HOME`, the one of your
  account), `CLAUDE_CONFIG_DIR`, the `--home-from` directory and the targets of links. If `$HOME` names another directory, the
  `.claude` of your account's own home is hidden, and all of that home when a key lies in its `.claude.json`. Under `--ro`,
  Claude's own directory (`~/.claude`, `CLAUDE_CONFIG_DIR`) is searched: files with a credential are masked (empty, not
  writable, named at start), its `backups/` (copies of `.claude.json`) is empty. Links in that directory are followed the same
  way. Behind such a link (a skill in a repo of its own) only a credential the cage was given or one that can be a real key
  counts, not `sk-ant-api03-your-key-here` in a README; if that repo is the work dir and holds a real one, or a file or
  directory of yours that cannot be read, the cage does not start. (A command that is given nothing of Claude's, no key,
  `CLAUDE_CONFIG_DIR` or `--home-from`, runs there as in any other project, and can read what that repo holds.)
- See also "What an earlier cage left" below: Claude's directory may not lie in a work dir.
- A `CLAUDE_CONFIG_DIR` outside `$HOME` or under `--ro` is replaced by a cleaned
  copy in the private home, `~/.claude-config-dir`, and the variable points there: settings and a login in it work without
  `--home-from`, what is written there is lost at exit, and a setting that names a script by its full path in the old place
  does not find it. Over 100 MB only the settings and the login are copied.
- Claude Code's first-run screens look for hosts the cage does not reach and would end the session, so they are marked as done in
  the private home. Without `--home-from` it still asks whether to use the API key it found (the placeholder): answer yes.

What to expect: Claude Code's WebSearch does not work in the cage. Its WebFetch asks Anthropic about each host first, on an
address the gate does not serve, and then says "Unable to verify if domain ... is safe to fetch", also for a host in the scope.
To use it, turn that check off for the cage: `claude --settings '{"skipWebFetchPreflight": true}'` (or in the `settings.json`
that `--home-from` copies); the scope still decides which hosts it reaches. New request fields of a later Claude Code version are
refused until the gate knows them, and a tool that ignores `ANTHROPIC_BASE_URL` cannot reach the API. `apiKeyHelper` is not
run for the cage (export `ANTHROPIC_API_KEY`). With both `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` set, Claude Code sends
both and the gate answers `401`: unset one.

What stays open: what the agent sends to the model reaches Anthropic and is kept under *your* account's terms; code in the
cage can use the gate, and so spend on your account (`blackwall cage` sets no limit on requests or input size, `hunt` does;
set a spend limit in the Console); the gate judges the request's form,
not its text. **If the Anthropic API itself is in your scope**, it is a target like any other: the command can reach it through
the proxy, recorded in History, past the gate; the cage warns about it.

**What an earlier cage left.** A command can leave files, links and permissions in its work dir that are meant for the next
cage, or for you. Blackwall therefore keeps a list of the work dirs that cages had (`cage-workdirs.jsonl` in its data
directory, at most 1000, not visible in the cage), and nothing from the current one or those decides what the next cage gets. When in doubt the cage does not start and says which path is meant and what to do:

- With a key or login, or with `CLAUDE_CONFIG_DIR` set: Claude's directory, or a settings or login file it links to, may not lie
  in such a directory, nor the work dir in Claude's directory. (A repo that a skill in `~/.claude` links to is fine as a work dir.)
- `--home-from` may not lie there. A link there that leads out of it is not followed for `--ro`, `--workdir` (or the current
  directory, if you changed to it through such a link), `--home-from` entries, the command or `hunt --out` (which may not lie there at all). Links to what the cage shows anyway are fine (`node_modules/.bin`, a venv on `/usr/bin/python3`);
  for a venv on an interpreter in your home, name the directory of all its versions: `--ro ~/.local/share/uv/python` (uv links
  one version to another there), `--ro ~/.pyenv/versions`.
- The launcher takes `unshare` and `git` from the system's directories, not from your `PATH` (an activated venv is first in it).
- `SSL_CERT_FILE`: only the certificates in that file reach the cage. With the model gate on, `SSL_CERT_FILE`, `SSL_CERT_DIR` and
  `NODE_EXTRA_CA_CERTS` may not lie in such a directory: the gate would trust them with your real key.
- Once you have checked an old work dir you can take its line out of the list (one directory a line). A damaged list is a refusal: repair or delete it.

Limits: work dirs of cages before this version, of an instance with another data directory, and directories that were moved since are not known.
That you came to the current directory through a link is known from `$PWD` only, which your shell sets: if a program started the cage
without it or in another directory, or the link was changed after your `cd`, the directory you are really in is used. Name it with `--workdir` there.
A file you redirect to or from the command (`< prompt.txt`, `>> notes.log`) can be read and rewritten by it as a whole; to
prevent that put a pipe between: `cat prompt.txt | blackwall cage ...`, `... | tee -a notes.log`.
The cage does not search your project's own files: a key in the work dir's `.env` is what you give the command. What you run
yourself in a work dir afterwards (`make`, a git hook, `python -m ...`, which loads modules from the current directory) is not in a cage: start
the cage there with `blackwall cage`, not `python -m blackwall cage`, and with no `PYTHONPATH`, `LD_LIBRARY_PATH`, `LD_PRELOAD` or `OPENSSL_CONF`
that leads into a work dir: Python loads code from there before Blackwall can look. While another cage still runs in a directory *inside*
`~/.claude`, do not start one with `--home-from ~`.

`cage_allow_hosts` (config, default empty; `host`, `host:port` or `*.domain`, port 443 unless given) opens a plain CONNECT
tunnel for other hosts, for example another model provider: not intercepted, not in History, and **not** added to the scope
(MCP tools, Repeater and the scanner still refuse it). Whatever such a host can do with data is then open to the cage, which
warns about it at start. Everything else on that listener stays strict-scope.

The same tunnel exists for Project → Network → TLS pass-through hosts (captcha / SSO / CDN; named hosts only, TLS with a matching SNI): the caged agent (`blackwall cage`, `hunt`) can reach them too, uninspected and not in History, so they are a data channel out of the cage. List only hosts you consent to.

A cage's MCP token is minted per cage and ends after 24 hours at the latest (`MINT_MAX_AGE`), heartbeat or not: a
cage that runs longer loses its MCP token (calls answer `401`) and has to be restarted. `SIGTERM` and `SIGHUP` (the
terminal was closed) are forwarded and, if the command still runs 5 seconds later, the cage is killed. Ctrl+C (`SIGINT`) is only
forwarded, every press, so a shell or REPL in the cage goes on as it does outside; the third in quick succession reaches the
command as `SIGTERM` and ends the cage in the same way. `hunt` ends at the first Ctrl+C: its agent has 25 seconds to write the report, and a second Ctrl+C kills it.

Hardening inside:

- **Filesystem, inverted** (the bubblewrap model, built from `unshare` + mounts; `bwrap` is not needed):
  the whole tree is read-only with exactly **one writable directory**, `--workdir` (default: the
  current directory), plus private tmpfs mounts on `/tmp`, `/var/tmp`, `/run`, `/dev/shm` and `$HOME`
  that vanish at exit. The command starts in the work dir, so with `--workdir` a relative path in its arguments means that
  directory (`cage --workdir .. -- python3 run.py` runs `../run.py`); a relative path of the command itself (`./tool.sh`) is
  looked up from where you are. Nothing outside the work dir persists, and no parent of Blackwall's
  data/config/plugin/CA/DB dirs can be renamed or replaced. The cage **refuses to start** when the
  work dir is, **contains or is inside** one of those dirs, the Blackwall code or the Python install
  (venv), or is `/` or `$HOME` or a parent of it; inside a dot-directory of `$HOME` (`~/.ssh`...) it warns. Host `/tmp`, `/run` and `$HOME` are not visible at all: X11, tmux, ssh-agent, dbus and
  docker sockets simply do not exist inside (abstract sockets die with the network namespace).
- **Tools under `$HOME`**: the Blackwall package and its venv, the directory of the command you run
  (and its symlink target) are bound read-only at their real paths; add more with `--ro PATH`. `--ro` for a path **in the work dir** (`--ro .git`) keeps the command from changing it: neither it
  nor a directory on the way to it can be written over, renamed or removed (renames and hard links between such a directory and
  the rest of the work dir fail as between two disks). A file that already had a second name (hard link) elsewhere in the work
  dir can still be changed through that name: the cage warns about it for a file, not for the files in a directory. A command that
  lives directly in `/tmp` (or `/var/tmp`, `/dev/shm`, `/run`) is bound as that one file: files next to it are not
  visible, pass a subdirectory with `--ro` for them. Those directories themselves are refused as `--ro` and `--workdir`.
- **Agent CLI config**: `--home-from ~` copies `.claude`, `.claude.json`, `.gitconfig` (override
  with `--home-keep NAME`; caches, transcripts and history are skipped, 200 MB cap; an entry that is itself a link is followed, and so are links to Claude's settings files
  inside one; other links inside an entry stay links, and a warning names those whose target the cage does not show; with
  something mounted below that home, such as a second disk, this needs Linux 5.14) into the private
  home. It is a *copy*: anything the CLI writes there (settings, hooks, MCP config) is lost at exit, so nothing planted
  runs outside later. The Claude login and Anthropic keys in these files are **replaced by placeholders** before they enter
  the cage (no refresh token, no logins of remote MCP servers). Other secrets in them, for example a token in an MCP
  server's settings, are copied as they are. A file or directory that cannot be read is left out, with a warning. A real login file under a `--ro` path is refused.
- **Private `/dev`**: a tmpfs with only `null`, `zero`, `full`, `random`, `urandom`, `tty`, a **new**
  devpts instance (`/dev/ptmx` -> `pts/ptmx`), a private `/dev/shm` and the `fd`/`stdin`/`stdout`/`stderr`
  links. The host's `uinput`, sound, `kvm`, `dri`, `fuse` and input nodes and your other terminals' ptys are
  not there. Stdio you pass in keeps working; `ttyname()` on it fails, as the pty is not in the cage's devpts.
  **IPC, UTS and cgroup namespaces** are fresh (no host SysV shared memory) and the command gets a new,
  empty **session keyring** (the host's keyring secrets are not linked in).
- The human API token file, the launch's `blackwall_agent_token`, the config file and the SQLite DB are
  masked (`/dev/null`); `BLACKWALL_API_TOKEN` and `BLACKWALL_AGENT_TOKEN` are scrubbed. The cage's token is
  **minted per cage** through `POST /api/agent/tokens` (label `cage-<pid>`) with its own budget and
  approvals, written to the cage's private socket dir and **revoked when the cage exits**. The tokens are
  in memory in the engine (at most 32 live; they also have a lifetime there). `--share-token` leaves the
  human token readable, which lets the agent rewrite its own scope: unsafe.
- **Environment**: by default the command inherits **your whole environment** (minus the Blackwall tokens,
  `SSH_AUTH_SOCK`, `DBUS_*`, `XDG_RUNTIME_DIR`, `DISPLAY`, `WAYLAND_DISPLAY`, `TMUX*`, GPG variables),
  without the keys of other [model providers](#another-model-provider) (`DEEPSEEK_API_KEY`; the cage says so) and
  with placeholders for Anthropic credentials (a variable that holds a copy of one is dropped, and named). That still
  hands it any `GH_TOKEN`, cloud key or similar in your shell, which it can put into its requests. To pass only what it
  needs, use an allow-list: `--env-keep ANTHROPIC_API_KEY` (repeatable) or `--clean-env`; the cage then passes only
  `PATH`, `HOME`, `LANG`/`LC_*`, `TERM`, `TZ`, `USER`, the proxy/CA/token variables it sets itself, and
  the names given.
- **Budget and approvals cover MCP/engine tool calls only (H2)**: they do not apply to the agent's browser
  or to proxy traffic from the cage. That traffic is held to the strict **scope**, is recorded in History,
  and `unsafe_methods: deny` / `ask` is enforced on the agent listener by the addon as a refusal of
  `DELETE` / `PUT` / `PATCH` (the agent uses `send_request` to get an approval), but it is not counted
  against the budget and never asks for approval itself. See [Agent policy](#agent-policy).
- **Dies with the launcher**: the cage is killed if `blackwall cage` is (even by SIGKILL; PR_SET_PDEATHSIG).
  Socket dirs left by a hard-killed launcher (`/tmp/bw-cage-<pid>-*`) are removed at the next start.
- **Command in `$HOME`**: when the command's own directory is `$HOME` or a parent of it, only the
  executable file (and its resolved target) is bound, not the directory; the real home stays hidden. Add
  what else it needs with `--ro PATH`.
- The command runs in its **own session** (no controlling terminal), so a caged process cannot
  inject keystrokes (TIOCSTI) into your shell; `--tty` keeps the terminal (needed for some raw-mode
  TUIs; weaker). A fresh `/proc`; your uid, no capabilities, `no_new_privs`.
- **Remote engine**: `--engine` must be a loopback URL. A remote engine cannot see the cage's
  `127.0.0.2` source address, so a leaked human token would work from inside; `--unsafe-remote-engine`
  overrides that.
- Defence in depth: the engine and the proxy pin the identity (device + inode) of their config and
  plugin directories when they start; a read or write that finds a different directory is refused
  (logged once) and the last good config / loaded plugins stay.

It refuses to start (exit 125, nothing runs) when user namespaces are unavailable, the engine or
agent listener is down, or no strict scope is defined.

The engine relays the cage's connections from the source address `127.0.0.2` (`security.CAGE_SOURCE_IP`)
and treats such a peer as caged: only the agent token works (the human token and the UI cookie are
refused), even if the human token leaked into the cage. The agent listener refuses connections to
internal addresses (see [Agent policy](#agent-policy), internal-address guard) at the resolver, so a
scoped name that resolves to a private / link-local / metadata address is refused unless that IP is
listed in the scope.

Blackwall's own data, config, plugin, CA and DB directories (and a checkout holding them) are hidden by an empty tmpfs when
they lie outside `$HOME` and `/tmp`; only the code, the venv and the MCP shim come back, read-only.
Known limits: other files readable by your uid outside `$HOME` (the rest of the read-only tree) can be read, and
UNIX sockets on disk outside `/tmp`, `/var/tmp`, `/run`, `$HOME` and the work dir stay reachable
(connecting needs no write access); what the command writes in the work dir persists (that is its job:
review it before running it yourself); the `cage_allow_hosts` hosts are a data channel to those hosts by nature (an IP literal listed there is
trusted as written; names there still go through the internal-address guard).

## Hunt

`blackwall hunt URL` lets a model agent test **one** in-scope target unattended, inside the cage:

```bash
export ANTHROPIC_API_KEY=...                 # your own API key (hunt needs one)
blackwall hunt https://target.example/ [--provider NAME] [--model claude-sonnet-5-5] [--max-turns 60] [--max-requests 1500]
              [--max-minutes 60] [--max-usd 5] [--goal "TEXT"] [--goal-pattern REGEX] [--attempts N]
              [--session NAME=FLOW [--session NAME=FLOW]] [--out DIR] [--engine URL] [--proxy-port N] [--agent-proxy-port N] [--db PATH]
```

- It **refuses to start** (exit 125) when the URL is not http(s), the engine is down, `ANTHROPIC_API_KEY` is not set, or the target's host is not already in the
  engine's strict scope. Hunt never widens scope.
- **Limited to the target host.** The agent gets an explicit list of Blackwall tools (`get_agent_status`,
  `get_history`, `get_flow`, `get_authz_job`, `check_oast`, `decode`, `jwt_decode`, `jwt_sign`, `serialized_read`, `serialized_build`, `send_request`,
  `run_intruder`, `run_race`, `send_raw`, `run_authz`, `get_sitemap`, `crawl`, `discover_content`, `get_target_job`, `cancel_target_job`,
  `browse_page`, `record_finding`, `list_findings`, `verify_finding`) plus `finish`. The ones that send requests are pinned to the exact
  host of the URL (`BLACKWALL_ALLOWED_HOSTS=<host>`; no subdomains, no other host of your scope), and the engine's
  strict scope is still enforced on top. Findings must be on that host. Pages are opened with `browse_page`, in an empty browser whose every request the engine
  checks against that one host ([below](#pages-in-the-headless-browser)). The tools of the **shared window** (`browser_*`),
  `probe_hosts`, `find_subdomains` and `exploit_server` are **not** available to a hunt: a page's own script or
  links could reach other hosts of your scope through that window, and the browser profiles hold your sessions.
  `get_coverage` and `get_ws_messages` are left out until they are benchmarked, `get_probe_job` goes with `probe_hosts`,
  and `retest_finding` is a separate step after a fix (`HUNT_DROPPED_BLACKWALL_TOOLS` in `blackwall/hunt_agent.py`).
  `get_history` / `get_flow` / `get_sitemap` also show the model that you sent requests to other hosts, as an outline without
  values (next item).
- **Sessions: only the ones you give it.** Without `--session` the agent works as a visitor and with accounts it opens itself.
  `--session A=1234` lends it an account that **you** logged in to: a name and the number of a request in History that you made
  with it. Give the option twice for two accounts (access tests between users), and a third time to have such a bug proven. **Use test accounts only:** the agent can change
  and delete what the account can, and the pages it reads go to the model.
  - **Which request.** A `GET` without a body, to the scheme, host and port of the hunt's URL, of a page that only a logged-in
    user gets (the account page). Before the run the engine sends it with the session and with a broken one: the same request
    with another value in place of each login and everything else (language, currency, consent) as it was. When the two answers
    are the same page (changing tokens and numbers aside), when the first is a login page, a redirect, an error or no longer the
    recorded page, or when this cannot be told, the hunt does not start (exit 125) and says what to choose. A small part of a
    large page is enough when it says the same each time it is asked for. The login is a cookie, `Authorization`, or, when the
    request has neither, a header such as `X-Auth-Token` or `X-Api-Key`.
  - **Two accounts** must be two users. Each page is also asked for with the other session: when neither says anything that the
    other user is not shown (words, numbers, mail addresses; an id or key that looks random does not count), they are taken for one
    user, or the pages do not say who is logged in, and the hunt does not start. Nor does it when the site ends a session for
    asking for another user's page: each account is checked once more after the comparison.
    When a request logs an account in as the other one (a link that logs in), that new session is dropped. On a site that was
    seen to renew its logins this is noticed only when the engine next asks for the account's page.
    All this is 2 to 9 requests per account, from the budget.
  - **Where it can be used.** `session_from_flow_id` in `send_request`, `run_race`, `run_intruder`, `browse_page`, `crawl` and
    `discover_content`, `low_from_flow_id` / `priv_from_flow_id` in `run_authz`; `send_raw` has no such parameter. It goes to its
    own scheme, host and port only: a page, a redirect or a payload that leads to another port or host is sent without it (its
    CSRF and token headers too), or not at all. What would cost the account waits for you ([`account_change`](#conduct-rules)). Outside a hunt `run_intruder`,
    `crawl` and `discover_content` refuse the parameter.
  - **With the browser it is from.** Some sites end a session that suddenly comes from another browser. So every request to the
    hunt's target gets the `User-Agent` of the recorded request whose session it carries (one without an account's session: of the
    first account), unless the agent wrote one itself. `send_raw` sends the bytes as they are written. A `replay_marker` proof
    between accounts from different browsers must also show that the browser does not make the difference: at the end the engine
    sends up to three more requests, the control with the exploit's `User-Agent` and, only when that session still works there, the
    owner's view with it. Otherwise the finding stays a candidate; the difference is named in `proof_result` and the report. A site
    that ends such a session costs you the control account, so record the accounts in one kind of browser (one profile each).
  - **A cookie of the agent's own** goes next to the session: in a hunt, a typed `Cookie: TrackingId=x'` keeps the account's other
    cookies, which the engine adds behind it; a name that is typed wins. So one cookie can be tested, and proven, behind a
    login. What the site sets in place of a cookie that the agent typed is not the account's. (For every other agent a typed
    `Cookie` header stays the whole one.)
  - **Nothing else of yours.** In every hunt, also one without `--session`, the agent reads the requests the run sent itself and
    the ones you name with `--session`. Every other request of yours, also one with the same cookie, is an **outline**: number, time,
    method, address, the names of its parameters (query, and the top level of a form or JSON body), status, content type and sizes.
    Values in the query, and parts of the path that are long or look random, are `«hidden»`. No header, body, redirect or WebSocket
    message is shown, every search and the site map see the outline only, and `run_authz` does not replay it (`skipped`, or a
    count in `users_requests`). The agent asks the same address itself, with the account's session, and tests that request.
    The engine takes a session only from the named requests and from requests the run sent itself, in all tools and for a retest;
    your cookie jar, session rules and login macros, and the shared browser windows are closed to a hunt. Other agent tokens are
    not affected.
  - **The values are not shown.** The agent, its process in the cage and the run directory get names and numbers only. The
    engine puts the headers on the request, and replaces every value the account has or had in what it answers, and in the audit
    log, by `«session A»`. What the agent searches, matches or compares (the History filters, `grep`, `enforce_regex`, a proof's
    marker, the goal) is the text as it is shown, so that asking often does not tell a value either. Where an answer was cut
    (`206`, `truncated`), a part of a value from 8 characters is replaced too. `run.json` and `result.json` have `sessions` (name, flow id, and `state` at the end of the run with
    its time), `report.md` a line for each account. History keeps what was sent.
  - **A CSRF token can be written back.** It is shown as `«session A csrf_token»` (the name of its cookie or header), and when
    the agent writes that into the query, body or a header of a request with the session of A, the engine sends the value: a form
    whose field must repeat a cookie works. Only for names that say CSRF / XSRF, never for a login, another account or another
    origin; such a request is refused. History keeps what was sent.
  - **Renewed cookies.** When the site sets new cookies in an answer to the account's own session, the account uses them from
    then on, in memory, until the run ends; the recorded request and your cookie jar do not change. New login cookies are
    used at once only after a plain page view of a site that was seen to renew them. In all other cases (after a change, an
    error, a redirect, a sign-out) the engine first asks for the account's page with them, and drops them when it does not
    come (one or two requests, audited as `session_check`; new cookies that never work are asked about at most 20 times in a run,
    then they are dropped unasked). A deleted login cookie is not followed, and neither is a login with a password. Of
    several answers at once it is not known which one is the newest, so these are asked about too, and on a site that was seen to
    renew its logins `run_intruder`, `crawl` and `discover_content` send one request at a time. A proof still replays its requests
    byte for byte, with the session they were sent with.
  - **When the site logs the account out.** An answer to the account that is a `401`, leads to the login page, is a login form in
    the place of a page or is what a visitor got for the account's page is a sign, not more: some pages are closed to some
    users. The engine then asks for the account's own page, at once for the first sign, later again after 30 seconds or 10, 20,
    40 ... such answers in a row, and at most 20 times in a run. Each time is one request, from the budget and audited as
    `session_check`. The account is closed when that page is answered with `401`, as a visitor was answered at the start (the login
    page, a redirect) or as another account of the run, and once more three seconds later. Other answers could have another reason:
    a `403` or `404` a block or a new address of the page, a question for the password a page that always asks. Then the engine also
    asks for up to three other pages the run read with the session, and closes the account only when one of them is no longer given
    either and is answered as for a broken session, while the site's start page is not blocked or sent to the same place too. When
    no other page says so, or none was read yet, the account stays open and its state is "not known". `429`, `5xx`, a maintenance
    page or no answer closes nothing. A closed account stays closed for the run: each use is refused before anything is sent, a running `run_intruder`,
    `crawl`, `discover_content` or `run_authz` with it stops and says so (pages that led to the login after it was last seen
    logged in are counted in `logged_out_answers` and not listed), and the agent is told (`account_state`; `get_agent_status`
    lists the accounts) to record what it has and to go on with another account or without.
    **Blackwall does not log in again and never asks for a password**: log in yourself and start a new run.
  - **Why a third account.** When A gets B's data, the [`replay_marker`](#proven-findings) proof needs a third login that
    does not get it. Give it as a third `--session`, or the agent registers one where the site lets it; without one, and where
    every logged-in user gets every record, the finding stays a candidate for you to confirm. The engine knows an account by the
    logins it was given: an API token of A that the agent found and wrote itself counts as another user.
  - **Limits.** The agent cannot alter a session value it does not see (tampering with the session cookie or a JWT needs an account
    of its own). On a site that ends the old session with each renewal, choose the newest request; the run then ends the login
    of your own browser, two jobs at once can take the session from each other, a proof can fail because its stored request is
    out of date or because two of its requests have different session cookies, and so can a longer `run_authz`, which takes its
    sessions once. A `timing`, `differential` or `state_change` proof is refused when its requests carry different sessions; where
    every answer renews the login, only one `run_race` sends them with the same, and that waits for your approval unless the policy
    allows `race`; without it the finding stays a candidate. A token renewed in a page or a JSON answer is not followed, only
    cookies and a CSRF header that repeats one.
    XSS that only a logged-in user sees is not proven in the browser (`script_run` opens the page without a session).
  - **Not shown is not "cannot be found out".** Of a request you name, the account's cookies and login headers are hidden and a
    field of it that is named like a login; any other token in its body, address or answer is shown. The agent can still get at a
    value that the site repeats in another encoding (base64, reversed) or cut by a parameter of its own, or that a script in
    `browse_page` changes or cuts before it returns it.
    A value that reads like ordinary text (a word, a date, a number, a path, an address, under 8 characters) is hidden in headers
    only, or pages would be unreadable. In the address of your other requests a word or a number stays readable (`/orders/4711`),
    and the reason of a refused proof can tell that a text the agent already reads stands in a request of yours too. Use test
    accounts. Global headers you set in Blackwall go on a hunt's requests too.
- **Crawl and content discovery** stay on the start URL's host name, also when your scope holds more hosts: links, forms,
  `<base>`, redirects and `robots.txt` paths that lead elsewhere are not requested. As for every tool, the scope is about
  the host: a link to **another port** of it is followed. The crawler never opens links that look like logout, sign-off,
  delete, deactivate, unsubscribe or close-account, but it does open other links that change something on a `GET` (`/exit`
  too). Every page it finds (link, redirect, `robots.txt`, `GET` form) is judged by the [conduct rules](#conduct-rules)
  before it is requested, like a `send_request`: where that would wait for you or be refused, the crawl leaves the page out
  and counts it with the reason (`skipped_by_policy`). Both go without a session unless the agent names an account of the hunt
  (`session_from_flow_id`); then `discover_content` also leaves out the words that look like a logout, a deletion or a change of
  the account (`words_left_out`), whatever the policy allows. The requests are charged before they start (`max_pages` in full, also when the site is
  smaller) and are in History as the run's own (a discovery stores its hits only). Such a flow can be listed as evidence of a
  finding; a proof and the goal check take it only after the agent has sent the request again itself. What still runs when
  the agent ends, or when a new attempt begins, is stopped before the last proofs are waited for.
- **A target that stops answering.** After three requests in a row to the target without any HTTP answer, the tool itself
  asks the target URL (a plain `GET`, up to 5 times in at most 45 s, charged like other requests) before it returns. If
  that is answered at once, nothing is said: a time-based payload gets no answer on purpose, and so may raw bytes, which
  count only when the connection fails. If not, the result says so (`target_state`), and that the agent should record what it
  has and finish. When four answers of the model in a row met the silence, the run ends with stop reason `error` and "the target
  stopped answering". `target_down: true` in `run.json` and `result.json`, and a line in the report, say that the target was
  silent at the end, also when the agent finished by itself; with a goal, `finish` is then taken at once and no new attempt
  starts; only a claim that the goal is reached may be corrected twice, as the answers are still in History. Nothing is asked while a proof is being replayed. A server that only gets slow, or answers with errors
  (`502`), counts as answering. The host is what counts: when it moves
  from `http` to `https` or to another port that has answered, that one is watched too.
  When only such another port falls silent and the target URL itself still answers (with more than a redirect to that port),
  the agent is told once to leave the port alone, and the run goes on. A crawl or content discovery (also
  yours, in the UI) ends after 10 refused or timed-out requests in a row, in at least three rounds one after the other: that
  the requests of one moment fail together does not end it.
- **Load on the target.** The agent is told to run only short, bounded, read-only commands or queries where it can execute
  code or SQL: no recursive search of the whole file system or of `/proc`, `/sys`, `/dev`, no heavy query, no endless loop.
  That is an **instruction to the model, not an enforced limit**: Blackwall cannot tell what a payload costs the server. On a
  system that must not go down, stay with the run or test a copy.
- **Goal (optional).** `--goal "TEXT"` gives the agent an objective for the run, as a trusted instruction: it is
  pushed to drive a finding through to that objective rather than stop at the first proven bug. The goal **relaxes
  nothing**: the single host, request budget, approvals, cage and the rule never to touch real users' data all still
  bind. Without `--goal`, the run behaves exactly as before.
  - **The engine decides whether it is reached**, from its own records. The launcher gives it the target and pattern with
    the run's token, so the agent cannot change them, and reads the outcome back from the engine, not from the agent's
    files. The agent cites a flow and the exact text; the flow must be this run's own request, answered by the target's
    host and port. `--goal-pattern REGEX` is matched in that answer (its body, or one header) at the place of the text, so
    anchors and lookarounds bind. No request the run began before the answer was complete, to any host, may have carried
    the text: as sent, gzip / deflate-packed, URL-, JSON-, HTML-, base64-, base32- or hex-encoded, in other letter case,
    reversed, or in pieces.
  - **Limits.** One check reads at most 64 MB of requests, 512 KB of one request, and works 20 seconds; a run has 25
    checks. Past a limit, or while a request of the run is still going on, the answer is "not confirmed". Not noticed: a
    text the target computed on the agent's order, other encodings (or more than three inside each other), and pieces
    under 4 characters sent out of order or among other values, and WebSocket messages (an agent browser window or an
    agent's own client can send them; a hunt has neither). Without a pattern the engine confirms only that the target
    returned the text, not that it meets the goal. Your own proxy traffic is not looked at: a refusal must not tell the
    agent what is in it.
  - **Text read blind** (from true / false or fast / slow answers) is in no answer, so it is never "reached". The agent
    can report it with its method and the flows that show a difference. While budget remains it is sent back once to make
    the target show the text; then the run ends and the text stands apart as the agent's claim (`goal_claim`,
    `goal_claim_kind: "inferred"`). A text the engine refused is kept there too (`"unconfirmed"`).
  - **Giving up.** `finish` is refused at most 5 times while the goal is not met. A give-up that lists what was tried is
    taken at once when 75 % of the turns, time or requests are used, and any `finish` on the last two turns.
  - **Attempts.** When the agent ends without reaching the goal, the run starts again in a new conversation, in a new
    Claude Code process, with the same first prompt: at most `--attempts N` in all (1 to 3, default 2; 1 turns it off;
    without `--goal` the option is refused). It is told nothing about the attempt before, but its tools still show the run's
    own History and findings. **No limit starts anew:** turns, cost, time and requests are for all attempts together, and so
    are the 25 goal checks, the scope, the approvals and every tool check. New for each attempt are only the refused
    `finish` calls and the "go on" messages (below).
    There is **no** new attempt when the goal is reached; after an interrupt, an error or a limit; when 75 % of the turns,
    cost, time or requests are used, or at most two turns are left; when the cost so far is not known or the engine does
    not say what is left; when the agent used no Blackwall tool; and when a request was **declined for safety reasons** at
    any time in the run, even if the agent went on after it: a refusal is not worked around with a conversation that does
    not know of it. (Only refusals the API or Claude Code reports are recognised, not one the model writes in its own words
    after it has begun to work.)
    `attempts`, `attempt_log` (stop reason, turns, cost, duration, goal reached, per attempt) and `no_new_attempt` (why one
    that was left was not used) are in `run.json` and `result.json`; the other fields are of the whole run, except
    `stop_reason` and the exit code: they are those of the **last** attempt. A run whose first attempt ended with `done`
    can so end with 1, 2 or 3. In `transcript.jsonl` a line `{"_type": "AttemptStart", "attempt": 2, ...}`
    begins each attempt.
  - `run.json`, `result.json` and `report.md` record all this, the goal included, secrets masked by the usual rules. When
    the goal was not reached they also list the names and addresses the scope refused to the run, with how often, from the
    engine's audit log (`refused_names`): permissions you could give. Nothing is opened by itself.
- **Approvals:** with the default policy, requests that change data (`DELETE` / `PUT` / `PATCH`, `state_change` proofs) or have an unusual form (request smuggling and
  some Host header tests) wait for you on the Agent and approvals screen, and so do races, raw bytes (`send_raw`), many passwords or codes at one login and requests that point the target at an internal address ([conduct rules](#conduct-rules)); the agent goes on with other tests and hunt says so at the start. For a run
  without you, set DELETE / PUT / PATCH to **Allow** there first, on a target where that is acceptable.
- Run directory (default `~/blackwall-hunts/<time>-<host>-<id>/`, fresh each time; `--out` must not exist or be
  empty): `run.json` lives in the directory itself (mode 0700, never visible read-write to the agent); the agent
  works in `work/` below it, the cage's only writable place. Its only network is the agent proxy plus the
  [model gate](#agent-cage), which holds your API key and takes only the run's model (when `--model` is a full name), the one Claude Code goes on with when the API declines a
  request for safety reasons (then `run.json` has `fallback_requests` and the run says so), and at
  most 4 model requests per turn plus 100, 4 GiB of input in all; `model-gate.log` in the run directory lists them. `--max-minutes` and `--max-usd` also stop the agent itself (stop reason `budget`).
- When the agent stops without calling `finish` and nothing else ended the run, the same conversation goes on with a short
  general message: at most 3 times (in each attempt), and not after two answers in a row without a tool call. No limit starts anew, and every
  tool check stays in force. When a request was declined for safety reasons at any time in the run, a stopped agent is not asked to go on, whatever it did
  in between; the run ends with that reason. (Claude Code may go on by itself, also with its fallback model.)
  `continuations` in `run.json` and `result.json` says how often it happened.
- The run gets its **own agent token** (label `hunt-<host>-<time>`) with a budget of `--max-requests` /
  `--max-minutes`. A token budget can only **tighten** the global agent policy (the tighter of the two applies; `0` =
  unlimited), never loosen it; it is set by `POST /api/agent/tokens` with `{"budget": {"max_requests", "max_duration_s",
  "max_concurrent_jobs"}}` (human only; `blackwall cage` takes `--max-requests`, `--max-minutes`, `--max-jobs`, `--label`).
  The token is revoked at exit, also on Ctrl+C.
- Output: `run.json` (target, model, limits, versions, stop reason, engine request count and [rule counts](#conduct-rules), usage, cost, duration) in the
  run directory; `work/findings.json`, `work/report.md`, `work/transcript.jsonl` (secrets redacted), `work/result.json`. `findings.json` and `report.md` list **proven** findings first and mark the
  rest as unverified candidates (`findings.json` also holds, last, the ones a human marked `false_positive`); see [Proven findings](#proven-findings). A proven finding shows what the engine reproduced, not
  that the bug is real or reportable: read its evidence and flow ids before you report it.
- `turns` counts the answers of the model, as `--max-turns` does. Until v1.1.3 it was the CLI's number, which also counts every
  tool result: the two cannot be compared.
- Exit code: `0` done, `1` error, `2` budget, `3` max turns, `4` interrupted, `125` refused before the run.

### Another model provider

By default the model is Claude, from Anthropic. `--provider` picks another service that offers the same API; today there is one:

```bash
export DEEPSEEK_API_KEY=...
blackwall hunt https://target.example/ --provider deepseek --model deepseek-flash      # or deepseek-v4-pro
```

**What the agent reads goes to that provider**: the target's answers, and sessions and personal data in them. Hunt says so at
the start. Check that your permission to test and the program's rules allow it. Claude Code also sends it a session id, a random
device id, the operating system and the path of the run's work directory.

- **Keys stay apart.** The provider's key is read from its own variable only and goes to its own address only; `ANTHROPIC_API_KEY`
  or a Claude login is never used for it, nor the other way round. An Anthropic key in `DEEPSEEK_API_KEY` is refused. As always the
  cage holds a placeholder.
- **The model gate stays on**, with the same allow-list. It takes the one model you named and sends it to the one address in
  `blackwall/providers.py`. Claude names and aliases (`sonnet`) are refused: DeepSeek would answer them with a model of its own
  choice, without a word; a known name in other letter case is refused with the right one. Every model Claude Code uses on the side is set to yours. The names the provider puts in its answers are
  in `run.json` (`model_gate.usage.answered_by`). The run does not start while `cage_allow_hosts` or TLS pass-through opens a tunnel
  to the provider; one you add during the run is not noticed. With the provider in your scope the cage warns, as for Anthropic.
- **`count_tokens`** is answered by the gate with "not found" (DeepSeek documents none); Claude Code then estimates.
- **A refusal ends the run.** No other model is asked and no new attempt starts. The run ends with `error` and says that the provider
  declined, for `stop_reason: "refusal"` and for DeepSeek's `400 Content Exists Risk`. After that `400` the gate sends nothing more in
  this run (Claude Code would try again); after a `stop_reason` refusal Claude Code asks the same model once more, as it does with
  Claude. A model that says no in its own words is not recognised.
- **The cost is an estimate**, marked so in `run.json` (`cost_kind: "estimate"`), the report and the summary. The gate counts the
  tokens the answers report and takes the highest published rate of the day (`prices` in `run.json`, with their date). An answer
  that does not report them, or reports far too few output tokens for what came, is counted high, from its size, up to its `max_tokens`
  (`model_gate.usage.answers_without_usage`); a packed answer is refused and counted with its whole `max_tokens`. So
  is a request whose answer does not come or is cut short: the provider may have written, and bill, all of it.
  Your bill is what the provider says.
- **`--max-usd` can be passed by one request.** The gate sends one request at a time, knows its cost before the next, and sends
  none once the limit is reached. One request asks for at most 64,000 output tokens (the gate refuses more; Claude Code asks for
  32,000). With a full context of 1M tokens that is at most about 0.38 USD over the limit on `deepseek-flash` and 1.57 USD on
  `deepseek-v4-pro`, usually a few cents. This rests on the provider's own numbers: only output that
  is far too low for what came is noticed. For a model without a price in `providers.py` the cost
  is `unknown`, `--max-usd` is refused, and the run has no cost limit: turns, time and the gate's request limit still hold.

**Not tried:** all this was tested with the real Claude Code against a local stand-in, not with DeepSeek itself. Not known, among
others: how well its models use the tools, whether it takes every field Claude Code sends, how it reports cached tokens, and
whether its refusals look as documented.

To add a provider, add one entry to `PROVIDERS` in `blackwall/providers.py` (address with the Anthropic Messages API, variable of the
key, prices with their date, how it words a refusal). It must take the key as `Authorization: Bearer`.

## Proven findings

An agent (a hunt, or Claude Code through the MCP server) records a finding with `record_finding`. The finding starts as a **candidate**; it becomes
**proven** only when the engine itself, not the model, replays the stored requests and the proof holds. Stored statuses: `proven`,
`candidate` (with `proof_result.reason` saying why) and `false_positive` (set by a human). A slow proof that is still running is stored as a
`candidate` with `proof_result.state: "verifying"`; `status: "verifying"` is only what `record_finding`/`verify_finding` return meanwhile.
A finding without a proof, or whose proof fails, stays a candidate and is shown as unverified. `verify_finding(id)` re-runs the stored proof.

**Retest.** After the owner fixed a proven finding, `retest_finding(id)` (or the Retest button on the Agent and approvals screen) replays the same proof
and answers `still_vulnerable`, `fixed` or `inconclusive`. `fixed` needs four things: every replay answered as its stored request did
(same status class, no error, 5xx, new 401/403, redirect to another place or truncated body); the evidence cleanly gone twice (two
exploit replays without the marker while the data owner's own view still shows it, two OAST rounds without an interaction while polling works, no delayed timing replay, two stable
differential rounds, two reads after the exploit action, two replays without the file and none of the engine's other files either, two silent looks at the page of a `script_run`, three attack rounds in which the ordinary request got its own answer); a **witness**, a request the fix does not touch (baseline, original,
control, or for `state_change` the control action and the first read) answering as it did when stored (same status, body length within 5 %, the same page once tokens and numbers are masked: at least 80 % of its pieces, same redirect target), so a 200 login or WAF page after a session
expired is not mistaken for a fix; and an answer to the payload that is a page of this site: more than half of its text was there when the finding was proven or is in the witness's answer. A filter that stops only this payload with a 200 page of its own
is therefore `inconclusive` (another payload may still work), and so is a fix that politely refuses the value with a text of its own: from outside the two look the same, look at that answer by hand. A filter that answers inside the site's own page still looks like a fix. An access-control proof or an OAST proof whose request carries a session has no request that could be the witness: its
`fixed` needs `session_from_flow_id` (on the Agent and approvals screen: the number of a History flow in the retest's *flow #* box), a fresh GET of a page only a logged-in user sees, by the same user on the same origin, whose Cookie / Authorization / CSRF headers
replace the finding's session and which is replayed as the witness, with and without its session: the two answers must differ (names are returned, never values; the session of the control
or of the data owner is refused). An access proof whose exploit carries no session uses its control, or without one the owner's own
view, as the witness. A request that still carries a CSRF / session token of the old session is `inconclusive` too: the target may have refused it for that token. Anything else is `inconclusive` with the reason; a real fix that answers 403 / 404 / 400 lands there too. The finding stays
proven; retests that sent requests are appended to its history (`list_findings` shows the newest as `last_retest`). `fixed` means only
that this proof no longer passes, not that the vulnerability class is closed.

Proof kinds (`blackwall/proof/`, full rules in [`docs/plans/proof.md`](plans/proof.md)):

| Kind | Proves |
|---|---|
| `replay_marker` | Access control / IDOR: identity A sees identity B's data. The marker is in the response of A's exploit request, not in a control request that differs only in identity, and in B's own view of its data (`owner_flow_id`, B's session) but not in that same view asked with A's session (there A sees its own data). A page that shows every caller their own data is therefore refused. The control is a third logged-in account, and the engine checks both sessions are real (the owner's view sent with the control's and with A's session must differ from it sent with no session: a junk cookie is no account); the owner's view is a plain GET; the marker was never sent to the host by the agent (nor through the agent's browser / proxy listener) and contains no value it sent there (4+ characters anywhere, a shorter written value or a word of a value as a whole word: a padded echo of text the tester wrote is no owner data). Access without a session is replayed but stays a candidate (a human confirms it: the engine cannot tell private data from a public page). With `reflection`, an XSS payload comes back unencoded in an HTML response, not in the control, and breaks out of the context it lands in (a quote counts only inside a value or JS string opened with the same quote, `<` only where a tag can start, and in the page's text only with an event handler or a `<script>`: a lone `'` in a text node, `<b>` inside `<textarea>` or a plain `<b>` in a text node stays a candidate). |
| `oast` | A fresh out-of-band label, swapped into the replayed request, produces an interaction on the running OAST session (a human must start it). |
| `timing` | A payload asking for a delay of *d* seconds, and one asking for 2*d*, are slower than a baseline replayed alongside them, the second by at least *d*/2 more than the first (a fixed delay for any odd value is not proof); the same status throughout. One query / body parameter or one cookie's value changes. Then the engine sends the bare number in place of the payload (`6` for `1' AND SLEEP(6)`): a page that waits for that has a delay setting, not a vulnerability. On an endpoint that deletes or changes a record, that number may be the id of another record. Where the delay is a bare number (`?d=3`, `slow(delay: 3)`) the agent gives a control of its own with another value changed, not the session or a token. Limits: a harmless setting that carries the number in another way (`action=slow3`, `wait 3`, `delay/3`, `3,x`, `0 days 00:00:03`) can still be proven, a payload whose number stands on a line of its own is refused, and what the agent's own control switches off is for a human to judge. |
| `differential` | Boolean-based injection only: two "true" and two "false" variants of one parameter (query, body or one cookie's value; `timing` too) give stable, distinguishable answers, and the variants are one payload whose only change is a literal comparison the engine evaluates itself (`1=1` / `1=2`, `'a'='a'` / `'a'='b'`, `7*7==49` / `7*7==50`; each true has a false twin, the four differ in at most 24 characters; each value its own literals; the original holds no comparison and each value starts with it). The engine then sends the payload again with random literals of its own (`N=N`, `N=M`; for two numbers also `N<M`, `M<N`, the same tokens in both orders), three rounds with fresh literals each: the page must follow the truth of the condition, not its characters or how many different terms it holds. Two file names, an existing vs a missing id, an empty vs a filled value or a padded payload are refused. |
| `smuggling` | Request smuggling found with `send_raw` (CL.TE, TE.CL, also with an oddly spelled `Transfer-Encoding`, and CL.0): the request sent behind the attack got the answer of a request hidden in its body, both ways round. See [below](#the-smuggling-proof). |
| `file_read` | Path traversal, local file inclusion or any other file read, also SSRF and XXE that read `file://`: the engine reads harmless system files of its own choice through the agent's request. See [below](#the-file-read-proof). |
| `script_run` | XSS that runs: the engine opens the page in an empty browser of its own, without a session, and sees its own random number called by the payload in the origin of the page, twice; the number without the payload does nothing. See [below](#the-script-run-proof). |
| `state_change` | A marker absent from reads before the exploit action, and after the control action, shows up in reads after the exploit action (without a reset flow 10 reads, so that a rotating text does not pass by chance). |

No proof kind covers, at present: a file or template include that shows no file, a read limited to one folder, LDAP injection, access without a session, and the IDOR where every logged-in user reads every record. These stay candidates with their evidence; a human confirms them. Proven does not decide everything either: data open to A by design but closed to the third account (a friend, a team, the same tenant), an endpoint that evaluates expressions by design (a calculator, a filter language) and a marker written piece by piece over several requests can still be proven; `docs/plans/proof.md` lists these limits.

Limits:

- Every proof flow must be one the agent's own token sent in this run; the flows of a proof must be the same request apart from what the kind allows.
- An agent gets at most 3 replaying verifications per finding (a human's do not count; a proven finding stays proven at the limit), one at a time per token, and at most 100 findings per token. Replays are charged to
  the token's budget, stored in History, and follow the agent policy (state-changing replays can need approval; a pending approval leaves the finding a candidate).
- A `timing` proof can take up to about two and a half minutes, a `smuggling` proof four, a `script_run` proof two; one that takes longer than ~25 s runs in the background on the engine and the finding stays a
  candidate with `proof_result.state: "verifying"` until it finishes. `blackwall hunt` waits for such a proof after the
  agent has ended, also when its turns or its money are used up (at most about four minutes, and never past `--max-minutes`) before it writes the report.
- A proof shows that this input or identity gets the result and the control does not. For access proofs the engine also requires that the
  data is shown to another identity as its own and not to the exploit identity on its own view; it still cannot tell users apart (two accounts
  of one person look like two identities) or tell whether the data is private, and whether the behaviour is a vulnerability is for a human to
  judge. Known gaps, such as a control that is a non-existent object or a read page that itself changes state, are listed in the plan.

### The smuggling proof

`{"kind": "smuggling", "flow_id": <raw flow with the attack>, "followup_flow_id": <an ordinary GET, optional>}`, for findings of the class
request smuggling only. The engine does not send the agent's hidden request. It writes its own attack and takes from the flow only the method, the
path, the `Host`, the spelling of `Content-Length` and `Transfer-Encoding`, and, if they are plain, `Content-Type`, `Accept`, `Accept-Language`, `User-Agent` and
`Connection: keep-alive`. Headers are told apart by their name. **The agent's cookies and `Authorization` are never sent**; the card names every header that is left out. Your own global headers are added as everywhere, and the card names them. The chunked body is always an empty one
of the engine's own, and the hidden request is a plain `GET` without cookies. Before it asks for approval the engine reads the finished bytes in every way the
send checks know: if any other request can be read in them, it refuses. It also refuses, with the reason: no or several `Content-Length` lines, chunk
extensions, trailers, folded lines that do not spell `Transfer-Encoding`, control characters (a vertical tab or form feed is allowed in the `Transfer-Encoding` line), a bare CR or LF, an encoded line break in a path, an attack in several writes, `Connection: close`, HTTP/2 downgrade, 0.CL.

1. **What the site normally answers.** An unknown path (four times) and the ordinary request (`GET /`, or the path of `followup_flow_id`; three times):
   the answers must be stable and their statuses different. Unstable answers end it. One exception: when they look like answers that come one to three requests late,
   which is what the agent's own attack leaves behind, the engine waits 15 s and all of them must then be right. An unknown path answered with 401, 403, 429 or
   5xx is refused: a block page would look the same.
2. **Does the server answer what is already there?** Two ordinary requests in one write must get two answers at once. So must the attack's own head with a body
   both readings agree on and one more request behind it, and an ordinary request after that its own answer. The slowest answer sets how long the engine waits before it calls
   a connection quiet (4 times that, at least 1.5 s, at most 8 s).
3. **Six attack rounds and four without the ambiguity, in a random order**, with a random number of ordinary requests in between:
   - *three times* a random path is hidden and the ordinary request follows: it must get the random path's answer (with that path's name in it, where the site's page repeats the path);
   - *three times the other way round*: the ordinary page is hidden and a random path follows: it must get the ordinary page;
   - *twice each without the ambiguity*: the request behind must get its own answer. (CL.0 has no version of the same body without the ambiguity: its control has no body.)

   The first bytes of the request behind go out alone first: an answer at that point means one server that had the hidden request already. After its answer the engine
   listens for 8 s more: a second answer means one server that was late. The attack's own request must be answered with the same kind of status as in step 2.
   Right before and right after each attack, two requests in one write must again be answered at once. No answer may take longer than half the quiet time.
   **The first thing that does not fit ends the run as a candidate; nothing is tried again.**
4. **Back to normal after every attack.** A hidden request leaves the connection behind the front end one answer behind until the server closes
   it. The engine looks with ordinary requests on new connections, with pauses of up to 30 s, and sends no further attack before the normal answers are
   back. If they do not come back, the finding says **NOT RECOVERED**.

**While it runs, other visitors of the site can get answers that belong to other requests.** The proof follows the rules of `send_raw`: the
categories `raw` and `unsafe_methods` (both "ask" by default), scope and names before every write, rate limit, budget. One approval covers the fixed
set of sends of one verification: at most 77 writes, about 60 as a rule (77 writes hold about 100 requests, and each request is charged; what is not sent is given back). The card shows each kind
of send with all its bytes and how often it goes out. The requests are in History with source `raw` and a note. It takes about 100 s where the server closes the connection
after 10 idle seconds, and is stopped after four minutes: a server that needs 30 s each time to recover may not get to the end and then stays a candidate.

What it shows is that the request behind the attack got the hidden request's answer. Usually that means two servers that disagree about where the request ends; one server that keeps the rest of a body and reads it as the next request does the same, and that is a real fault too. It does not show
that a certain page can be reached, or that other users were reached. What it can miss: a site with several back ends that answer differently, a server that slows down, a front end with many
connections to the back end, one that drops unexpected answers, a busy site where someone else gets the hidden answer, a site whose pages all need a login, a `Transfer-Encoding` spelling with
other control characters than a tab, vertical tab or form feed, a TLS name (`sni`) other than the host.

False proofs that remain possible:

- **One server that behaves differently only after a request with conflicting lengths** (or, for CL.0, after a body it ignored): it would have to hold the hidden
  request back, not react to the first bytes of the next request, and answer it when that request is complete. No check without the ambiguity can see that. A server that keeps the rest of a body for the next request comes close: there the proof is right, the fault is real, but there is no second server.
- **A server made to deceive**, which reads the body and answers as if it had been smuggled.
- **Answers that fit by chance.** Back ends that serve every page and back ends that serve none could give both answers without an attack. The random order makes it very unlikely, not impossible.

A retest runs the same steps in at most about two minutes. `fixed` needs all six attack rounds without effect, no wrong answer to any other request at any time, and the attack itself answered with the
same status as when it was stored (the engine sends no cookies: where the agent's attack had some, that can differ); a front end that now refuses it is `inconclusive`. If other requests got wrong answers, it is
`inconclusive` and may still be open. A front end with several connections to the back end, or several back ends of which one is not fixed yet, can hide the fault for the whole retest: `fixed` says so.

### The file read proof

`{"kind": "file_read", "flow_id": <request that reads a known file>, "control_flow_id": <the same request with an ordinary value, optional>}`, for
findings of the classes file read, path traversal, LFI / file inclusion, SSRF and XXE. The agent's request must read `/etc/passwd`, `/etc/group` or
`/etc/os-release` (Windows: `win.ini`, `system.ini`) and name it exactly once, in a query or body parameter, a cookie, a header or the path. The engine
replaces only the name of the file. What stands before and after it stays: `../`, `....//`, `..%252f`, `file:///`,
`php://filter/convert.base64-encode/resource=`, `%00.png`; a value packed in base64 is unpacked and packed again.

**What it reads, and nothing else:** `/etc/passwd`, `/etc/group`, `/etc/os-release`, `/usr/lib/os-release` and `/proc/sys/kernel/random/uuid`; on Windows
`win.ini`, `system.ini` and `drivers\etc\protocol`. All are short, harmless and readable by every user. No password hashes, keys, logs or
application files. The answers are in History like every replay; the finding keeps only the names of the files.

1. **A first look**, in a random order: the agent's own request, the other files, the kernel's random file, and a random name that does not exist.
2. **Two rounds**, each in a random order: the files again in another spelling of the path (`/etc/./group`, `/etc//group`), the random file again, and three
   names that do not exist: the agent's file in a random folder, and that file and the random file with random letters behind the name.

Proven when all of this holds:

- Two files at least, the agent's among them, come back **whole and each with its own structure** (a list of accounts with root as 0, a list of groups, `KEY=value`
  lines with `ID` and `NAME`), the same content every time, and **at one place of the page** (the same characters around it, the same encoding: text, HTML, JSON or base64).
- **The page reads a machine and not a list of texts.** Either `/proc/sys/kernel/random/uuid` gives a new value at each of three reads, at that same place.
  Or, where it cannot be read (some web servers send as many bytes as the size on disk says, which is 0 there), all three files come back, the accounts'
  groups are in the group list, and `/usr/lib/os-release` has the content of `/etc/os-release`. (On most distributions one is a link to the other. Some keep two different files; there, without `/proc`,
  a real read stays a candidate.) On Windows, which has no such file: all three files, also in mixed letter case
  and with a dot behind the folder name, which only Windows takes for the same path.
- The names that do not exist show no such content.
- No line of the contents was in any request the agent sent to that host, plain, encoded (URL, JSON, hex, UTF-16, base64 up to twice) or compressed: an upload that is read back
  is no file read. Of a long list about 200 lines per file are looked for.

**Refused before anything is sent**, because a file that comes from the agent's own server proves nothing about the target. The request is read with every layer of encoding taken off.

- *In front of the file* only this is accepted: `/`, `../` and its spellings (`....//`, `..;/`), a drive letter, `file:///`, `php://filter/resource=` with or without
  `convert.base64-encode`, and folder names that can be no server (`images/`, `/@fs/`, `img.v2/`, `app.js/`). `my.site/../../etc/passwd` is refused: `../` does not leave a server.
  The path may stand in quotes or a tag (`{"file": "/etc/passwd"}`, `<path>/etc/passwd</path>`). A value with a command in it (`; rm x`, `>> `, `cat /etc/passwd`) is refused, since
  the engine repeats the request many times.
- *Everywhere else in the request* (the URL's path, every other parameter whatever its name, each cookie, the other headers, the text of an XML or multipart body, `Host`) no server but the target
  may be named: a URL, `//name`, an IPv4 or IPv6 address, a number that is one (2130706433), a dotted name whose last part can be a top-level domain; in a field called host, server,
  backend, upstream, proxy, remote or endpoint any name at all. A script as the last piece of the URL's path (`download.do`, `view.pl`, `view.py`, `/cgi-bin/x.sh`), a value that is only a date (`20261230`) or only
  the time of the request in seconds (one day either way), versions (`1.2.3`), file names (`report.pdf`, `index.php`), mail addresses in a field for one, session cookies and XML namespaces pass.
- An XML entity (`SYSTEM "file:///etc/passwd"`) or an XInclude of `file:///` is accepted when the value, the body or the multipart part starts with `<`. The document may name a server
  only in a namespace, a `schemaLocation` or a public DTD of a short list (www.w3.org and the like); a link in it is refused.

In doubt it refuses, and the agent can send the request without the value. That costs real reads where the value is needed: a number between 16777216 and 4294967295 (a user or order
number), a version with four parts, a name like `john.smith` or `com.acme.Report`, a JSON-RPC body (`"method": "file.read"`), some signed session cookies, a mail address in a field called otherwise.

At most 22 requests, 17 or 18 as a rule; what is not sent is given back. They follow the agent policy like the agent's own request: a method that changes data or a path sent
byte for byte asks first, and the card says for each request which file it reads.

What it shows is that the request reads files of the target's machine (or container) that the sender names. It does **not** show:

- **that this is a fault.** An administrator's file manager or a log viewer may do that by design. Severity and impact are for a human.
- that files with secrets can be read, that an included file is run, or, for SSRF, that other addresses can be reached.

What it can miss (a candidate, a human confirms): a read limited to one folder or to files with a fixed ending, a filter that lets only one of the files through, a server without `/proc`
content and without a `/usr/lib/os-release` that is the same as `/etc/os-release` (some minimal images and distributions, macOS, BSD), a server that cuts its answer short for a file that does not exist, a page that shows only part of the file or puts it at another place each time, content written another way
(hex, compressed, one line per table row), blind reads, a file name in an encoding the engine does not know. The Windows part was tested against a stand-in only, not a real Windows machine.

False proofs that remain possible:

- **A site made to deceive** (a honeypot, a training site with an invented file system) that resolves paths, knows which names do not exist and makes up a new random value at each
  read, or keeps the whole set of files that fit together. From outside it is the same as a real one. A sandbox with its own copy of these files is really read; that nothing of value is in it, the
  proof does not say.
- **The agent's own server, named where the check does not see it:** stored on the target by an earlier request, or in this request in the name of a parameter, inside base64 or a signed token, in
  `User-Agent`, `Accept` or `Sec-*`, as a short number without a port (`10.1`) outside the path, as the last piece of the URL's path when it is
  spelled like a script (`/proxy/files.pl?f=`), as an address that written as one number is a date or the time of the request, as a name of one word (`files`) in a field that is not called host or the like or as a folder in front of the file
  (only a machine of the target's own network can have such a name), as the domain of a mail address in a mail field, or as a name with an ending the check takes for a file (`.php`, `.json`).
- **The agent's own text brought in another way:** inside an uploaded archive, in pieces shorter than a line, encoded in a way not listed above, through another host, or by a command that runs on the target.

`fixed` in a retest needs: the agent's request answered with the same kind of status as when it was stored, twice without the file and without any trace of one (a single `root` line, a table or list of the accounts, base64, hex: then it is `inconclusive`; what the control request's stored answer and its new one both show the same way does not count); none of the engine's other files either; no 401, 403, 429 or
5xx; a witness, the control request (or, without one, a session flow) answering as before; and answers in the site's own words: text of the page as it was, or what the site said during the proof about names that do not exist. A filter's block page with
status 200 is `inconclusive`, and so is a bare "not found" text when History no longer holds the requests of the proof. Without a witness it is `inconclusive`.

### The script run proof

For findings of the class XSS. The engine opens the page in a browser of its own and must see the payload run; what the agent says or saw in its
own page counts for nothing.

- Reflected or DOM: `{"kind": "script_run", "flow_id": <GET with the payload in its query or path>, "number": 31337}`; for a payload behind the
  `#` also `"fragment": "<the text>"`, and `flow_id` is the page.
- Stored: `flow_id` is the request that stores the payload (a form, JSON or multipart field, the URL or a header), `"view_flow_id"` the GET of the page that shows it.

The payload calls `alert`, `confirm` or `prompt` with a plain number that stands once in the request (`<img src=x onerror=alert(31337)>`).

1. The engine puts a random number of its own in that place, as a JavaScript literal with a separator (`0x3f_9ac21`), and waits for a call with the
   **decimal** value. The page gets the literal only. `Number()` and `parseInt` do not read it: a script of the page that copies what it finds in the address never says the decimal.
2. **Every look is a new, empty browser** without a window, a cookie or a login. While a global header carries an identity (`Cookie`, or a name with
   `auth`, `token`, `key`, `jwt` or `session` in it), nothing is opened and nothing is proven, because each request would carry it; a researcher's header such as `X-Bug-Bounty` does not matter, and a login
   under another name (or an address that the site trusts, in `X-Forwarded-For`) is not recognised. The browser has the rules of
   [headless pages](#pages-in-the-headless-browser). Its requests are only reads (`GET`, `HEAD`, `OPTIONS`) and go only to the host of the finding. Nothing is clicked, and only an `http(s)` address is opened.
3. **Two controls**, in a random order: the number alone, and the payload without its punctuation. Neither may make the call, and at least one must be answered like the payload: same kind of status, and
   its number comes back where the payload's does (always for a stored one). A server that refuses both controls, also with status 200, leaves nothing to compare: a payload written into the text of a
   GraphQL query breaks both, so send it in `variables`.
4. **A second round** with another number, to show that the payload did not run because of what the engine refuses to send. The engine knows what it had not sent and what had
   failed before the call, whether it had kept the page waiting for its rate limit for more than a second in all, and whether an answer had begun more than a second before that the page gets only at its end (a stream).
   - Nothing of that came before the call: in the second round, what the engine does not send stays without any answer.
   - Something did (a script, stylesheet or picture of another host, a `POST`, a WebSocket, WebTransport or WebRTC connection, a stream): in the second round pictures of other hosts load and the engine adds a `Content-Security-Policy` under which **only the
     payload's own script runs**: whole `<script>` texts and `on...` handlers in the page's own markup that are, as they stand, a piece of what the finding's request sent. No
     script of the page runs, so no fallback, timer or error handler of the page can be the reason. Without the call the finding is a candidate, and the reason names the request.
5. The call counts only when the document itself and the browser both name **the origin of the page**. A sandboxed frame, a frame of another host or port and a page under
   `Content-Security-Policy: sandbox` have another one.

| | Proven | Stays a candidate |
|---|---|---|
| Reflected | payload in the query or path of a `GET` that needs no login | in a `POST` answer, a header or a cookie (self-XSS unless somebody else can send it) |
| DOM | from the query, path or fragment, on load or shortly after | from `postMessage`, storage, `window.name`, a referrer, or after a click or typing |
| Stored | on a page that a visitor without a session gets | on a page that needs a login, or in a review by a person |

When the payload does not run without a session and the flow has cookies, the engine looks once more with them. If it runs then, the finding stays a candidate and says so
(`with_session`): whether anybody but the sender gets that page, the engine cannot tell. Also candidates: on a page that asks for something the engine does not send, DOM XSS and a payload inside a script or handler of the page itself (`var q = "..."`), when they run after that request, and there also
payloads in a `javascript:` address, a frame, or the `onload` of a picture. For a payload in a string of a script,
`</script><img src=x onerror=alert(31337)>` can be proven there and `'-alert(31337)-'` cannot. The rate limit counts as well: at the default 10 requests per second, DOM XSS on a page that loads more than about
ten files of its own first stays a candidate. Also: payloads that hide the number (`atob`, `fromCharCode`, backticks, quotes),
a page that replaces `alert`, one that is blank without WebSocket or without a `POST` of its own, one whose load never ends without files of other hosts (when the payload waits for it), and sites that block a headless browser.

**Cost:** four pages, one more with a session, and four stored texts for a stored XSS; these are on the approval card. What the page loads is judged and charged request by request. At most 130 seconds.
The stored texts stay on the target: harmless calls with a number, but any visitor of that page sees the box. Use a test site or an object of your own.

**What it does not show, and false proofs that remain possible:**

- **that this is a fault**: a page builder or a code playground runs its users' scripts by design. Severity and impact are for a human.
- **which input is at fault**, when the agent has already stored a working script on that page: such a script could read and run the text of another field. The site
  does run foreign script then, but the finding may name the wrong field.
- **a site made to deceive**, with code that reads this kind of number itself and calls `alert`.
- A server that takes the sender's IP address for a login shows the engine what it shows nobody else.
- **a short timer beside a stream**: a page that waits less than a second for the first piece of a stream (server-sent events, a long `fetch`) of its own host and then writes the payload runs it here, where the piece comes only with
  the end, and not for a visitor. A shorter limit would leave DOM XSS unproven on every page that keeps such a stream open.

`fixed` in a retest needs no call in two rounds (each waits ten seconds), and a page that loads as it did when the finding was proven. The engine keeps that with the proof: which of the page's own requests got no good answer, in which
answers the number and the whole payload came back and how often, which documents opened, and how often the page showed the number. So:

- the page is answered with the same kind of status, and what was on the stored page is still there (80 % of its pieces; more may have come, as on a list that grows);
- every request of the page to its own host is answered with `2xx`, except for what already failed at the proof (a script that is always `404`, a `POST` or beacon, which a proof never sends, an endless stream).
  Requests are told apart by their path without ids and by the names and plain words of their query (`/ajax?action=search&q={text}`); where one of several such requests got a good answer, one must again;
- the page leads to the same documents (redirects and frames), so a login page behind a redirect is no fix;
- **the payload's number comes back** wherever a number did, and as often: in the page, in an answer of its API, and in the page as the browser shows it. A block page, a refusal with status 200 and a list on which nothing was stored are no fix, also when a search box
  or a login link still repeats the number;
- **the payload comes back whole** where it did, as it is or escaped (HTML, JSON, a string of a script, an address). A filter that only takes `<script>` or `onerror=` out is no fix.

Otherwise it is `inconclusive`, with the reason. That includes a real fix that **removes the payload or a part of it** (a sanitizer, or a check that refuses it): from outside it looks like a filter that stops this payload only, so a human
looks at the page. Also inconclusive: a payload whose number the page never showed (it went to `eval`, `setTimeout` or a `javascript:` address), a page that sends a `POST` to its own host for the first time only seconds after it has loaded, one whose own text the fix changes too, when it has little of it, and one that wants more than 80 requests, which can never be `fixed`.

A wrong `fixed` remains possible; look at the page by hand when it matters. A `Content-Security-Policy` that was added, with the payload still in the page as it was, counts as a fix: this payload no longer runs, but one that the policy allows may. A filter in a script of the page
that takes a part of the payload out (DOM XSS) is not told from a fix. A payload that now runs later than about ten seconds after the page is quiet (a timer that was made longer) is not seen.

## What it does not do

- **It does not get past bot checks covertly.** Bot-check cookies (`cf_clearance`, `__cf_bm`, `datadome`, `_px*`, `_abck`, ...) are never handed to the agent browser or to `send_request`, and nothing hides the agent window's automation. If a site challenges the agent, the agent stops there; a human logs in in the normal browser window and the agent continues from that session.
- **It does not solve captchas.** Passwords, captchas and mail codes are typed by the user in the visible agent window. Out-of-scope captcha and SSO hosts are blocked for the agent unless you add them to Project → Network → TLS pass-through.
- **It is not a load or denial-of-service tester.** Automated tools (Intruder, scanners, crawler, content discovery, Param Miner, the authorization tester) share a per-host rate limit (default 10 requests/s), and an agent's engine calls are charged to its request budget. Repeater, Race and your own browsing are not rate-limited: they send exactly what you ask for. An agent's race keeps to the limit as a whole: it waits for one slot per request, then sends them together, and is refused when that would take more than 45 seconds. An agent's raw send waits the same way, for as many slots as requests can be read in it.
- **It does not leave the scope for an agent.** An agent without a defined scope sends nothing; out-of-scope hosts, Blackwall itself and internal addresses are refused, and `blackwall hunt` never widens the scope. For your own traffic in the UI the scope applies once you turn it on (with scope off, the proxy and the manual tools send where you point them; the scanners need a scope).
- **It does not decide that a finding is real.** `proven` means the engine reproduced the proof; `fixed` after a retest means only that this proof no longer passes. Impact, ownership of the data and whether to report are for a human.
