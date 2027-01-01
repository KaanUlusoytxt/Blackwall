# Architecture

For someone who wants to change the code or judge how it is built. What the features do is in [Features](features.md);
the rules of each proof kind are in [plans/proof.md](plans/proof.md).

## Core and supporting parts

**The core** is an AI agent working on a web target through an engine that holds it to limits. Four things are decided by
code in the engine, not by the model:

| Decision | Where |
|---|---|
| Scope: which host may be contacted | `config.py`, `netguard.py`, `hostguard.py` |
| Budget and approval: how much, and what a human must agree to | `agentpolicy/` |
| Cage: no network except through Blackwall, for an agent with a shell | `cage.py` |
| Proof: whether a reported finding counts as proven | `proof/` |

**Supporting parts** give the core something to work with, or let a human do the same work by hand:

- **Proxy** (`addon.py`): records traffic into History, which the agent reads and proofs replay.
- **Request tools** (Repeater, Intruder, Raw / Race, authorization tester): the send paths. The agent and the UI use the same
  ones. The agent's proofs are replays through the Repeater, so that path belongs to both groups.
- **Scanners** (`active.py`, `passive.py`, `domscan.py`, `paramminer.py`): started from the UI. The active scanner, DOM
  scanner and Param Miner are not open to an agent token; an agent does its own testing with the request tools.
- **MCP server** (`mcp_server.py`, `mcp_tools/`): the agent's way in. It is a client of the engine and holds no authority.
- **Hunt** (`hunt.py`, `hunt_agent.py`): starts one unattended agent in the cage, with the MCP server as its tool set.
- **Web UI and desktop window** (`web/static/`, `desktop.py`): for the human, who also decides approvals here.

The scope of the project is wide for its size. When a change to a supporting part and a guarantee of the core conflict, the
guarantee wins; `tests/test_agent_containment.py` must keep passing as it is.

## Processes and data flow

Blackwall runs as two processes, started by `launch.py`: `mitmdump` with `addon.py`, and the engine (FastAPI under uvicorn;
the desktop window shares its process). They do not call each other: they share the SQLite database (WAL mode, `db.py`) and the config file, which each re-reads
when it changes (`config.load`). The MCP server and a caged agent are further processes that talk to the engine over HTTP.

```mermaid
flowchart LR
    B[Your browser] -->|:8080| P[Proxy process<br/>addon.py]
    AB[Agent browser,<br/>caged agent] -->|:8081, strict scope| P
    M[AI agent] --> MCP[MCP server<br/>mcp_tools/]
    MCP -->|HTTP, agent token| G[Engine request guard<br/>web/app.py]
    UI[Web UI, human token] --> G
    G -->|human| R
    G -->|agent| POL[agentpolicy.handle<br/>budget, approval, audit]
    POL --> R[Route modules<br/>web/*_routes.py]
    R -->|send paths, netguard and hostguard for agents| T[Target]
    P --> T
    R <--> DB[(SQLite<br/>History, findings, audit)]
    P --> DB
```

**A captured request**

1. The client connects to one of two listeners. The port decides whose traffic it is (`addon.is_agent_flow`); no header does.
2. `addon.request` checks the scope. On the agent listener the scope is strict, every addressed name is judged, and
   `DELETE` / `PUT` / `PATCH` are refused when the policy says `deny` or `ask`. A refused request gets a 403 and a `blocked`
   row in History.
3. Global headers, Match & Replace and plugins are applied. For an agent the names are then judged again. Intercept may hold it.
4. `addon.response` does the same for the answer and writes the pair with `db.insert_flow`.
5. In the engine, `_passive_loop` (`web/app.py`) picks up new rows and runs `passive.py` on them. This sends nothing.

**An agent request** (`send_request` as the example)

1. The MCP tool checks its own allow-list (`BLACKWALL_ALLOWED_HOSTS`) and calls `POST /api/repeater/send` with the agent token.
   This check is an extra stop in front of the engine, not the protection itself.
2. `_guard` in `web/app.py` checks the Host and Origin headers and the token (`security.py`), asks `agentpolicy.classify`
   whether the caller is an agent, and sets `netguard.agent_ctx`. That flag follows the call into tasks and threads.
3. `agentpolicy.handle` refuses any endpoint not listed in `_ROUTES`. It validates the body with the endpoint's own model,
   builds the concrete requests to get the cost, then answers "over budget", "waiting for approval" or "denied", or charges
   the cost, writes the audit row and lets the call through.
4. The endpoint checks the scope again (`web/common.py`), on every redirect hop too. `session.py` and `httpsend.py` build and
   send the request. At connect time `netguard` checks the address actually dialled and `hostguard` the names the request
   addresses.
5. The exchange is stored in History with the token as its owner. That ownership is what later lets it serve as proof.

**A finding**: `record_finding` stores it as a candidate. `web/agent_routes.py` runs the static checks (`proof/checks.py`),
charges the replays (`agentpolicy.charge_verification`), and `proof.run` sends the stored requests again through the Repeater's
endpoint function. Only a passed run sets `proven`.

Not on this path: traffic of the agent browser and of a caged agent's own HTTP client goes through the agent listener. It is
held to the scope and recorded, but not charged to the budget and not written to the audit log.

## Module map

Paths are under `blackwall/`.

**Limits (the core)**

| Module | What it holds |
|---|---|
| `config.py` | Scope matching and the stored settings; one spelling per host name |
| `netguard.py` | Agent traffic: the address dialled at connect time; Blackwall itself is never a target |
| `hostguard.py` | Agent traffic: `Host`, request line, `:authority` and SNI |
| `security.py` | Local API: Host / Origin checks, human and agent tokens, login secret |
| `agentpolicy/` | Which endpoints an agent may call; cost, budget, approval, audit, password masking (its modules are listed below) |
| `approvalview.py` | The requests of a pending approval as the human sees them (header values, body), secrets masked |
| `cage.py` | Namespaces, read-only file system and the relays of `blackwall cage` |
| `cage_model.py` | Takes the Anthropic credentials out of what the caged command gets (environment, home files) |
| `model_gate.py` | The caged command's only way to the model API: runs in the launcher, checks each request, adds the real key |
| `providers.py` | Model providers other than Anthropic for `blackwall hunt`: address, key variable, prices |
| `hunt.py`, `hunt_agent.py` | Launcher outside the cage; agent runner, tool list and prompt inside it |
| `hunt_login.py` | In the engine: is an account lent to a hunt (`--session`) logged in? |

**Agent policy (`agentpolicy/`)**: every `/api` call of an agent goes through `gate.handle`

| Module | What it holds |
|---|---|
| `base.py` | Categories, defaults, the `agent_policy` config key |
| `routes.py` | The endpoints an agent may call; anything else is refused |
| `runs.py` | Who is calling; the budget and the jobs of each agent token |
| `accounts.py` | The sessions a hunt may use, held per token: added to its requests, renewed, and taken out of every answer to it |
| `conduct.py` | Passwords and codes a request tries, internal addresses it hands to the target, a POST that deletes |
| `account.py` | What a request does to the account of the session it carries (logout, password, e-mail, two-step login, closing it), from the words in it |
| `facts.py` | One concrete request as the human reads it, and whether it counts as state-changing |
| `send_plan.py`, `authz_plan.py`, `discovery.py` | Cost and approval text per tool, from the requests the engine will send |
| `describing.py` | `describe`: what a call would do, whatever the tool |
| `gate.py` | `_decide` (allowed, pending, denied, over the budget) and `handle` |
| `approvals.py`, `audit.py` | Pending approvals and the human's decision; the audit log |
| `charging.py` | Proof replays and the extra requests of a call |
| `masking.py` | Secrets kept out of the audit log and out of what an agent reads |

**Proof (`proof/`)**

| Module | What it holds |
|---|---|
| `__init__.py` | Facade: re-exports, defines nothing |
| `base.py`, `spec.py` | Limits and kinds; the fields of a proof and how often each flow is replayed |
| `flows.py`, `markers.py`, `boolean.py` | How stored requests differ; whether the tester wrote the marker; the boolean payload |
| `checks.py` | Static rules, before anything is sent |
| `planning.py`, `replay.py`, `slots.py` | Requests and cost; sending and comparing; concurrency |
| `kinds.py`, `retesting.py` | One function per kind and `run`; replay after a fix |
| `smuggling.py`, `smuggle_run.py` | The `smuggling` kind: the bytes it sends and their cost; the run |
| `fileread.py`, `fileread_local.py`, `fileread_run.py` | The `file_read` kind: the files, the requests and what the files look like; whether the request can bring them from another server; the run |
| `scriptrun.py`, `scriptrun_run.py` | The `script_run` kind: the requests with the engine's number and the controls; the looks at the page in a headless browser |
| `store.py` | The `agent_findings` table |

**Engine API (`web/`)**

| Module | What it holds |
|---|---|
| `app.py` | Includes the routers; startup, request guard, passive loop, login, error texts, `AGENT_MODELS`, job hooks. Also a facade |
| `common.py` | Scope gates and read rules shared by the route modules |
| `agent_routes.py` | Tokens, policy, approvals, audit, findings |
| `repeater_routes.py`, `intruder_routes.py`, `raw_routes.py`, `authz_routes.py` | The request tools |
| `scan_routes.py`, `target_routes.py`, `tool_routes.py`, `oast_routes.py` | Scanner; crawl and discovery; recon, DOM scan, Param Miner and the list of the user's running jobs; OAST |
| `browse_routes.py` | `browse_page`: one page in the headless browser; how each of its requests is judged and sent |
| `traffic_routes.py`, `browser_routes.py`, `toolbox_routes.py` | History, WebSocket and Intercept; both browsers; decoder, JWT, PoC |
| `settings_routes.py`, `project_routes.py` | Scope and other settings; projects, export, report |

**MCP (`mcp_server.py` is the entry point and a facade; the tools are in `mcp_tools/`)**

| Module | What it holds |
|---|---|
| `app.py`, `engine.py`, `render.py` | Server object; client of the engine and the allow-list; what the agent sees of traffic |
| `targetwatch.py` | Whether the target of a hunt still answers |
| `history.py`, `send.py`, `intruder.py`, `authz.py`, `crafting.py`, `findings.py`, `browser.py`, `discovery.py` | The tools, by subject |

**Sending, capturing, scanning, storing**

| Module | What it holds |
|---|---|
| `httpsend.py`, `session.py`, `ratelimit.py` | Shared send path; cookie jar, macros, session rules; per-host rate |
| `raw.py`, `rawrequest.py`, `wsclient.py` | Raw sockets, HTTP/2 frames and race; verbatim HTTP/1.1; WebSocket Repeater |
| `payloads.py`, `regexcost.py`, `tools.py`, `serialized.py`, `compare.py`, `pocgen.py`, `mcpclient.py` | Payload lists and time-limited regex matching; what a regex costs to compile; decoder and JWT; serialized objects as text, never loaded; diff; PoC pages; MCP discovery |
| `addon.py`, `mitmfix.py`, `intercept.py`, `matchreplace.py`, `netcfg.py`, `dommon.py` | mitmproxy hooks; corrections to mitmproxy itself; Intercept; rewrite rules; proxy network settings; DOM monitor |
| `active.py`, `passive.py`, `domscan.py`, `paramminer.py`, `authz.py` | The scanners and the authorization tester |
| `htmlread.py` | Where in a page an echo lands (HTML tokenizer states, JS strings); for the active scanner and the reflection proof |
| `target.py`, `jscrawl.py`, `recon.py`, `coverage.py` | Site map, crawler and discovery; browser crawl; subdomains and probe; coverage |
| `oast.py`, `collaborator.py` | Out-of-band clients |
| `browser.py`, `agentbrowser.py`, `headless.py`, `cdp.py` | Starting Chromium; the shared agent window; a throw-away headless page without a network; DevTools protocol |
| `db.py`, `paths.py`, `project.py` | SQLite; data directory; projects and report |
| `h1scope.py`, `h1report.py` | Scope import and report draft for bug bounty programs |
| `plugins.py`, `plugin_api.py` | Plugin loading; what a plugin imports |
| `cli.py`, `launch.py`, `desktop.py` | Command line; starting both processes; desktop window |

## Dependency direction

The intended direction is downwards:

```
mcp_tools ──HTTP──▶ web/app.py ─▶ web/*_routes.py ─▶ web/common.py ─▶ tools and scanners ─▶ session, httpsend, raw ─▶ config, db, paths
```

Between processes the only link is HTTP, the database or the config file. `mcp_tools` does import some library modules
(host matching, masking, limits), never the web app.

**Where the direction is broken, on purpose or by history:** `agentpolicy/`, four modules of `proof/` and
`web/agent_routes.py` need the engine's own request plan and send function, so they import `web.app` inside functions.
`config.py`, `netguard.py`, `hostguard.py` and `agentpolicy/` also refer to each other, partly through such late imports.
These cycles work, but a module here cannot be understood or tested entirely alone.

**Facades.** `blackwall.agentpolicy`, `blackwall.proof`, `blackwall.web.app` and `blackwall.mcp_server` keep the names they had as
single files. A name replaced on a facade changes nothing in the module that uses it, so a test must patch that module.

`tests/test_module_boundaries.py` guards what would otherwise break without an error:

- Every agent endpoint with a body has its model in `AGENT_MODELS`, and it is the endpoint's own. Without it the policy would
  read an unvalidated body.
- Every route in `agentpolicy._ROUTES` exists in the app, and every `*_routes.py` router is included.
- No route module imports `web.app` at import time; no MCP module imports `mcp_server`.
- The app and its route modules share the same job tables, so revoking a token reaches running jobs.
- The MCP tools have fixed names in a fixed order.
- No test patches a facade, except the few names of `agentpolicy` that other code reads there when it runs.

It does not check the whole direction above: nothing stops a new import from a low module to a high one.

## Trust boundaries

Not trusted: the target's answers, the model, everything in the cage, other local web pages, and the agent's text in a finding.

| Question | Decided by | Not decided by |
|---|---|---|
| Is this caller an agent? | `security.principal` and `agentpolicy.classify`: the token and run header; the listener port in the proxy | Anything the agent claims |
| May this host be contacted? | `config.host_in_strict_scope` for agents, then `netguard` and `hostguard` right before sending | The MCP allow-list alone |
| May this call run now? | `agentpolicy._decide` | The MCP server, the prompt |
| Who approves? | A human call to `web/agent_routes.py`; those endpoints are not in `_ROUTES` | The agent token |
| Can the process bypass the proxy? | `cage.py` (kernel namespaces) | Proxy environment variables |
| What may the cage send to the model API? | `model_gate.check_request`, outside the cage | The agent's own tool settings |
| Is a finding proven? | `proof.run` through `web/agent_routes.py` | The model; `record_finding` has no status argument |

What these boundaries do not cover:

- The agent token limits whoever uses it. A local program that reads the human token file is a human to the engine; keeping an
  agent with a shell away from that file is the cage's job.
- Without the cage, an agent with its own shell can reach the network directly.
- Plugins are Python code run inside the proxy and the engine, with their full rights.
- `proven` means the replay behaved as the kind requires. It is not a judgement on impact.

## Where to add things

**An API route.** Add it to the fitting `web/*_routes.py`. A new file needs a `router` and an `include_router` line in
`web/app.py`. Call `_require_scope` before sending, and send through `session.py` / `httpsend.py` or `raw.py` so the guards apply.
Agents cannot reach it, which is the safe default.

**An agent-callable route.** Also add it to `agentpolicy._ROUTES`, its body model to `AGENT_MODELS`, and its cost and categories to
`agentpolicy._describe`. The last step has no guard: a tool that `_describe` does not know costs 0. A background job also goes
into `_JOB_TOOLS`. Add a case to `tests/test_agent_containment.py`.

**An MCP tool.** Write it in the fitting `mcp_tools/` module with `@mcp.tool()`; call `engine._require_allowed` through the module,
not a copied name. Add the name to `MCP_TOOLS` in `tests/test_module_boundaries.py`, to the table in `docs/mcp.md`, and to either
`HUNT_BLACKWALL_TOOLS` or `HUNT_DROPPED_BLACKWALL_TOOLS` in `hunt_agent.py` (a test requires one of them).

**An active scanner check.** In `active.py`: the issue text in `passive.CATALOG.update`, a `check_<name>(c, ip)` function, and the name in
`CHECKS` and `CHECK_FUNCS`. A time-based part goes into `TIME_CHECK_FUNCS`, which runs one request at a time. Add the checkbox in
`web/static/index.html`. Test it with a vulnerable case and a look-alike that must stay silent. A check that sends nothing belongs in `passive.py`.

**A proof kind.** `KINDS` in `proof/base.py`; fields, replay order and time cap in `spec.py`; static rules in `checks.py`; cost and
approval text in `planning.py`; the function and its `_RUN` entry in `kinds.py`; "gone" and witness rules in `retesting.py`. Then
the text the agent reads (`mcp_tools/findings.py`, `hunt_agent.py`) and `docs/plans/proof.md`. The hard part is the
control: write down which harmless page would pass before writing the check, and make that page a test.

## Large modules and functions

Counted on 2026-12-24. Splitting `proof.py`, `web/app.py`, `mcp_server.py` and `agentpolicy.py` moved code; it did not shorten
functions, and it left these as they were:

| Module | Lines | | Function | Lines |
|---|---|---|---|---|
| `web/static/app.js` | about 5400 | | `authz.py` `test_request` | 270 |
| `active.py` | 2383 | | `web/intruder_routes.py` `_attack` | 244 |
| `cage.py` | 1790 | | `mcp_tools/send.py` `send_request` | 233 |
| `raw.py` | 1363 | | `mcp_tools/authz.py` `run_authz` | 222 |
| `authz.py` | 1325 | | `domscan.py` `scan` | 196 |
| `agentbrowser.py` | 1242 | | `passive.py` `check_flow` | 189 |
| `addon.py` | 1222 | | `cage_model.py` `prepare` | 188 |
| `db.py` | 1180 | | `mcp_tools/intruder.py` `run_intruder` | 174 |
| `model_gate.py` | 1008 | | `mcp_tools/findings.py` `record_finding` | 173 |

The lengths include docstrings; in `mcp_tools/` much of a function is the tool description the model reads.
The UI is one plain JavaScript file without a build step; few of its functions are run by a test (`tests/test_ui_*.py`).
