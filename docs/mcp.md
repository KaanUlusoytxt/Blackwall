# MCP server: use Blackwall from Claude and other AI agents

Set up an agent, then see what each tool does. What an agent may do is in [Agent safety](agent-safety.md); Claude Desktop, the HTTP transport and troubleshooting are in [MCP_README.md](../MCP_README.md).

## Connect an AI agent (Claude Code)

The MCP server (`blackwall-mcp`, or `mcp_server.py` in a checkout) is a thin client of the **running** engine, so start Blackwall first and define a scope that holds your target. Then register the server with Claude Code, for example in the project's `.mcp.json`:

```json
{
  "mcpServers": {
    "blackwall": {
      "command": "blackwall-mcp",
      "env": { "BLACKWALL_ALLOWED_HOSTS": "@scope" }
    }
  }
}
```

or with `claude mcp add blackwall --env BLACKWALL_ALLOWED_HOSTS=@scope -- blackwall-mcp`. From a checkout, use the venv's Python and the file instead: `"command": "/ABSOLUTE/PATH/TO/Blackwall/.venv/bin/python", "args": ["/ABSOLUTE/PATH/TO/Blackwall/mcp_server.py"]`.

`BLACKWALL_ALLOWED_HOSTS` is the MCP server's own allow-list: unset or empty, every tool that sends to a target refuses; `@scope` follows the engine's scope at every call; a list such as `"*.web-security-academy.net"` pins it. The engine's strict scope applies on top. The server authenticates with the engine's agent token from the data directory (set the same `BLACKWALL_DB` / `BLACKWALL_HOME` as the engine if you moved it) and sends a run id, so every call goes through the [agent policy](agent-safety.md#agent-policy). Set `BLACKWALL_URL` when the engine's UI is not on `http://127.0.0.1:8000`. Claude Desktop, the HTTP transport and troubleshooting are in **[MCP_README.md](../MCP_README.md)**; to run the agent with no network of its own, see [Agent cage](agent-safety.md#agent-cage).

## Tools

Blackwall is also an [MCP](https://modelcontextprotocol.io/) (Model Context
Protocol) server (`blackwall-mcp`, or [`mcp_server.py`](../mcp_server.py) from a checkout), so an AI assistant — **Claude
Code**, **Claude Desktop**, or any MCP client — can drive Blackwall's tools as
first-class tool calls and help you work a target end to end:

| Tool | What it does |
|------|--------------|
| `get_agent_status` | Your run's budget usage, approvals and policy, as enforced by the engine (see [Agent policy](agent-safety.md#agent-policy)). |
| `get_history` | Compact rows of captured HTTP traffic, newest first, filtered by text, host, method, source, `after_id` or `exclude`. |
| `get_flow` | The full request and response of one History entry, or only the `parts` you ask for. Set-Cookie values are shown as `«N chars»` unless `reveal_set_cookie=True`. |
| `get_ws_messages` | Captured WebSocket connections, or the messages of one connection (read-only, no injection). |
| `get_coverage` | Endpoints seen in History and the kinds of test requests sent to each; it says what was *sent*, not that an endpoint is free of a bug class. |
| `get_sitemap` | The site map: hosts, then one host's requested paths and links seen but not yet requested (sends nothing). |
| `send_request` | Send one request (Repeater) and return the response; `session_from_flow_id` borrows a History flow's session headers (in a hunt a typed `Cookie` goes next to them, name by name); `response_headers` = `"all"` (default) / `"none"` / a list of names (case-insensitive) trims the returned headers and says how many were left out (`headers_omitted`); Set-Cookie values are shown as `«N chars»` unless `reveal_set_cookie=True`. |
| `run_intruder` | Replay a `§...§`-marked raw request with payload sets and return the (summarised) result table. In a hunt `session_from_flow_id` sends each request with an account's session. |
| `run_race` | Send up to 30 requests to one scheme, host and port at the same moment: one request `copies` times, or different `requests` once each, over HTTP/1.1 (last byte) or HTTP/2 (`http_version="2"`, single packet). Returns the answers by status and length, up to 5 of them in full and a History `flow_id` per request. Waits for a human's approval by default (`race`). |
| `send_raw` | Send exact bytes (`data`, or `data_base64`) on one HTTP/1.1 connection, for request smuggling and header ambiguity; a list is several writes, with `wait_for_answers` each after the answer before. At most 5 writes and 16384 bytes. **On a site with other users it can disturb their requests.** Every request that can be read in the bytes is judged and charged ([rules](agent-safety.md#raw-bytes)). Waits for a human's approval by default (`raw`), who sees all bytes. A finding from it is proven with the [`smuggling`](agent-safety.md#the-smuggling-proof) proof. |
| `run_authz` | Autorize-style access-control test: replay recorded flows with another user's session, without credentials, or with swapped ids. A host-wide run (`host` / `path_prefix`, no `flow_ids`) does **not** replay state-changing requests (anything but GET/HEAD/OPTIONS) by default: they are listed as skipped (`summary.skipped_writes`); name them with `flow_ids` or pass `replay_writes=True`. Per endpoint it takes the newest request made with another session than the low one; a request the low session made itself is not compared with itself, and the same answer to one it probably made (same session cookie, or a refreshed token of the same user) is "unknown". A state-changing replay that gets a non-refusal 2xx as another identity is flagged (`state_changed_as_low`, `summary.low_writes_2xx`, a one-line `warning` on top): it may have changed the target. `low_member_of` (`{id: role}`) declares the organisations and projects the low account belongs to: a read of one that comes back the same is "unknown", not an issue (`summary.member_reads`); a short or plain id is written with its collection (`orgs/7`); writes, ids that were not declared and access without a session are judged as before. The UI's Authz screen replays as before and marks such rows with ⚠ and the note. |
| `get_authz_job` | The current result of a `run_authz` job. |
| `crawl` | Plain HTTP crawler (no browser): breadth-first over same-host GET links, within limits the engine enforces for agents. In a hunt `session_from_flow_id` crawls with an account's session. |
| `discover_content` | Content discovery (like dirb / ffuf) with a built-in wordlist (`common`, 181 words, or `large`, 799 words, common's included) plus at most 200 extra words, soft-404 filtered. Each word is one request and each extension costs the list once more; at most 2000 tries, and over 1000 requests need an approval by default. Like `crawl` it returns 50 rows unless `max_items` asks for more, the rare answers first. `session_from_flow_id` as in `crawl`. |
| `get_target_job` | The current result of a `crawl` / `discover_content` job (sends nothing); `wait_s` (up to 45) waits for its end. |
| `cancel_target_job` | Stop a running `crawl` / `discover_content` job that your token started. |
| `find_subdomains` | Passive subdomain discovery from crt.sh and HackerTarget; the target is not contacted. Only a domain the scope names (a host entry, or the root of a `*.domain` entry). |
| `probe_hosts` | One `GET /` per host (httpx-like): status, server, title, Location (and the final `url` after a followed redirect), through scope, rate limit and History. |
| `get_probe_job` | The current result of a `probe_hosts` job (sends nothing; use it instead of calling `probe_hosts` again). |
| `exploit_server` | Drive a PortSwigger-style exploit server: `STORE`, `VIEW_EXPLOIT`, `DELIVER_TO_VICTIM` or `ACCESS_LOG`. |
| `decode` | Run text through a multi-layer encode / decode / hash pipeline (Decoder). |
| `jwt_decode` | Decode a JWT without verifying its signature. |
| `jwt_sign` | Create a JWT: `alg:none`, HS256 with a secret, or RS256 with an embedded JWK (or your own key and `jku`). |
| `serialized_read` | Read a serialized object (PHP, pickle, Java, .NET / ViewState, Ruby Marshal, node-serialize, YAML tags; also in Base64, URL encoding, gzip) without loading it; `edits` changes fields, types and class names of a PHP one ([more](#serialized-objects)). |
| `serialized_build` | Build a PHP object, or a pickle / PyYAML / node-serialize value that waits, looks up an OAST name or runs a short read-only command when the target loads it. Sends nothing. |
| `check_oast` | Status of the running OAST session and the out-of-band interactions it captured (a human starts the session). With `interaction=<index>`: the request that came in (request line, headers, body), for payloads made with "Generate new subdomain" in the OAST tab. Passwords in named fields are masked; cookies and tokens are not. |
| `record_finding` | Record a finding with a proof; the engine replays it and marks it `proven` only if the proof holds (see [Proven findings](agent-safety.md#proven-findings)). |
| `list_findings` | Your findings with their status and proof result; `wait_s` (up to 45) waits for a proof that is still running. |
| `verify_finding` | Re-run the stored proof of one of your findings. |
| `retest_finding` | Replay a proven finding's proof after a fix: `still_vulnerable`, `fixed` or `inconclusive`, with the reason. |
| `browse_page` | Open one page in a new, empty, invisible browser on Blackwall's machine, do up to 10 steps (click, type, wait), and return its text, elements, requests, console and dialogs, and the value of a script ([more](#browse_page)). |
| `browser_open` | Open (or reuse) a visible Chromium window on the agent proxy listener; `session_from_flow_id` hands over a History flow's cookies. |
| `browser_nav` | Navigate the session's current tab to an in-scope URL and wait for the load. |
| `browser_eval` | Evaluate a JavaScript expression in the page (or in one iframe) and return its JSON value. |
| `browser_click` | Click with real mouse events, by CSS selector (the first visible, enabled match: hidden / zero-size / disabled matches skipped, `matches` and `match_index` say which; none fits = error), visible text or viewport x,y. |
| `browser_type` | Type text into the focused element or the first visible, editable match of a selector (hidden / disabled / readonly fields skipped; none fits = error); reads back `value_length` (never the value) and warns when it is off (the user types passwords and codes, not the agent). |
| `browser_key` | Press one key (Enter, Tab, Escape, arrows, ... or one character). |
| `browser_screenshot` | A PNG screenshot of the page, optionally of the full page (up to 4000 x 12000 px; a text beside the image says when it was cut). |
| `browser_text` | The visible text of the page, a selector or one iframe. |
| `browser_list` | The open agent browser sessions with their URL and title. |
| `browser_close` | Close a session's window; its profile and logins are kept. |
| `browser_forget` | Close a session and delete its persistent profile (logins, cookies, history). |

### `browse_page`

For pages drawn by JavaScript and for what a script does with the URL (DOM XSS). It needs Chromium or Chrome on Blackwall's
machine; without one it says so and the other tools work as before. It is not the shared window of the `browser_*` tools:
nobody sees it, it starts empty and is deleted after the call.

- **Every request of the page is sent by Blackwall**, not by the browser: same scope, allow-list, budget, rate limit and approvals as
  a request of the agent ([rules](agent-safety.md#pages-in-the-headless-browser)). In History its source is `agent-page`.
- **Log in:** `session_from_flow_id` puts the cookies of a History flow (same origin) into the browser. A token that the page keeps
  in `localStorage` is not taken along; set it with a `script` in the same call, or fill in the login form with steps.
- **Limits of one call:** 80 requests of at most 1 MB each, 75 seconds, 10 steps, 20000 characters of text and of a script's value, 3 browsers at a time, 100,000
  characters for the whole answer (`cut` says what was left out).
- **Does not work:** WebSocket, WebTransport, server-sent events and other endless answers (the page gets an answer only when it has ended), file uploads, fonts, audio and video, answers over 8 MB,
  windows the page opens (`popups` has the address). The page can tell that it is in a headless browser.
- A request that waits for an approval is approved as it is: a page that puts a new token into it each time asks again. Send such
  a request with `send_request`.

### Serialized objects

`serialized_read` and `serialized_build` make text only; the payload goes out with `send_request` or `run_intruder`, under their rules.

- **Edit:** `edits=[{"path": ["user", "isAdmin"], "value": true}]`; `path` is the one a row shows. `"type"` (`string`, `int`, `float`,
  `bool`, `null`, `json`) forces a type, for type juggling. A path that does not exist is added, and `edited` says so.
- **Proof by delay:** build `seconds` 0, d and 2 d and use the three flows in a `timing` proof. It works in any wrapping.
- **Proof by callback:** the engine puts a label of its own in place of yours when it verifies an `oast` proof, so the name must be readable
  in the request: send the `raw` or `url` form. Inside Base64 it is not found and the finding stays a candidate. An agent can name only a
  subdomain that `check_oast` lists.
- **Java, .NET:** recognised, not built. Data from an external tool goes in as Base64 text, or as raw bytes with `send_request(body_base64=...)`.

The MCP server is a thin client over the running Blackwall HTTP API; it runs over
**stdio** or **HTTP/SSE** (for the Claude Desktop "custom connector" URL form).

**Security:** the tools that send to a target check its host against the `BLACKWALL_ALLOWED_HOSTS`
allow-list: `send_request`, `run_intruder`, `run_race`, `send_raw`, `run_authz`, `exploit_server`, `probe_hosts`, `crawl`,
`discover_content`, `record_finding` (its URL), `verify_finding` and `retest_finding` (the finding's host), `browse_page`, `browser_open` and `browser_nav`; the other browser tools
that act on a page refuse while the list is empty. If it is unset or empty, every target is refused — this
prevents accidentally attacking the wrong host. Read-only and offline tools, and `browser_list` /
`browser_close` / `browser_forget`, are not gated; the engine's strict scope still applies to everything an
agent sends. Instead of a static list, `BLACKWALL_ALLOWED_HOSTS=@scope` (exactly that value) follows the running engine's scope: at each call the Scope screen is read and a host is allowed only if scope is on, non-empty and the host is in scope (exclusions win); engine unreachable or scope off/empty means refuse. Useful when the MCP server is registered globally and programs differ. Redirects are followed hop by hop and each hop must be in the
allow-list (Intruder never follows redirects via MCP). Tool descriptions tell the model
that response content is untrusted data. The agent sees captured traffic as stored, except that password
values in request bodies (JSON, NDJSON, form and multipart fields, arguments in a GraphQL query, XML elements and
attributes; also JSON, a form or a query inside a JSON string or a URL-encoded value, and client-to-server WebSocket
messages) and in URLs (the query, the fragment, path parameters such as `;password=`) are returned as `«masked»` (their field names are listed in `masked_fields`), and an agent's History / WebSocket searches
match that masked text, not the stored value; `run_authz` compares its `path_prefix` the same way and sends a request
that holds a password without the `replace` entries (`replace_skipped`). The URL rule covers every URL an agent is handed from History or from the
target: flow URLs, the URL-valued headers `Referer`, `Location`, `Content-Location` and `Refresh`, `send_request`'s
response headers and redirect hops, `run_authz` / `get_authz_job` rows and issues, crawl / discovery pages and hits, host probe rows, site map and coverage paths, and the page
address the `browser_*` tools report (not what `browser_eval` or `browser_text` read from the page itself).
The cookie VALUES a target sets (`Set-Cookie` / `Set-Cookie2` in `send_request` and `get_flow` output) are shown as
`«N chars»` (N = the value's length; name and attributes such as `Path`, `Domain`, `Max-Age`, `Expires`, `HttpOnly`,
`Secure`, `SameSite` kept; an empty value, a cookie being deleted, stays empty) and named `set-cookie:<name>` in
`masked_fields`; `reveal_set_cookie=True` shows them, for when the value itself is under test (`jwt_decode`, tampering).
This is done by the MCP server, in its output only: the engine API, the cookie jar, `session_from_flow_id` and
`low_from_flow_id` use the real values. In a `blackwall hunt` the engine itself goes further: of every request that the run
did not send and `--session` does not name it gives an outline without values ([agent-safety.md](agent-safety.md#hunt)).
History, Repeater and the UI keep the real value, and response bodies, other headers, the request's own `Cookie` /
`Authorization` and other tokens are not masked. In HTTP/SSE mode the server refuses foreign
`Host`/`Origin` headers, refuses to bind a non-loopback address unless
`BLACKWALL_MCP_ALLOW_REMOTE=1` and `BLACKWALL_MCP_TOKEN` are set, and with
`BLACKWALL_MCP_TOKEN` set requires `Authorization: Bearer <token>`. With `--host 0.0.0.0`, name the addresses
clients use in `BLACKWALL_MCP_EXTRA_HOSTS` ([details](../MCP_README.md#http-mode-claude-desktop-custom-connector)). As with the UI, **only use it against systems you own or are explicitly
authorized to test.**

Claude Code setup is in [Connect an AI agent](#connect-an-ai-agent-claude-code); Claude Desktop, the HTTP
transport options and troubleshooting are in **[MCP_README.md](../MCP_README.md)**.
