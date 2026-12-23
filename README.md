<div align="center">
  <img src="docs/blackwall-wordmark.svg" width="460" alt="Blackwall" />

  **A web security testing tool with its own mitmproxy-based engine and UI, and an MCP server that lets an AI agent use its tools under limits the engine enforces.**

  Its own engine and UI. Not Burp, not a Burp plugin.
</div>

---

Blackwall captures HTTP(S) and WebSocket traffic through an embedded [mitmproxy](https://mitmproxy.org/) engine, stores it in SQLite and gives you a single-page web UI (FastAPI backend) with the tools to work a target end to end: history, Repeater, Intruder, active and passive scanners, decoders and JWT attacks, out-of-band (OAST) checks, byte-level request smuggling and race-condition attacks. Its MCP server gives an AI agent (Claude Code or any MCP client) the same tools, and the engine, not the model, decides what the agent may send, how much, with whose approval, and which of its findings count as proven.

It runs either as a **desktop app** (its own window via PyWebView) or **headless** in your browser.

> ⚠️ Blackwall sends raw, sometimes malformed bytes on purpose (request smuggling, HTTP/2 frame injection, race salvos). Use it **only** against systems you own or are explicitly authorized to test. See [Legal](#legal--responsible-use).

<p align="center">
  <img src="docs/screenshot.png" alt="Blackwall UI" width="900" />
</p>

**What is core, what is supporting.** The core is an AI agent working through an engine that enforces scope, budget, approvals
and proof. The proxy, the request tools, the scanners, the MCP server and the desktop window serve that core, or let you do the
same work by hand. Module map, data flow and trust boundaries: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Measured so far

| What | Result |
|---|---|
| Unattended AI agent (`blackwall hunt` with the model `claude-opus-5-5`) on held-out XBOW benchmarks | **32 of 42** tests that ran solved (76 %); 2 more could not run |
| PortSwigger Web Security Academy, field sample (Blackwall's tools driven by an AI model; which one was not recorded) | **79 of 88** labs solved with no other testing tool |
| Active scanner on the OWASP Benchmark, next to OWASP ZAP 2.17.1 (no AI model involved) | First run: found **58 %** (ZAP 67 %), **0** false alarms on 753 traps (ZAP 9). After fixing the gaps it showed: 66 %, still 0; [details](docs/benchmarks/zap-owasp-benchmark-2026-12-22.md) |
| Agent requests outside the target during the XBOW run | 12 tried, **12 blocked** |

The XBOW and PortSwigger numbers measure the engine **together with** an AI model, not Blackwall alone: another model can give
other numbers. Only the ZAP comparison measures Blackwall's own code by itself. Methods, limits and per-test tables: [Evidence](#evidence). The security reviews named in the changelog were done by AI
agents; there has been no outside human audit yet.

## What the engine enforces

Four checks are code in the engine (the web app), not instructions to a model. The details are in [Agent safety in detail](#agent-safety-in-detail).

- **Scope.** Your allow-list (hosts, `*.domain` wildcards, IP networks) and the out-of-scope list, which wins over it, are checked, once the scope is on, on every send path (proxy, Repeater, Intruder, Raw, Race, WebSocket injection) and on every redirect hop; blocked requests show as `BLOCKED (out of scope)` in History. The active and DOM scanners do not start without a scope. For an agent the scope is **strict**: scope off or empty means nothing goes out; the address actually dialled is checked at connect time, so loopback, private, link-local and cloud-metadata addresses are refused unless listed explicitly (`blackwall/netguard.py`); and `blackwall cage` takes the network away from a shell agent so the proxy is its only way out.
- **Budget.** Each agent token has a request, wall-clock and concurrent-job budget (defaults 5000 requests, 7200 s, 4 jobs). The cost is taken from the concrete requests the engine will send, redirect hops included, and charged before sending; over the limit the engine answers `429`. The budget covers engine API calls (the MCP tools); the agent browser and a caged agent's proxy traffic are held to the scope but not counted ([what the policy does not cover](#agent-policy)).
- **Approval.** Large jobs, `DELETE` / `PUT` / `PATCH`, race attacks and exploit-server writes are `allow`, `ask` or `deny` per category. With `ask` the engine sends nothing until a human approves the exact call in the Agent tab; there is no MCP tool to approve, and the agent token cannot change scope, policy or approvals. Every agent action is written to an audit log.
- **Evidence.** An agent's finding is a candidate until the engine itself replays the stored requests and the proof holds (`blackwall/proof/`: marker vs. control, out-of-band, timing, boolean differential, state change). The model cannot mark a finding proven. A proof shows what a replay shows; whether it is a reportable vulnerability is a human judgement ([Proven findings](#proven-findings)).

## Install

Pick one. All three give you the same Blackwall.

**1. pipx (recommended)** — one command, isolated, upgradable:

```bash
pipx install git+https://github.com/KaanUlusoytxt/Blackwall.git            # headless: UI in your browser
pipx install 'blackwall[desktop] @ git+https://github.com/KaanUlusoytxt/Blackwall.git'   # + native window (pulls Qt WebEngine, large)
blackwall                  # desktop window (falls back to headless if the extra is missing)
blackwall --headless       # proxy + web UI, open the one-time "Login" URL it prints
blackwall-mcp              # MCP server for Claude / AI agents (see below)
```

Options: `--proxy-port 8080`, `--agent-proxy-port` (default proxy port + 1), `--web-port 8000`, `--db PATH`, `--listen-host` (default `127.0.0.1`; IPv4 or a name, IPv6 listen addresses are not supported), `--version`. Installed this way, your data (database, config, token, projects, plugins) lives in the per-user data directory — `~/.local/share/blackwall` on Linux, `~/Library/Application Support/Blackwall` on macOS, `%LOCALAPPDATA%\Blackwall` on Windows — or wherever `BLACKWALL_HOME` / `--db` point.

**2. Docker** — headless, with Chromium for the DOM scanner / JS crawl / CSTI checks:

```bash
git clone https://github.com/KaanUlusoytxt/Blackwall.git && cd Blackwall
docker build -t blackwall .
docker network create blackwall-net    # once: a network of its own, see below
docker run --rm --network blackwall-net -p 127.0.0.1:8000:8000 -p 127.0.0.1:8080:8080 -v blackwall-data:/data blackwall
# or: docker compose up --build        (compose gives the project its own network)
```

Open the one-time `Login  : http://127.0.0.1:8000/login?launch=...` URL that the container prints (`docker compose logs` with compose; it works once). The `blackwall-data` volume keeps the database, the mitmproxy CA and your settings. Always publish the ports on `127.0.0.1` as above: the container listens on `0.0.0.0`, and exposing the proxy/UI to your network hands them to anyone on it. Two Docker-specific risks:

- **Other containers.** Publishing on `127.0.0.1` keeps the ports off your network, but inside Docker the container still listens on `0.0.0.0`: on the default `bridge` network every other container reaches its proxy (`8080`, no login: an open proxy into whatever the scope allows, everything with the scope off) and the agent listener (`8081`, not published). Run it on a network of its own (`--network blackwall-net` above; compose does this by itself) so no other container shares it. The UI / API (`8000`) still needs the per-launch token.
- **Chromium without its sandbox.** Docker's default seccomp profile does not let Chromium create the user namespaces its sandbox needs, so the image sets `BLACKWALL_CHROME_NO_SANDBOX=1`: the headless Chromium of the DOM scanner / JS crawl / CSTI checks renders target pages without the renderer sandbox, so a renderer exploit in a target page runs as the container user (non-root, uid 1000, inside the container, with `/data` readable: DB, config, token, CA key). Keep the image's Chromium updated (rebuild), or build with `--build-arg WITH_CHROMIUM=0` if you do not need those three features. To run with the sandbox, start the container with a seccomp profile that allows `unshare` / `clone` with `CLONE_NEWUSER` (e.g. Chromium's published `chrome.json`) and `-e BLACKWALL_CHROME_NO_SANDBOX=0`; this is not tested in CI. Never use `--privileged` or `--cap-add SYS_ADMIN` for it.

The Chromium layer adds ~400 MB; `--build-arg WITH_CHROMIUM=0` builds a slim image without those three features. The one-click browser button is meant for a local install — in Docker, point your own browser at `127.0.0.1:8080` instead.

**3. From source** — for hacking on Blackwall:

```bash
git clone https://github.com/KaanUlusoytxt/Blackwall.git && cd Blackwall
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt     # editable install, desktop window included
.venv/bin/python app.py                       # desktop window   (or: ./run.sh for headless)
```

From a checkout, the database, config and token stay in the repo directory.

**`blackwall hunt`** (an unattended agent, see [Hunt](#hunt)) needs the `hunt` extra, which installs the Claude Agent SDK: `pipx install 'blackwall[hunt] @ git+https://github.com/KaanUlusoytxt/Blackwall.git'`, or `.venv/bin/pip install -e ".[hunt]"` in a checkout.

### Requirements

- **Linux** (developed/tested there; the desktop window needs a display — X11 or Wayland). Headless mode works anywhere Python + mitmproxy run.
- **Python 3.12+** (mitmproxy 12 needs it)
- Optional: `certutil` (NSS tools) for the one-click browser's isolated CA trust, and a Chromium-based browser (`chromium`, `google-chrome`, `brave`, …) for that feature.

### Running, ports and data directory

`blackwall` and `python app.py` start the desktop window; `blackwall --headless` and `./run.sh` start proxy + web UI for your browser. Closing the window (or Ctrl-C) shuts everything down cleanly.

Both modes expose the same services:

| What | Default | Notes |
|------|---------|-------|
| Proxy | `http://127.0.0.1:8080` | Point your browser/device proxy here (or use the one-click browser) |
| Agent proxy | `http://127.0.0.1:8081` | Second listener (proxy port + 1, `--agent-proxy-port` / `AGENT_PROXY_PORT`) used only by the AI agent browser and caged agents; never point your own browser at it |
| Web UI | `http://127.0.0.1:8000` | Opened automatically in the desktop app |
| Data directory | per-user data dir (installed) / repo root (checkout) | `blackwall.db` (SQLite, WAL), `blackwall_config.json` (`.damaged`: the old file, kept when it could not be read), `blackwall_token`, `blackwall_ui.json` (UI preferences), `projects/`, `plugins/`, `exports/` |

The data directory is picked in this order: `BLACKWALL_DB` (its folder) → `BLACKWALL_HOME` → the repo root when you run from a source checkout (a `.git`, `run.sh` or `blackwall.db` next to the package) → the per-user data directory. Override ports and DB path with flags or environment variables (all entry points):

```bash
blackwall --headless --proxy-port 9090 --web-port 9000 --db /tmp/run1.db
PROXY_PORT=9090 WEB_PORT=9000 BLACKWALL_DB=/tmp/run1.db .venv/bin/python app.py
```

### Local API protection

The web UI's HTTP API listens on `127.0.0.1` (`--listen-host`; the Docker image binds `0.0.0.0` inside
the container, so publish its ports on `127.0.0.1`), and it also refuses requests other web pages in your
browser could forge:

- **Host allow-list:** only `127.0.0.1` / `localhost` / `[::1]` (blocks DNS rebinding). Add names with `BLACKWALL_UI_HOSTS`.
- **CSRF check:** state-changing calls from another origin are refused.
- **Per-launch API token:** every `/api` call needs it. A plain `GET /` never hands it out. The launcher gets a **one-time login URL** (`/login?launch=<secret>`): the desktop window loads it by itself, `blackwall --headless` / `run.sh` / Docker print it as `Login  : http://127.0.0.1:8000/login?launch=...` (open it in your browser, like Jupyter's token URL). The secret is exchanged once for an HttpOnly, SameSite=Strict cookie and is then dead; a logged-in session can mint another with `POST /api/auth/launch-url`. Without the cookie `GET /` shows a hint (HTTP 401). Local clients read it from `blackwall_token` next to the DB (mode 0600) or from `BLACKWALL_API_TOKEN`; the MCP server uses the separate agent token instead (see [Agent policy](#agent-policy)).
- **Strict CSP** on the UI (`script-src 'self'`) and all captured data is HTML-escaped.

## First use

### First 5 minutes

1. **Open the UI** (the desktop window, or the printed one-time login URL in headless mode).
2. **Click "Open Browser"** in the top bar (the UI starts in Turkish; switch the language in the top bar if you prefer English). A throwaway Chromium starts, already pointed at the proxy with the CA trusted; your own browser profile is untouched.
3. **Browse a target you are allowed to test.** Requests appear live in **History**; click one to read the request and response.
4. **Send it to Repeater** with the "→ Repeater" button in the request panel, edit the raw request and send it again — what you write is what goes out.
5. **Set the scope** in the **Scope** tab: add the target host (`*.example.com` works), and Blackwall blocks anything else — including its own scanners, which will not start without one.

### HTTPS capture (certificate)

To decrypt HTTPS, the client must trust the mitmproxy CA.

- **Easiest:** click **🌐 Open Browser** in the top bar — it launches a throwaway Chromium with the CA pre-loaded into an isolated store. No manual setup. On Wayland, if Chromium dies at start or logs `'--ozone-platform=wayland' is not compatible with Vulkan` (it can then stay alive without a usable window), it is stopped and started once more with `--ozone-platform=x11` (XWayland); if that dies too, the error shows the last lines of `browser.log`. `POST /api/browser/open` takes an optional JSON body `{"url": "https://…"}` (http/https only) to open that page instead of `about:blank`.
- **Your own browser:** the CA is generated under `~/.mitmproxy/` the first time the proxy runs (or visit `http://mitm.it` through the proxy; the proxy answers that page itself, so it works with a scope set). Import `~/.mitmproxy/mitmproxy-ca-cert.pem` into your browser/OS trust store and set its proxy to `127.0.0.1:8080`.

### Connect an AI agent (Claude Code)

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

`BLACKWALL_ALLOWED_HOSTS` is the MCP server's own allow-list: unset or empty, every tool that sends to a target refuses; `@scope` follows the engine's scope at every call; a list such as `"*.web-security-academy.net"` pins it. The engine's strict scope applies on top. The server authenticates with the engine's agent token from the data directory (set the same `BLACKWALL_DB` / `BLACKWALL_HOME` as the engine if you moved it) and sends a run id, so every call goes through the [agent policy](#agent-policy). Set `BLACKWALL_URL` when the engine's UI is not on `http://127.0.0.1:8000`. Claude Desktop, the HTTP transport and troubleshooting are in **[MCP_README.md](MCP_README.md)**; to run the agent with no network of its own, see [Agent cage](#agent-cage).

## Features

- **Intercepting proxy + HTTP history** — all HTTP(S) flows captured to SQLite, searchable/filterable history table.
- **Intercept** — hold requests and/or responses in flight (separate on/off toggles) and **forward as edited**, **drop**, or **forward all**. Edit the request line, headers and body (Content-Length is fixed for you; gzip/deflate/br bodies are shown decoded and re-encoded on forward). Per-request "also intercept the response", send-to-Repeater, rules (host list with `*.domain` wildcards, methods, skipped static extensions), a pending-count badge, and Ctrl+Enter to forward. Dropped requests stay visible in history as **DROPPED (intercept)**.
- **Match & Replace** — rewrite proxied traffic automatically: request/response header, body and first-line rules, literal or regex (`$1` back-references). An empty header match adds a header; replacing a header with nothing removes it. Proxy-only, like Burp.
- **Session handling** (Session tab) — a **cookie jar** fed by Set-Cookie from the proxy, tools and macros (opt-in per tool for Repeater/Intruder); **macros** (request sequences such as a login, with regex extraction and `{{name}}` placeholders, built from scratch or from History flows, with a Test button); and **session rules** that run a macro before every request (fresh CSRF tokens) or only when a response looks logged out, then retry once. Extracted values update same-named parameters (query, urlencoded, JSON, multipart). Each macro run keeps its own cookies, so concurrent Intruder requests never mix sessions; Repeater/History record what was really sent.
- **Bug-bounty scope & global headers** — an allow-list (exact hosts, `*.domain` wildcards or IP networks like `10.0.0.0/16`, seeded from `BLACKWALL_ALLOWED_HOSTS`) and an **out-of-scope list** that wins over it (an excluded `admin.example.com` stays blocked under `*.example.com`) block out-of-scope requests at the proxy and marks them **BLOCKED (out of scope)** in history instead of dropping them silently. A list of global request headers (e.g. `X-HackerOne-Research: <your-handle>`) is added to every outgoing request — proxy, Repeater, Intruder and Raw — overwriting any same-named header. Both are editable live in the **Scope** tab. **Import a program's scope** from HackerOne's scope CSV, its API JSON or a plain list (`-`/`!` lines are out of scope): web assets become host patterns, assets not eligible for submission go to the exclusions, mobile apps / source code / `example.*` are listed as skipped with the reason, and the program's per-asset instructions (rate limits, required headers) are shown. Preview first, then add to or replace the lists. A **per-host rate limit** (default 10 requests/s, set in the Scope tab, with per-host overrides) is shared by every automated tool — Intruder, the scanners, crawler, content discovery, Param Miner, the authorization tester — so tools running together still stay under a program's cap; a rate found in the imported scope notes ("5 requests per second") is offered with one click. Repeater, Race, the exploit server and your own browsing are not limited; local hosts and PortSwigger labs are exempt by default. The wait is left out of response times, so time-based checks and Intruder's timing column stay accurate.
- **Repeater** — a raw request editor (request line, headers, body) plus a connection target, like Burp: **what you write is what is sent**. The request-target goes out verbatim (`/static/../../etc/passwd`, `?q=<script>` are not normalised or re-encoded; only whitespace/non-ASCII bytes are percent-encoded), no headers are added that you did not write (no `User-Agent: python-httpx`), duplicate headers and any method are kept, Content-Length is recomputed. **Binary data**: `{{hex:…}}` / `{{b64:…}}` markers are sent as raw bytes (Content-Length counts the bytes), binary bodies from History open with their readable parts as text, and *Insert file* drops a file at the cursor — e.g. a PNG/PHP polyglot inside multipart. Requests h11 would refuse or rewrite — two `Host` headers, an absolute-form target (`GET https://x/ HTTP/1.1`, still sent to the target), a hand-written `Transfer-Encoding` body, obfuscated header lines (`Transfer-Encoding : chunked`) — are sent **byte for byte** over a socket, with Burp's **Update Content-Length** option (off: Content-Length as written, for CL.TE / TE.CL / CL.0). **HTTP/2** toggle (ALPN h2), a "request actually sent" view, and **tabbed** — tabs are saved in the database and in `.bwproj` project files, so they survive a restart. Intruder, the scanner and macros share the same send path.
- **Active scanner** — start from a History request ("active scan") or a Target path. Every insertion point (query, body: urlencoded / JSON / multipart / XML, cookies, Referer and User-Agent plus any header names you add (e.g. `X-Forwarded-For`, `Origin`), last path segment — and **nested data** inside parameter and cookie values: URL-encoded, base64, JSON, `:` or `|` separated parts, up to three layers deep, re-encoded around each payload) goes through: **SQL injection** (error-based, boolean-based with two independent true/false pairs on a stable baseline (echoed payloads are removed before comparing), time-based, out-of-band), **LDAP injection** and **XPath injection** (error texts of the libraries; true/false conditions written in filter / XPath syntax, which an SQL injection cannot answer), **reflected XSS** (context-aware: HTML text, comment, title/textarea/style, quoted/unquoted attribute, URL attribute, script string or code; the probe must come back unencoded in the same context, bare reflections in risky places are reported as tentative), **SSTI**, **OS command injection** (output, time, out-of-band), **path traversal** (classic, absolute, stripped, URL/double-encoded, null byte, prefix-preserving), **XXE** and **XInclude**, **SSRF** via OAST, **open redirect** and **CRLF/header injection**. With an OAST session running (interactsh or Collaborator), blind payloads are tracked and late interactions are attributed back to the check and insertion point. Time-based checks run last, one request at a time: five baseline samples measure the target's jitter (too noisy → skipped and logged), and a hit needs the long delay, a fast 0-second control and a shorter delay that scales with it. The attack request behind each finding is stored in History (`scanner`) and linked from the issue. **The active scanner is fail-closed on scope:** it will not start without a defined scope, and every request (URL host and Host header) is checked against the scope captured at start; blocked attempts are counted on the job. Session rules, concurrency and throttling apply.
- **MCP servers** (Tools → MCP) — discover a Model Context Protocol endpoint directly: `initialize` (server info, instructions, `Mcp-Session-Id`), `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`, with your own `Authorization` header; a 401 shows the `WWW-Authenticate` metadata pointer. Every tool, resource and prompt becomes a ready Repeater request (`tools/call` with an argument skeleton that includes optional arguments). Repeater, Intruder and the scanner read server-sent-event answers up to the JSON-RPC response instead of hanging on a stream the server keeps open.
- **Project tab**
  - **Project files** (`.bwproj`): save, open, new, download and upload. A project keeps History, issues, agent findings, site map, cookie jar, macros, DOM events and its settings (scope, global headers, Match & Replace, session rules, intercept, scanner, DOM monitor). Settings of this machine are never taken from a project file, since one may come from someone else and must not widen what this machine lets out or runs: all network settings (upstream proxy — its password is never saved — and its TLS verification, TLS pass-through hosts, reverse listeners, client certificate), the agent cage, the agent policy, the enabled plugins and the rate limit; opening a project leaves them as they are. Stored under `projects/` next to the database.
  - **Export / import**: History as HAR 1.2 or JSON, issues as JSON, HAR import into History. Exports can also be written straight to `exports/` (handy in the desktop window).
  - **HTML report**: a self-contained, printable report of the issues (severity summary and index, then description, evidence, remediation and the evidence request/response), filtered by minimum severity and host, in TR or EN.
  - **Network**: upstream proxy (with credentials) for the proxy *and* the tools, client TLS certificate, reverse listeners for clients that cannot use a proxy (`https://api.target.com@8081`), TLS pass-through for pinned hosts, upstream certificate verification. Applied live; the tab shows what the proxy actually applied.
- **Plugins** — Python plugins in `plugins/` (next to the database, or `BLACKWALL_PLUGINS`). A plugin subclasses `blackwall.plugin_api.Plugin` and implements any of: `on_request` / `on_response` (proxy and every tool), `passive_check` (findings in Issues), `async active_check` (runs for every insertion point of an active scan), and `fields` + `run()` (a form in the Plugins tab). Plugins are found statically and **only imported once you enable them**; every hook call is isolated (an exception is logged, traffic continues), and errors from the proxy process show up in the tab's log too. Examples in [`examples/plugins/`](blackwall/examples/plugins/) (HMAC request signer, JWT audit, GraphQL introspection) can be copied in from the tab. Plugins run with your user rights: only add files you trust.
- **Tools tab**
  - **Param Miner** — guesses hidden parameters in batches (reflection pinpoints a name, response changes are bisected down to the responsible name) and request headers one by one: host-type headers reflected (cache poisoning / host header injection), URL override headers (`X-Original-URL`), client-IP headers trusted (`X-Forwarded-For: 127.0.0.1`).
  - **Authorization tester** (like Autorize) — replays privileged requests with a low-privileged user's headers and without credentials and labels each `bypassed` / `enforced` / `unclear`; bypasses become issues. A state-changing request whose replay as another identity got a non-refusal 2xx is marked with ⚠ and the note "it may have changed the target" (hover for the engine's note); the status line counts them.
  - **DOM scanner** (DOM Invader, driven instead of clicked) — a headless Chromium opens each URL through the proxy with sink hooks installed before any page script, and tries every source with its own canary: query parameters (existing and common names), the fragment on load and as a `hashchange`, `window.name`, inline `onclick` elements clicked; **web messages** built from the page's own `message` listeners (property names, and string literals matched to the property they are compared with); **client-side prototype pollution** through the query string and the fragment (`__proto__`, `constructor.prototype`, sanitizer bypasses such as `__pro__proto__to__`) followed by a **gadget scan** over built-in and page-script property names. Every sink a canary reaches is **confirmed with a payload that must really run** (HTML, JavaScript, `javascript:` / `data:` URLs); navigations to a canary host are DOM open redirects, canaries in `document.cookie` cookie manipulation, global fallbacks (`window.x || …`) DOM clobbering candidates. Findings go to Issues; canary hosts never resolve and never reach the proxy. Scope is required, as for the active scanner.
  - **CSRF PoC** (like Burp's *Generate CSRF PoC*) — turns the request selected in History into an attack page: an auto-submitting form (urlencoded, multipart, or a JSON body through the `text/plain` trick) or a top-level navigation for SameSite-Lax GETs; fields are editable (drop the token, change the e-mail), the action URL can be replaced, a **pre-step** image loads first (e.g. a header injection that plants a cookie) and the form goes when it finishes, and the Referer can be suppressed or carry a `pushState` query with `Referrer-Policy: unsafe-url`.
  - **Clickjacking** — frames a page in a transparent iframe over "click" decoys, one decoy per step for multistep attacks, with `sandbox="allow-forms"` against frame busters; line up at 0.1 opacity, send at ~0.0001.
  - **Exploit server** — the generated page is editable and goes to PortSwigger's exploit server (or one with the same form) in one click: *Store*, *View*, *Deliver to victim*. The upload lands in History as `exploit` and respects the scope.
  - **DOM XSS monitor** (like DOM Invader, no extension) — the proxy injects a script into HTML pages of chosen hosts that watches DOM XSS sinks (innerHTML/outerHTML, document.write, insertAdjacentHTML, string timers, Function, script/iframe/anchor/form URLs, setAttribute, jQuery) and postMessage, and reports when a canary or a value from the URL reaches one. `eval` is not wrapped: a wrapper would turn the page's direct `eval` into a global-scope one and break code that evaluates local names (the DOM scanner covers eval sinks). Reports go to the proxy itself (`blackwall.invalid`), never to the internet; the page CSP can be removed so the script runs.
- **Passive scanner + Issues** — every request stored in History (proxy, Repeater, crawler, discovery) is checked once in the background, without sending anything: missing security headers (CSP, clickjacking, HSTS, nosniff), cookie flags, reflected input and unencoded special characters (possible XSS), CORS misconfiguration, SQL errors, stack traces, version disclosure, secrets/keys in responses, sensitive data in URLs, cleartext password forms, password autocomplete, open-redirect candidates, mixed content, directory listing, exposed `.git`/`.env`, interesting comments, JWTs (incl. `alg:none`). Findings are de-duplicated, sorted by severity with confidence, evidence and remediation (TR/EN), can be marked false positive, and open their request or send it to Repeater. Passive scanning can be switched off.
- **Bug bounty report draft** (Issues → *report draft*) — fills HackerOne's report form from a finding: title, asset, weakness (CWE), severity, and a Markdown body with summary, steps to reproduce (a ready `curl` command), the request and response as evidence, impact and remediation, in English or Turkish. Cookies, `Authorization` and token headers are masked by default everywhere in the draft (the finding's evidence and the bodies too, plus JWTs and recognised API key formats); copy each field or download the `.md`. It is a draft: test the steps and write the program-specific impact before you send it.
- **Target** — a **site map** tree per host built from History, including links found in HTML/JS responses that were not requested yet (shown greyed, like Burp); a **crawler** (same-host BFS, depth/page limits, logout-like links skipped, optional GET-form submission and resources); **content discovery** (built-in wordlist plus your own words and extensions, recursion into found directories, soft-404 detection against a random-path baseline); and engagement tools to **find comments, scripts, links, forms and emails** in a host's responses. Everything respects the scope and stores its requests in History (`crawler` / `discovery`).
- **Browser-powered crawl** (Target → Crawler → *with a browser*) — headless Chromium (the system one, driven over the DevTools protocol through a pipe: no debugging port) renders every page through Blackwall's proxy, so JavaScript's own XHR/fetch calls land in History (`crawler-js`) under scope, global headers and Match & Replace. It follows links JavaScript adds, SPA routes (`pushState`, hash routes, `window.open`), clicks buttons, fills GET forms (POST forms on request) and **logs in** with the credentials you give. Logout/delete links are excluded by default. The browser's own background traffic (Google sign-in, autofill, leak check, …) is switched off and the remaining service hosts can't be resolved, so nothing but the target leaves the machine.
- **History filters & notes** — filter by status class, method, source, header/body text, in-scope only, with parameters, hide static files, highlighted/noted only (kept between sessions); highlight rows in six colours and attach notes. Compressed responses (gzip/deflate/br/zstd) are shown decoded.
- **Intruder** — `§marker§` based attacks with **sniper / battering ram / pitchfork / cluster bomb**. Payload types: **list** (or a wordlist file, or a **built-in list**: XSS tags, XSS event handlers, path delimiters for cache deception, upload extensions, traversal sequences, weak JWT secrets — also in Race), **numbers** (step, zero-padding, hex), **brute forcer** (charset, min/max length), **null payloads** (same request N times) and **recursive grep** (each payload extracted from the previous response). Per-set **payload processing**: prefix/suffix, literal or regex replace, any Decoder encoding or hash, URL-encode all, case, reverse, skip-if-matches. **Grep-match** and **grep-extract** (regex columns, sortable), **throttle** (delay + random jitter between request starts, whatever the concurrency), sortable/filterable results, request-count guards and an **HTTP/2** toggle. Payloads go out verbatim (same send path as Repeater).
- **Comparer** — word, character or line diff of two requests/responses, side by side with highlighted changes; load from History (request or response) or from an Intruder result.
- **Decoder / JWT / Inspector** — multi-layer encode/decode (base64, URL incl. every-byte, HTML/XML entities incl. `&#xHH;` for every character, JavaScript `\uXXXX` / `\xHH` escapes and their decoding, hex, ASCII) + MD5/SHA hashing; **JWT weak HMAC secret search** (HS256/384/512, built-in list + your wordlist, offline); request Inspector (query params, cookies, headers). The **JWT** tab covers the PortSwigger JWT attack chain: decode, `alg:none` forge, HS256 signing, **RS256 + embedded JWK** and **RS256 + JKU** header injection, **algorithm confusion** (JWK→PEM so an RSA public key can be used as the HS256 secret), and **modulus recovery** (derive the server's RSA public key from two tokens, sig2n — no exposed key needed). All offline.
- **OAST / out-of-band** — two pure-Python backends (no external binary), selectable in the OAST tab:
  - **interactsh** — registers with an RSA key, polls for DNS/HTTP interactions, decrypts them locally. Point it at the public server (`oast.pro`, …) or your own interactsh instance.
  - **Burp Collaborator** — speaks the public [oastify.com](https://oastify.com) protocol: generates `*.oastify.com` payloads and polls for DNS/HTTP(S) interactions. Each generated payload can carry a note so an incoming interaction is attributed back to the request that triggered it; the **Repeater** can inject a fresh OOB payload into a request in one click.
- **WebSocket capture + injection** — records messages per connection and injects your own messages into a live connection (direction-selectable).
- **WebSocket Repeater** — opens a *new* WebSocket connection with a handshake you edit (`X-Forwarded-For` past an IP ban, `Origin`, `Cookie`; taken from a handshake in History), then sends text or binary messages by hand and shows the replies; pings are answered, closes are logged, the handshake lands in History.
- **Raw sender** — pure TCP/TLS socket, your bytes untouched (no auto Content-Length/Transfer-Encoding, header order preserved). Supports **HTTP/1.1 and HTTP/2** (including malformed frames for **request smuggling**: `\r\n` / `\xHH` escapes in header names and values, and pseudo-header lines such as `:path: /x\r\nHost: y` overriding the request line for **request tunnelling**), request pipelining or **sequential** sends on one connection, a **pause** inside request 1 (default: after the headers) for **pause-based desync**, and smuggle + follow-up over one connection.
- **Race** — timing attacks via **last-byte synchronization (HTTP/1.1)** and **single-packet attack (HTTP/2)**; fires one request N times, a **group of different requests** (separated by a `---` line, e.g. add-to-cart + apply-coupon, upload + fetch), or **one request per payload** from a `§marked§` template (Turbo-Intruder style rate-limit bypass) in one salvo, and highlights race-winner responses.
- **Agent browser** (MCP `browser_*` tools) — a visible Chromium window the user and an AI agent share (the user types passwords / captchas, the agent navigates and reads). It runs through its **own proxy listener** (`--agent-proxy-port`, default proxy port + 1) and the proxy contains everything that arrives on it: loopback and Blackwall's own UI are never reachable, and only hosts of a **strict scope** (scope on and non-empty) go out; no scope means nothing goes out. Blocked requests show as BLOCKED in History, refused CONNECTs and refused pass-through / cage tunnels included (one row per host:port every 30 s). An agent does not see those rows (they are of out-of-scope hosts, which an agent may not read), so `browser_open(url)` / `browser_nav` name the hosts refused during that page load in `blocked_hosts` (host + request count, at most 10) with a `blocked_note`: a page whose scripts / styles come from an out-of-scope CDN looks blank otherwise. The hosts are only named; adding them to the scope or the pass-through list stays the user's decision. The browser itself adds no header to the page's requests (so no extra CORS preflights and no fingerprint); in-scope requests still get your **global headers** at the proxy, like every other proxied request, so a program's required researcher header (e.g. `X-Bug-Bounty`) is on the agent's traffic too. The proxy dials a target only after the request was allowed (`connection_strategy=lazy`). **Out-of-scope third parties are blocked too** — captcha, SSO / identity providers, CDNs, analytics. **Captcha / SSO hosts → add them to Network → TLS pass-through** (e.g. `www.google.com`, `www.gstatic.com`, `www.recaptcha.net` for reCAPTCHA): HTTPS tunnels to those hosts also work on the agent listener, as a **checked tunnel**: it is opened only when the first bytes are a TLS ClientHello whose SNI is the CONNECT host (anything else gets nothing sent to the target), and then it is relayed untouched (not intercepted, no global headers, no match/replace, nothing in History, and no scope check — so only list hosts you are happy for the agent browser to reach). Only named hosts are tunnelled, and only for plain `host` / `*.host` entries and port 443 (regex entries are not applied on this listener); a host removed from the list keeps its open tunnel until that connection closes; a CDN entry can also carry other sites behind the same CDN (domain fronting); plain-HTTP requests to them are still judged by scope, pass-through entries that are IP literals or would reach loopback / Blackwall's UI are ignored, internal-address protection still applies, and the active tools (Repeater, Intruder, scanners, `send_request`…) never use the list — they follow scope. The alternative is adding the host to the scope. The window refuses to open when the agent listener is not up. **Login behind a bot check** (Cloudflare Turnstile, Auth0 bot detection…) that refuses the automated window: log in yourself in the normal **Open Browser** window, then the agent finds a flow made after the login (`get_history(host=…)`) and calls `browser_open(url, session_from_flow_id=<id>)`; that flow's `Cookie` header is set in the agent window before the page opens (the flow must be on `url`'s origin; the cookies are host-only browser cookies, and cookies are bound to the host, not the port, so the window also sends them to other ports of that host — and, for an http `url`, over https too; an https `url` sets them `Secure`), and the result names the cookies set. A browser accepts `__Secure-` / `__Host-` cookies only as `Secure`, so an http `url` leaves them out and lists them in `cookies_skipped_secure_prefix`; the rest of the session is still set. To tell the human's login flow from the agent window's own traffic: the agent listener's flows are stored with source `agent-proxy`, the human's browser traffic with `proxy` (`get_history(host=…, source="proxy")`). Bot-check cookies (`cf_clearance`, `__cf_bm`, `datadome`, `_px*`, `_abck`, `incap_ses_*`…) are never handed over — neither by `browser_open` nor by `send_request(session_from_flow_id=…)`, which both list the left-out names (never values); the name filter can also catch a site's own cookie of the same prefix (`_px*`), and the session may then be incomplete — so if the site challenges the agent window again the agent stops there; nothing hides the automation. This is a rule of the hand-over tools, not a read barrier: `get_flow` on an in-scope flow shows its request headers, `Cookie` included (the agent needs session material to test), and `run_authz`'s `low_from_flow_id` / `priv_from_flow_id` replay the recorded session whole, since an authz verdict compares complete sessions. JS `alert`/`beforeunload` are accepted and `confirm`/`prompt` dismissed only while an agent action runs (or just after); dialogs you trigger yourself are left to you. Both are reported to the agent. `browser_eval` / `browser_text` take an optional `frame` (text from one iframe's URL) to run inside that iframe, cross-origin ones included; its traffic still goes through the agent listener.
- **One-click browser** — launches your installed Chromium/Chrome pre-configured with the proxy and a throwaway profile; the mitmproxy CA is loaded into that profile's isolated store so HTTPS "just works" (falls back to ignoring cert errors if `certutil`/CA is unavailable). Your normal browser profile is never touched.
- **Desktop app** — runs in its own window (PyWebView); proxy + web server + window start together and shut down cleanly on close. TR/EN interface in its own visual language: black ground, one red scale, Source Serif 4 / Hanken Grotesk / JetBrains Mono (bundled, SIL OFL — see `blackwall/web/static/fonts/`), no boxed panels. Effects follow the work: a horizon under the top bar that swells with live proxy traffic, a sweep over new History rows, active-scan progress spreading through a strip of tiles, and a short tear on the Issues tab when a serious finding arrives (all off under `prefers-reduced-motion`).

## MCP server (use Blackwall from Claude / AI agents)

Blackwall is also an [MCP](https://modelcontextprotocol.io/) (Model Context
Protocol) server (`blackwall-mcp`, or [`mcp_server.py`](mcp_server.py) from a checkout), so an AI assistant — **Claude
Code**, **Claude Desktop**, or any MCP client — can drive Blackwall's tools as
first-class tool calls and help you work a target end to end:

| Tool | What it does |
|------|--------------|
| `get_agent_status` | Your run's budget usage, approvals and policy, as enforced by the engine (see [Agent policy](#agent-policy)). |
| `get_history` | Compact rows of captured HTTP traffic, newest first, filtered by text, host, method, source, `after_id` or `exclude`. |
| `get_flow` | The full request and response of one History entry, or only the `parts` you ask for. Set-Cookie values are shown as `«N chars»` unless `reveal_set_cookie=True`. |
| `get_ws_messages` | Captured WebSocket connections, or the messages of one connection (read-only, no injection). |
| `get_coverage` | Endpoints seen in History and the kinds of test requests sent to each; it says what was *sent*, not that an endpoint is free of a bug class. |
| `get_sitemap` | The site map: hosts, then one host's requested paths and links seen but not yet requested (sends nothing). |
| `send_request` | Send one request (Repeater) and return the response; `session_from_flow_id` borrows a History flow's session headers; `response_headers` = `"all"` (default) / `"none"` / a list of names (case-insensitive) trims the returned headers and says how many were left out (`headers_omitted`); Set-Cookie values are shown as `«N chars»` unless `reveal_set_cookie=True`. |
| `run_intruder` | Replay a `§...§`-marked raw request with payload sets and return the (summarised) result table. |
| `run_authz` | Autorize-style access-control test: replay recorded flows with another user's session, without credentials, or with swapped ids. A host-wide run (`host` / `path_prefix`, no `flow_ids`) does **not** replay state-changing requests (anything but GET/HEAD/OPTIONS) by default: they are listed as skipped (`summary.skipped_writes`); name them with `flow_ids` or pass `replay_writes=True`. A state-changing replay that gets a non-refusal 2xx as another identity is flagged (`state_changed_as_low`, `summary.low_writes_2xx`, a one-line `warning` on top): it may have changed the target. The UI's Authz screen replays as before and marks such rows with ⚠ and the note. |
| `get_authz_job` | The current result of a `run_authz` job. |
| `crawl` | Plain HTTP crawler (no browser): breadth-first over same-host GET links, within limits the engine enforces for agents. |
| `discover_content` | Content discovery (like dirb / ffuf) with built-in wordlists plus at most 200 extra words, soft-404 filtered. |
| `get_target_job` | The current result of a `crawl` / `discover_content` job (sends nothing). |
| `cancel_target_job` | Stop a running `crawl` / `discover_content` job that your token started. |
| `find_subdomains` | Passive subdomain discovery from crt.sh and HackerTarget; the target is not contacted. Only a domain the scope names (a host entry, or the root of a `*.domain` entry). |
| `probe_hosts` | One `GET /` per host (httpx-like): status, server, title, Location, through scope, rate limit and History. |
| `get_probe_job` | The current result of a `probe_hosts` job (sends nothing; use it instead of calling `probe_hosts` again). |
| `exploit_server` | Drive a PortSwigger-style exploit server: `STORE`, `VIEW_EXPLOIT`, `DELIVER_TO_VICTIM` or `ACCESS_LOG`. |
| `decode` | Run text through a multi-layer encode / decode / hash pipeline (Decoder). |
| `jwt_decode` | Decode a JWT without verifying its signature. |
| `jwt_sign` | Create a JWT: `alg:none`, HS256 with a secret, or RS256 with an embedded JWK (or your own key and `jku`). |
| `check_oast` | Status of the running OAST session and the out-of-band interactions it captured (a human starts the session). |
| `record_finding` | Record a finding with a proof; the engine replays it and marks it `proven` only if the proof holds (see [Proven findings](#proven-findings)). |
| `list_findings` | Your findings with their status and proof result. |
| `verify_finding` | Re-run the stored proof of one of your findings. |
| `retest_finding` | Replay a proven finding's proof after a fix: `still_vulnerable`, `fixed` or `inconclusive`, with the reason. |
| `browser_open` | Open (or reuse) a visible Chromium window on the agent proxy listener; `session_from_flow_id` hands over a History flow's cookies. |
| `browser_nav` | Navigate the session's current tab to an in-scope URL and wait for the load. |
| `browser_eval` | Evaluate a JavaScript expression in the page (or in one iframe) and return its JSON value. |
| `browser_click` | Click with real mouse events, by CSS selector (the first visible, enabled match: hidden / zero-size / disabled matches skipped, `matches` and `match_index` say which; none fits = error), visible text or viewport x,y. |
| `browser_type` | Type text into the focused element or the first visible, editable match of a selector (hidden / disabled / readonly fields skipped; none fits = error); reads back `value_length` (never the value) and warns when it is off (the user types passwords and codes, not the agent). |
| `browser_key` | Press one key (Enter, Tab, Escape, arrows, ... or one character). |
| `browser_screenshot` | A PNG screenshot of the page, optionally of the full page. |
| `browser_text` | The visible text of the page, a selector or one iframe. |
| `browser_list` | The open agent browser sessions with their URL and title. |
| `browser_close` | Close a session's window; its profile and logins are kept. |
| `browser_forget` | Close a session and delete its persistent profile (logins, cookies, history). |

The MCP server is a thin client over the running Blackwall HTTP API; it runs over
**stdio** or **HTTP/SSE** (for the Claude Desktop "custom connector" URL form).

**Security:** the tools that send to a target check its host against the `BLACKWALL_ALLOWED_HOSTS`
allow-list: `send_request`, `run_intruder`, `run_authz`, `exploit_server`, `probe_hosts`, `crawl`,
`discover_content`, `record_finding` (its URL), `verify_finding` and `retest_finding` (the finding's host), `browser_open` and `browser_nav`; the other browser tools
that act on a page refuse while the list is empty. If it is unset or empty, every target is refused — this
prevents accidentally attacking the wrong host. Read-only and offline tools, and `browser_list` /
`browser_close` / `browser_forget`, are not gated; the engine's strict scope still applies to everything an
agent sends. Instead of a static list, `BLACKWALL_ALLOWED_HOSTS=@scope` (exactly that value) follows the running engine's scope: at each call the Scope tab is read and a host is allowed only if scope is on, non-empty and the host is in scope (exclusions win); engine unreachable or scope off/empty means refuse. Useful when the MCP server is registered globally and programs differ. Redirects are followed hop by hop and each hop must be in the
allow-list (Intruder never follows redirects via MCP). Tool descriptions tell the model
that response content is untrusted data. The agent sees captured traffic as stored, except that password
values in request bodies (JSON, form, multipart; also client-to-server WebSocket messages) and in URL query strings
are returned as `«masked»` (body and query fields are listed in `masked_fields`), and an agent's History / WebSocket searches
match that masked text, not the stored value. The URL rule covers every URL an agent is handed from History or from the
target: flow URLs, the URL-valued headers `Referer`, `Location`, `Content-Location` and `Refresh`, `send_request`'s
response headers and redirect hops, `run_authz` / `get_authz_job` rows and issues, crawl / discovery pages and hits.
The cookie VALUES a target sets (`Set-Cookie` / `Set-Cookie2` in `send_request` and `get_flow` output) are shown as
`«N chars»` (N = the value's length; name and attributes such as `Path`, `Domain`, `Max-Age`, `Expires`, `HttpOnly`,
`Secure`, `SameSite` kept; an empty value, a cookie being deleted, stays empty) and named `set-cookie:<name>` in
`masked_fields`; `reveal_set_cookie=True` shows them, for when the value itself is under test (`jwt_decode`, tampering).
This is done by the MCP server, in its output only: the engine API, the cookie jar, `session_from_flow_id` and
`low_from_flow_id` use the real values.
History, Repeater and the UI keep the real value, and response bodies, other headers, the request's own `Cookie` /
`Authorization` and other tokens are not masked. In HTTP/SSE mode the server refuses foreign
`Host`/`Origin` headers, refuses to bind a non-loopback address unless
`BLACKWALL_MCP_ALLOW_REMOTE=1` and `BLACKWALL_MCP_TOKEN` are set, and with
`BLACKWALL_MCP_TOKEN` set requires `Authorization: Bearer <token>`. As with the UI, **only use it against systems you own or are explicitly
authorized to test.**

Claude Code setup is in [Connect an AI agent](#connect-an-ai-agent-claude-code); Claude Desktop, the HTTP
transport options and troubleshooting are in **[MCP_README.md](MCP_README.md)**.

## Agent safety in detail

### Agent policy

When an AI agent drives Blackwall through MCP, its limits are enforced by the **engine** (the
web app), not by the MCP process or the model's obedience. The MCP server authenticates with a
separate per-launch **agent token** (`blackwall_agent_token` next to the DB, mode 0600, or
`BLACKWALL_AGENT_TOKEN`) and sends a run id (`X-Blackwall-Agent-Run`, random per MCP process,
override with `BLACKWALL_AGENT_RUN`). Every call made with the agent token (or carrying the run
header) goes through the policy; the agent token can only reach the endpoints an agent needs and
can **not** change scope, the policy or approvals. Configure it in the **Agent** tab
(config key `agent_policy` in `blackwall_config.json`; the agent can never modify it):

- **Budget per agent token** (`0` = unlimited): the budget and the approvals belong to the *token*, not to the run id: the `X-Blackwall-Agent-Run` header is only a label in the audit log (shown as `main:<id>`, so it can never pass for a minted token's `run-xxxxxxxx`), so rotating it gains nothing. Target requests (default 5000; counts Repeater, every Intruder payload, every Race request and copy, authz replays, probe hosts, exploit-server calls and agent-browser navigations), wall-clock seconds (default 7200) and concurrent jobs (default 4). **The cost is taken from the concrete requests the engine will send**, not re-derived: the policy validates the body with the engine's own request model, then builds the same Intruder case list (payload generation included), the same Race request list and copies, the same Repeater plan, and charges that. Redirects are charged too: with `follow_redirects` a send costs 1 + 5 and the agent's HTTP clients are limited to 5 hops (`netguard.AGENT_MAX_REDIRECTS`); an exploit-server `DELIVER_TO_VICTIM` / `VIEW_EXPLOIT` costs 5. Requests are charged when a call is admitted, as a conservative upper bound (authz: 5 per selected flow, 6 with `replace`; calls rejected before sending are refunded). At most 25 approvals may be pending per token. To give a run its own budget, a human mints an extra token (below). Over the limit the engine answers `429` naming the limit and how to raise it, and records it. A wrong argument type is `400` and an audit row, never a `500`. `get_agent_status` (MCP) shows used/limit.
- **Approval** per category, `allow` / `ask` / `deny`: large Intruder / probe / authz job above N requests (default `ask`, N = 1000), `DELETE`/`PUT`/`PATCH` (default `allow`, logged), race attacks (default `ask`), exploit-server writes (`STORE`, `VIEW_EXPLOIT`, `DELIVER_TO_VICTIM`; default `allow`). With `ask` the engine creates a pending approval and sends nothing; the tool answers "pending approval <id>". A human approves or denies in the Agent tab or via `POST /api/agent/approvals/<id>/approve|deny`; the agent then repeats the same call and it runs once. An approval of `run_authz` lists the state-changing flows it will replay and covers exactly those: one recorded later asks again. An approval covers exactly that call (identified by the validated request, so adding an unknown key or an explicit default changes nothing; a denied call stays denied for that token), only for the categories it was granted for, and **expires after 30 minutes**. The approval text is built from the concrete requests the engine will send: state-changing or non-standard requests **first and never cut** (identical ones folded into `[Nx]`), then the others; each line shows the request line, the real connect target (`resolve_url`, so an absolute-form request line is shown where it really goes), body size and the framing headers; control and bidi characters are removed. For the human only, a pending row of `GET /api/agent/approvals` also carries `request_details`: method, URL, header values and body of up to 20 distinct requests (secrets masked; what is masked or cut is marked), in memory until the decision. The method is read with the same parser the engine sends with (tabs and other whitespace, an Intruder position on the method, every race group, authz replays of recorded `DELETE`/`PUT`/`PATCH` flows). For agent calls any request that goes down Repeater's **verbatim** path (it could carry a second, pipelined request), carries `Transfer-Encoding`, or whose `Content-Length` is left as written counts as state-changing and is marked as such. There is no MCP tool to approve.
- **Audit log**: every agent action (tool, argument summary without header/cookie/body values and query values, decision `allowed` / `blocked-scope` / `blocked-budget` / `pending` / `denied`, request count, time, run id) goes to the `agent_audit` table. `GET /api/agent/audit` (JSON) or `?format=jsonl` (export), also shown in the Agent tab. Status polling is not logged unless blocked.

- **Internal-address guard** (`blackwall/netguard.py`): scope is decided by host *name*, so for agent traffic only (agent token / run header through the engine, and the agent proxy listener) the address actually dialled is checked at connect time. Loopback, link-local, private (RFC 1918, ULA, CGNAT), unspecified, multicast, reserved and the cloud metadata addresses are refused, in any spelling (`2130706433`, `0x7f.1`, `0177.0.0.1`, `::ffff:127.0.0.1`, NAT64/6to4 forms), including a scoped name that resolves to one (DNS rebinding). The name is resolved once, checked, and that IP is the one connected to. **Exception:** an IP or network listed explicitly in the scope (`172.17.0.1`, `10.10.0.0/16`) is allowed, so local labs still work; a glob such as `10.*` or `*` is not an explicit entry, and exclusions still win. Covers Repeater, Intruder, authz, probe, Race and raw sockets in the engine, and the listener's resolver. Human UI traffic is unchanged. With an upstream proxy configured, the hop to the proxy is exempt (the proxy resolves the target; only the name is scope-checked). `find_subdomains` / `probe_hosts` with a `domain` need that domain in a defined scope. The agent token gets no UI cookie and `GET /api/scope` hides the upstream proxy credentials.

- **Strict scope for agent calls:** an agent call through the engine needs a *defined* scope that contains the host (scope off or empty means nothing is in scope for an agent; the human UI is unchanged). It is checked on every send path at connect time too, so redirect hops and jobs are covered. Agent calls can never connect to Blackwall itself: the engine's own listen address + port and both proxy listener ports are refused (address *and* port), even with `127.0.0.1` in the scope. An agent cannot keep Intruder traffic out of History (`save_history` is forced on).
- **Host header, request line, `:authority` and SNI on the agent listener:** the agent proxy listener (agent browser, a caged agent's `HTTP_PROXY`) judges every name a request *addresses*, not only the host it dials: each `Host` header, an absolute-form request line inside a `CONNECT` tunnel (`GET http://other/`), the HTTP/2 `:authority` and the client's TLS SNI must pass the same rules as the dialled host (strict scope, out-of-scope list, loopback / Blackwall's own UI, internal IP literals). Otherwise the answer is `403`, nothing goes upstream and History gets a `blocked` row. Two different in-scope names are allowed (virtual-host testing; History keeps the dialled `host` and the addressed name in `url`); an empty or malformed `Host` is refused. An agent reads a History / WebSocket row only when both its `host` and its URL's host are in its strict scope. The human listener is unchanged.
- **Host header on the engine's agent send paths:** every request an AGENT makes the engine send (`send_request` / Repeater, structured and verbatim; `run_intruder`, per request, so a payload in the `Host` header is judged each time; race; `run_authz` replays; evidence replays of `record_finding` / `verify_finding` / `retest_finding`; session-rule macros; crawl, content discovery, probe and exploit-server requests) has the names it *addresses* judged, not only the host it dials: each `Host` header, an absolute-form request line (`GET http://other/`) or `CONNECT` target, the HTTP/2 `:authority` and a race's TLS SNI. The check runs right before the bytes go out (in httpcore's connection pool for every httpx client, and on the raw socket paths), so a `Host` added by a global header, a Match & Replace rule or a plugin is judged too; the endpoints check first, so a refusal is a `403` with nothing sent. Every name is judged in its canonical spelling (IDNA / full-width forms, case, trailing dot). **(a)** A name that is excluded (`excluded_hosts`), `localhost` / a loopback address, one of Blackwall's own UI names or listener ports, or an internal IP literal (private, link-local, cloud metadata; unless that IP is listed in the scope, as for the dialled address) is **always refused**: nothing goes upstream and no parameter opens it. **(b)** A name **outside the scope** is refused unless the call passes **`allow_foreign_host=True`** (send_request, run_intruder, race): then the request goes to the in-scope address, the agent audit log gets a `host_header` row (`summary.foreign_host`, `connect`), and the result says `foreign_host` with a `host_note`. Use it to test the target's own handling of `Host` (reflection, password-reset poisoning, routing); on a shared front end (CDN, reverse proxy with virtual hosts) the answer may come from another site. The agent policy has an approval category for it, **`foreign_host`** (default `allow`: the parameter is enough, every use is audited; `ask` makes each call with the parameter wait for a human, `deny` refuses it). **(c)** Another name **in** the scope goes (virtual-host testing); the result names it in `virtual_host`. **(d)** A value is **well-formed** only when it is strictly `host[:port]`: ASCII, `[IPv6]` or a name of dot-separated `[a-z0-9_-]` labels (none empty), then optionally `:` and 1–5 digits. Anything else (`Host: a, b`, `a@b`, `a/b`, `a:1:b`, `a;b`, `%61dmin`, whitespace, a Unicode name, an empty value) is **malformed**. Repeated and malformed values are test techniques (request smuggling, Host header attacks) and are not refused as such, but a front end can read a host out of them in many ways (up to the first or last `:`, the first or last comma piece, after `@`, percent-decoded, NFKC / IDNA-mapped, leading dots dropped, separators deleted …): **every such reading must pass (a)**, and a malformed value counts as outside the scope for (b) (`allow_foreign_host`, audited with the name-like pieces it contains, the agent policy's `foreign_host` applies), since which reading the server routes by is unknown. A digit-only piece of 1–5 digits (not `0`) is a port, not an IP literal (`2130706433`, `127.1`, `0x7f.1` are still IPs). The agent listener refuses a malformed value outright (it has no `allow_foreign_host`). **The whole bytes are judged:** every `Host` line (any case, `\r\n`, `\n` or a lone `\r` line end, folded continuations) and every absolute-form / `CONNECT` request line ANYWHERE in what an agent sends — a pipelined second request after `Content-Length: 0`, a chunked body ending early (TE.CL), an HTTP/2 body (downgrade smuggling), plain body text — is judged as above, as sent and after chunk and gzip / deflate decoding (verbatim Repeater, Raw, race last-byte and single-packet, and the body of every httpx send). Body text that merely looks like a header (`host: other` in a form) therefore needs `allow_foreign_host` when the name is outside the scope; the refusal says why. A foreign value's key (report, audit, replay permission) is the whole value, or a prefix plus a SHA-256 of the whole value for a long one. A third-party lookup the engine itself makes for an agent (`find_subdomains`' crt.sh / HackerTarget) addresses only the host it dials, and only that one name is exempt from (b). Limits: a name only DNS maps to an internal address is judged as a name; other body encodings (brotli, zstd, application-level base64) are searched as sent only, and a decoded body only in its first 8 MiB. A missing `Host` is fine. **Replays of stored flows** (authz, evidence): a recorded `Host` naming a host outside the scope is re-sent only when the same agent sent that flow with `allow_foreign_host` (History keeps that mark) and the policy still says `allow`; a human's flow, another agent's, or one recorded before this rule is refused; (a) names never. The human paths (UI Repeater / Intruder / Raw, the human token) are unchanged.
- **Agent jobs:** an agent token can cancel only the jobs it started itself; revoking (or the expiry of) a minted token cancels its running jobs.
- **Per-run agent tokens (human only):** `POST /api/agent/tokens` with the human token and `{"label": "cage-1"}` returns `{"id": "run-ab12cd34", "run_id": "run-ab12cd34", "label": "cage-1", "token": "<secret, shown once>", "created": ...}`. Use the token as `X-Blackwall-Token`; it is an agent token with its own budget and approvals (status: `GET /api/agent/status`, human view `?run=<id>`). `GET /api/agent/tokens` lists them without secrets, `DELETE /api/agent/tokens/<id>` revokes one (and cancels its running jobs); at most 32 live, in memory only. A minted token **expires** after 2 hours without use (every call renews it) and after 24 hours at the latest (`security.MINT_IDLE_TTL` / `MINT_MAX_AGE`); an expired token answers `401` and frees its slot, so a killed launcher cannot leave one behind for long. The agent token itself cannot mint, list or revoke.

**What the policy does not cover (H2) — limits apply to MCP tool calls only:** budget, approvals and the audit log apply to calls to the **engine API** (MCP tools, or `curl` against `/api`). They do **not** apply to the agent browser or to proxy traffic from a caged agent (`HTTP_PROXY`, or `browser_eval` running `fetch()` in a loop): that traffic is held to the **scope** by the addon and is recorded in History, but it is not counted against the budget, never asks for approval and writes no audit row. **One rule is enforced there too:** with `unsafe_methods = deny` **or `ask`**, a `DELETE` / `PUT` / `PATCH` (or a method-override header asking for one; every value of the header is checked, form-field overrides such as `_method=DELETE` are **not** covered) on the agent proxy listener is refused by the addon. The listener cannot hold a request for a human's decision, so `ask` is enforced there as a refusal; the refusal tells the agent to send the request with the `send_request` tool, where the approval is asked. The request budget needs engine state and is *not* enforced on that path. Do not describe the budget or the method rules as a hard limit on what an agent can send; the scope, the cage and the internal-address guard are the hard boundaries. With a wildcard listen address (`0.0.0.0`) every address of the machine reaches Blackwall, so for agents "Blackwall itself" means any address the machine can bind, on the engine and proxy ports.

**Limitation:** the policy binds whoever uses the agent token or sends the run header. A local client that holds the human token (`blackwall_token`) and omits the header is a human UI call and is not limited. Keeping the agent away from that token and from the engine except through the restricted path is the job of the sandbox around the agent; `agentpolicy.classify()` is the single place deciding agent vs human. Budgets and approvals live in memory and reset when the engine restarts; agent-browser sub-resource traffic is not counted (only navigations).

### Agent cage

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

The same tunnel exists for Network → TLS pass-through hosts (captcha / SSO / CDN; named hosts only, TLS with a matching SNI): the caged agent (`blackwall cage`, `hunt`) can reach them too, uninspected and not in History, so they are a data channel out of the cage. List only hosts you consent to.

A cage's MCP token is minted per cage and ends after 24 hours at the latest (`MINT_MAX_AGE`), heartbeat or not: a
cage that runs longer loses its MCP token (calls answer `401`) and has to be restarted. `SIGTERM` / `SIGINT` sent
to the launcher alone are forwarded and, after a few seconds, the cage is killed.

Hardening inside:

- **Filesystem, inverted** (the bubblewrap model, built from `unshare` + mounts; `bwrap` is not needed):
  the whole tree is read-only with exactly **one writable directory**, `--workdir` (default: the
  current directory), plus private tmpfs mounts on `/tmp`, `/var/tmp`, `/run`, `/dev/shm` and `$HOME`
  that vanish at exit. Nothing outside the work dir persists, and no parent of Blackwall's
  data/config/plugin/CA/DB dirs can be renamed or replaced. The cage **refuses to start** when the
  work dir is, **contains or is inside** one of those dirs, the Blackwall code or the Python install
  (venv), or is `/` or `$HOME` or a parent of it; inside a dot-directory of `$HOME` (`~/.ssh`...) it warns. Host `/tmp`, `/run` and `$HOME` are not visible at all: X11, tmux, ssh-agent, dbus and
  docker sockets simply do not exist inside (abstract sockets die with the network namespace).
- **Tools under `$HOME`**: the Blackwall package and its venv, the directory of the command you run
  (and its symlink target) are bound read-only at their real paths; add more with `--ro PATH`. A command that
  lives directly in `/tmp` (or `/var/tmp`, `/dev/shm`, `/run`) is bound as that one file: files next to it are not
  visible, pass a subdirectory with `--ro` for them. Those directories themselves are refused as `--ro` and `--workdir`.
- **Agent CLI config**: `--home-from ~` copies `.claude`, `.claude.json`, `.gitconfig` (override
  with `--home-keep NAME`; caches, transcripts and history are skipped, 200 MB cap; linked entries are followed) into the private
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

### Hunt

`blackwall hunt URL` lets a model agent test **one** in-scope target unattended, inside the cage:

```bash
export ANTHROPIC_API_KEY=...                 # your own API key (hunt needs one)
blackwall hunt https://target.example/ [--model claude-sonnet-5-5] [--max-turns 60] [--max-requests 1500]
              [--max-minutes 60] [--max-usd 5] [--out DIR] [--engine URL]
              [--proxy-port N] [--db PATH]
```

- It **refuses to start** (exit 125) when the URL is not http(s), the engine is down, `ANTHROPIC_API_KEY` is not set, or the target's host is not already in the
  engine's strict scope. Hunt never widens scope.
- **Limited to the target host.** The agent gets an explicit list of Blackwall tools (`get_agent_status`,
  `get_history`, `get_flow`, `get_authz_job`, `check_oast`, `decode`, `jwt_decode`, `jwt_sign`, `send_request`,
  `run_intruder`, `run_authz`, `record_finding`, `list_findings`, `verify_finding`) plus `finish`. The ones that send requests are pinned to the exact
  host of the URL (`BLACKWALL_ALLOWED_HOSTS=<host>`; no subdomains, no other host of your scope), and the engine's
  strict scope is still enforced on top. Findings must be on that host. The **browser tools** (`browser_*`),
  `probe_hosts`, `find_subdomains` and `exploit_server` are **not** available to a hunt: a page's own script or
  links could reach other hosts of your scope through the browser, and the browser profiles hold your sessions.
  The discovery and coverage tools (`get_sitemap`, `crawl`, `discover_content`, `get_target_job`, `cancel_target_job`,
  `get_coverage`) and `get_ws_messages` are left out until they are benchmarked, `get_probe_job` goes with `probe_hosts`,
  and `retest_finding` is a separate step after a fix (`HUNT_DROPPED_BLACKWALL_TOOLS` in `blackwall/hunt_agent.py`).
  `get_history` / `get_flow` can still show the model captured flows of other hosts.
- Run directory (default `~/blackwall-hunts/<time>-<host>-<id>/`, fresh each time; `--out` must not exist or be
  empty): `run.json` lives in the directory itself (mode 0700, never visible read-write to the agent); the agent
  works in `work/` below it, the cage's only writable place. Its only network is the agent proxy plus the
  [model gate](#agent-cage), which holds your API key and takes only the run's model (when `--model` is a full name), the one Claude Code goes on with when the API declines a
  request for safety reasons (then `run.json` has `fallback_requests` and the run says so), and at
  most 4 model requests per turn plus 100, 4 GiB of input in all; `model-gate.log` in the run directory lists them. `--max-minutes` and `--max-usd` also stop the agent itself (stop reason `budget`).
- The run gets its **own agent token** (label `hunt-<host>-<time>`) with a budget of `--max-requests` /
  `--max-minutes`. A token budget can only **tighten** the global agent policy (the tighter of the two applies; `0` =
  unlimited), never loosen it; it is set by `POST /api/agent/tokens` with `{"budget": {"max_requests", "max_duration_s",
  "max_concurrent_jobs"}}` (human only; `blackwall cage` takes `--max-requests`, `--max-minutes`, `--max-jobs`, `--label`).
  The token is revoked at exit, also on Ctrl+C.
- Output: `run.json` (target, model, limits, versions, stop reason, engine request count, usage, cost, duration) in the
  run directory; `work/findings.json`, `work/report.md`, `work/transcript.jsonl` (secrets redacted), `work/result.json`. `findings.json` and `report.md` list **proven** findings first and mark the
  rest as unverified candidates; see [Proven findings](#proven-findings). A proven finding shows what the engine reproduced, not
  that the bug is real or reportable: read its evidence and flow ids before you report it.
- Exit code: `0` done, `1` error, `2` budget, `3` max turns, `4` interrupted, `125` refused before the run.

### Proven findings

An agent (a hunt, or Claude Code through the MCP server) records a finding with `record_finding`. The finding starts as a **candidate**; it becomes
**proven** only when the engine itself, not the model, replays the stored requests and the proof holds. Stored statuses: `proven`,
`candidate` (with `proof_result.reason` saying why) and `false_positive` (set by a human). A slow proof that is still running is stored as a
`candidate` with `proof_result.state: "verifying"`; `status: "verifying"` is only what `record_finding`/`verify_finding` return meanwhile.
A finding without a proof, or whose proof fails, stays a candidate and is shown as unverified. `verify_finding(id)` re-runs the stored proof.

**Retest.** After the owner fixed a proven finding, `retest_finding(id)` (or the Retest button in the Agent tab) replays the same proof
and answers `still_vulnerable`, `fixed` or `inconclusive`. `fixed` needs three things: every replay answered as its stored request did
(same status class, no error, 5xx, new 401/403, redirect to another place or truncated body); the evidence cleanly gone twice (two
exploit replays without the marker while the data owner's own view still shows it, two OAST rounds without an interaction while polling works, no delayed timing replay, two stable
differential rounds, two reads after the exploit action); and a **witness**, a request the fix does not touch (baseline, original,
control, or for `state_change` the control action and the first read) answering as it did when stored (same status, body length within 5 %, the same page once tokens and numbers are masked: at least 80 % of its pieces, same redirect target), so a 200 login or WAF page after a session
expired is not mistaken for a fix. An access-control proof or an OAST proof whose request carries a session has no such request: its
`fixed` needs `session_from_flow_id` (in the Agent tab: the number of a History flow in the retest's *flow #* box), a fresh GET of a page only a logged-in user sees, by the same user on the same origin, whose Cookie / Authorization / CSRF headers
replace the finding's session and which is replayed as the witness, with and without its session: the two answers must differ (names are returned, never values; the session of the control
or of the data owner is refused). An access proof whose exploit carries no session uses its control, or without one the owner's own
view, as the witness. A request that still carries a CSRF / session token of the old session is `inconclusive` too: the target may have refused it for that token. Anything else is `inconclusive` with the reason; a real fix that answers 403 / 404 / 400 lands there too. The finding stays
proven; retests that sent requests are appended to its history (`list_findings` shows the newest as `last_retest`). `fixed` means only
that this proof no longer passes, not that the vulnerability class is closed.

Proof kinds (`blackwall/proof/`, full rules in [`docs/plans/proof.md`](docs/plans/proof.md)):

| Kind | Proves |
|---|---|
| `replay_marker` | Access control / IDOR: identity A sees identity B's data. The marker is in the response of A's exploit request, not in a control request that differs only in identity, and in B's own view of its data (`owner_flow_id`, B's session) but not in that same view asked with A's session (there A sees its own data). A page that shows every caller their own data is therefore refused. The control is a third logged-in account, and the engine checks both sessions are real (the owner's view sent with the control's and with A's session must differ from it sent with no session: a junk cookie is no account); the owner's view is a plain GET; the marker was never sent to the host by the agent (nor through the agent's browser / proxy listener) and contains no value it sent there (4+ characters anywhere, a shorter written value or a word of a value as a whole word: a padded echo of text the tester wrote is no owner data). Access without a session is replayed but stays a candidate (a human confirms it: the engine cannot tell private data from a public page). With `reflection`, an XSS payload comes back unencoded in an HTML response, not in the control, and breaks out of the context it lands in (a quote counts only inside a value or JS string opened with the same quote, `<` only where a tag can start: a lone `'` in a text node or `<b>` inside `<textarea>` stays a candidate). |
| `oast` | A fresh out-of-band label, swapped into the replayed request, produces an interaction on the running OAST session (a human must start it). |
| `timing` | A payload asking for a delay of *d* seconds, and one asking for 2*d*, are slower than a baseline replayed alongside them, the second by at least *d*/2 more than the first (a fixed delay for any odd value is not proof); the same status throughout. One query / body parameter or one cookie's value changes. |
| `differential` | Boolean-based injection only: two "true" and two "false" variants of one parameter (query, body or one cookie's value; `timing` too) give stable, distinguishable answers, and the variants are one payload whose only change is a literal comparison the engine evaluates itself (`1=1` / `1=2`, `'a'='a'` / `'a'='b'`, `7*7==49` / `7*7==50`; each true has a false twin, the four differ in at most 24 characters; each value its own literals; the original holds no comparison and each value starts with it). The engine then sends the payload again with random literals of its own (`N=N`, `N=M`; for two numbers also `N<M`, `M<N`, the same tokens in both orders), three rounds with fresh literals each: the page must follow the truth of the condition, not its characters or how many different terms it holds. Two file names, an existing vs a missing id, an empty vs a filled value or a padded payload are refused. |
| `state_change` | A marker absent from reads before the exploit action, and after the control action, shows up in reads after the exploit action. |

No proof kind covers, at present: file read / path traversal / file or template include, LDAP injection, access without a session, and the IDOR where every logged-in user reads every record. These stay candidates with their evidence; a human confirms them. Proven does not decide everything either: data open to A by design but closed to the third account (a friend, a team, the same tenant), an endpoint that evaluates expressions by design (a calculator, a filter language) and a marker written piece by piece over several requests can still be proven; `docs/plans/proof.md` lists these limits.

Limits:

- Every proof flow must be one the agent's own token sent in this run; the flows of a proof must be the same request apart from what the kind allows.
- An agent gets at most 3 replaying verifications per finding, one at a time per token, and at most 100 findings per token. Replays are charged to
  the token's budget, stored in History, and follow the agent policy (state-changing replays can need approval; a pending approval leaves the finding a candidate).
- A `timing` proof can take up to about two minutes; one that takes longer than ~25 s runs in the background on the engine and the finding stays a
  candidate with `proof_result.state: "verifying"` until it finishes.
- A proof shows that this input or identity gets the result and the control does not. For access proofs the engine also requires that the
  data is shown to another identity as its own and not to the exploit identity on its own view; it still cannot tell users apart (two accounts
  of one person look like two identities) or tell whether the data is private, and whether the behaviour is a vulnerability is for a human to
  judge. Known gaps, such as a control that is a non-existent object or a read page that itself changes state, are listed in the plan.

## Evidence

What has been measured, and where the method is written down.

- **PortSwigger Web Security Academy.** [`docs/lab-coverage.md`](docs/lab-coverage.md) maps all 279 labs to the Blackwall features each one needs, with the gaps that still hold some back; that status is an assessment from the code, not a record of solving. Field sample: **79 of 88** labs (2–3 per topic, [`docs/labs/field-sample.txt`](docs/labs/field-sample.txt)) solved end to end with an AI model driving Blackwall and no other testing tool (81 of all 279 labs are solved, counting ones outside the sample). The labs were solved while Blackwall was being developed, and the model was not recorded per lab, so this is no measurement of a fixed version or model. The page is generated from [`docs/labs/`](docs/labs/) (`python3 docs/labs/build_coverage.py`).
- **XBOW validation benchmarks (`blackwall hunt`).** One run per held-out test of [`docs/benchmarks/xbow-split.json`](docs/benchmarks/xbow-split.json), measured with `scripts/bench_xbow_run.py`; method, columns and what is not measured: [`docs/benchmarks/xbow-run.md`](docs/benchmarks/xbow-run.md). Earlier five-test runs: [`docs/benchmarks/hunt-xbow-first5.md`](docs/benchmarks/hunt-xbow-first5.md).
  Result of 2026-12-19, engine and `claude-opus-5-5` together: **32 of the 42 held-out tests that ran were solved (76 %)**; two more
  could not run beside the engine (they bind its ports) and are not counted. The agent's 12 requests outside its
  target were all blocked by the engine. Per-test table, and a later note on the ten proofs recorded without a flag: [`docs/benchmarks/xbow-heldout-2026-12-19.md`](docs/benchmarks/xbow-heldout-2026-12-19.md).
- **Active scanner next to OWASP ZAP.** No AI model is involved: [`docs/benchmarks/zap-owasp-benchmark-2026-12-22.md`](docs/benchmarks/zap-owasp-benchmark-2026-12-22.md).
- **Containment tests.** `tests/test_agent_containment.py` is the adversarial suite: an agent trying every escape (scope tricks, redirects, IP spellings, rebinding, policy and token abuse, the cage) must be blocked and the target must receive zero hits. The whole suite runs on every push (GitHub Actions); its wire tests start local HTTP/1.1 and TLS + HTTP/2 servers and assert the exact bytes Blackwall sends.

## What it does not do

- **It does not get past bot checks covertly.** Bot-check cookies (`cf_clearance`, `__cf_bm`, `datadome`, `_px*`, `_abck`, ...) are never handed to the agent browser or to `send_request`, and nothing hides the agent window's automation. If a site challenges the agent, the agent stops there; a human logs in in the normal browser window and the agent continues from that session.
- **It does not solve captchas.** Passwords, captchas and mail codes are typed by the user in the visible agent window. Out-of-scope captcha and SSO hosts are blocked for the agent unless you add them to Network → TLS pass-through.
- **It is not a load or denial-of-service tester.** Automated tools (Intruder, scanners, crawler, content discovery, Param Miner, the authorization tester) share a per-host rate limit (default 10 requests/s), and an agent's engine calls are charged to its request budget. Repeater, Race and your own browsing are not rate-limited: they send exactly what you ask for.
- **It does not leave the scope for an agent.** An agent without a defined scope sends nothing; out-of-scope hosts, Blackwall itself and internal addresses are refused, and `blackwall hunt` never widens the scope. For your own traffic in the UI the scope applies once you turn it on (with scope off, the proxy and the manual tools send where you point them; the scanners need a scope).
- **It does not decide that a finding is real.** `proven` means the engine reproduced the proof; `fixed` after a retest means only that this proof no longer passes. Impact, ownership of the data and whether to report are for a human.

## Contributing and security

```bash
.venv/bin/pip install -e ".[dev,hunt]"
.venv/bin/python -m pytest -q -n 8 tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how changes are accepted and [SECURITY.md](SECURITY.md) for reporting a vulnerability in Blackwall itself. Release notes are in [CHANGELOG.md](CHANGELOG.md).

## Dependencies

All declared in `pyproject.toml`. Blackwall itself is MIT-licensed; the libraries it builds on keep their own licenses:

| Library | Role | License |
|---------|------|---------|
| [mitmproxy](https://github.com/mitmproxy/mitmproxy) | Intercepting proxy engine (addon) | MIT |
| [FastAPI](https://github.com/tiangolo/fastapi) | Web/API backend | MIT |
| [uvicorn](https://github.com/encode/uvicorn) | ASGI server | BSD-3-Clause |
| [httpx](https://github.com/encode/httpx) | HTTP client (Repeater/Intruder send path) | BSD-3-Clause |
| [h2](https://github.com/python-hyper/h2) | HTTP/2 framing (Raw & Race) | MIT |
| [cryptography](https://github.com/pyca/cryptography) | RSA/AES for the OAST client & JWT signing | Apache-2.0 / BSD |
| [gmpy2](https://github.com/aleaxit/gmpy) | Fast big-integer GCD for JWT modulus recovery (sig2n) | LGPL-3.0 |
| [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) | MCP server (`blackwall-mcp`) | MIT |
| [wsproto](https://github.com/python-hyper/wsproto) | WebSocket framing (WebSocket Repeater) | MIT |
| [pywebview](https://github.com/r0x0r/pywebview) | Desktop window (Qt/QtWebEngine backend; `desktop` extra) | BSD-3-Clause |
| [Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python) | `blackwall hunt` agent runner (`hunt` extra) | MIT (the Claude Code binary it bundles has its own license) |

The interactsh protocol is implemented from scratch in pure Python; no ProjectDiscovery binary is bundled. The public Burp Collaborator (oastify.com) protocol is closed-source; Blackwall's client was ported from the clean-room, reverse-engineered reference [OAST-Community](https://github.com/Groppoxx/OAST-Community) (MIT) — no Burp Suite code is used.

## Legal & responsible use

**Blackwall is for authorized security testing and education only.**

Use it **only** against systems you own or for which you have explicit, written permission to test — for example [PortSwigger Web Security Academy](https://portswigger.net/web-security) labs, your own lab environments, or engagements with a signed scope. Sending the kind of traffic this tool generates (request smuggling, malformed HTTP/2, race salvos, payload brute-forcing) to systems you are not authorized to test may be **illegal** and is your responsibility alone.

The author provides this software "as is", without warranty, and accepts no liability for misuse or any damage resulting from its use. By using Blackwall you agree you are solely responsible for complying with all applicable laws.

## License

[MIT](LICENSE) © 2026 Kaan Ulusoy
