# Blackwall MCP Server

`blackwall-mcp` (installed) or [`mcp_server.py`](mcp_server.py) (source checkout) exposes Blackwall's tools over the
[Model Context Protocol](https://modelcontextprotocol.io/) so that MCP clients
such as **Claude Code** and **Claude Desktop** can drive Blackwall with tool calls.

The MCP server is a thin client: it talks to a **running** Blackwall instance's
HTTP API (default `http://127.0.0.1:8000`). It does **not** modify or embed
Blackwall — start Blackwall separately (`blackwall --headless`, `python app.py` or `./run.sh`).

```
Claude Desktop ──(MCP/stdio)──▶ mcp_server.py ──(HTTP)──▶ Blackwall API (127.0.0.1:8000)
```

## Install

The MCP SDK is a dependency of Blackwall itself: `pipx install` gives you the `blackwall-mcp` command, and in a
source checkout it comes with the editable install:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Security — read this first

The tools that send traffic to a target — `send_request`, `run_intruder`, `run_race`, `send_raw`, `run_authz`, `exploit_server`,
`probe_hosts`, `crawl`, `discover_content`, `record_finding` (its URL),
`verify_finding` and `retest_finding` (the finding's host), `browse_page`, `browser_open` and `browser_nav` — are
gated by an allow-list, to prevent accidentally attacking the wrong host:

- Set **`BLACKWALL_ALLOWED_HOSTS`** to a comma/space-separated list of allowed
  target hosts. Wildcards like `*.web-security-academy.net` are supported.
- If the variable is **empty or unset, these tools refuse every target** and tell
  you to configure it; the other browser tools that act on a page (`browser_eval`, `browser_click`, ...) refuse too.
- Special value **`@scope`** (exactly that, opt-in): follow the *running engine's*
  scope instead of a fixed list — handy when the server is registered globally
  (user level) and every program has a different scope. At each call Blackwall's
  Scope screen is read (`GET /api/scope`); a host is allowed only if scope is enabled,
  its allow-list is non-empty and the host is in scope by the engine's rules
  (`excluded_hosts` win). Engine unreachable, or scope off/empty: everything is
  refused.
- The read-only / offline tools (`get_history`, `get_flow`, `get_probe_job`, `decode`,
  `jwt_decode`, `jwt_sign`, `serialized_read`, `serialized_build`, `check_oast`, ...) and `browser_list` / `browser_close` / `browser_forget` are
  not gated. The engine's strict scope and the agent policy apply to everything an agent sends, gated or not.

Example:

```bash
export BLACKWALL_ALLOWED_HOSTS="0a1b00.web-security-academy.net, *.web-security-academy.net"
```

## Tools

The full list (42 tools, one line each) is the table in [docs/mcp.md](docs/mcp.md#tools);
each tool's description, as the model sees it, is its docstring in `blackwall/mcp_tools/`. The Raw sender is
not exposed as an MCP tool.

## Connect Claude Code

See [Connect an AI agent (Claude Code)](docs/mcp.md#connect-an-ai-agent-claude-code): a `.mcp.json`
entry (or `claude mcp add`) that runs `blackwall-mcp` with `BLACKWALL_ALLOWED_HOSTS` set.

## Connect Claude Desktop

1. Make sure Blackwall is running (`blackwall --headless`, `python app.py` or `./run.sh`).
2. Find the two absolute paths you'll need:

   ```bash
   # from the project root:
   echo "$PWD/.venv/bin/python"
   echo "$PWD/mcp_server.py"
   ```

3. Open Claude Desktop's config file:
   - **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
   - **Linux:** `~/.config/Claude/claude_desktop_config.json`
   - **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

4. Add a `blackwall` server entry (use the absolute paths from step 2):

   ```json
   {
     "mcpServers": {
       "blackwall": {
         "command": "/ABSOLUTE/PATH/TO/Blackwall/.venv/bin/python",
         "args": ["/ABSOLUTE/PATH/TO/Blackwall/mcp_server.py"],
         "env": {
           "BLACKWALL_URL": "http://127.0.0.1:8000",
           "BLACKWALL_ALLOWED_HOSTS": "*.web-security-academy.net"
         }
       }
     }
   }
   ```

   On Windows use the venv path `...\\.venv\\Scripts\\python.exe` and escape
   backslashes in JSON.

   Installed with pipx, use `"command": "blackwall-mcp"` and leave out `args`.

5. Restart Claude Desktop. You should see the **blackwall** tools available. Try:
   *"List the last 10 requests in Blackwall's history"* → `get_history`.

## HTTP mode (Claude Desktop "custom connector")

Instead of having the client spawn the process over stdio, you can run the server
as a long-lived HTTP service and point Claude Desktop's **custom connector** form
at its URL.

Start it in HTTP (streamable-http) mode:

```bash
# default address: http://127.0.0.1:9000/mcp
BLACKWALL_ALLOWED_HOSTS="*.web-security-academy.net" \
  .venv/bin/python mcp_server.py http
```

Pick the transport via argument or env var; host/port/path are configurable:

| Setting | Argument | Env var | Default |
|---------|----------|---------|---------|
| Transport | `http` / `sse` / `stdio` or `--transport` | `BLACKWALL_MCP_TRANSPORT` | `stdio` |
| Host | `--host` | `BLACKWALL_MCP_HOST` | `127.0.0.1` |
| Port | `--port` | `BLACKWALL_MCP_PORT` | `9000` |
| Path | `--path` | `BLACKWALL_MCP_PATH` | `/mcp` |

```bash
# examples
.venv/bin/python mcp_server.py http --port 9000 --path /mcp     # streamable-http
.venv/bin/python mcp_server.py sse                              # SSE transport
BLACKWALL_MCP_TRANSPORT=http BLACKWALL_MCP_PORT=9000 .venv/bin/python mcp_server.py
```

Installed with pipx, `blackwall-mcp http ...` takes the same arguments.

`http` is shorthand for the modern **streamable-http** transport; `sse` selects the
older Server-Sent-Events transport (same tools, same security).

**From another machine.** A non-loopback address needs `BLACKWALL_MCP_ALLOW_REMOTE=1` and
`BLACKWALL_MCP_TOKEN` (clients send `Authorization: Bearer <token>`). The server also checks the `Host`
header and answers `421 Invalid Host header` to a name it does not know. Bind to the address clients
use (`--host 192.168.1.20`), or, with `--host 0.0.0.0`, list the names and addresses they use in
`BLACKWALL_MCP_EXTRA_HOSTS` (comma-separated, no port, an IPv6 address in brackets), for example
`BLACKWALL_MCP_EXTRA_HOSTS=192.168.1.20,lab-pc`.

**Connect in Claude Desktop:**

1. Start Blackwall (`blackwall --headless`, `python app.py` or `./run.sh`).
2. Start this server in HTTP mode (command above), with `BLACKWALL_ALLOWED_HOSTS` set.
3. In Claude Desktop → **Settings → Connectors → Add custom connector**, enter the URL:

   ```
   http://127.0.0.1:9000/mcp
   ```

4. The **blackwall** tools appear once it connects. (The server keeps running in
   your terminal; stop it with Ctrl-C.)

> stdio mode (the previous section) is still supported and is what the MCP
> Inspector and a `command`/`args` config entry use. HTTP mode is for the
> custom-connector URL form.

## Use with any MCP client / quick check

The server speaks MCP over stdio:

```bash
BLACKWALL_ALLOWED_HOSTS="*.web-security-academy.net" .venv/bin/python mcp_server.py
```

Or inspect it with the MCP Inspector:

```bash
npx @modelcontextprotocol/inspector .venv/bin/python mcp_server.py
```

## Troubleshooting

- **"Blackwall is not running"** — start Blackwall first; check `BLACKWALL_URL`.
- **"No allowed hosts configured"** — set `BLACKWALL_ALLOWED_HOSTS`.
- **"Host not in the allow-list"** — add the target host to `BLACKWALL_ALLOWED_HOSTS` (or use `@scope` and define the scope in Blackwall).
- **Captcha / SSO does not load in the agent browser** — add those hosts (e.g. `www.google.com`, `www.gstatic.com`, `www.recaptcha.net`) to Blackwall's Project → Network → TLS pass-through; they are tunnelled untouched for the agent browser too.


## Agent policy (budget, approvals, audit)

The MCP server authenticates to the engine with the **agent token** (`blackwall_agent_token`, or
`BLACKWALL_AGENT_TOKEN`) and a run id (`BLACKWALL_AGENT_RUN`, default random per process). The
engine then enforces the budget, the approval policy and the audit log; the budget and the approvals
belong to the token, the run id is a label. See
[Agent policy](docs/agent-safety.md#agent-policy). `get_agent_status` shows used/limit and approvals. A tool that
answers "pending approval <id>" sent nothing: ask the user to approve it on Blackwall's Agent and approvals screen,
then repeat the same call. A session rule's login macro that runs for an agent's call or job counts
every request it sends against the same budget; when the budget is spent the macro step and the
request behind it are not sent (that request's charge is given back), and the tool reports "Agent budget
exceeded". The retry an "invalid session" rule sends after its macro counts as one more request.
