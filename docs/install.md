# Install and run

The short version is in the [README](../README.md#install). This page has every way to install, the Docker details, ports, the data directory and how the local API is protected.

## Ways to install

Pick one. All three give you the same Blackwall.

**1. pipx (recommended)** — one command, isolated, upgradable:

```bash
pipx install git+https://github.com/KaanUlusoytxt/Blackwall.git            # headless: UI in your browser
pipx install 'blackwall[desktop] @ git+https://github.com/KaanUlusoytxt/Blackwall.git'   # + native window (pulls Qt WebEngine, large)
blackwall                  # desktop window (falls back to headless if the extra is missing)
blackwall --headless       # proxy + web UI, open the one-time "Login" URL it prints
blackwall-mcp              # MCP server for Claude / AI agents (see docs/mcp.md)
```

Options: `--proxy-port 8080`, `--agent-proxy-port` (default proxy port + 1), `--web-port 8000`, `--db PATH`, `--listen-host` (default `127.0.0.1`; IPv4 or a name, IPv6 listen addresses are not supported), `--version`. Installed this way, your data (database, config, token, projects, plugins) lives in the per-user data directory — `~/.local/share/blackwall` on Linux, `~/Library/Application Support/Blackwall` on macOS, `%LOCALAPPDATA%\Blackwall` on Windows — or wherever `BLACKWALL_HOME` / `--db` point.

To upgrade, close Blackwall and run the same `pipx install` command with `--force`; your data directory stays. Read "Before you upgrade" in the [changelog](../CHANGELOG.md) first, and reconnect your AI agent afterwards.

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

**`blackwall hunt`** (an unattended agent, see [Hunt](agent-safety.md#hunt)) needs the `hunt` extra, which installs the Claude Agent SDK (over an existing install add `--force`; for both extras write `blackwall[desktop,hunt]`): `pipx install 'blackwall[hunt] @ git+https://github.com/KaanUlusoytxt/Blackwall.git'`, or `.venv/bin/pip install -e ".[hunt]"` in a checkout.

## Requirements

- **Linux** (developed/tested there; the desktop window needs a display — X11 or Wayland). Headless mode works anywhere Python + mitmproxy run.
- **Python 3.12+** (mitmproxy 12.3 or later needs it)
- Optional: a Chromium-based browser (`chromium`, `google-chrome`, `brave`, …) for the one-click browser.

## Running, ports and data directory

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

## HTTPS capture (certificate)

To decrypt HTTPS, the client must trust the mitmproxy CA.

- **Easiest:** click **Open browser** on the Start or History screen — it launches a throwaway Chromium that accepts certificates signed by Blackwall's mitmproxy CA key; nothing is installed in a certificate store. No manual setup. Only if the CA file is missing or unreadable does it ignore all certificate errors. On Wayland, if Chromium dies at start or logs `'--ozone-platform=wayland' is not compatible with Vulkan` (it can then stay alive without a usable window), it is stopped and started once more with `--ozone-platform=x11` (XWayland); if that dies too, the error shows the last lines of `browser.log`. `POST /api/browser/open` takes an optional JSON body `{"url": "https://…"}` (http/https only) to open that page instead of `about:blank`.
- **Your own browser:** the CA is generated under `~/.mitmproxy/` the first time the proxy runs (or visit `http://mitm.it` through the proxy; the proxy answers that page itself, so it works with a scope set). Import `~/.mitmproxy/mitmproxy-ca-cert.pem` into your browser/OS trust store and set its proxy to `127.0.0.1:8080`.

## Local API protection

The web UI's HTTP API listens on `127.0.0.1` (`--listen-host`; the Docker image binds `0.0.0.0` inside
the container, so publish its ports on `127.0.0.1`), and it also refuses requests other web pages in your
browser could forge:

- **Host allow-list:** only `127.0.0.1` / `localhost` / `[::1]` and the one address or name you give with `--listen-host` (blocks DNS rebinding). `0.0.0.0` means every interface and adds nothing to the list. Add other names with `BLACKWALL_UI_HOSTS`. An agent cannot use the `--listen-host` address or name, on any port. The default `127.0.0.1` is the exception: with it in the scope, only Blackwall's own ports are closed to an agent.
- **CSRF check:** state-changing calls from another origin are refused.
- **Private files:** the database (captured traffic holds sessions and passwords), settings, saved projects and exports are
  created with mode 0600, and older ones are set to it when Blackwall starts. They are not encrypted.
- **Per-launch API token:** every `/api` call needs it. A plain `GET /` never hands it out. The launcher gets a **one-time login URL** (`/login?launch=<secret>`): the desktop window loads it by itself, `blackwall --headless` / `run.sh` / Docker print it as `Login  : http://127.0.0.1:8000/login?launch=...` (open it in your browser, like Jupyter's token URL). The secret is exchanged once for an HttpOnly, SameSite=Strict cookie and is then dead; a logged-in session can mint another with `POST /api/auth/launch-url`. Without the cookie `GET /` shows a hint (HTTP 401). Local clients read it from `blackwall_token` next to the DB (mode 0600) or from `BLACKWALL_API_TOKEN`; the MCP server uses the separate agent token instead (see [Agent policy](agent-safety.md#agent-policy)).
- **Strict CSP** on the UI (`script-src 'self'`) and all captured data is HTML-escaped.
