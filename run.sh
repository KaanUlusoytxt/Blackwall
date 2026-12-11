#!/usr/bin/env bash
# Starts Blackwall headless from a source checkout: proxy (mitmdump) + web UI (uvicorn).
# Same as the installed `blackwall --headless`. Ctrl-C stops both.
# Env: PROXY_PORT (8080), AGENT_PROXY_PORT (PROXY_PORT+1, the AI agent browser's own listener), WEB_PORT (8000), BLACKWALL_DB (default: ./blackwall.db).
set -euo pipefail
cd "$(dirname "$0")"

BIN="${BIN:-.venv/bin}"

if [ ! -x "$BIN/python" ] || ! "$BIN/python" -c "import mitmproxy, uvicorn" 2>/dev/null; then
  echo "No virtual environment. First: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi

export BLACKWALL_DB="${BLACKWALL_DB:-$PWD/blackwall.db}"
exec "$BIN/python" app.py --headless "$@"
