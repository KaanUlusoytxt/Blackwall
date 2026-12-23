# Dependencies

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
