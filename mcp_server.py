#!/usr/bin/env python3
"""Blackwall MCP server (thin wrapper; the code lives in blackwall/mcp_server.py
and the tools in blackwall/mcp_tools/).

Kept so existing MCP client configs that point at this file keep working.
The installed equivalent is the ``blackwall-mcp`` command.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from blackwall.mcp_server import *  # noqa: E402,F401,F403
from blackwall.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    main()
