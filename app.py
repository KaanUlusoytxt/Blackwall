#!/usr/bin/env python3
"""Blackwall desktop entry point (thin wrapper; the logic lives in blackwall/cli.py).

    .venv/bin/python app.py

Same as the installed ``blackwall`` command. From a source checkout the DB, config
and token stay in this directory. PROXY_PORT / WEB_PORT / BLACKWALL_DB still work.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from blackwall.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
