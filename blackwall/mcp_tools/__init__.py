"""The MCP tools of ``blackwall.mcp_server``, by subject. ``app`` holds the server object, ``engine`` the connection to the
running engine, ``render`` what the agent sees of stored traffic. No module here imports ``blackwall.mcp_server``: under
``python -m blackwall.mcp_server`` that would load the file a second time."""
# The order of this import is the order in which the model sees the tools. Do not sort it.
from blackwall.mcp_tools import (  # noqa: F401
    history, send, intruder, race, raw, authz, crafting, findings, browser, discovery,
)
