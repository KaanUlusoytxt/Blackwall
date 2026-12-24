"""The MCP server object and how a tool is registered on it: refusals reach the model as text, string arguments stay as
sent, unknown arguments are refused."""
from __future__ import annotations

import functools
from typing import Any, get_args

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.utilities.func_metadata import FuncMetadata
from pydantic import ValidationError
from pydantic_core import PydanticCustomError


class _RefusedValue(ToolError, ValueError):
    """A ValueError the model must read (still a ValueError for direct callers)."""


class _RefusedRuntime(ToolError, RuntimeError):
    """A RuntimeError / httpx error the model must read (still a RuntimeError for direct callers)."""


def _admits_str(annotation) -> bool:
    return annotation is str or str in get_args(annotation)


class _KeepStrings(FuncMetadata):
    """The SDK JSON-decodes a string argument whose annotation is not exactly ``str`` (meant
    for clients that send a list as '["a"]'). For a parameter that ACCEPTS a string
    (``Optional[str]``, ``Union[str, dict, list]``) that turns '{"jsonrpc": ...}' into a dict
    (a validation error for Optional[str]) or re-encodes it (changing the bytes). Such
    parameters get the string exactly as sent; the others are pre-parsed as before.

    An argument the tool does not have is refused (the SDK would drop it silently, so an
    agent passing e.g. ``max_requests`` to a tool without it would think a cap applied)."""

    def pre_parse_json(self, data: dict[str, Any]) -> dict[str, Any]:
        fields = self.arg_model.model_fields
        known = {k for name, field in fields.items() for k in (name, field.alias) if k}
        unknown = sorted(k for k in data if k not in known)
        if unknown:
            valid = ", ".join(sorted(fields))
            raise ValidationError.from_exception_data(self.arg_model.__name__, [
                {"type": PydanticCustomError("unknown_argument", "unknown argument {name}; valid arguments: {valid}",
                                             {"name": k, "valid": valid}),
                 "loc": (k,), "input": data[k]} for k in unknown])
        out = super().pre_parse_json(data)
        for name, field in self.arg_model.model_fields.items():
            for key in (name, field.alias):
                if key in data and isinstance(data[key], str) and _admits_str(field.annotation):
                    out[key] = data[key]
        return out


class _BlackwallMCP(MCPServer):
    """MCPServer whose tools report their anticipated failures to the model.

    The MCP SDK (2.x) shows the model only ``Error executing tool <name>`` for any exception
    other than ``ToolError``. Blackwall's tools signal refusals the agent must read and act on
    (out of scope, pending approval, budget reached, bad argument, engine unreachable) with
    ``ValueError`` / ``httpx.InvalidURL`` / ``RuntimeError`` / ``httpx.HTTPError``; those are re-raised as ``ToolError``
    with the same text. Anything else stays a masked crash (logged server-side only).
    """

    def tool(self, *args, **kwargs):
        register = super().tool(*args, **kwargs)

        def decorator(fn):
            @functools.wraps(fn)
            def wrapper(*a, **kw):
                try:
                    return fn(*a, **kw)
                except ToolError:
                    raise
                except (ValueError, httpx.InvalidURL) as exc:      # InvalidURL is neither of the httpx / Value errors
                    raise _RefusedValue(str(exc) or type(exc).__name__) from exc
                except (RuntimeError, httpx.HTTPError) as exc:
                    raise _RefusedRuntime(str(exc) or type(exc).__name__) from exc
            out = register(wrapper)
            tool = self._tool_manager.get_tool(kwargs.get("name") or (args[0] if args else None) or fn.__name__)
            if tool is not None:
                meta = tool.fn_metadata
                tool.fn_metadata = _KeepStrings(**{k: getattr(meta, k) for k in type(meta).model_fields})
            return out
        return decorator


mcp = _BlackwallMCP("blackwall")
