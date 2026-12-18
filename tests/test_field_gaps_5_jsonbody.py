"""Field gap (round 5): ``send_request(body='{"jsonrpc": ...}')`` failed with "Input should be a valid
string": the MCP SDK JSON-decodes a string argument whose annotation is not exactly ``str`` (here
``Optional[str]``). A string body now reaches the tool byte for byte, and a real JSON object/array is
accepted too (sent as compact JSON)."""
from __future__ import annotations

import asyncio
import json

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from blackwall import mcp_server
from test_field_gaps import _hdr_lines, engine, sender  # noqa: F401

def _hdrs(raw: bytes) -> dict[str, str]:
    out = {}
    for ln in _hdr_lines(raw):
        k, _, v = ln.decode("latin-1").partition(":")
        out[k.strip().lower()] = v.strip()
    return out


# -- 2) send_request(body=<JSON object>) ---------------------------------------------------------------
def _call(name: str, args: dict):
    return asyncio.run(mcp_server.mcp.call_tool(name, args))


def _structured(res) -> dict:
    if isinstance(res, tuple):
        res = res[1] if len(res) > 1 and isinstance(res[1], dict) else res[0]
    if isinstance(res, dict):
        return res.get("result", res)
    content = getattr(res, "structured_content", None) or getattr(res, "structuredContent", None)
    if content:
        return content.get("result", content)
    return json.loads(res[0].text if isinstance(res, list) else res.content[0].text)


@pytest.mark.parametrize("obj", [{"jsonrpc": "2.0", "method": "ping", "params": {"ü": [1, None, True]}, "id": 1},
                                 [{"jsonrpc": "2.0", "method": "a", "id": 1}, {"jsonrpc": "2.0", "method": "b", "id": 2}]])
def test_body_as_json_object_through_the_mcp_layer(sender, obj):
    out = _structured(_call("send_request", {"url": sender.origin + "/rpc", "method": "POST", "body": obj,
                                             "headers": {"Content-Type": "application/json"}}))
    assert out["status"] == 200
    body = sender.requests[-1].partition(b"\r\n\r\n")[2]
    assert body == json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert json.loads(body) == obj
    assert out["body_encoded_as_json"] is True and "body_note" not in out


def test_body_object_without_content_type_is_not_given_one_but_noted(sender):
    r = mcp_server.send_request(sender.origin + "/rpc", method="POST", body={"a": 1})
    raw = sender.requests[-1]
    assert raw.partition(b"\r\n\r\n")[2] == b'{"a":1}'
    assert "content-type" not in _hdrs(raw)                                    # same as a text body: nothing added
    assert r["body_encoded_as_json"] is True and "Content-Type" in r["body_note"]
    s = mcp_server.send_request(sender.origin + "/rpc", method="POST", body='{"a": 1}')   # text: unchanged
    assert sender.requests[-1].partition(b"\r\n\r\n")[2] == b'{"a": 1}'
    assert "body_encoded_as_json" not in s


def test_body_object_and_base64_still_exclusive(sender):
    with pytest.raises(ToolError, match="not both"):
        _call("send_request", {"url": sender.origin + "/", "method": "POST", "body": {"a": 1}, "body_base64": "YQ=="})
    assert sender.requests == []


def test_json_text_body_through_the_mcp_layer_is_sent_byte_for_byte(sender):
    text = '{"jsonrpc": "2.0",  "method": "ping", "params": {"n": 1.50, "big": 12345678901234567890}, "id": 1}'
    out = _structured(_call("send_request", {"url": sender.origin + "/rpc", "method": "POST", "body": text}))
    assert out["status"] == 200 and "body_encoded_as_json" not in out
    assert sender.requests[-1].partition(b"\r\n\r\n")[2] == text.encode()      # not decoded and re-encoded
    _call("send_request", {"url": sender.origin + "/rpc", "method": "POST", "body": "null"})
    assert sender.requests[-1].partition(b"\r\n\r\n")[2] == b"null"             # was turned into None


def test_other_string_parameters_keep_json_text():
    meta = mcp_server.mcp._tool_manager.get_tool("run_authz").fn_metadata
    got = meta.pre_parse_json({"low_headers": '{"a": 1}', "flow_ids": "[1, 2]"})
    assert got == {"low_headers": '{"a": 1}', "flow_ids": [1, 2]}             # list params still pre-parsed
