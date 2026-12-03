"""MCP servers: event-stream answers that stay open, and the discovery helper."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import httpsend, mcpclient


def test_sse_has_response():
    stream = (b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"
              b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"ok\":1}}\n\n")
    assert httpsend.sse_has_response(stream, 3)
    assert not httpsend.sse_has_response(stream, 4)
    assert not httpsend.sse_has_response(stream[:60], 3)
    assert mcpclient.parse_messages(stream, "text/event-stream")[1]["result"] == {"ok": 1}


class _Mcp(BaseHTTPRequestHandler):
    """A Streamable-HTTP MCP server: event streams that stay open after the answer."""
    protocol_version = "HTTP/1.1"
    seen: list = []
    hold = 5.0

    def log_message(self, *a):
        pass

    def _sse(self, msg: dict, session: str | None = None):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        if session:
            self.send_header("Mcp-Session-Id", session)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for event in ({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info"}}, msg):
            data = f"event: message\ndata: {json.dumps(event)}\n\n".encode()
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            self.wfile.flush()
        time.sleep(self.hold)            # keep the stream open, like a real server can
        self.wfile.write(b"0\r\n\r\n")

    def _json(self, msg: dict | None, status: int = 200):
        body = json.dumps(msg).encode() if msg else b""
        self.send_response(status if msg else 202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Mcp.seen.append((msg.get("method"), self.headers.get("Mcp-Session-Id"), self.headers.get("Authorization")))
        m, i = msg.get("method"), msg.get("id")
        if self.headers.get("Authorization") != "Bearer good":
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer resource_metadata="/.well-known/oauth-protected-resource"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if m == "initialize":
            return self._sse({"jsonrpc": "2.0", "id": i, "result": {
                "protocolVersion": "2025-06-18", "serverInfo": {"name": "shop-mcp", "version": "0.3"},
                "capabilities": {"tools": {}}, "instructions": "Admins can also call delete_user."}}, session="7")
        if m == "notifications/initialized":
            return self._json(None)
        if self.headers.get("Mcp-Session-Id") != "7":
            return self._json({"jsonrpc": "2.0", "id": i, "error": {"code": -32000, "message": "bad session"}}, 400)
        if m == "tools/list":
            return self._json({"jsonrpc": "2.0", "id": i, "result": {"tools": [{
                "name": "get_product", "description": "Product by id",
                "inputSchema": {"type": "object", "properties": {"productId": {"type": "string"},
                                                                 "debug": {"type": "boolean"}}}}]}})
        if m == "resources/list":
            return self._sse({"jsonrpc": "2.0", "id": i, "result": {"resources": [
                {"uri": "file:///app/docs/readme.md", "name": "readme"}]}})
        if m == "resources/templates/list":
            return self._json({"jsonrpc": "2.0", "id": i, "result": {"resourceTemplates": [
                {"uriTemplate": "file:///app/docs/{name}", "name": "docs"}]}})
        if m == "prompts/list":
            return self._json({"jsonrpc": "2.0", "id": i, "error": {"code": -32601, "message": "Method not found"}})
        if m == "tools/call":
            return self._sse({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "price 10"}]}})
        return self._json({"jsonrpc": "2.0", "id": i, "error": {"code": -32601, "message": "?"}})


@pytest.fixture
def mcp_server():
    _Mcp.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Mcp)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/mcp"
    srv.shutdown()


def test_discover(api, mcp_server):
    t0 = time.monotonic()
    r = api.post("/api/mcp/discover", json={"endpoint": mcp_server, "headers": [["Authorization", "Bearer good"]]})
    took = time.monotonic() - t0
    assert r.status_code == 200, r.text
    d = r.json()
    assert took < 3                      # did not wait for the open streams to close
    assert d["session_id"] == "7"
    assert d["server_info"] == {"name": "shop-mcp", "version": "0.3"}
    assert "delete_user" in d["instructions"]
    assert [x["name"] for x in d["tools"]] == ["get_product"]
    assert d["resources"][0]["uri"] == "file:///app/docs/readme.md"
    assert d["resource_templates"][0]["uriTemplate"] == "file:///app/docs/{name}"
    assert any("prompts/list" in e and "Method not found" in e for e in d["errors"])
    assert len(d["flow_ids"]) == 6
    # the session id and the token went with every request after initialize
    assert [s for _, s, _ in _Mcp.seen[1:]] == ["7"] * 5
    assert all(a == "Bearer good" for _, _, a in _Mcp.seen)
    flows = api.get("/api/flows?limit=50").json()
    flows = flows["flows"] if isinstance(flows, dict) else flows
    assert sum(1 for f in flows if f.get("source") == "mcp") >= 6


def test_discover_without_token_reports_auth(api, mcp_server):
    d = api.post("/api/mcp/discover", json={"endpoint": mcp_server}).json()
    assert d["status"] == 401 and "oauth-protected-resource" in d["www_authenticate"]
    assert d["tools"] == []


def test_repeater_reads_open_event_stream(api, mcp_server):
    host = mcp_server.split("/")[2]
    body = json.dumps({"jsonrpc": "2.0", "id": 42, "method": "tools/call",
                       "params": {"name": "get_product", "arguments": {"productId": "1 OR 1=1"}}})
    raw = (f"POST /mcp HTTP/1.1\nHost: {host}\nContent-Type: application/json\n"
           f"Accept: application/json, text/event-stream\nAuthorization: Bearer good\nMcp-Session-Id: 7\n\n{body}")
    t0 = time.monotonic()
    f = api.post("/api/repeater/send", json={"raw": raw, "target": "http://" + host}).json()
    assert time.monotonic() - t0 < 3
    assert f["error"] is None
    assert '"id": 42' in f["resp_body"]["text"] and "price 10" in f["resp_body"]["text"]
    assert any("stopped after the JSON-RPC response" in n for n in f["session_notes"])


def test_bad_endpoint(api):
    assert api.post("/api/mcp/discover", json={"endpoint": "file:///etc/passwd"}).status_code == 400
