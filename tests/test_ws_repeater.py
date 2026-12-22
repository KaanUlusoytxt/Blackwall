"""WebSocket Repeater: new connections with an edited handshake."""
from __future__ import annotations

import socket
import threading
import time

import pytest
from conftest import _free_port
from wsproto import ConnectionType, WSConnection
from wsproto.connection import ConnectionState
from wsproto.events import (AcceptConnection, BytesMessage, CloseConnection, Message, Ping, Pong,
                            RejectConnection, Request, TextMessage)


class _WsServer:
    """wsproto server: rejects a banned X-Forwarded-For, pings, echoes messages."""

    def __init__(self, banned: str = "6.6.6.6"):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.banned = banned
        self.handshakes: list[dict] = []
        self.pongs = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        ws = WSConnection(ConnectionType.SERVER)
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    return
                ws.receive_data(data)
                out = b""
                for ev in ws.events():
                    if isinstance(ev, Request):
                        hdrs = {k.decode().lower(): v.decode() for k, v in ev.extra_headers}
                        hdrs["target"] = ev.target
                        self.handshakes.append(hdrs)
                        if hdrs.get("x-forwarded-for") == self.banned:
                            out += ws.send(RejectConnection(status_code=403, has_body=False))
                            c.sendall(out)
                            return
                        out += ws.send(AcceptConnection())
                        out += ws.send(Ping(payload=b"hb"))
                    elif isinstance(ev, Pong):
                        self.pongs += 1
                    elif isinstance(ev, TextMessage):
                        if ev.data == "bye":
                            out += ws.send(CloseConnection(code=4000, reason="bye"))
                        else:
                            out += ws.send(Message(data="echo: " + ev.data))
                    elif isinstance(ev, BytesMessage):
                        out += ws.send(Message(data=b"\x00" + bytes(ev.data)))
                    elif isinstance(ev, CloseConnection):
                        # Answer a close the client started; ours is already answered.
                        if ws.state != ConnectionState.CLOSED:
                            out += ws.send(ev.response())
                if out:
                    c.sendall(out)
        except OSError:
            pass
        finally:
            c.close()


@pytest.fixture
def ws_server():
    srv = _WsServer()
    yield srv
    srv.sock.close()


def _wait(api, sid, pred, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        d = api.get(f"/api/wsrep/{sid}").json()
        if pred(d):
            return d
        time.sleep(0.05)
    raise AssertionError(d)


def test_banned_handshake_rejected_then_bypassed(api, ws_server):
    url = f"ws://127.0.0.1:{ws_server.port}/chat?room=1"
    d = api.post("/api/wsrep/open", json={"url": url, "headers": [["X-Forwarded-For", "6.6.6.6"]]}).json()
    assert d["state"] == "rejected" and d["status"] == 403

    d = api.post("/api/wsrep/open", json={"url": url, "headers": [
        ["X-Forwarded-For", "1.1.1.1"], ["Origin", "https://evil.test"], ["Cookie", "session=abc"]]}).json()
    assert d["state"] == "open" and d["status"] == 101, d
    hs = ws_server.handshakes[-1]
    assert hs["x-forwarded-for"] == "1.1.1.1" and hs["origin"] == "https://evil.test"
    assert hs["cookie"] == "session=abc" and hs["target"] == "/chat?room=1"
    assert "X-Forwarded-For: 1.1.1.1" in d["handshake"]

    sid = d["id"]
    assert api.post(f"/api/wsrep/{sid}/send", json={"text": "<img src=1 onerror=alert(1)>"}).json() == {"ok": True}
    d = _wait(api, sid, lambda d: any(m["dir"] == "in" and m["type"] == "text" for m in d["messages"]))
    texts = [m["text"] for m in d["messages"] if m["type"] == "text"]
    assert texts == ["<img src=1 onerror=alert(1)>", "echo: <img src=1 onerror=alert(1)>"]
    assert any(m["type"] == "ping" for m in d["messages"]) and ws_server.pongs >= 1   # ping answered

    api.post(f"/api/wsrep/{sid}/send", json={"base64": "AQI="})
    d = _wait(api, sid, lambda d: any(m["dir"] == "in" and m["type"] == "binary" for m in d["messages"]))
    assert next(m for m in d["messages"] if m["dir"] == "in" and m["type"] == "binary")["base64"] == "AAEC"

    api.post(f"/api/wsrep/{sid}/send", json={"text": "bye"})
    d = _wait(api, sid, lambda d: d["state"] == "closed")
    assert any(m["type"] == "close" and "4000" in m["text"] for m in d["messages"])
    assert api.post(f"/api/wsrep/{sid}/send", json={"text": "x"}).status_code == 409


def test_handshake_recorded_in_history(api, ws_server):
    api.post("/api/wsrep/open", json={"url": f"ws://127.0.0.1:{ws_server.port}/ws", "headers": []})
    flows = api.get("/api/flows?limit=20").json()
    flows = flows["flows"] if isinstance(flows, dict) else flows
    f = next(f for f in flows if f.get("source") == "ws-repeater")
    assert f["status_code"] == 101


def test_bad_url_and_unreachable(api):
    assert api.post("/api/wsrep/open", json={"url": "ftp://x/"}).status_code == 400
    port = _free_port()
    d = api.post("/api/wsrep/open", json={"url": f"ws://127.0.0.1:{port}/", "timeout": 2}).json()
    assert d["state"] == "error" and "Connection" in d["error"]


def test_a_message_is_listed_before_its_answer(api, ws_server):
    """The answer can arrive while the send is still returning (seen on a busy machine)."""
    from blackwall import wsclient
    s = wsclient.WsSession(f"ws://127.0.0.1:{ws_server.port}/chat", [("X-Forwarded-For", "1.1.1.1")])
    s.connect()

    class SlowReturn:
        def __init__(self, sock):
            self._s = sock

        def sendall(self, data):
            self._s.sendall(data)
            end = time.monotonic() + 3
            while not any((m["dir"], m["type"]) == ("in", "text") for m in s.messages) and time.monotonic() < end:
                time.sleep(0.01)

        def __getattr__(self, name):
            return getattr(self._s, name)

    s._sock = SlowReturn(s._sock)
    s.send("hello")
    assert [(m["dir"], m["text"]) for m in s.messages if m["type"] == "text"] == [("out", "hello"), ("in", "echo: hello")]
    s._sock = s._sock._s
    s.close()
