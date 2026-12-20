"""HTTP/2 bodies on the raw paths (Raw tab h2, race single-packet, h2 smuggle) are split into frames of the peer's
max frame size and sent within the stream / connection flow-control windows (WINDOW_UPDATE awaited, with a
timeout). Before, ``send_data(sid, body)`` sent the body in one go: a body over 16384 bytes raised
FrameTooLargeError, over the 65535-byte window FlowControlError, and nothing was sent. Single-packet still sends
every stream's END_STREAM in one write after all bodies.
"""
from __future__ import annotations

import base64
import socket
import ssl
import threading

import pytest

from blackwall import raw
from conftest import _self_signed


class FlowServer:
    """TLS h2 server: optional small initial window / frame size; ``ack=False`` never sends WINDOW_UPDATE.
    Answers each stream with the number of body bytes it got; records the recv() that carried each END_STREAM."""

    def __init__(self, tmp, ack: bool = True, window: int | None = None, frame: int | None = None) -> None:
        cert, key = _self_signed(tmp)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.set_alpn_protocols(["h2"])
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.ack, self.window, self.frame = ack, window, frame
        self.got: dict[int, int] = {}
        self.end_stream_reads: list[int] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        import h2.config
        import h2.connection
        import h2.events
        import h2.settings

        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                s = self.ctx.wrap_socket(c, server_side=True)
            except (ssl.SSLError, OSError):
                c.close()
                continue
            conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
            conn.initiate_connection()
            new = {}
            if self.window is not None:
                new[h2.settings.SettingCodes.INITIAL_WINDOW_SIZE] = self.window
            if self.frame is not None:
                new[h2.settings.SettingCodes.MAX_FRAME_SIZE] = self.frame
            if new:
                conn.update_settings(new)
            s.sendall(conn.data_to_send())
            reads = 0
            try:
                while True:
                    d = s.recv(65536)
                    if not d:
                        break
                    reads += 1
                    for ev in conn.receive_data(d):
                        if isinstance(ev, h2.events.DataReceived):
                            self.got[ev.stream_id] = self.got.get(ev.stream_id, 0) + len(ev.data)
                            if self.ack:
                                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        if isinstance(ev, h2.events.StreamEnded):
                            self.end_stream_reads.append(reads)
                            b = str(self.got.get(ev.stream_id, 0)).encode()
                            conn.send_headers(ev.stream_id, [(":status", "200"), ("content-length", str(len(b)))])
                            conn.send_data(ev.stream_id, b, end_stream=True)
                    s.sendall(conn.data_to_send())
            except Exception:  # noqa: BLE001
                pass
            finally:
                s.close()

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def flow_server(tmp_path):
    servers = []

    def make(**kw):
        srv = FlowServer(tmp_path, **kw)
        servers.append(srv)
        return srv
    yield make
    for srv in servers:
        srv.close()


def _body_of(resp_b64: str) -> bytes:
    return base64.b64decode(resp_b64).split(b"\r\n\r\n", 1)[-1]


def _rq(n: int) -> dict:
    return {"method": "POST", "path": "/", "headers": [("content-type", "text/plain")], "body": b"A" * n,
            "authority": "localhost"}


@pytest.mark.parametrize("n", [16385, 70000, 300000])
def test_h2_send_large_body(flow_server, n):
    srv = flow_server()
    r = raw.h2_send(host="127.0.0.1", port=srv.port, requests=[_rq(n)], timeout=10, read_idle=1)
    assert r["error"] is None, r["error"]
    assert _body_of(r["requests"][0]["response_base64"]) == str(n).encode()


def test_h2_send_respects_a_small_window_and_frame_size(flow_server):
    srv = flow_server(window=1000, frame=16384)
    r = raw.h2_send(host="127.0.0.1", port=srv.port, requests=[_rq(50000), _rq(3000)], timeout=10, read_idle=1)
    assert r["error"] is None, r["error"]
    assert [_body_of(x["response_base64"]) for x in r["requests"]] == [b"50000", b"3000"]


def test_h2_send_window_never_opened_is_a_clear_error(flow_server):
    srv = flow_server(ack=False)
    r = raw.h2_send(host="127.0.0.1", port=srv.port, requests=[_rq(100000)], timeout=1.5, read_idle=0.5)
    assert r["error"] and "flow-control window" in r["error"] and "WINDOW_UPDATE" in r["error"]


@pytest.mark.parametrize("n,count", [(16385, 1), (4000, 20), (100000, 3)])
def test_single_packet_large_bodies_keep_one_salvo(flow_server, n, count):
    srv = flow_server()
    r = raw.race_single_packet(host="127.0.0.1", port=srv.port, method="POST", path="/",
                               headers=[("content-type", "text/plain")], body=b"A" * n, count=count,
                               timeout=10, read_idle=1, authority="localhost")
    assert r.get("error") is None, r.get("error")
    assert sorted(srv.got.values()) == [n] * count
    assert len(srv.end_stream_reads) == count and len(set(srv.end_stream_reads)) == 1   # one packet


def test_single_packet_window_never_opened_is_a_clear_error(flow_server):
    srv = flow_server(ack=False)
    r = raw.race_single_packet(host="127.0.0.1", port=srv.port, method="POST", path="/",
                               body=b"A" * 30000, count=5, timeout=1.5, read_idle=0.5, authority="localhost")
    assert r.get("error") and "single-packet" in r["error"] and "flow-control window" in r["error"]
    assert srv.end_stream_reads == []    # no END_STREAM went out


def test_h2_smuggle_large_bodies(flow_server):
    srv = flow_server()
    smuggle = dict(_rq(70000), pseudo=None)
    followup = dict(_rq(20000), pseudo=None)
    out = raw._h2_smuggle_round("127.0.0.1", srv.port, smuggle, followup, 0, 10, 1, None)
    assert out["conn_error"] is None, out["conn_error"]
    assert _body_of(out["followup"]["response_base64"]) == b"20000"
    assert sorted(srv.got.values()) == [20000, 70000]
