"""Repeater's verbatim path reads the FINAL response: interim 1xx responses (100 Continue, 103 Early Hints) are read
past - before, reading stopped at the first one, History got the 103 and the real answer was lost. The framing is
incremental (a large chunked body is linear, not re-scanned per recv) and the read is capped at
httpsend.MAX_WIRE_BODY like the httpx path, with a note."""
from __future__ import annotations

import socket
import threading
import time

import pytest

from blackwall import httpsend, rawrequest

TE_OBF = "GET / HTTP/1.1\nHost: 127.0.0.1\nTransfer-Encoding : chunked\n\n0\n\n"   # forces the verbatim path


class OneShot:
    """Answers one connection with ``parts`` (bytes written with a small pause between them), then closes."""

    def __init__(self, parts: list[bytes], pause: float = 0.05, linger: float = 0.5) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.parts, self.pause, self.linger = parts, pause, linger
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        try:
            c, _ = self.sock.accept()
        except OSError:
            return
        try:
            c.recv(65536)
            for p in self.parts:
                c.sendall(p)
                if self.pause:
                    time.sleep(self.pause)
            time.sleep(self.linger)
        except OSError:
            pass
        finally:
            c.close()
            self.sock.close()


FINAL = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nSet-Cookie: s=1\r\n\r\nhello world"


@pytest.mark.parametrize("interim", [
    [b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n"],
    [b"HTTP/1.1 100 Continue\r\n\r\n"],
    [b"HTTP/1.1 100 Continue\r\n\r\n", b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"],
])
@pytest.mark.parametrize("pause", [0, 0.2])
def test_interim_responses_are_read_past(interim, pause):
    srv = OneShot(interim + [FINAL], pause=pause, linger=3)
    notes: list = []
    t = time.monotonic()
    data = rawrequest.send("127.0.0.1", srv.port, False, rawrequest.build_wire(TE_OBF), timeout=5, notes=notes)
    assert time.monotonic() - t < 2          # complete by framing, not by close / timeout
    _, status, reason, headers, body = rawrequest.parse_response(data)
    assert (status, reason, body) == (200, "OK", b"hello world") and ("Set-Cookie", "s=1") in headers
    assert any("interim" in n for n in notes)


def test_101_is_final_and_a_lone_interim_is_shown():
    srv = OneShot([b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"], linger=3)
    t = time.monotonic()
    data = rawrequest.send("127.0.0.1", srv.port, False, rawrequest.build_wire(TE_OBF), timeout=5)
    assert time.monotonic() - t < 2 and rawrequest.parse_response(data)[1] == 101
    # the final response never came: the interim one is what arrived, shown as is
    srv = OneShot([b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"], linger=0)
    data = rawrequest.send("127.0.0.1", srv.port, False, rawrequest.build_wire(TE_OBF), timeout=5)
    assert rawrequest.parse_response(data)[1] == 103


def test_chunked_framing_across_tiny_reads():
    body = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n"
    msg = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + body
    srv = OneShot([msg[i:i + 3] for i in range(0, len(msg), 3)], pause=0.002, linger=3)
    t = time.monotonic()
    data = rawrequest.send("127.0.0.1", srv.port, False, rawrequest.build_wire(TE_OBF), timeout=5)
    assert time.monotonic() - t < 2 and data == msg


def test_many_small_chunks_are_linear():
    """~1M chunks of 4 bytes: the old reader re-scanned the whole chunked body after every recv."""
    piece = b"4\r\nABCD\r\n"
    blob = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + piece * 1_000_000 + b"0\r\n\r\n"
    srv = OneShot([blob[i:i + 65536] for i in range(0, len(blob), 65536)], pause=0, linger=3)
    t = time.monotonic()
    data = rawrequest.send("127.0.0.1", srv.port, False, rawrequest.build_wire(TE_OBF), timeout=30)
    assert len(data) == len(blob) and time.monotonic() - t < 20   # linear: ~1 s here; the old reader took minutes


def test_read_is_capped(monkeypatch):
    monkeypatch.setattr(httpsend, "MAX_WIRE_BODY", 100_000)
    blob = b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n" + b"A" * 1_000_000
    srv = OneShot([blob], pause=0, linger=1)
    notes: list = []
    data = rawrequest.send("127.0.0.1", srv.port, False, rawrequest.build_wire(TE_OBF), timeout=5, notes=notes)
    assert len(data) == 100_000 and any("truncated" in n for n in notes)


def test_repeater_history_gets_the_final_response(api):
    srv = OneShot([b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n", FINAL], pause=0.1, linger=3)
    raw = f"GET / HTTP/1.1\nHost: 127.0.0.1:{srv.port}\nTransfer-Encoding : chunked\n\n0\n\n"
    r = api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{srv.port}"})
    assert r.status_code == 200, r.text
    f = r.json()
    assert f["verbatim"] and f["status_code"] == 200
    assert any("interim" in n for n in f["session_notes"])
