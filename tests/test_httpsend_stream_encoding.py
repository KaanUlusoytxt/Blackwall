"""An event-stream response whose Content-Encoding does not match its body keeps the wire bytes with a note, as a
plain body does (``_set_body``). Before, the event-stream branch decoded with ``iter_bytes`` and only caught timeouts:
httpx.DecodingError escaped and the whole response was lost. A body that is really encoded is still decoded."""
from __future__ import annotations

import asyncio
import gzip
import socket
import threading
import time

import httpx
import pytest

from blackwall import httpsend

EVENT = b'data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n'


def _server(ctype: bytes, body: bytes, split: int = 0) -> int:
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)

    def serve():
        c, _ = lst.accept()
        c.recv(65536)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype + b"\r\nContent-Encoding: gzip\r\n"
                  b"Content-Length: %d\r\n\r\n" % len(body))
        try:
            if split:
                for i in range(0, len(body), split):
                    c.sendall(body[i:i + split])
                    time.sleep(0.01)
            else:
                c.sendall(body)
            time.sleep(0.5)
        except OSError:
            pass          # the client stops reading after the JSON-RPC response
        c.close()
        lst.close()
    threading.Thread(target=serve, daemon=True).start()
    return lst.getsockname()[1]


def _sync(port):
    with httpx.Client(trust_env=False) as cl:
        req, _ = httpsend.build_request(cl, method="POST", url=f"http://127.0.0.1:{port}/mcp",
                                        headers=[("Content-Type", "application/json")],
                                        body=b'{"jsonrpc":"2.0","id":1,"method":"x"}')
        return httpsend.send_sync(cl, req, False)


def _async(port):
    async def go():
        async with httpx.AsyncClient(trust_env=False) as cl:
            req, _ = httpsend.build_request(cl, method="POST", url=f"http://127.0.0.1:{port}/mcp",
                                            headers=[("Content-Type", "application/json")],
                                            body=b'{"jsonrpc":"2.0","id":1,"method":"x"}')
            return await httpsend.send_async(cl, req, False)
    return asyncio.run(go())


@pytest.mark.parametrize("send", [_sync, _async], ids=["sync", "async"])
def test_event_stream_with_a_wrong_encoding_shows_the_raw_body(send):
    r = send(_server(b"text/event-stream", EVENT))
    assert r.status_code == 200 and r.content == EVENT
    assert "could not be decoded" in r.extensions["bw_stream_note"]


@pytest.mark.parametrize("send", [_sync, _async], ids=["sync", "async"])
def test_event_stream_really_gzipped_is_decoded(send):
    r = send(_server(b"text/event-stream", gzip.compress(EVENT * 50), split=7))
    assert r.status_code == 200 and r.content.startswith(EVENT)
    assert "could not be decoded" not in (r.extensions.get("bw_stream_note") or "")


def test_plain_body_with_a_wrong_encoding_is_unchanged():
    r = _sync(_server(b"application/json", EVENT))
    assert r.status_code == 200 and r.content == EVENT and "raw body shown" in r.extensions["bw_stream_note"]
