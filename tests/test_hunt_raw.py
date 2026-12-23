"""Raw, Race, verbatim Repeater and WebSocket Repeater: what the target sent is kept and shown (reset, GOAWAY, bad
framing, slow first byte), what the user wrote reaches the wire, and a hostile answer cannot hang the engine."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

import pytest

from blackwall import config, db, raw, rawrequest, wsclient
from conftest import _free_port, _self_signed

GET = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"


@pytest.fixture
def serve():
    """serve(handler, family) -> port. ``handler(conn, n)`` runs in a thread for connection number ``n``."""
    socks = []

    def make(handler, fam=socket.AF_INET, addr="127.0.0.1"):
        s = socket.socket(fam)
        # ::1 needs this worker's own port: a client of another worker's 127.0.0.1 server that says "localhost" tries ::1 first
        s.bind((addr, _free_port() if fam == socket.AF_INET6 else 0))
        s.listen(64)
        socks.append(s)

        def one(c, n):
            with contextlib.suppress(OSError), c:
                handler(c, n)

        def loop():
            n = 0
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                threading.Thread(target=one, args=(c, n), daemon=True).start()
                n += 1
        threading.Thread(target=loop, daemon=True).start()
        return s.getsockname()[1]
    yield make
    for s in socks:
        s.close()


def rst(c) -> None:
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()


def read_head(c) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        d = c.recv(65536)
        if not d:
            break
        data += d
    return data


def resp(entry) -> bytes:
    return base64.b64decode(entry["response_base64"])


def send(port, *payloads, **kw):
    return raw.send_raw(host="127.0.0.1", port=port, use_tls=False, payloads=list(payloads) or [GET],
                        **{"timeout": 4, **kw})["requests"]


# -- a reset after the answer (97) -------------------------------------------------------------------
BAD = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nBAD"


def _answer_then_reset(c, _n):
    read_head(c)
    c.sendall(BAD)
    time.sleep(0.2)
    rst(c)


def test_response_before_a_reset_is_kept(serve):
    port = serve(_answer_then_reset)
    (e,) = send(port)
    assert resp(e) == BAD and "ConnectionResetError" in e["recv_error"]
    a, b = send(port, GET, GET)
    assert resp(a) == BAD and "ConnectionResetError" in a["recv_error"]
    assert resp(b) == b"" and "ConnectionResetError" in b["recv_error"]
    r = raw.race_last_byte(host="127.0.0.1", port=port, use_tls=False, payload=GET, count=2, timeout=4)
    for row in r["results"]:
        assert row["status"] == 400 and resp(row) == BAD and "ConnectionResetError" in row["error"]


def test_verbatim_response_before_a_reset_is_kept_and_called_truncated(serve):
    notes: list = []
    assert rawrequest.send("127.0.0.1", serve(_answer_then_reset), False, GET, timeout=4, notes=notes) == BAD
    assert len(notes) == 1 and "truncated" in notes[0] and "ConnectionResetError" in notes[0]
    # nothing received: still an error
    with pytest.raises(ConnectionResetError):
        rawrequest.send("127.0.0.1", serve(lambda c, n: (read_head(c), rst(c))), False, GET, timeout=4)


def test_verbatim_cut_body_is_called_truncated(serve):
    part = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhalf"

    def closes(c, _n):
        read_head(c)
        c.sendall(part)

    def hangs(c, _n):
        closes(c, _n)
        time.sleep(3)
    for handler in (closes, hangs):
        notes: list = []
        assert rawrequest.send("127.0.0.1", serve(handler), False, GET, timeout=0.6, notes=notes) == part
        assert len(notes) == 1 and "truncated" in notes[0]


def test_early_answer_is_read_when_the_rest_cannot_be_sent(serve):
    def early(c, _n):
        c.recv(1000)
        c.sendall(BAD)
        c.close()
    big = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 30000000\r\n\r\n" + b"A" * 30_000_000
    (e,) = send(serve(early), big)
    assert e["send_error"] and resp(e) == BAD
    notes: list = []
    assert rawrequest.send("127.0.0.1", serve(early), False, big, timeout=4, notes=notes) == BAD
    assert "truncated" in notes[0]


# -- the first byte may take the whole timeout (98), arrival is the last byte (99) ---------------------
def _slow(c, _n):
    read_head(c)
    time.sleep(0.7)
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    time.sleep(3)


def test_slow_first_byte_is_waited_for(serve):
    (e,) = send(serve(_slow), read_idle=0.6)
    assert resp(e).endswith(b"ok") and e["recv_error"] is None
    assert 600 < e["duration_ms"] < 1250         # without the read_idle wait after it (that would be 1300)


def test_race_waits_for_serialised_answers_and_marks_missing_ones(serve):
    lock = threading.Lock()

    def one_by_one(c, _n):
        read_head(c)
        with lock:
            time.sleep(0.1)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        time.sleep(2)
    r = raw.race_last_byte(host="127.0.0.1", port=serve(one_by_one), use_tls=False, payload=GET, count=6,
                           timeout=4, read_idle=0.2)
    assert [x["status"] for x in r["results"]] == [200] * 6 and not any(x["distinct"] for x in r["results"])

    def first_only(c, n):
        read_head(c)
        if n == 0:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        time.sleep(2)
    r = raw.race_last_byte(host="127.0.0.1", port=serve(first_only), use_tls=False, payload=GET, count=3,
                           timeout=0.6, read_idle=0.2)
    assert sorted(str(x["error"]) for x in r["results"]) == ["None", raw.NO_RESPONSE, raw.NO_RESPONSE]
    assert r["majority"].startswith("200") and not any(x["distinct"] for x in r["results"])


def test_race_arrival_has_no_idle_wait(serve):
    def keep_alive(c, _n):
        read_head(c)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        time.sleep(3)
    r = raw.race_last_byte(host="127.0.0.1", port=serve(keep_alive), use_tls=False, payload=GET, count=2,
                           timeout=4, read_idle=1, prefix_delay_ms=50)
    assert all(x["arrival_ms"] < 700 for x in r["results"])


# -- response framing (100, 101) ---------------------------------------------------------------------
CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
_neg = "HTTP/1.1 200 OK\r\nContent-Length: -%02d\r\n\r\n"
NEG_CL = (_neg % len(_neg % 0)).encode()


@pytest.mark.parametrize("call", ["raw.split_http_responses", "rawrequest._response_complete"])
@pytest.mark.parametrize("data", [CHUNKED + b"-6\r\nabcdef\r\n", NEG_CL + b"x", CHUNKED + b"+5\r\nhello\r\n0\r\n\r\n"])
def test_bad_sizes_end_the_framing(call, data):
    assert len(NEG_CL) == -int(NEG_CL.split(b": ")[1])
    arg = ", False" if "complete" in call else ""
    # in a child: before the fix this never returned (and grew without limit)
    out = subprocess.run([sys.executable, "-c", f"from blackwall import raw, rawrequest; print({call}({data!r}{arg}))"],
                         capture_output=True, text=True, timeout=20)
    assert out.stdout.strip() == (repr([data]) if "split" in call else "False"), out.stderr


def test_huge_content_length_digits_are_no_error():
    data = b"HTTP/1.1 200 OK\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\nx"
    assert raw.split_http_responses(data) == [data]
    assert rawrequest._response_complete(data, False) is False


NF = b"HTTP/1.1 404 NF\r\nContent-Length: 1\r\n\r\nB"


@pytest.mark.parametrize("first,method", [
    (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 40\r\n\r\n", b"GET"),
    (b"HTTP/1.1 204 No Content\r\n\r\n", b"GET"),
    (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", b"GET"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n", b"HEAD"),
])
def test_bodyless_responses_do_not_swallow_the_next(serve, first, method):
    def handler(c, _n):
        c.recv(65536)
        c.sendall(first + NF)
        time.sleep(1)
    a, b = send(serve(handler), method + GET[3:], GET, read_idle=0.2)
    assert resp(a) == first and resp(b) == NF


def test_head_rule_needs_a_response_right_after_the_head():
    # the answer to another request came first: its body stays with it
    body = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    assert raw.split_http_responses(body + NF, [True, False]) == [body, NF]
    odd = b"HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\nhi"
    assert raw.split_http_responses(odd + NF) == [odd, NF]


def test_missing_pipelined_response_is_told(serve):
    def handler(c, _n):
        c.recv(65536)
        c.sendall(NF)
        time.sleep(1)
    a, b = send(serve(handler), GET, GET, read_idle=0.2)
    assert a["recv_error"] is None and b["recv_error"] == raw.NO_RESPONSE


# -- HTTP/2 (102, 103, 104, 131) ----------------------------------------------------------------------
@pytest.fixture
def h2serve(serve, tmp_path):
    """h2serve(on) -> port: ``on(conn, sock, stream_id)`` for each finished request; bodies in ``h2serve.bodies``."""
    import h2.config
    import h2.connection
    import h2.events
    cert, key = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["h2"])
    bodies: dict[int, bytes] = {}

    def make(on):
        def handler(c, _n):
            with ctx.wrap_socket(c, server_side=True) as s:
                conn = h2.connection.H2Connection(h2.config.H2Configuration(
                    client_side=False, validate_inbound_headers=False, validate_outbound_headers=False,
                    normalize_outbound_headers=False))
                conn.initiate_connection()
                s.sendall(conn.data_to_send())
                while d := s.recv(65536):
                    for ev in conn.receive_data(d):
                        if isinstance(ev, h2.events.DataReceived):
                            bodies[ev.stream_id] = bodies.get(ev.stream_id, b"") + ev.data
                        if isinstance(ev, h2.events.StreamEnded):
                            on(conn, s, ev.stream_id)
                    s.sendall(conn.data_to_send())
        return serve(handler)
    make.bodies = bodies
    return make


def ok(conn, sid, body=b"good"):
    conn.send_headers(sid, [(":status", "200")])
    conn.send_data(sid, body, end_stream=True)


def rq(path="/", body=None):
    return {"method": "POST", "path": path, "headers": [], "body": body, "authority": "localhost"}


def h2race(port, n, **kw):
    return raw.race_single_packet(host="127.0.0.1", port=port, requests=[rq()] * n, **{"timeout": 4, **kw})


def test_h2_answers_before_a_reset_are_kept(h2serve):
    def on(conn, s, sid):
        if sid == 1:
            ok(conn, sid)
            s.sendall(conn.data_to_send())
        else:
            time.sleep(0.3)
            rst(s)
            raise OSError
    # Python 3.12's ssl reports a reset as an end of the connection: no error for the whole, the open stream has one
    def ended(error, text):
        return ("ConnectionResetError" in error and "ConnectionResetError" in text) if error \
            else "connection closed by the server" in text

    r = h2race(h2serve(on), 2)
    assert [x["status"] for x in r["results"]] == [200, None]
    assert r["results"][0]["error"] is None and ended(r["error"], r["results"][1]["error"])
    r = raw.h2_send(host="127.0.0.1", port=h2serve(on), requests=[rq(), rq()], timeout=4)
    assert resp(r["requests"][0]).endswith(b"good") and ended(r["error"], r["requests"][1]["recv_error"])


def test_h2_protocol_error_keeps_the_answers_in_front_of_it(h2serve):
    def on(conn, s, sid):
        if sid < 5:
            ok(conn, sid)
        else:        # DATA on stream 0, in the same chunk as the two answers
            s.sendall(conn.data_to_send() + b"\x00\x00\x01\x00\x00\x00\x00\x00\x00x")
            time.sleep(1)
    r = h2race(h2serve(on), 3)
    assert "ProtocolError" in r["error"] and [x["status"] for x in r["results"]] == [200, 200, None]


@pytest.mark.parametrize("malformed", [False, True])
def test_h2_odd_response_header_is_shown(h2serve, malformed):
    def on(conn, s, sid):
        conn.send_headers(sid, [(":status", "200"), ("X-Up", "1")] if sid == 3 else [(":status", "200")],
                          end_stream=True)
    r = h2race(h2serve(on), 3)
    assert r["error"] is None and [x["status"] for x in r["results"]] == [200] * 3
    r = raw.h2_send(host="127.0.0.1", port=h2serve(on), requests=[rq(), rq()], timeout=4, malformed=malformed)
    assert r["error"] is None and b"X-Up: 1" in resp(r["requests"][1])


def test_h2_stream_reset_ends_the_wait_and_is_told(h2serve):
    def on(conn, s, sid):
        conn.reset_stream(sid, 7) if sid == 1 else ok(conn, sid)
    t = time.monotonic()
    r = raw.h2_send(host="127.0.0.1", port=h2serve(on), requests=[rq()], timeout=6)
    assert "stream reset by server, error code 7" in r["requests"][0]["recv_error"] and r["error"] is None
    r = h2race(h2serve(on), 2, timeout=6)
    assert "error code 7" in r["results"][0]["error"] and r["results"][1]["status"] == 200
    assert not any(x["distinct"] for x in r["results"])

    def on_followup(conn, s, sid):
        ok(conn, sid) if sid == 1 else conn.reset_stream(sid, 7)
    r = raw.h2_smuggle_followup(host="127.0.0.1", port=h2serve(on_followup), smuggle=rq(), followup=rq(), timeout=6)
    assert "error code 7" in r["requests"][1]["recv_error"]
    # the smuggle stream's own reset does not end the round
    r = raw.h2_smuggle_followup(host="127.0.0.1", port=h2serve(on), smuggle=rq(), followup=rq(), timeout=6)
    assert r["requests"][1]["recv_error"] is None and resp(r["requests"][1]).endswith(b"good")
    assert time.monotonic() - t < 5


def _goaway(last, code):
    return b"\x00\x00\x08\x07\x00\x00\x00\x00\x00" + last.to_bytes(4, "big") + code.to_bytes(4, "big")


def test_h2_goaway(h2serve):
    def graceful(conn, s, sid):      # stream 1 is still answered after it, stream 3 is not
        if sid == 3:
            s.sendall(_goaway(1, 0))
            time.sleep(0.1)
            ok(conn, 1)
    t = time.monotonic()
    r = h2race(h2serve(graceful), 2, timeout=6)
    assert r["results"][0]["status"] == 200 and "GOAWAY" in r["results"][1]["error"]

    def error(conn, s, sid):
        s.sendall(_goaway(sid, 1))
        time.sleep(3)
    r = raw.h2_send(host="127.0.0.1", port=h2serve(error), requests=[rq()], timeout=6)
    assert "GOAWAY" in r["requests"][0]["recv_error"] and "error code 1 (PROTOCOL_ERROR)" in r["requests"][0]["recv_error"]
    assert time.monotonic() - t < 5


def test_h2_unfinished_answer_is_no_race_winner(h2serve):
    def on(conn, s, sid):
        if sid == 1:
            conn.send_headers(sid, [(":status", "200")])
            conn.send_data(sid, b"par")
        else:
            ok(conn, sid)
    r = h2race(h2serve(on), 3, timeout=1, read_idle=0.3)
    assert r["results"][0]["status"] == 200 and "truncated" in r["results"][0]["error"]
    assert not any(x["distinct"] for x in r["results"])


H2TE = "POST / HTTP/1.1{e}Host: localhost{e}Transfer-Encoding: chunked{e}{e}"


@pytest.mark.parametrize("head_eol", ["\n", "\r\n"])
@pytest.mark.parametrize("mode,body,wire", [
    (None, "0\r\n\r\nGET /admin HTTP/1.1\r\nHost: x\r\n\r\n", b"0\r\n\r\nGET /admin HTTP/1.1\r\nHost: x\r\n\r\n"),
    (None, "0\n\nGET /admin HTTP/1.1\n", b"0\r\n\r\nGET /admin HTTP/1.1\r\n"),
    ("lf", "a\nb", b"a\nb"),
    ("escape", "0\\r\\n\\r\\nG\\x00\n", b"0\r\n\r\nG\x00"),
])
def test_h2_body_bytes(api, h2serve, head_eol, mode, body, wire):
    port = h2serve(lambda conn, s, sid: ok(conn, sid))
    d = api.post("/api/raw/send", json={
        "host": "127.0.0.1", "port": port, "tls": True, "http_version": "2", "h2_malformed": True, "timeout": 4,
        "request1": H2TE.format(e=head_eol) + body, **({"mode": mode} if mode else {})}).json()
    assert d["error"] is None and h2serve.bodies[1] == wire
    assert base64.b64decode(d["requests"][0]["sent_base64"]).endswith(b"\r\n\r\n" + wire)


def test_h2_escape_mode_gets_the_global_headers_in_its_head(api, h2serve, h2server):
    from blackwall import config
    before = dict(config.load())
    config.save(dict(before, global_headers=[{"name": "X-Researcher", "value": "me", "enabled": True}]))
    try:
        d = api.post("/api/raw/send", json={
            "host": "localhost", "port": h2server.port, "tls": True, "http_version": "2", "timeout": 4, "mode": "escape",
            "request1": "POST /p HTTP/1.1\nHost: localhost\n\n0\\r\\n\\r\\nG"}).json()
    finally:
        config.save(before)
    assert d["error"] is None, d
    assert (b"x-researcher", b"me") in h2server.requests[-1] and h2server.bodies[b"/p"] == b"0\r\n\r\nG"


def test_race_multipart_is_the_same_in_both_modes(api, h2server, wire):
    text = ("POST /up HTTP/1.1\nHost: localhost\nContent-Type: multipart/form-data; boundary=B\n\n"
            "--B\nContent-Disposition: form-data; name=a\n\nv\n--B--")
    base = {"request": text, "count": 1, "timeout": 4, "read_idle": 0.3}
    api.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, **base})
    d = api.post("/api/race/run", json={"host": "localhost", "port": h2server.port, "tls": True,
                                        "sync_mode": "single-packet", **base}).json()
    h1_body = wire.requests[0].split(b"\r\n\r\n", 1)[1]
    assert b"\r\n\r\nv\r\n" in h1_body and h2server.bodies[b"/up"] == h1_body
    assert h1_body.decode() in d["sent_request"]


# -- repeat job (130) -----------------------------------------------------------------------------------
def test_negated_stop_regex_needs_a_response(api, serve):
    port = serve(lambda c, n: (read_head(c), time.sleep(1)))
    d = api.post("/api/raw/send", json={"host": "127.0.0.1", "port": port, "request1": "GET / HTTP/1.1\nHost: x\n\n",
                                        "timeout": 0.3, "repeat": 3, "stop_regex": "Welcome", "stop_negate": True}).json()
    end = time.monotonic() + 8
    while (j := api.get(f"/api/raw/jobs/{d['job_id']}").json())["state"] == "running" and time.monotonic() < end:
        time.sleep(0.05)
    assert j["stopped"] == "repeat_exhausted" and j["matches"] == 0 and j["round"] == 3
    assert j["rows"][0]["error"] == raw.NO_RESPONSE


# -- exact body bytes (105) ------------------------------------------------------------------------------
def test_build_wire_takes_exact_body_bytes():
    text = "POST / HTTP/1.1\nHost: h\nContent-Length: 3\n\na\nb"
    assert rawrequest.build_wire(text, False).endswith(b"\r\n\r\na\r\nb")       # editor text
    assert rawrequest.build_wire(text, False, body=b"a\nb").endswith(b"Content-Length: 3\r\n\r\na\nb")
    assert rawrequest.build_wire(text, True, body=b"\n\xff").endswith(b"Content-Length: 2\r\n\r\n\n\xff")


def test_verbatim_cut_head_is_called_truncated(serve):
    def answers(data):
        return lambda c, _n: (read_head(c), c.sendall(data))
    for data, cut in ((b"HTTP/1.1 200 OK\r\nX-Part: 1", True), (b"HTTP/1.1 200 OK\r\nX-Part: 1\r\n", True),
                      (b"HTTP/1.1 200 OK\n\nbare line feeds", False), (b"SSH-2.0-x\r\n", False)):
        notes: list = []
        assert rawrequest.send("127.0.0.1", serve(answers(data)), False, GET, timeout=4, notes=notes) == data
        assert ["truncated" in n for n in notes] == [True] * cut, (data, notes)


def _race(port, payload, count):
    return raw.race_last_byte(host="127.0.0.1", port=port, use_tls=False, payload=payload, count=count, timeout=4,
                              read_idle=0.5, prefix_delay_ms=20)


def test_race_reads_an_early_answer_when_the_prefix_cannot_be_sent(serve):
    early = b"HTTP/1.1 413 Too Large\r\nContent-Length: 1\r\n\r\nx"

    def handler(c, _n):
        read_head(c)
        c.sendall(early)
        time.sleep(0.3)
    body = b"a" * 30_000_000
    r = _race(serve(handler), b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body) + body, 2)
    assert [(x["status"], resp(x)) for x in r["results"]] == [(413, early)] * 2
    assert all(x["error"] for x in r["results"])            # the request was not sent whole


@pytest.mark.parametrize("complete", [True, False])
def test_race_winner_is_found_when_the_connection_is_reset_after_the_answer(serve, complete):
    def handler(c, n):
        read_head(c)
        body = b"winner!" if n == 2 else b"loser"
        framing = b"Content-Length: %d\r\n" % len(body) if complete else b""
        c.sendall(b"HTTP/1.1 200 OK\r\n" + framing + b"\r\n" + body)
        time.sleep(0.2)
        rst(c)
    r = _race(serve(handler), GET, 5)
    assert sorted(x["distinct"] for x in r["results"]) == [False] * 4 + [complete]
    if complete:
        assert all(x["error"] is None and "ConnectionResetError" in x["note"] for x in r["results"])
    else:                                                    # it may have been cut: no verdict
        assert all("ConnectionResetError" in x["error"] for x in r["results"])


@pytest.mark.parametrize("body", ['{"a":1}\n{"b":2}\n', "x\n\n", "x"])
def test_race_body_keeps_its_line_ends(api, wire, body):
    text = "POST /nl HTTP/1.1\nHost: x\n\n" + body
    for request, sent in ((text, [body]), (text + "\n---\n" + text, [body, body]), ("\n" + text + "\n---\n", [body])):
        wire.requests.clear()
        r = api.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, "request": request, "count": 1,
                                            "timeout": 4, "read_idle": 0.3})
        assert r.status_code == 200, r.text
        assert [q.split(b"\r\n\r\n", 1)[1].decode() for q in wire.requests] == sent


def test_h2_header_bytes(api, h2server):
    """HTTP/2 sends header text by the same rule."""
    raw_b = "ad=Gürkan".encode()
    for mode in ({"url": "race/run", "sync_mode": "single-packet", "count": 1, "key": "request"},
                 {"url": "raw/send", "http_version": "2", "key": "request1"}):
        text = f"GET /h HTTP/1.1\nHost: localhost\nCookie: {raw_b.decode('latin-1')}\nX-T: ş\nX-R: {db.header_text(b'a' + bytes([0xe9]))}\n\n"
        r = api.post("/api/" + mode.pop("url"), json={"host": "localhost", "port": h2server.port, "tls": True, "timeout": 4,
                                                      mode.pop("key"): text, **mode})
        assert r.status_code == 200 and not r.json()["error"], r.text
        got = dict(h2server.requests[-1])
        assert (got[b"cookie"], got[b"x-t"], got[b"x-r"]) == (raw_b, "ş".encode(), b"a\xe9")


# -- IPv6 (151) --------------------------------------------------------------------------------------------
@pytest.fixture
def v6(serve):
    seen: list = []

    def handler(c, _n):
        seen.append(read_head(c))
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    try:
        port = serve(handler, socket.AF_INET6, "::1")
    except OSError:
        pytest.skip("no IPv6 loopback")
    return port, seen


@pytest.mark.parametrize("host", ["::1", "[::1]"])
def test_ipv6_both_spellings(api, v6, host):
    port, seen = v6
    r = api.post("/api/race/run", json={"host": host, "port": port, "request": "GET / HTTP/1.1\nX: y\n\n", "count": 2,
                                        "timeout": 4})
    assert r.status_code == 200, r.text
    assert [x["status"] for x in r.json()["results"]] == [200, 200]
    d = api.post("/api/raw/send", json={"host": host, "port": port, "request1": "GET / HTTP/1.1\nHost: x\n\n",
                                        "timeout": 4}).json()
    assert d["error"] is None and d["requests"][0]["response_size"]


@pytest.mark.parametrize("host", ["::1", "[::1]"])
def test_ipv6_with_a_scope(api, v6, host):
    port, seen = v6
    before = config.load()
    try:
        for allowed, want in ((["::1"], 200), (["127.0.0.1"], 403)):
            config.save(dict(before, scope_enabled=True, allowed_hosts=allowed))
            seen.clear()
            codes = [api.post("/api/race/run", json={"host": host, "port": port, "request": "GET / HTTP/1.1\nX: y\n\n",
                                                     "count": 1, "timeout": 4}).status_code,
                     api.post("/api/raw/send", json={"host": host, "port": port, "timeout": 4,
                                                     "request1": "GET / HTTP/1.1\nHost: x\n\n"}).status_code]
            r = api.post("/api/repeater/send", json={"raw": "GET / HTTP/1.1\nHost: a\nHost: b\n\n",
                                                     "target": f"http://[::1]:{port}", "timeout": 4})
            assert [*codes, r.status_code] == [want] * 3
            assert len(seen) == (3 if want == 200 else 0)
            if want == 200:
                assert (r.json()["status_code"], r.json()["url"]) == (200, f"http://[::1]:{port}/")
    finally:
        config.save(before)


def test_ipv6_h2_authority(api, serve, monkeypatch):
    got = []
    monkeypatch.setattr(raw, "h2_send", lambda **kw: got.append(kw["requests"][0]["authority"]) or {"requests": []})
    monkeypatch.setattr(raw, "race_single_packet",
                        lambda **kw: got.append(kw["requests"][0]["authority"]) or {"results": [], "error": None})
    for host in ("::1", "[::1]"):
        for port in (443, 8443):
            api.post("/api/raw/send", json={"host": host, "port": port, "http_version": "2",
                                            "request1": "GET / HTTP/1.1\nX: y\n\n"})
            api.post("/api/race/run", json={"host": host, "port": port, "sync_mode": "single-packet",
                                            "request": "GET / HTTP/1.1\nX: y\n\n"})
    assert got == ["[::1]", "[::1]", "[::1]:8443", "[::1]:8443"] * 2


def test_bracketed_ipv6_is_judged_like_the_bare_one(v6):
    from blackwall import config, netguard
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["example.test"], excluded_hosts=[]))
    tok = netguard.agent_ctx.set(True)
    try:
        for host in ("::1", "[::1]"):
            with pytest.raises(netguard.AgentBlocked):
                raw.open_connection(host, v6[0], False, 2)
    finally:
        netguard.agent_ctx.reset(tok)
        config.save(before)
    assert v6[1] == []


# -- WebSocket Repeater (151-155) ----------------------------------------------------------------------------
def ws_accept(c, extra=b"", heads=None) -> None:
    head = read_head(c)
    if heads is not None:
        heads.append(head)          # before the answer: the client goes on as soon as it has it
    key = next(ln.split(b":", 1)[1].strip() for ln in head.split(b"\r\n") if ln.lower().startswith(b"sec-websocket-key"))
    acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    c.sendall(b"HTTP/1.1 101 SP\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n"
              + extra + b"\r\n")


def frame(text: bytes, op=0x81) -> bytes:
    return bytes([op, len(text)]) + text


@pytest.fixture
def ws_open():
    opened = []

    def make(port, headers=(), host="127.0.0.1", timeout=4.0):
        s = wsclient.WsSession(f"ws://{host}:{port}/g", list(headers), timeout=timeout)
        opened.append(s)
        s.connect()
        return s
    yield make
    for s in opened:
        s.close()


def until(pred, timeout=5.0):
    end = time.monotonic() + timeout
    while not pred():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


def test_ws_ipv6_host_header(serve, ws_open):
    heads = []
    try:
        port = serve(lambda c, n: (ws_accept(c, heads=heads), time.sleep(1)), socket.AF_INET6, "::1")
    except OSError:
        pytest.skip("no IPv6 loopback")
    assert ws_open(port, host="[::1]").state == "open"
    assert b"\r\nHost: [::1]:%d\r\n" % port in heads[0]


def test_ws_subprotocol(serve, ws_open):
    heads = []

    def handler(c, _n):
        ws_accept(c, b"Sec-WebSocket-Protocol: graphql-ws\r\n", heads)
        time.sleep(1)
    port = serve(handler)
    s = ws_open(port, [("sec-websocket-protocol", "graphql-transport-ws,graphql-ws"), ("X-A", "1")])
    assert s.state == "open", s.error
    assert ("Sec-WebSocket-Protocol", "graphql-ws") in s.response_headers
    # sent once, as written
    assert heads[0].lower().count(b"sec-websocket-protocol") == 1
    assert b"\r\nsec-websocket-protocol: graphql-transport-ws,graphql-ws\r\n" in heads[0] == s.handshake_raw
    s = ws_open(port, [("Sec-WebSocket-Protocol", "other")])         # one that was not offered: still refused
    assert s.state == "error" and "subprotocol" in s.error


@pytest.mark.parametrize("length", [b"Content-Length: 9\r\n", b""])
def test_ws_rejection_body_in_a_later_packet(serve, ws_open, length):
    def handler(c, _n):
        read_head(c)
        c.sendall(b"HTTP/1.1 403 Forbidden\r\n" + length + b"\r\nip ")
        time.sleep(0.2)
        c.sendall(b"banned")
        if length:
            time.sleep(3)
    t = time.monotonic()
    s = ws_open(serve(handler))
    assert (s.state, s.status, s.error) == ("rejected", 403, None)
    assert [m["text"] for m in s.messages] == ["ip banned"] and time.monotonic() - t < 1.5


def test_ws_rejection_that_stays_open_does_not_hold_the_call(serve, ws_open):
    def handler(c, _n):
        read_head(c)
        c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\nno")
        time.sleep(8)
    t = time.monotonic()
    s = ws_open(serve(handler), timeout=7)
    assert s.state == "rejected" and [m["text"] for m in s.messages] == ["no"] and time.monotonic() - t < 4


BIG = 20_000_000


def test_ws_over_tls(serve, tmp_path):
    cert, key = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)

    def handler(c, _n):
        with ctx.wrap_socket(c, server_side=True) as t:
            ws_accept(t)
            t.sendall(b"".join(frame(b"m%d" % i) for i in range(5000)))     # several records at once
            time.sleep(0.2)
            t.sendall(frame(b"last"))
            time.sleep(3)
    s = wsclient.WsSession(f"wss://127.0.0.1:{serve(handler)}/", [], timeout=4)
    s.connect()
    until(lambda: s.summary()["total"] == 5001)
    s.send("x" * 100_000)
    s.close()
    assert s.state == "closed" and s.error is None


def test_ws_big_message_to_a_slow_reader_is_sent_whole(serve, ws_open):
    got = []

    def handler(c, _n):
        ws_accept(c)
        time.sleep(1.6)
        n = 0
        while n < BIG + 14:           # header (10) + mask (4) + text
            n += len(c.recv(1 << 20))
        got.append(n)
        time.sleep(1)
    s = ws_open(serve(handler), timeout=10)
    s.send("A" * BIG)
    until(lambda: got)
    assert s.state == "open" and got == [BIG + 14]


def test_ws_failed_send_ends_the_session(serve, ws_open):
    s = ws_open(serve(lambda c, n: (ws_accept(c), time.sleep(6))), timeout=1.2)
    with pytest.raises(OSError):
        s.send("A" * BIG)
    assert s.state == "error" and "timed out" in s.error
    with pytest.raises(ConnectionError):
        s.send("NEXT")


def test_ws_close_is_quick_while_a_send_is_stuck(serve, ws_open):
    s = ws_open(serve(lambda c, n: (ws_accept(c), time.sleep(8))), timeout=8)
    errors = []

    def stuck():
        try:
            s.send("A" * BIG)
        except OSError as exc:
            errors.append(exc)
    th = threading.Thread(target=stuck, daemon=True)
    th.start()
    time.sleep(0.4)
    t = time.monotonic()
    s.summary()
    s.close()
    th.join(3)
    assert time.monotonic() - t < 3 and errors and s.state == "closed"


def test_ws_messages_are_read_while_a_send_is_stuck(serve, ws_open):
    def handler(c, _n):
        ws_accept(c)
        time.sleep(0.4)
        c.sendall(frame(b"hello"))
        time.sleep(6)
    s = ws_open(serve(handler), timeout=2.5)
    th = threading.Thread(target=_quiet, args=(s,), daemon=True)
    th.start()
    until(lambda: any(m["text"] == "hello" for m in s.summary()["messages"]), 2)
    th.join(5)


def _quiet(s):
    with contextlib.suppress(OSError):
        s.send("A" * BIG)


def test_ws_log_over_the_cap_still_shows_new_messages(serve, ws_open):
    late = threading.Event()

    def handler(c, _n):
        ws_accept(c)
        c.sendall(b"".join(frame(b"m%d" % i) for i in range(2100)))
        late.wait(5)
        c.sendall(frame(b"LATE"))
        time.sleep(1)
    s = ws_open(serve(handler))
    until(lambda: s.summary()["total"] == 2100)
    assert len(s.summary()["messages"]) == wsclient.MAX_MESSAGES
    assert [m["text"] for m in s.summary(2098)["messages"]] == ["m2098", "m2099"]
    late.set()
    until(lambda: s.summary(2100)["messages"])
    d = s.summary(2100)
    assert [m["text"] for m in d["messages"]] == ["LATE"] and d["total"] == 2101
