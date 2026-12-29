"""The proxy, third hunt: the upstream proxy and its password, zstd, odd framing, streams, WebSockets after a scope change.
Most tests use the real proxy (mitmdump with the addon)."""
from __future__ import annotations

import base64
import contextlib
import gzip
import json
import socket
import sqlite3
import ssl
import struct
import sys
import threading
import time

import pytest
import wsproto
import wsproto.events as wse
from mitmproxy.proxy.mode_specs import ProxyMode

from blackwall import addon, config, db, intercept, netcfg
from conftest import _self_signed
from test_hunt2_proxy import (  # noqa: F401 - fixtures
    OK, ask, ask_h2, bw, conn, edit, make, mlog, mr, origin, plug, rows, rule, settings,
)

if sys.version_info >= (3, 14):
    from compression import zstd
else:
    from backports import zstd

AUTH = "corp:S3cret/x"
BASIC = b"Basic " + base64.b64encode(AUTH.encode())


class Upstream:
    """An HTTP proxy: tunnels CONNECT, answers everything else itself with ``ok``."""

    def __init__(self) -> None:
        self.heads: list[bytes] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=self._one, args=(self.sock.accept()[0],), daemon=True).start()

    @staticmethod
    def _pump(a, b) -> None:
        with contextlib.suppress(OSError):
            while data := a.recv(65536):
                b.sendall(data)
        with contextlib.suppress(OSError):
            b.shutdown(socket.SHUT_WR)

    def _one(self, c) -> None:
        with c, contextlib.suppress(OSError):
            while True:
                head = b""
                while b"\r\n\r\n" not in head:
                    more = c.recv(65536)
                    if not more:
                        return
                    head += more
                self.heads.append(head)
                method, target = head.split(b" ")[:2]
                if method != b"CONNECT":
                    c.sendall(OK)
                    continue
                host, port = target.decode().rsplit(":", 1)
                with socket.create_connection((host, int(port)), 5) as t:
                    c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    threading.Thread(target=self._pump, args=(t, c), daemon=True).start()
                    self._pump(c, t)
                    return


@pytest.fixture
def upstream():
    u = Upstream()
    yield u
    u.sock.close()


@pytest.fixture
def network(proxy, conn, settings):  # noqa: F811
    """Save network settings and wait until the proxy has them."""
    def options():
        r = None
        with contextlib.suppress(sqlite3.OperationalError):     # (a new project has no such table until it is written)
            r = conn.execute("SELECT value FROM proxy_status WHERE key='network'").fetchone()
        return json.loads(r[0]) if r else {}

    def ours():
        """The proxy of another test may have written the row last, in the same database. This one writes it again when
        its settings change, and only then."""
        end = time.monotonic() + 20
        while options().get("listen") != f"127.0.0.1:{proxy}":
            assert time.monotonic() < end, options()
            nudge = {**before, "passthrough": [*before["passthrough"], f"n{time.monotonic_ns()}.test"]}
            settings(scope_enabled=False, match_replace=[], network=netcfg.normalize_settings(nudge))
            time.sleep(1.5)                 # (it looks at the settings once a second)

    def use(**net):
        ours()
        net = netcfg.normalize_settings({**before, **net})
        settings(scope_enabled=False, match_replace=[], network=net)
        wanted, end = netcfg.mitm_options(net, config.agent_listener_port()), time.monotonic() + 10
        while (got := options()).get("options") != wanted:
            assert time.monotonic() < end, got
            time.sleep(0.05)
        assert not got["error"], got
        for r in net["reverse"]:        # binding is asynchronous
            while True:
                try:
                    socket.create_connection(("127.0.0.1", int(r.rsplit("@", 1)[1])), 1).close()
                    break
                except OSError:
                    assert time.monotonic() < end, r
                    time.sleep(0.05)
    before = json.loads(json.dumps(config.load()["network"]))
    yield use
    use()


def free() -> int:
    from conftest import _free_port
    return _free_port()


def tls(tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*_self_signed(tmp_path))
    return ctx


def direct(port, path, headers=b"", until=b"\r\n\r\nok", tls_name=None):
    """A GET to a reverse listener, as to the site itself."""
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.settimeout(10)
        if tls_name:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=tls_name)
        with s:
            s.sendall(b"GET /%s HTTP/1.1\r\nHost: h.test\r\n%s\r\n" % (path, headers))
            out = b""
            while until not in out:
                more = s.recv(65536)
                if not more:
                    break
                out += more
            return out


# -- proxy-0, proxy-2, proxy-6: the upstream proxy ---------------------------------------------------------------------
def test_the_upstream_password_never_reaches_a_target_nor_history(proxy, network, upstream, origin, conn, tmp_path):  # noqa: F811
    """Reverse listeners go through the upstream as well, with the client's own Authorization."""
    plain, secure, r1, r2 = origin(r=[OK]), origin(**{"up-s": [OK]}), free(), free()       # (paths of its own: the rows are looked up by path)
    secure.tls = tls(tmp_path)
    up = {"upstream": f"http://127.0.0.1:{upstream.port}", "upstream_auth": AUTH, "verify_upstream_tls": False,
          "reverse": [f"http://127.0.0.1:{plain.port}@{r1}", f"https://localhost:{secure.port}@{r2}"]}
    network(**up)
    mine = b"Authorization: Bearer MINE\r\n"
    ask(proxy, plain, b"u1", b"Proxy-Authorization: Basic b2xk\r\n")
    assert upstream.heads[-1].startswith(b"GET http://127.0.0.1:%d/u1 HTTP/1.1\r\n" % plain.port)
    assert upstream.heads[-1].count(b"Proxy-Authorization: ") == 1 and BASIC in upstream.heads[-1]
    row = rows(conn, "/u1")[0]
    assert BASIC.decode() not in row["req_headers"]

    assert direct(r1, b"up-r", mine).endswith(b"ok")
    head = upstream.heads[-1]
    assert head.startswith(b"GET http://127.0.0.1:%d/up-r HTTP/1.1\r\nProxy-Authorization: %s\r\n" % (plain.port, BASIC))
    assert mine in head and not plain.seen

    assert direct(r2, b"up-s", mine).endswith(b"ok")
    assert upstream.heads[-1].startswith(b"CONNECT localhost:%d " % secure.port) and BASIC in upstream.heads[-1]
    assert mine in secure.seen[-1] and BASIC not in secure.seen[-1]
    for path in ("/up-r", "/up-s"):
        assert "Bearer MINE" in rows(conn, path)[0]["req_headers"] and BASIC.decode() not in rows(conn, path)[0]["req_headers"]

    # a host inside a CONNECT to port 80 and the like: the upstream has its credentials with the CONNECT
    n = len(plain.seen)
    with socket.create_connection(("127.0.0.1", proxy), 5) as s:
        s.settimeout(10)
        s.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % plain.port)
        assert b" 200 " in s.recv(65536)
        s.sendall(b"GET /r HTTP/1.1\r\nHost: h.test\r\n\r\n")
        assert s.recv(65536).startswith(b"HTTP/1.1 200")
    assert len(plain.seen) == n + 1 and BASIC not in plain.seen[-1]

    # only the credentials are left: nobody gets them
    network(**{**up, "upstream": ""})
    n = len(upstream.heads)
    assert direct(r1, b"r", mine).endswith(b"ok") and len(upstream.heads) == n
    assert mine in plain.seen[-1] and BASIC not in plain.seen[-1]


def test_a_pass_through_host_on_a_reverse_listener_goes_through_the_upstream(proxy, network, upstream, origin, tmp_path):  # noqa: F811
    o, port = origin(p=[OK]), free()
    o.tls = tls(tmp_path)
    network(upstream=f"http://127.0.0.1:{upstream.port}", upstream_auth=AUTH, passthrough=["pinned.test"],
            reverse=[f"https://localhost:{o.port}@{port}"])
    assert direct(port, b"p", tls_name="pinned.test").endswith(b"ok")
    assert [h.split(b" ")[1] for h in upstream.heads] == [b"localhost:%d" % o.port] and BASIC in upstream.heads[0]


# -- proxy-1: zstd -----------------------------------------------------------------------------------------------------
PAGE = "<html>needle-word ü page</html>".encode()


def test_a_zstd_body_is_decoded_shown_and_searched(bw, conn):  # noqa: F811
    skip = struct.pack("<II", 0x184D2A50, 3) + b"abc"
    data = zstd.compress(PAGE) + skip + zstd.compress(b"second")
    assert db.decode_bounded(data, "zstd") == (PAGE + b"second", False)
    assert db.decode_bounded(data + b"junk", "zstd") == (PAGE + b"second", False)
    assert db.decode_bounded(zstd.compress(b"x" * 300_000)[:-4], "zstd")[0].startswith(b"x")        # cut off
    with pytest.raises(ValueError):
        db.decode_bounded(b"not zstd at all", "zstd")
    f = make(resp_headers=[(b"Content-Encoding", b"zstd"), (b"Content-Type", b"text/html")], resp_body=zstd.compress(PAGE))
    bw._store(f)
    row = conn.execute("SELECT * FROM flows ORDER BY id DESC").fetchone()
    assert db.flow_detail(row)["resp_body"]["text"] == PAGE.decode() and PAGE in bytes(row["resp_plain"])


def test_a_zstd_bomb_is_cut(monkeypatch):
    bomb = zstd.compress(b"\0" * 5_000_000)
    assert db.decode_bounded(bomb, "zstd", 1000) == (b"\0" * 1000, True)
    monkeypatch.setattr(db, "MAX_GZIP_MEMBERS", 50)
    assert db.decode_bounded(zstd.compress(b"") * 60, "zstd") == (b"", True)
    d = zstd.ZstdCompressor(options={zstd.CompressionParameter.window_log: 27})
    wide = d.compress(b"a" * 100) + d.flush()       # a window of 128 MB: browsers refuse it as well
    with pytest.raises(ValueError):
        db.decode_bounded(wide, "zstd")


@pytest.mark.parametrize("name,pack,unpack", [("zstd", zstd.compress, zstd.decompress), ("x-gzip", gzip.compress, gzip.decompress)])
def test_a_body_rule_leaves_a_page_that_can_be_decoded(settings, name, pack, unpack):  # noqa: F811
    f = make(resp_headers=[(b"Content-Encoding", name.encode()), (b"Content-Type", b"text/html")], resp_body=pack(PAGE))
    mr(f, "resp", rule("resp_body", "needle", "HAY"))
    assert unpack(f.response.raw_content) == PAGE.replace(b"needle", b"HAY")
    settings(dom_monitor={**config.load()["dom_monitor"], "enabled": True, "hosts": ["h.test"]})
    addon.BlackwallAddon._dom_inject(f)
    assert b"HAY-word" in unpack(f.response.raw_content) and b"__bwdom" in unpack(f.response.raw_content)


def test_the_dom_monitor_keeps_a_cut_off_zstd_page_readable(settings):  # noqa: F811
    page = b"<html><head></head>" + bytes(range(97, 123)) * 20_000
    f = make(resp_headers=[(b"Content-Encoding", b"zstd"), (b"Content-Type", b"text/html")], resp_body=zstd.compress(page)[:-4])
    settings(dom_monitor={**config.load()["dom_monitor"], "enabled": True, "hosts": ["h.test"]})
    addon.BlackwallAddon._dom_inject(f)
    out, _ = db.decode_bounded(f.response.raw_content, "zstd")
    assert out.startswith(b"<html><head>") and b"abcdefghij" in out


# -- proxy-3: framing that browsers take ---------------------------------------------------------------------------------
@pytest.mark.parametrize("head,body,gone,note", [
    (b"Content-Length: 99\r\nTransfer-Encoding: chunked", b"2\r\nok\r\n0\r\n\r\n", b"content-length", "Content-Length (99) removed"),
    (b"Content-Length: 2\r\nContent-Length: 2", b"ok", b"content-length: 2\r\ncontent-length", "sent once"),
    (b"Content-Length: 2, 2", b"ok", b"2, 2", "sent once"),
    (b"Transfer-Encoding: identity\r\nContent-Length: 2", b"ok", b"transfer-encoding", "identity removed")])
def test_an_answer_with_two_lengths_arrives(proxy, origin, conn, settings, head, body, gone, note):  # noqa: F811
    settings(scope_enabled=False)
    o = origin(two=[b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\n" + body])
    out = ask(proxy, o, b"two", until=b"ok")
    assert out.startswith(b"HTTP/1.1 200") and gone not in out.lower()
    row = [r for r in rows(conn, "/two") if r["port"] == o.port][0]
    assert bytes(row["resp_body"]) == b"ok" and note in row["note"] and row["error"] is None


@pytest.mark.parametrize("head", [b"Content-Length: 2\r\nContent-Length: 3", b"Content-Length: +2\r\nContent-Length: +2",
                                  b"Content-Length: 2\r\nTransfer-Encoding: xchunked"])
def test_an_answer_with_lengths_that_disagree_stays_refused(proxy, origin, settings, head):  # noqa: F811
    settings(scope_enabled=False)
    o = origin(bad=[b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\nok"])
    assert ask(proxy, o, b"bad", until=b"</html>").startswith(b"HTTP/1.1 502")


def test_a_request_with_two_lengths_stays_refused(proxy, origin, settings):  # noqa: F811
    settings(scope_enabled=False)
    o = origin(q=[OK])
    out = ask(proxy, o, b"q", b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", b"0\r\n\r\n", b"POST", until=b"</html>")
    assert out.startswith(b"HTTP/1.1 400") and not o.seen


# -- proxy-4: streams by type --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["multipart/x-mixed-replace; boundary=f", "application/x-ndjson", "application/stream+json",
                                  "application/grpc+proto"])
def test_a_stream_reaches_the_client_as_it_arrives(proxy, origin, conn, settings, kind):  # noqa: F811
    settings(scope_enabled=False, match_replace=[rule("resp_body", "first", "X")])
    path = kind.split("/")[1][:6].encode()
    o = origin(**{path.decode(): [b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\n\r\n"
                                  b"6\r\nfirst!\r\n" % kind.encode()]})
    assert ask(proxy, o, path, until=b"first!")         # (the server sends no more and keeps the connection open)
    row = [r for r in rows(conn, "/" + path.decode()) if r["port"] == o.port][0]
    assert bytes(row["resp_body"]) == b"first!" and "stream passed on" in row["note"] and "match & replace" in row["note"]


def test_an_ndjson_file_with_a_length_is_still_handled_whole(bw):  # noqa: F811
    f = make(resp_headers=[(b"Content-Type", b"application/x-ndjson"), (b"Content-Length", b"2")], resp_body=b"{}")
    bw.responseheaders(f)
    assert not f.response.stream


# -- proxy-5: a WebSocket after a scope change ---------------------------------------------------------------------------
class WsEcho:
    def __init__(self) -> None:
        self.got: list[str] = []
        self.closed = threading.Event()
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        with contextlib.suppress(OSError):
            c, _ = self.sock.accept()
            ws = wsproto.WSConnection(wsproto.ConnectionType.SERVER)
            while data := c.recv(65536):
                ws.receive_data(data)
                for ev in ws.events():
                    if isinstance(ev, wse.Request):
                        c.sendall(ws.send(wse.AcceptConnection()))
                    elif isinstance(ev, wse.TextMessage):
                        self.got.append(ev.data)
                        c.sendall(ws.send(wse.TextMessage("ack " + ev.data)))
        self.closed.set()


def ws_open(port, target):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(10)
    ws = wsproto.WSConnection(wsproto.ConnectionType.CLIENT)
    s.sendall(b"CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target))
    assert b" 200 " in s.recv(65536)
    s.sendall(ws.send(wse.Request(host=target.decode(), target="/ws")))

    def read():
        while True:
            data = s.recv(65536)
            ws.receive_data(data or None)
            for ev in ws.events():
                return ev
    return s, ws, read


def test_a_websocket_ends_when_the_scope_excludes_its_host(proxy, conn, settings):  # noqa: F811
    settings(scope_enabled=True, allowed_hosts=["127.0.0.1"], excluded_hosts=[])
    srv = WsEcho()
    s, ws, read = ws_open(proxy, b"127.0.0.1:%d" % srv.port)
    with s:
        assert isinstance(read(), wse.AcceptConnection)
        s.sendall(ws.send(wse.TextMessage("one")))
        assert read().data == "ack one"
        settings(excluded_hosts=["127.0.0.1"])
        s.sendall(ws.send(wse.TextMessage("after")))
        ev = read()
        assert isinstance(ev, wse.CloseConnection) and ev.code == 1008 and "scope" in ev.reason
    assert srv.closed.wait(5) and srv.got == ["one"]
    srv.sock.close()
    end = time.monotonic() + 5
    while (r := conn.execute("SELECT * FROM ws_flows WHERE port=?", (srv.port,)).fetchone())["state"] != "closed":
        assert time.monotonic() < end
        time.sleep(0.05)
    assert "scope" in r["close_reason"]


def test_the_agent_listener_judges_a_websocket_message_by_its_own_rule(bw, settings, monkeypatch):  # noqa: F811
    from mitmproxy.test import tflow
    monkeypatch.setenv("AGENT_PROXY_PORT", "18997")

    def send(mode):
        f = tflow.twebsocketflow()
        f.request.data.host, f.request.data.authority, f.request.headers["host"] = "h.test", b"", "h.test"
        f.client_conn.proxy_mode, f.client_conn.sni = ProxyMode.parse(mode), None
        bw.websocket_message(f)
        return f.websocket.messages[-1].dropped
    settings(scope_enabled=False)
    assert not send("regular") and send("regular@18997")        # no scope: nothing is open to the agent
    settings(scope_enabled=True, allowed_hosts=["h.test"])
    assert not send("regular@18997")
    settings(excluded_hosts=["h.test"])
    assert send("regular") and send("regular@18997")


# -- proxy-7: an answer that breaks off ------------------------------------------------------------------------------------
class Breaks:
    """Answers with ``answer`` and closes."""

    def __init__(self, answer) -> None:
        self.answer = answer
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                c, _ = self.sock.accept()
                with c:
                    c.recv(65536)
                    c.sendall(self.answer)


SHORT = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nleaked secret"


def broken(port, answer):
    o = Breaks(answer)
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.settimeout(10)
        s.sendall(b"GET http://127.0.0.1:%d/brk HTTP/1.1\r\nHost: x\r\n\r\n" % o.port)
        out = b""
        while more := s.recv(65536):
            out += more
    o.sock.close()
    return o, out


@pytest.mark.parametrize("answer", [SHORT, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nd\r\nleaked secret\r\n"])
def test_the_part_that_arrived_is_kept_and_passed_on(proxy, conn, settings, answer):  # noqa: F811
    settings(scope_enabled=False, match_replace=[rule("resp_body", "leaked", "X")], intercept={"responses": False})
    o, out = broken(proxy, answer)
    assert out == answer
    row = [r for r in rows(conn, "/brk") if r["port"] == o.port][0]
    assert bytes(row["resp_body"]) == b"leaked secret" and "incomplete" in row["error"]
    assert "match & replace not applied" in row["note"]


def test_a_broken_answer_does_not_slip_past_intercept(proxy, conn, settings):  # noqa: F811
    settings(scope_enabled=False, intercept={"responses": True})
    o, out = broken(proxy, SHORT)
    assert out.startswith(b"HTTP/1.1 502") and b"leaked" not in out
    assert bytes([r for r in rows(conn, "/brk") if r["port"] == o.port][0]["resp_body"]) == b"leaked secret"


# -- proxy-8: folded header lines ------------------------------------------------------------------------------------------
def test_a_folded_header_reaches_an_http2_client_in_one_line(proxy, network, origin, tmp_path):  # noqa: F811
    network(verify_upstream_tls=False)
    o = origin(f=[OK.replace(b"\r\n\r\n", b"\r\nX-F: a\r\n b\r\n\r\n")])
    o.tls = tls(tmp_path)
    status, headers, body, _ = ask_h2(proxy, o, "/f")
    assert (status, headers["x-f"], body) == ("200", "a b", b"ok")


def test_a_message_with_a_folded_header_can_be_edited():
    f = make([(b"Host", b"h.test"), (b"X-F", b"a\r\n b"), (b"X-G", b"1")])
    edit(f, lambda s: s.replace("GET /p", "GET /q"))
    assert f.request.path == "/q" and f.request.headers.fields[1:] == ((b"X-F", b"a\r\n b"), (b"X-G", b"1"))
    with pytest.raises(ValueError):
        intercept.parse_head("GET / HTTP/1.1\r\n onto nothing")


# -- proxy-9: raw bytes in a plain http URL --------------------------------------------------------------------------------
def test_a_url_with_raw_bytes_is_sent_as_it_came(proxy, origin, conn, settings):  # noqa: F811
    settings(scope_enabled=False)
    o = origin(x=[OK])
    o.answers = {"/ü?a=é".encode(): [OK]}
    assert ask(proxy, o, "ü?a=é".encode()).endswith(b"ok")
    assert o.seen[-1].startswith("GET /ü?a=é HTTP/1.1\r\n".encode())
    row = conn.execute("SELECT * FROM flows WHERE port=?", (o.port,)).fetchone() or rows(conn, "/ü?a=é")[0]
    assert row["path"] == "/ü?a=é" and row["host"] == "127.0.0.1"


def test_raw_bytes_in_the_host_stay_refused(proxy, settings):  # noqa: F811
    settings(scope_enabled=False)
    with socket.create_connection(("127.0.0.1", proxy), 5) as s:
        s.settimeout(10)
        s.sendall("GET http://ü.test/ü HTTP/1.1\r\n\r\n".encode())
        assert s.recv(65536).startswith(b"HTTP/1.1 400")
