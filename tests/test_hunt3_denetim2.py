"""Review of the proxy fixes of the third hunt: what they broke or left open. Real proxy (mitmdump with the addon)."""
from __future__ import annotations

import socket
import time

import wsproto
import wsproto.events as wse

from blackwall import db, mitmfix
from test_hunt_ui import _page
from test_hunt2_proxy import (  # noqa: F401 - fixtures
    OK, conn, mlog, origin, settings,
)
from test_hunt3_proxy import (  # noqa: F401 - fixtures
    AUTH, BASIC, Upstream, WsEcho, free, network, upstream,
)


def read_until(s, until):
    out = b""
    while until not in out:
        more = s.recv(65536)
        assert more, out
        out += more
    return out


# -- the upstream proxy ------------------------------------------------------------------------------------------------
def test_an_open_connection_does_not_give_the_new_proxys_password_to_the_old_one(proxy, network, upstream, origin):  # noqa: F811
    other, o = Upstream(), origin(r=[OK])
    network(upstream=f"http://127.0.0.1:{upstream.port}", upstream_auth="old:one")
    with socket.create_connection(("127.0.0.1", proxy), 5) as s, socket.create_connection(("127.0.0.1", proxy), 5) as t:
        s.settimeout(10)
        t.settimeout(10)
        t.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % o.port)
        assert b" 200 " in t.recv(65536)
        s.sendall(b"GET http://127.0.0.1:%d/r HTTP/1.1\r\nHost: h.test\r\n\r\n" % o.port)
        read_until(s, b"\r\n\r\nok")
        assert b"Proxy-Authorization" in upstream.heads[-1]
        network(upstream=f"http://127.0.0.1:{other.port}", upstream_auth=AUTH)
        assert s.recv(100) == t.recv(100) == b""        # (they would go on over the old one)
    other.sock.close()
    assert BASIC not in b"".join(upstream.heads)


def test_a_connect_on_its_way_to_the_old_proxy_gets_no_new_password():
    """A request that is quicker than the closing of the open connections."""
    from mitmproxy.addons import upstream_auth
    from mitmproxy.test import taddons, tflow
    mitmfix.apply()
    a = upstream_auth.UpstreamAuth()
    with taddons.context(a) as tctx:
        tctx.options.mode = ["upstream:http://127.0.0.1:3999"]
        tctx.options.upstream_auth = AUTH
        for port, given in ((3999, True), (3998, False)):
            f = tflow.tflow()
            f.server_conn.address = ("127.0.0.1", port)
            a.http_connect_upstream(f)
            assert ("Proxy-Authorization" in f.request.headers) is given


def test_an_absolute_request_line_on_a_reverse_listener_stays_at_its_target(proxy, network, upstream, origin):  # noqa: F811
    o, port = origin(r=[OK]), free()
    network(upstream=f"http://127.0.0.1:{upstream.port}", reverse=[f"http://127.0.0.1:{o.port}@{port}"])
    for line in (b"GET http://elsewhere.test/r?q=1", b"GET http://elsewhere.test?q=1", b"GET http://a@elsewhere.test:81/"):
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            s.settimeout(10)
            s.sendall(line + b" HTTP/1.1\r\nHost: h.test\r\n\r\n")
            read_until(s, b"\r\n\r\n")
        assert upstream.heads[-1].startswith(b"GET http://127.0.0.1:%d/" % o.port), upstream.heads[-1]


def ws_talk(port):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(10)
    ws = wsproto.WSConnection(wsproto.ConnectionType.CLIENT)
    s.sendall(ws.send(wse.Request(host="h.test", target="/ws")))

    def read():
        while True:
            for ev in ws.events():
                return ev
            data = s.recv(65536)
            ws.receive_data(data or None)
    return s, ws, read


def test_a_websocket_on_a_reverse_listener_works_through_the_upstream(proxy, network, upstream, conn):  # noqa: F811
    """A proxy relays a WebSocket only inside a CONNECT tunnel."""
    srv, port = WsEcho(), free()
    network(upstream=f"http://127.0.0.1:{upstream.port}", upstream_auth=AUTH, reverse=[f"http://127.0.0.1:{srv.port}@{port}"])
    s, ws, read = ws_talk(port)
    with s:
        assert isinstance(read(), wse.AcceptConnection)
        s.sendall(ws.send(wse.TextMessage("one")))
        assert read().data == "ack one"
        fid = conn.execute("SELECT flow_id FROM ws_flows WHERE port=?", (srv.port,)).fetchone()[0]
        db.ws_enqueue_inject(conn, flow_id=fid, created_at=time.time(), direction="c2s", type="text", content=b"two")
        assert read().data == "ack two"
    srv.sock.close()


def test_a_changed_upstream_ends_the_open_connections_and_the_next_one_uses_it(proxy, network, upstream, origin):  # noqa: F811
    o, port = origin(r=[OK]), free()
    rev = [f"http://127.0.0.1:{o.port}@{port}"]
    network(reverse=rev)

    def get(s):
        s.sendall(b"GET /r HTTP/1.1\r\nHost: h.test\r\n\r\n")
        read_until(s, b"\r\n\r\nok")
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.settimeout(10)
        get(s)
        assert len(o.seen) == 1
        network(reverse=rev, upstream=f"http://127.0.0.1:{upstream.port}", upstream_auth=AUTH)
        assert s.recv(100) == b""
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.settimeout(10)
        get(s)
    assert len(upstream.heads) == 1 and len(o.seen) == 1


# -- rows of older versions hold the upstream's password ---------------------------------------------------------------
OLD = [["Host", "h.test"], ["Proxy-Authorization", "Basic b2xk"], ["X-A", "1"]]


def test_a_replay_leaves_out_the_header_that_was_for_a_proxy(conn):  # noqa: F811
    from blackwall.proof.flows import _headers_of
    from blackwall.web.tool_routes import _flow_base
    ids = {src: db.insert_flow(conn, source=src, method="GET", scheme="http", host="h.test", port=80, path="/", url="http://h.test/",
                               http_version="HTTP/1.1", req_headers=OLD, req_body=None, status_code=200)
           for src in ("proxy", "repeater")}
    for src, kept in (("proxy", False), ("repeater", True)):       # typed in Repeater: sent as written
        row = db.get_flow_raw(conn, ids[src])
        for headers in (_flow_base(conn, ids[src])[1].headers, _headers_of(row)):
            assert [k for k, _ in headers] == (["Host", "Proxy-Authorization", "X-A"] if kept else ["Host", "X-A"])
        assert "Proxy-Authorization" in row["req_headers"]          # History shows what was recorded


def test_the_editors_leave_it_out_too():
    out = _page("""const f = (source) => ({ ...flow(1), source, scheme: "http", host: "h.test", port: 80, path: "/", req_headers: %s });
      current = f("proxy"); $("#wsr-from-history").onclick();
      done([repInitFromFlow(f("proxy")).raw, rawFromFlow(f("proxy")), raceRawFromFlow(f("proxy")), $("#wsr-headers").value,
            repInitFromFlow(f("repeater")).raw]);""" % OLD)
    assert ["Proxy-Authorization" in x for x in out] == [False, False, False, False, True] and all("X-A" in x for x in out)
