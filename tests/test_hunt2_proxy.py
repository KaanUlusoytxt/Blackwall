"""The proxy addon, second hunt: Intercept, Match & Replace, plugins, the DOM monitor and the corrections to mitmproxy.
Most tests drive the addon on a flow; the ones about bytes on the wire use the real proxy."""
from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import socket
import ssl
import threading
import time
from unittest import mock

import h2.config
import h2.connection
import h2.events
import pytest
import wsproto
from mitmproxy import connection, options
from mitmproxy.http import Headers
from mitmproxy.proxy import commands, context, events
from mitmproxy.proxy.layers import websocket as ws_layer
from mitmproxy.proxy.layers.http import _events, _http2, _http3
from mitmproxy.proxy.mode_specs import ProxyMode
from mitmproxy.test import tflow, tutils
from mitmproxy.websocket import WebSocketMessage

from blackwall import addon, config, db, dommon, intercept, matchreplace, plugins, project
from blackwall.plugin_api import Issue, Plugin
from blackwall.plugin_api import Request as PRequest
from blackwall.plugin_api import Response as PResponse
from conftest import _self_signed

JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF"


@pytest.fixture(autouse=True)
def mlog(monkeypatch):
    log = mock.MagicMock()
    monkeypatch.setattr(addon.ctx, "log", log, raising=False)
    return log


@pytest.fixture
def conn():
    db.init_db()
    c = db.connect()
    yield c
    c.close()


@pytest.fixture
def settings():
    before = json.loads(json.dumps(config.load()))
    yield lambda **kw: config.save({**json.loads(json.dumps(config.load())), **kw})
    config.save(before)


@pytest.fixture
def bw(conn, settings):
    project.new_project(True)
    settings(scope_enabled=False)
    a = addon.BlackwallAddon()
    yield a
    a.conn.close()


@pytest.fixture
def plug(monkeypatch):
    """Load plugin objects without files; gives the plugin log."""
    log: list[tuple] = []
    monkeypatch.setattr(plugins, "_sink", lambda pid, level, msg: log.append((pid, level, msg)))

    def use(*found):
        for p in found:
            p.id = p.id or type(p).__name__.lower()
        monkeypatch.setattr(plugins, "current", lambda: list(found))
        return log
    return use


def make(req_headers=((b"Host", b"h.test"),), resp_headers=(), body=b"", resp_body=b"", status=200, method=b"GET",
         h2=None, host="h.test", port=80):
    f = tflow.tflow(resp=tutils.tresp(status_code=status, content=resp_body, headers=Headers(list(resp_headers))))
    f.request.data.host, f.request.data.port, f.request.data.path = host, port, b"/p"
    f.request.data.method, f.request.data.authority = method, b""
    if h2:
        f.request.http_version, f.request.data.authority = "HTTP/2.0", h2
        req_headers = [h for h in req_headers if h[0] != b"Host"]
    f.request.headers, f.request.raw_content = Headers(list(req_headers)), body
    return f


def rule(kind, match, replace, regex=False):
    return {"enabled": True, "type": kind, "match": match, "replace": replace, "regex": regex, "comment": ""}


def mr(f, kind, *rules):
    addon.BlackwallAddon._match_replace(f, kind, {"match_replace": list(rules)})
    return f


def edit(f, change, phase="request"):
    """What Intercept does with an edit made in the text it shows."""
    held = {}

    class Conn:
        pass
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.conn, a.held = Conn(), {}

    async def run():
        with mock.patch.object(db, "intercept_add", lambda c, **kw: held.update(kw) or 1), \
                mock.patch.object(a, "_ensure_intercept_loop"), \
                mock.patch.object(type(f), "wait_for_resume", mock.AsyncMock()):
            await a._hold(f, phase)
    asyncio.run(run())
    entry = a.held[1]
    text = (held["head"] + "\r\n\r\n" + intercept.decode_body(held["body"])[0]).replace("\r\n", "\n").replace("\r", "\n")
    new = change(text)
    assert new != text, text
    a._apply_edit(f, phase, *entry[2:], new)
    return text


def note_of(conn):
    return conn.execute("SELECT note FROM flows ORDER BY id DESC").fetchone()[0]


# -- proxy-0: a response held on request stays held while something else is saved -------------------------------------
def test_only_turning_responses_off_releases_a_held_response(api, conn, settings):
    settings(intercept={"requests": True, "responses": False})

    def hold():
        return db.intercept_add(conn, phase="response", flow_key="k", method="GET", url="http://h/", host="h",
                                status_code=200, head="HTTP/1.1 200 OK", body=b"", encoding="utf-8")

    def state(i):
        return db.intercept_get(conn, i)["state"]
    item = hold()
    for body in ({"requests": False}, {"hosts": ["h.test"]}, {"responses": False}):
        assert api.post("/api/intercept/settings", json=body).status_code == 200
        assert state(item) == "pending", body
    api.post("/api/intercept/settings", json={"responses": True})
    assert state(item) == "pending"
    api.post("/api/intercept/settings", json={"responses": False})
    assert state(item) == "forward"
    conn.execute("DELETE FROM intercepts")


# -- proxy-1: one typed character does not rewrite the rest of a binary body -----------------------------------------
UPLOAD = b'--b\r\nContent-Disposition: form-data; name="f"; filename="a.jpg"\r\n\r\n' + JPEG + b"\r\n--b--\r\n"


def test_a_typed_letter_leaves_the_other_bytes_of_an_upload():
    want = UPLOAD.replace(b"a.jpg", "ş.jpg".encode())
    head = "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b"
    text = head + "\r\n\r\n" + UPLOAD.decode("latin-1")
    _head, body = intercept.diff_edit(head, UPLOAD, "latin-1", text.replace("\r\n", "\n").replace("a.jpg", "ş.jpg"))
    assert body == want
    f = mr(make(body=UPLOAD), "req", rule("req_body", "a.jpg", "ş.jpg"))
    assert f.request.raw_content == want


def test_a_page_in_another_charset_keeps_its_letters():
    page = "Giriş yap: XXX".encode("iso-8859-9")
    f = mr(make(resp_body=page), "resp", rule("resp_body", "XXX", "şef€"))
    assert f.response.raw_content == page.replace(b"XXX", "şef€".encode())


# -- proxy-2: a bad rule stops only itself ---------------------------------------------------------------------------
GOOD = rule("req_header", "", "X-Good: 1")


@pytest.mark.parametrize("match,replace", [("User-Agent: (.*)", "User-Agent: $1 $2"), ("Nomatch(.*)", "$2"),
                                           ("a", "C:\\Dir"), ("a", r"\g<name>")])
def test_a_bad_replacement_is_refused_and_an_old_one_is_skipped(api, bw, conn, match, replace):
    bad = rule("req_header", match, replace, True)
    r = api.post("/api/match-replace", json={"rules": [GOOD, bad]})
    assert r.status_code == 400 and repr(match) in r.json()["detail"]
    assert matchreplace.normalize_rules([bad]) == [bad]             # an old config keeps the user's rule
    f = mr(make([(b"Host", b"h.test"), (b"User-Agent", b"u")]), "req", bad, GOOD)
    assert f.request.headers["X-Good"] == "1" and f.request.headers["User-Agent"] == "u"
    bw._store(f)
    assert "not applied" in note_of(conn) and match[:7] in note_of(conn)


def test_good_replacements_are_accepted(api, settings):
    rules = [rule("req_header", "(?P<n>a)(b)?", r"$1\2\g<n>", True), rule("req_body", "x", "C:\\Dir")]
    settings()
    assert api.post("/api/match-replace", json={"rules": rules}).json()["rules"] == rules


def test_a_status_text_that_is_not_latin1():
    f = mr(make(), "resp", rule("resp_first_line", "200 OK", "200 Başarılı"), rule("resp_header", "", "X-Good: 1"))
    assert f.response.data.reason == "Başarılı".encode() and f.response.headers["X-Good"] == "1"
    f = mr(make(), "resp", rule("resp_first_line", "200 OK", "abc"), rule("resp_header", "", "X-Good: 1"))
    assert f.response.status_code == 200 and f.response.headers["X-Good"] == "1" and f.metadata["bw_notes"]


def test_a_raw_status_text_survives_an_edit():
    f = make()
    f.response.data.reason = b"caf\xe9"
    edit(f, lambda s: s.replace("200 ", "201 "), "response")
    assert (f.response.status_code, f.response.data.reason) == (201, b"caf\xe9")


# -- proxy-3: headers edited, body not -------------------------------------------------------------------------------
PLAIN = b'{"a":1}'
GZ = [(b"Host", b"h.test"), (b"Content-Encoding", b"gzip"), (b"Content-Length", b"%d" % len(gzip.compress(PLAIN)))]
DROP_CE = rule("req_header", "Content-Encoding: gzip", "")


def test_without_its_content_encoding_line_the_body_goes_plain():
    f = make(GZ, body=gzip.compress(PLAIN))
    edit(f, lambda s: s.replace("Content-Encoding: gzip\n", ""))
    assert f.request.raw_content == PLAIN and f.request.headers["content-length"] == str(len(PLAIN))
    f = mr(make(GZ, body=gzip.compress(PLAIN)), "req", DROP_CE)
    assert f.request.raw_content == PLAIN and f.request.headers["content-length"] == str(len(PLAIN))


def test_a_changed_content_encoding_is_applied():
    f = make([(b"Host", b"h.test"), (b"Content-Length", b"7")], body=PLAIN)
    edit(f, lambda s: s.replace("Content-Length", "Content-Encoding: gzip\nContent-Length"))
    assert gzip.decompress(f.request.raw_content) == PLAIN
    assert f.request.headers["content-length"] == str(len(f.request.raw_content))
    f = make(GZ, body=gzip.compress(PLAIN))
    edit(f, lambda s: s.replace(": gzip", ": odd"))                 # not one we know: as shown, under that name
    assert f.request.raw_content == PLAIN and f.request.headers["content-encoding"] == "odd"


@pytest.mark.parametrize("line", [(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"5")])
def test_a_deleted_framing_header_is_replaced_by_a_length(line):
    text = f"{line[0].decode()}: {line[1].decode()}"
    f = make([(b"Host", b"h.test"), line], body=b"hello")
    edit(f, lambda s: s.replace(text + "\n", "").replace("\n" + text, ""))
    assert "transfer-encoding" not in f.request.headers and f.request.headers["content-length"] == "5"
    f = mr(make([(b"Host", b"h.test"), line], body=b"hello"), "req", rule("req_header", text, ""))
    assert "transfer-encoding" not in f.request.headers and f.request.headers["content-length"] == "5"


def test_a_wrong_length_written_on_purpose_stays():
    f = make([(b"Host", b"h.test"), (b"Content-Length", b"5")], body=b"hello")
    edit(f, lambda s: s.replace("Length: 5", "Length: 3"))
    assert f.request.headers["content-length"] == "3" and f.request.raw_content == b"hello"


# -- proxy-5: Blackwall's own UI in the proxied browser --------------------------------------------------------------
def test_the_own_ui_is_neither_held_nor_rewritten(bw, settings, monkeypatch, plug):
    monkeypatch.setenv("WEB_PORT", "18999")
    plug(Signer())
    settings(intercept={"requests": True, "responses": True}, match_replace=[GOOD, rule("resp_header", "", "X-Good: 1")],
             dom_monitor={"enabled": True}, global_headers=[{"name": "X-Me", "value": "1", "enabled": True}])
    hold = mock.AsyncMock()
    monkeypatch.setattr(bw, "_hold", hold)

    def go(port):
        f = make(host="127.0.0.1", port=port, resp_headers=[(b"Content-Type", b"text/html")], resp_body=b"<p>ui")
        resp, f.response = f.response, None
        asyncio.run(bw.request(f))
        f.response = resp
        bw.responseheaders(f)
        asyncio.run(bw.response(f))
        return f
    f = go(18999)
    assert not hold.called and list(f.request.headers) == ["Host"]
    assert f.response.raw_content == b"<p>ui" and "X-Good" not in f.response.headers
    f = go(18998)
    assert hold.call_count == 2 and "X-Good" in f.request.headers and "X-Me" in f.request.headers


def test_the_own_ui_stays_closed_to_the_agent_listener(bw, settings, monkeypatch):
    monkeypatch.setenv("WEB_PORT", "18999")
    monkeypatch.setenv("AGENT_PROXY_PORT", "18997")
    settings(scope_enabled=True, allowed_hosts=["127.0.0.1"])
    f = make(host="127.0.0.1", port=18999)
    f.response, f.client_conn.proxy_mode = None, ProxyMode.parse("regular@18997")
    asyncio.run(bw.request(f))
    assert f.response.status_code == 403 and "bw_own_ui" not in f.metadata


# -- proxy-6: answers that have no body ------------------------------------------------------------------------------
FAKE = rule("resp_body", "(?s)^.*$", "FAKE", True)


@pytest.mark.parametrize("status,method", [(200, b"HEAD"), (204, b"GET"), (304, b"GET"), (101, b"GET")])
def test_an_answer_without_a_body_gets_none(plug, status, method):
    f = mr(make(status=status, method=method, resp_headers=[(b"Content-Length", b"1000")]), "resp", FAKE,
           rule("resp_header", "", "X-Good: 1"))
    length = None if status in (101, 204) else "1000"       # these two may not have one, HTTP/2 clients refuse it
    assert not f.response.raw_content and f.response.headers.get("content-length") == length
    assert f.response.headers["X-Good"] == "1"
    edit(f, lambda s: s + "typed", "response")
    assert not f.response.raw_content and "body was not sent" in f.metadata["bw_notes"][-1]

    class Body(Plugin):
        def on_response(self, req, resp, ctx):
            resp.body = b"x"
    plug(Body())
    addon.BlackwallAddon._plugins_response(f)
    assert not f.response.raw_content and f.response.headers.get("content-length") == length


def test_the_final_status_decides():
    f = mr(make(status=304), "resp", rule("resp_first_line", "304 OK", "200 OK"), FAKE)
    assert (f.response.status_code, f.response.raw_content, f.response.headers["content-length"]) == (200, b"FAKE", "4")
    f = mr(make(resp_body=b"page"), "resp", rule("resp_first_line", "200 OK", "204 No Content"))
    assert (f.response.status_code, f.response.raw_content) == (204, b"")


# -- proxy-7: HTTP/1 trailers and interim answers --------------------------------------------------------------------
class Origin:
    """Reads one request (chunked or not) and answers by path."""
    tls = None

    def __init__(self, answers) -> None:
        self.answers, self.seen = answers, []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c) -> None:
        if self.tls:
            try:
                c = self.tls.wrap_socket(c, server_side=True)
            except OSError:         # the proxy did not take the certificate
                c.close()
                return
        with c:
            data = b""
            while b"\r\n\r\n" not in data or (b"chunked" in data and b"\r\n0\r\n" not in data) or not data.endswith(b"\r\n\r\n"):
                more = c.recv(65536)
                if not more:
                    return
                data += more
            self.seen.append(data)
            for part in self.answers.get(data.split(b" ")[1], ()):      # (a late client of another test may find this port)
                c.sendall(part)
            c.settimeout(10)
            try:
                c.recv(1)           # kept open: the client must have its answer without a close
            except OSError:
                pass


@pytest.fixture
def origin():
    made = []

    def start(**answers):
        made.append(Origin({b"/" + k.encode(): v for k, v in answers.items()}))
        return made[-1]
    yield start
    for o in made:
        o.sock.close()


def ask(port, o, path, headers=b"", body=b"", method=b"GET", until=b"\r\n\r\nok"):
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.settimeout(10)
        s.sendall(b"%s http://127.0.0.1:%d/%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n%s\r\n%s"
                  % (method, o.port, path, o.port, headers, body))
        out = b""
        while until not in out:
            more = s.recv(65536)
            assert more, out
            out += more
        return out


def rows(conn, path, wait=5.0):
    end = time.monotonic() + wait
    while True:
        got = conn.execute("SELECT * FROM flows WHERE path=?", (path,)).fetchall()
        if got or time.monotonic() > end:
            return got
        time.sleep(0.05)


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def test_trailers_reach_the_other_side(proxy, origin, conn, settings):
    settings(scope_enabled=False)
    o = origin(tr=[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n2\r\nok\r\n",
                   b"0\r\nX-Sum: 1\r\n\r\n"], up=[OK])
    out = ask(proxy, o, b"tr", until=b"0\r\nX-Sum: 1\r\n\r\n")
    assert b"2\r\nok\r\n0\r\nX-Sum: 1\r\n\r\n" in out
    assert [(r["status_code"], r["error"]) for r in rows(conn, "/tr")] == [(200, None)]
    ask(proxy, o, b"up", b"Transfer-Encoding: chunked\r\n", b"3\r\nabc\r\n0\r\nX-T: 9\r\n\r\n", b"POST")
    assert o.seen[-1].endswith(b"3\r\nabc\r\n0\r\nX-T: 9\r\n\r\n")


CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n%s\r\n2\r\nok\r\n0\r\n%s\r\n"


def ask_two(port, first, second):
    """/a of one server, then /b of the other, over one client connection: (head of the first answer, all after it)."""
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.settimeout(10)
        out = b""
        for o, path, until in ((first, b"a", b"\r\n\r\n"), (second, b"b", b"\r\n\r\nhi")):
            s.sendall(b"GET http://127.0.0.1:%d/%s HTTP/1.1\r\nHost: h.test\r\n\r\n" % (o.port, path))
            while until not in out:
                more = s.recv(65536)
                assert more, out
                out += more
    return out.split(b"\r\n\r\n", 1)


HI = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nhi"


@pytest.mark.parametrize("line", ["204 No Content", "304 Not Modified"])
@pytest.mark.parametrize("answer", [
    CHUNKED % (b"", b""), CHUNKED % (b"", b"X-S: 1\r\n"), CHUNKED % (b"Content-Type: text/event-stream\r\n", b""),
    OK, OK.replace(b"Length: 2", b"Length: 2\r\nContent-Type: text/event-stream")])
def test_a_status_without_a_body_ends_at_the_headers_on_the_wire(proxy, origin, settings, line, answer):
    settings(scope_enabled=False, match_replace=[rule("resp_first_line", "200 OK", line)])
    head, rest = ask_two(proxy, origin(a=[answer]), origin(b=[HI]))
    assert head.startswith(b"HTTP/1.1 " + line.encode()) and b"transfer-encoding" not in head.lower()
    assert (b"content-length" in head.lower()) is (line[:3] == "304" and answer.startswith(OK[:35]))
    assert rest == HI


def test_a_304_of_the_target_itself_ends_at_the_headers(proxy, origin, settings):
    settings(scope_enabled=False, match_replace=[])
    first = origin(a=[b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"])
    assert ask_two(proxy, first, origin(b=[HI]))[1] == HI


def ask_h2(port, o, path):
    """One GET as a browser sends it: HTTP/2 in a CONNECT tunnel. Gives (status, headers, body, trailers); h2 checks
    them as a browser does."""
    with socket.create_connection(("127.0.0.1", port), 5) as raw:
        raw.settimeout(10)
        raw.sendall(b"CONNECT localhost:%d HTTP/1.1\r\nHost: localhost:%d\r\n\r\n" % (o.port, o.port))
        assert b" 200 " in raw.recv(65536)
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            assert s.selected_alpn_protocol() == "h2"
            c = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8"))
            c.initiate_connection()
            c.send_headers(1, [(":method", "GET"), (":scheme", "https"), (":authority", f"localhost:{o.port}"),
                               (":path", path)], end_stream=True)
            headers, body, trailers = {}, b"", None
            while True:
                s.sendall(c.data_to_send())
                data = s.recv(65536)
                assert data, (headers, body)
                for ev in c.receive_data(data):
                    if isinstance(ev, h2.events.ResponseReceived):
                        headers = dict(ev.headers)
                    elif isinstance(ev, h2.events.DataReceived):
                        body += ev.data
                    elif isinstance(ev, h2.events.TrailersReceived):
                        trailers = dict(ev.headers)
                    elif isinstance(ev, h2.events.StreamEnded):
                        return headers.pop(":status"), headers, body, trailers
                    assert not isinstance(ev, (h2.events.StreamReset, h2.events.ConnectionTerminated)), ev


def test_an_http2_client_gets_trailers_in_lower_case_and_no_length_with_a_204(proxy, origin, tmp_path, settings):
    settings(scope_enabled=False, network=dict(config.load()["network"], passthrough=[], verify_upstream_tls=False),
             match_replace=[rule("resp_first_line", "201 Created", "204 No Content")])
    o = origin(ready=[OK], up=[CHUNKED % (b"", b"X-Sum: 1\r\n")], odd=[CHUNKED % (b"", b"Connection: close\r\n")],
               none=[OK.replace(b"200 OK", b"201 Created")])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*_self_signed(tmp_path))
    o.tls = ctx
    end = time.monotonic() + 10
    while time.monotonic() < end:   # the proxy looks at the certificate setting once a second, and closes what is open then
        with contextlib.suppress(AssertionError, OSError):
            if ask_h2(proxy, o, "/ready")[0] != "502":
                break
        time.sleep(0.05)
    assert ask_h2(proxy, o, "/up") == ("200", {}, b"ok", {"x-sum": "1"})
    assert ask_h2(proxy, o, "/odd") == ("200", {}, b"ok", None)     # HTTP/2 has no such field
    assert ask_h2(proxy, o, "/none") == ("204", {}, b"", None)


@pytest.mark.parametrize("layer,event", [
    (_http2.Http2Server, _events.ResponseTrailers), (_http2.Http2Client, _events.RequestTrailers),
    (_http3.Http3Server, _events.ResponseTrailers), (_http3.Http3Client, _events.RequestTrailers)])
def test_trailer_names_are_lower_case_for_http2_and_http3(layer, event):
    ctx = context.Context(connection.Client(peername=("c", 1), sockname=("p", 2), timestamp_start=0), options.Options())
    ctx.server = connection.Server(address=("s", 3))
    side, wire = layer.__new__(layer), mock.MagicMock()
    base = _http2.Http2Connection if layer.__module__ == _http2.__name__ else _http3.Http3Connection
    side.context, side.conn, side.h2_conn, side.h3_conn = ctx, ctx.client, wire, wire
    side.is_open_for_us = lambda stream_id: True
    wire.data_to_send.return_value = b""
    trailers = Headers([(b"X-Sum", b"A b")])
    list(base._handle_event(side, event(1, trailers)))
    (stream_id, sent), _ = wire.send_trailers.call_args
    assert (stream_id, [tuple(x) for x in sent]) == (1, [(b"x-sum", b"A b")])
    assert trailers.fields == ((b"X-Sum", b"A b"),)


def test_the_answer_after_early_hints_is_the_answer(proxy, origin, conn, settings):
    settings(scope_enabled=False)
    o = origin(early=[b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + OK],
               slow=[b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early", b" Hints\r\nLink: </a>\r\n", b"\r\n", OK])
    for path in ("early", "slow"):
        assert ask(proxy, o, path.encode()).startswith(b"HTTP/1.1 200 OK")
        assert [r["status_code"] for r in rows(conn, "/" + path)] == [200]


# -- proxy-8: host lists ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("typed,host", [
    ("[::1]", "::1"), ("[::1]:8080", "::1"), ("::1", "::1"), ("127.0.0.1:8080", "127.0.0.1"), ("http://H.test/a?b", "h.test"),
    ("https://u:p@h.test:8443/", "h.test"), ("*.h.test", "a.h.test"), ("https://*.h.test/", "h.test"), ("h.test.", "h.test"),
    ("bücher.test", "xn--bcher-kva.test"), ("xn--bcher-kva.test", "bücher.test")])
def test_a_copied_address_selects_its_host(typed, host):
    st = intercept.normalize_settings({"requests": True, "hosts": typed})
    assert intercept.matches(st, host, "GET", "/") and not intercept.matches(st, "other.test", "GET", "/")
    assert dommon.host_enabled(dommon.normalize_settings({"enabled": True, "hosts": typed}), host)


@pytest.mark.parametrize("path", ["/api/intercept/settings", "/api/dom/settings"])
@pytest.mark.parametrize("typed", ["*", "10.0.0.0/8", "http://", "a:b:c"])
def test_an_entry_that_is_no_host_is_refused(api, settings, path, typed):
    settings()
    for lang, words in (("tr", "Geçerli bir host değil"), ("en", "Not a valid host")):
        api.cookies.set("lang", lang)
        r = api.post(path, json={"hosts": f"ok.test {typed}"})
        assert r.status_code == 400 and words in r.json()["detail"] and typed in r.json()["detail"]
    api.cookies.delete("lang")


def test_an_old_bad_entry_does_not_become_every_host():
    st = intercept.normalize_settings({"hosts": ["*"]})
    assert st["hosts"] == ["*"] and not intercept.matches(st, "h.test", "GET", "/")


# -- proxy-9: the host of an HTTP/2 request --------------------------------------------------------------------------
def test_http2_host_is_shown_and_changed():
    f = make(h2=b"h.test")
    assert "\nHost: h.test\n" in edit(f, lambda s: s.replace("Host: h.test", "Host: evil.example"))
    assert f.request.data.authority == b"evil.example" and "host" not in f.request.headers
    assert f.request.host == "h.test"                                       # still sent to the same server
    f = make(h2=b"h.test", req_headers=[(b"a", b"1")])
    edit(f, lambda s: s.replace("Host: h.test", "Host: evil.example\nHost: h.test"))
    assert f.request.data.authority == b"evil.example" and "host" not in f.request.headers
    f = make(h2=b"h.test", req_headers=[(b"a", b"1")])
    edit(f, lambda s: s.replace("Host: h.test\n", ""))
    assert f.request.data.authority == b"h.test"


def test_http2_changed_to_http1_has_a_host_header():
    f = make(h2=b"h.test")
    edit(f, lambda s: s.replace("HTTP/2.0", "HTTP/1.1"))
    assert f.request.headers.get_all("host") == ["h.test"] and f.request.data.authority == b""


@pytest.mark.parametrize("r", [rule("req_header", "", "Host: evil.example"),
                               rule("req_header", "Host: .*", "Host: evil.example", True)])
def test_http2_host_rules(r):
    f = mr(make(h2=b"h.test"), "req", r)
    assert f.request.data.authority == b"evil.example" and "host" not in f.request.headers


def test_http2_host_from_a_plugin_or_a_global_header(bw, settings, plug):
    class Vhost(Plugin):
        def on_request(self, req, ctx):
            assert req.header("host") == "h.test"
            req.set_header("Host", "evil.example")
    plug(Vhost())
    f = make(h2=b"h.test")
    addon.BlackwallAddon._plugins_request(f)
    assert f.request.data.authority == b"evil.example" and "host" not in f.request.headers
    plug()
    settings(global_headers=[{"name": "Host", "value": "global.example", "enabled": True}])
    f = make(h2=b"h.test")
    f.response = None
    asyncio.run(bw.request(f))
    assert f.request.data.authority == b"global.example" and "host" not in f.request.headers


# -- proxy-10: large messages ----------------------------------------------------------------------------------------
def test_header_rules_act_on_a_large_message_and_the_rest_is_noted(bw, conn, monkeypatch):
    monkeypatch.setattr(db, "MAX_DECODED_BODY", 1000)
    big = [(b"Host", b"h.test"), (b"Cookie", b"sid=A"), (b"Content-Encoding", b"gzip")]
    body = gzip.compress(b"x" * 5000)
    cookie = rule("req_header", "sid=A", "sid=B")
    f = mr(make(big, body=body), "req", cookie, rule("req_body", "x", "y"), DROP_CE)
    assert f.request.headers["Cookie"] == "sid=B" and f.request.raw_content == body
    assert f.request.headers["Content-Encoding"] == "gzip"                  # the body could not be decoded: still gzip
    asyncio.run(bw._hold(f, "request"))
    bw._store(f)
    assert not bw.held
    assert all(x in note_of(conn) for x in ("match & replace (req)", "intercept (request)", "larger than 1000"))
    f = mr(make(big, body=body), "req", cookie)
    bw._store(f)
    assert f.request.headers["Cookie"] == "sid=B" and note_of(conn) is None


# -- dom-9, dom-10: the DOM monitor ----------------------------------------------------------------------------------
META = '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'


@pytest.mark.parametrize("tag", [META, META.replace('"', "'").replace("'self'", "x"), "<META content=x HTTP-EQUIV = content-security-policy>",
                                 '<meta content="x"http-equiv="Content-Security-Policy">'])
def test_a_meta_policy_is_removed(tag):
    out = dommon.drop_meta_csp(f"<html><head><title>t</title>{tag}<meta charset=utf-8></head><body>x")
    assert "x-removed-" in out and out.replace("x-removed-", "") == f"<html><head><title>t</title>{tag}<meta charset=utf-8></head><body>x"


@pytest.mark.parametrize("page", [f"<!-- {META} --><p>", f"<script>var a = '{META}';</script>", f"<head></head><body>{META}",
                                  f"<!-- {META}", f"<script>{META}", "<meta http-equiv=refresh content=1>", "<meta", ""])
def test_other_text_is_not_touched(page):
    assert dommon.drop_meta_csp(page) == page


def test_removing_a_meta_policy_is_linear():
    start = time.process_time()
    for piece in ("<meta ", "<!--", "<script", "<meta http-equiv="):
        dommon.drop_meta_csp(piece * 200_000)
    assert time.process_time() - start < 5


def test_an_injected_page_can_report_and_is_not_cached(settings):
    for strip in (True, False):
        settings(dom_monitor={"enabled": True, "strip_csp": strip})
        f = make(resp_headers=[(b"Content-Type", b"text/html"), (b"Cache-Control", b"max-age=60")],
                 resp_body=f"<head>{META}</head>".encode())
        addon.BlackwallAddon._dom_inject(f)
        assert "__bwdom" in f.response.text and f.response.headers["cache-control"] == "no-store"
        assert ("x-removed-" in f.response.text) is strip


COND = [(b"Host", b"h.test"), (b"If-None-Match", b"x"), (b"If-Modified-Since", b"y")]


@pytest.mark.parametrize("on,extra,kept", [
    (True, (b"Sec-Fetch-Dest", b"document"), False), (True, (b"Sec-Fetch-Dest", b"iframe"), False),
    (True, (b"Accept", b"text/html,*/*"), False), (True, (b"Sec-Fetch-Dest", b"script"), True),
    (True, (b"Accept", b"*/*"), True), (False, (b"Sec-Fetch-Dest", b"document"), True)])
def test_a_page_is_asked_for_in_full_while_the_monitor_is_on(bw, settings, on, extra, kept):
    settings(dom_monitor={"enabled": on, "hosts": ["h.test"]})
    f = make([*COND, extra])
    f.response = None
    asyncio.run(bw.request(f))
    assert ("if-none-match" in f.request.headers) is kept and ("if-modified-since" in f.request.headers) is kept


# -- data-6: the answer comes when another project is open -----------------------------------------------------------
@pytest.mark.parametrize("switch", [True, False])
def test_a_slow_answer_is_not_stored_in_the_next_project(bw, conn, settings, switch):
    settings(session={"cookie_jar": {"enabled": True, "from_proxy": True}}, intercept={"responses": True})
    f = make(resp_headers=[(b"Set-Cookie", b"sid=OLD")])
    resp, f.response = f.response, None
    asyncio.run(bw.request(f))
    if switch:
        project.new_project(True)
        settings(session={"cookie_jar": {"enabled": True, "from_proxy": True}}, intercept={"responses": True})
    f.response = resp
    with mock.patch.object(bw, "_hold", mock.AsyncMock()) as hold:
        asyncio.run(bw.response(f))
    n = 0 if switch else 1
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == n
    assert len(db.jar_list(conn)) == n and hold.call_count == n


# -- ws-1, ws-3, ws-8: plugins ---------------------------------------------------------------------------------------
class Signer(Plugin):
    def on_request(self, req, ctx):
        req.set_header("X-Signed", "1")


class Url(Plugin):
    def __init__(self, change):
        super().__init__()
        self.change = change

    def on_request(self, req, ctx):
        req.url = self.change(req.url)


@pytest.mark.parametrize("name", [b"localhost:81", b"vhost.example", b"h.test"])
def test_a_plugin_that_edits_the_path_does_not_move_the_request(bw, settings, plug, name):
    settings(scope_enabled=True, allowed_hosts=["127.0.0.1"], excluded_hosts=["localhost"])
    plug(Url(lambda u: u + "?dbg=1 2"))
    f = make([(b"Host", name)], host="127.0.0.1", port=8080)
    f.response = None
    asyncio.run(bw.request(f))
    r = f.request
    assert (r.host, r.port, r.path, r.headers["host"]) == ("127.0.0.1", 8080, "/p?dbg=1%202", name.decode())
    assert f.response is None


def test_a_plugin_cannot_send_to_a_host_out_of_scope(bw, settings, plug):
    settings(scope_enabled=True, allowed_hosts=["127.0.0.1", "b.test"], excluded_hosts=["localhost"])
    for target, status in (("localhost", 403), ("b.test", None)):
        plug(Url(lambda u, t=target: f"http://{t}:82/x"))
        f = make(host="127.0.0.1")
        f.response = None
        asyncio.run(bw.request(f))
        assert (f.request.host, f.request.port, f.request.path) == (target, 82, "/x")
        assert (f.response.status_code if f.response else None) == status


def test_a_host_header_that_is_no_host_does_not_stop_a_plugin(plug):
    log = plug(Signer(), Url(lambda u: u + "?dbg=1"))
    f = make([(b"Host", b"[evil")])
    addon.BlackwallAddon._plugins_request(f)
    assert f.request.headers.fields == ((b"Host", b"[evil"), (b"X-Signed", b"1")) and not log
    assert (f.request.host, f.request.port, f.request.path) == ("h.test", 80, "/p?dbg=1")


def leave(field, value):
    class Odd(Plugin):
        def on_request(self, req, ctx):
            req.set_header("X-Signed", "1")
            setattr(req, field, value)
    return Odd()


def test_a_string_body_is_sent_as_utf8(plug):
    log = plug(leave("body", "a=çay"))
    f = make(body=b"a=cay", method=b"POST")
    addon.BlackwallAddon._plugins_request(f)
    assert f.request.raw_content == "a=çay".encode() and f.request.headers["content-length"] == "6"
    assert f.request.headers["X-Signed"] == "1" and not log
    assert plugins.run_request("repeater", "POST", "http://h.test/", [], b"x")[3] == "a=çay".encode()


@pytest.mark.parametrize("field,value", [("body", {"a": 1}), ("headers", [["X", None]]), ("headers", [["X", "\ud83d"]]),
                                         ("url", "/only/path"), ("url", "http://h.test:99999/"), ("method", None)])
def test_what_cannot_be_sent_is_undone_and_logged(plug, field, value):
    log = plug(leave(field, value))
    f = make(body=b"a=1", method=b"POST")
    addon.BlackwallAddon._plugins_request(f)
    r = f.request
    assert (r.method, r.url, r.raw_content, r.headers.fields) == ("POST", "http://h.test/p", b"a=1", ((b"Host", b"h.test"),))
    assert [x[1] for x in log] == ["error"]


@pytest.mark.parametrize("field,value,ok", [("body", "ş", True), ("body", 5, False), ("status", "x", False), ("reason", "Tamam ş", True)])
def test_the_same_for_a_response(plug, field, value, ok):
    class Odd(Plugin):
        def on_response(self, req, resp, ctx):
            resp.set_header("X-New", "1")
            setattr(resp, field, value)
    log = plug(Odd())
    f = make(resp_body=b"old")
    addon.BlackwallAddon._plugins_response(f)
    assert ("X-New" in f.response.headers) is ok and [x[1] for x in log] == ([] if ok else ["error"])
    assert f.response.raw_content == ("ş".encode() if ok and field == "body" else b"old")
    assert f.response.data.reason == ("Tamam ş".encode() if field == "reason" else b"OK")


def test_issues_found_before_an_error_are_kept(plug):
    class Gen(Plugin):
        def passive_check(self, req, resp):
            yield Issue("t1", "low")
            raise RuntimeError("x")
    log = plug(Gen())
    assert [i.name for _p, i in plugins.passive(PRequest("GET", "http://h.test/"), PResponse(200))] == ["t1"]
    assert [x[1] for x in log] == ["error"]


def test_a_slow_hook_is_named_in_the_log(plug, monkeypatch):
    class Slow(Plugin):
        def on_request(self, req, ctx):
            time.sleep(0.05)

        def passive_check(self, req, resp):
            time.sleep(0.05)
            return []
    log = plug(Slow())
    req, resp = PRequest("GET", "http://h.test/"), PResponse(200)
    plugins.run_request("proxy", "GET", "http://h.test/", [], b"")
    plugins.passive(req, resp)
    assert log == []
    monkeypatch.setattr(plugins, "SLOW_HOOK", 0.01)
    plugins.run_request("proxy", "GET", "http://h.test/", [], b"")
    plugins.passive(req, resp)
    assert [(x[1], x[2].split(" ")[0]) for x in log] == [("warn", "slow.on_request"), ("warn", "slow.passive_check")]


# -- ws-6: a message injected into a connection where another one is still arriving ----------------------------------
@pytest.mark.parametrize("from_client", [True, False])
def test_an_injected_message_does_not_mix_with_an_unfinished_one(from_client):
    f = tflow.twebsocketflow()
    f.websocket.messages.clear()
    ctx = context.Context(connection.Client(peername=("c", 1), sockname=("p", 2), timestamp_start=0), options.Options())
    ctx.server = connection.Server(address=("s", 3))
    ctx.client.state = ctx.server.state = connection.ConnectionState.OPEN
    layer = ws_layer.WebsocketLayer(ctx, f)
    sent = []

    def feed(event):
        todo = [event]
        while todo:
            for cmd in layer.handle_event(todo.pop(0)):
                if isinstance(cmd, commands.StartHook):
                    todo.append(events.HookCompleted(cmd, None))
                elif isinstance(cmd, commands.SendData):
                    sent.append(cmd.data)
    src, dst = (ctx.client, wsproto.ConnectionType.SERVER) if from_client else (ctx.server, wsproto.ConnectionType.CLIENT)
    peer = wsproto.Connection(wsproto.ConnectionType.CLIENT if from_client else wsproto.ConnectionType.SERVER)
    feed(events.Start())
    feed(events.DataReceived(src, peer.send(wsproto.events.TextMessage("PART1-", message_finished=False))))
    message = WebSocketMessage(wsproto.frame_protocol.Opcode.TEXT, from_client, b"INJECTED", injected=True)
    feed(ws_layer.WebSocketMessageInjected(f, message))
    feed(events.DataReceived(src, peer.send(wsproto.events.TextMessage("PART2", message_finished=True))))
    assert [(m.content, m.injected) for m in f.websocket.messages] == [(b"INJECTED", True), (b"PART1-PART2", False)]
    other, got = wsproto.Connection(dst), [""]
    other.receive_data(b"".join(sent))
    for ev in other.events():
        got[-1] += ev.data
        if ev.message_finished:
            got.append("")
    assert got == ["INJECTED", "PART1-PART2", ""]

