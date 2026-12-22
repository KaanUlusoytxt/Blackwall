"""Capture and storage: what passes the proxy is recorded, held and stored without losing bytes; projects, HAR and
export neither lose rows nor carry another project's data. The live tests use the real proxy fixture."""
from __future__ import annotations

import asyncio
import gzip
import json
import socket
import sqlite3
import threading
import time
import zlib
from unittest import mock

import pytest
from mitmproxy.http import Headers
from mitmproxy.test import tflow, tutils

from blackwall import addon, config, db, intercept, passive, project, rawrequest

RAW = b'attachment; filename="r\xe9sum\xe9.pdf"'


@pytest.fixture
def conn():
    db.init_db()
    c = db.connect()
    yield c
    c.close()


@pytest.fixture
def settings():
    """Change the runtime config (the proxy process reads the same file); restored after the test."""
    before = json.loads(json.dumps(config.load()))
    yield lambda **kw: config.save({**json.loads(json.dumps(config.load())), **kw})
    config.save(before)


@pytest.fixture
def bw(conn):
    project.new_project(True)
    a = addon.BlackwallAddon()
    yield a
    a.conn.close()


class Origin:
    """Answers each path with bytes, or with a function that drives the socket."""

    def __init__(self) -> None:
        self.answers: dict = {}
        self.seen: list[bytes] = []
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
        with c:
            data = b""
            while b"\r\n\r\n" not in data:
                more = c.recv(65536)
                if not more:
                    return
                data += more
            self.seen.append(data)
            answer = self.answers.get(data.split(b" ")[1], b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            try:
                answer(c) if callable(answer) else c.sendall(answer)
            except OSError:
                pass


@pytest.fixture
def origin():
    o = Origin()
    yield o
    o.sock.close()


def ask(proxy_port: int, o: Origin, path: str, headers: bytes = b"") -> socket.socket:
    s = socket.create_connection(("127.0.0.1", proxy_port), 5)
    s.settimeout(10)
    s.sendall(b"GET http://127.0.0.1:%d%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n%s\r\n"
              % (o.port, path.encode(), o.port, headers))
    return s


def read_all(s: socket.socket) -> bytes:
    out = b""
    with s:
        while True:
            more = s.recv(65536)
            if not more:
                return out
            out += more


def row_of(conn, path: str, wait: float = 5.0):
    end = time.monotonic() + wait
    while True:
        r = conn.execute("SELECT * FROM flows WHERE path=? ORDER BY id DESC", (path,)).fetchone()
        if r is not None or time.monotonic() > end:
            return r
        time.sleep(0.05)


def flow_with(req_headers=(), resp_headers=(), path=b"/x", body=b"old body"):
    f = tflow.tflow(resp=tutils.tresp(content=body, headers=Headers(list(resp_headers))))
    f.request.headers = Headers([(b"Host", b"h.test"), *req_headers])
    f.request.data.path = path
    return f


def one_flow(conn, **kw):
    row = dict(source="proxy", method="GET", scheme="http", host="h.test", port=80, path="/", url="http://h.test/",
               http_version="HTTP/1.1", req_headers=[("Host", "h.test")], req_body=None, status_code=200)
    return db.insert_flow(conn, **{**row, **kw})


# -- 12, 48, 49, 50: bytes that are not UTF-8 ------------------------------------------------------------------
@pytest.mark.parametrize("value", [
    RAW, b"caf\xc3\xa9", b"\xc3\xa0", "şehir".encode(), "şé".encode() + b"\xff", b"\xff\xfe\x80", b"plain",
    "GÃ¼".encode(), "\uefe9".encode(), "\uefe9".encode().decode("latin-1").encode(), "Ü»".encode(), b"\xdc\xbb",
    b"\xed\xa0\x80", bytes(range(0x80, 0x100))])
def test_header_bytes_survive_store_and_resend(bw, conn, value):
    f = flow_with([(b"X-A", value)], [(b"X-B", value)])
    bw._store(f)
    got = db.get_flow(conn, conn.execute("SELECT MAX(id) FROM flows").fetchone()[0])
    json.dumps(got, ensure_ascii=False).encode("utf-8")             # what the API and the exports do
    text = dict(got["req_headers"])["X-A"]
    assert db.wire_bytes(text) == value and db.wire_bytes(dict(got["resp_headers"])["X-B"]) == value
    assert b"X-A: " + value + b"\r\n" in rawrequest.build_wire(f"GET / HTTP/1.1\nHost: h.test\nX-A: {text}\n\n")


@pytest.mark.parametrize("a,b", [("ş".encode(), "é".encode()), ("ş".encode(), b"\xe9"), ("é".encode(), b"\xe9")])
def test_headers_of_one_message_survive_together(bw, conn, a, b):
    bw._store(flow_with([(b"X-A", a), (b"X-B", b)]))
    f = db.get_flow(conn, conn.execute("SELECT MAX(id) FROM flows").fetchone()[0])
    head = "".join(f"{k}: {v}\n" for k, v in f["req_headers"])
    assert b"X-A: " + a + b"\r\nX-B: " + b + b"\r\n" in rawrequest.build_wire("GET / HTTP/1.1\n" + head + "\n")


@pytest.mark.parametrize("raw", [b"\xe9", "é".encode(), "şé".encode()])
def test_typed_text_does_not_change_another_header(bw, conn, raw):
    f = flow_with([(b"X-Raw", raw), (b"X-T", b"a")])
    hold_edit(bw, conn, f, lambda s: s.replace("X-T: a", "X-T: ş"))
    assert dict(f.request.headers.fields)[b"X-Raw"] == raw and dict(f.request.headers.fields)[b"X-T"] == "ş".encode()


def test_readable_utf8_headers_stay_readable():
    assert db.wire_text("şehir") == "şehir" and db.wire_text("plain") == "plain"


def test_one_character_per_byte_is_stored_readable(conn):
    """Several tools read a sent header one character per byte."""
    fid = one_flow(conn, req_headers=[("Cookie", "ad=Gürkan".encode().decode("latin-1"))])
    assert db.get_flow(conn, fid)["req_headers"] == [["Cookie", "ad=Gürkan"]]


def test_raw_path_and_utf8_cookie_are_resent_unchanged(bw, conn):
    bw._store(flow_with([(b"Cookie", "city=Köln".encode())], path="/ğ".encode()))
    f = db.get_flow(conn, conn.execute("SELECT MAX(id) FROM flows").fetchone()[0])
    head = "".join(f"{k}: {v}\n" for k, v in f["req_headers"])
    wire = rawrequest.build_wire(f"GET {f['path']} HTTP/1.1\n{head}X-New: ğ\n\n")
    assert wire.startswith("GET /ğ ".encode()) and "\r\nCookie: city=Köln\r\n".encode() in wire


def test_raw_bytes_in_the_path_are_stored_percent_encoded(bw, conn):
    bw._store(flow_with(path=b"/q\xe9?x=\xff"))
    r = conn.execute("SELECT path, url FROM flows").fetchone()
    assert r["path"] == "/q%E9?x=%FF" and r["url"].endswith("/q%E9?x=%FF")


def test_every_writer_accepts_lone_surrogates(conn):
    bad = "caf\udce9"
    row = dict(source="proxy", method="GET", scheme="http", host="h.test", port=80, path="/" + bad,
               url="http://h.test/" + bad, http_version="HTTP/1.1", req_headers=[("X", bad)], req_body=None,
               reason=bad, resp_headers=[("Y", "half \ud83d")], error=bad)
    fid = db.insert_flow(conn, **row)
    assert db.insert_flows(conn, [row]) == 1
    f = db.get_flow(conn, fid)
    assert db.wire_bytes(f["req_headers"][0][1]) == b"caf\xe9" == db.wire_bytes(f["reason"]) and f["path"] == "/caf%E9"
    assert f["resp_headers"] == [["Y", "half \ufffd"]]
    db.ws_flow_start(conn, flow_id="ws-bad", created_at=1.0, host="h.test", port=80, path="/" + bad, url="u" + bad)
    db.intercept_add(conn, phase="request", flow_key="k", method="GET", url="u" + bad, host="h", status_code=None,
                     head="X: " + bad, body=b"", encoding="utf-8")
    db.plugin_log(conn, "proxy", "p", "info", bad)
    conn.execute("DELETE FROM intercepts")


def test_live_raw_header_is_stored_scanned_and_exported(proxy, api, origin, conn):
    project.new_project(True)
    origin.answers[b"/lat"] = (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/html\r\n"
                               b"Content-Disposition: " + RAW + b"\r\n\r\nhello")
    assert RAW in read_all(ask(proxy, origin, "/lat", b"X-Req: \xe9\r\n"))
    r = row_of(conn, "/lat")
    assert r is not None
    f = api.get(f"/api/flows/{r['id']}")
    assert f.status_code == 200 and db.wire_bytes(dict(f.json()["resp_headers"])["Content-Disposition"]) == RAW
    passive.scan_new(conn)
    assert api.get("/api/export/history?fmt=har").status_code == 200
    assert b"X-Req: \xe9\r\n" in origin.seen[-1]


RULES = [{"enabled": True, "type": "resp_header", "match": "X-Frame-Options: DENY", "replace": "", "regex": False,
          "comment": ""},
         {"enabled": True, "type": "resp_body", "match": "old", "replace": "NEW", "regex": False, "comment": ""}]


def test_match_and_replace_works_next_to_a_raw_header():
    f = flow_with(resp_headers=[(b"X-Raw", b"\xe9"), (b"X-Frame-Options", b"DENY")])
    addon.BlackwallAddon._match_replace(f, "resp", {"match_replace": RULES})
    assert f.response.content == b"NEW body" and "X-Frame-Options" not in f.response.headers
    assert (b"X-Raw", b"\xe9") in f.response.headers.fields


def test_raw_set_cookie_reaches_the_jar(bw, conn):
    f = flow_with(resp_headers=[(b"Set-Cookie", b"n=caf\xe9x; Path=/")])
    bw._update_cookie_jar(f, {"session": {"cookie_jar": {"enabled": True, "from_proxy": True}}})
    assert [db.wire_bytes(c["value"]) for c in db.jar_list(conn)] == [b"caf\xe9x"]


async def _hold_and(a, f, phase, decide):
    task = asyncio.ensure_future(a._hold(f, phase))
    for _ in range(100):
        await asyncio.sleep(0.01)
        if a.held:
            break
    assert a.held, "the message was not held"
    decide(next(iter(a.held)))
    await asyncio.wait_for(task, 5)
    await asyncio.sleep(0.15)


def hold_edit(a, conn, f, edit, phase="request"):
    def decide(row_id):
        row = db.intercept_get(conn, row_id)
        text = row["head"] + "\r\n\r\n" + intercept.decode_body(row["body"] or b"")[0]
        area = text.replace("\r\n", "\n").replace("\r", "\n")         # what a <textarea> gives back
        assert edit(area) != area
        db.intercept_decide(conn, row_id, "forward", edited=edit(area))
    asyncio.run(_hold_and(a, f, phase, decide))
    assert conn.execute("SELECT error FROM intercepts ORDER BY id DESC").fetchone()[0] is None


def test_intercept_holds_a_raw_header_and_an_edit_keeps_its_bytes(bw, conn):
    f = flow_with([(b"X-Raw", b"\xe9"), (b"X-U", b"\xc3\xa0"), (b"X-T", b"a")], path=b"/p\xc3\xa0\xe9")
    hold_edit(bw, conn, f, lambda s: s.replace("X-T: a", "X-T: b"))
    fields = dict(f.request.headers.fields)
    assert (fields[b"X-Raw"], fields[b"X-U"], fields[b"X-T"]) == (b"\xe9", b"\xc3\xa0", b"b")
    assert f.request.data.path == b"/p\xc3\xa0\xe9"


def test_text_typed_into_an_ascii_head_is_sent_as_utf8(bw, conn):
    f = flow_with([(b"X-T", b"a")])
    hold_edit(bw, conn, f, lambda s: s.replace("X-T: a", "X-T: é"))
    assert dict(f.request.headers.fields)[b"X-T"] == "é".encode()


@pytest.mark.parametrize("phase", ["request", "response"])
@pytest.mark.parametrize("raw", ["ad=Gürkan".encode(), b"ad=G\xfcrkan"])
@pytest.mark.parametrize("typed", ["ad=Çelik", "Zürich ş", "ü"])
def test_text_typed_next_to_other_bytes_is_utf8(bw, conn, raw, typed, phase):
    """What the head held before does not decide how typed text is sent; what is not typed stays."""
    def msg(f):
        return f.request if phase == "request" else f.response

    def make():
        h = [(b"X-A", raw), (b"X-B", raw), (b"X-T", b"a")]
        return flow_with(h, h, path=b"/p")
    f = make()
    hold_edit(bw, conn, f, lambda s: s.replace("X-B: " + db.header_text(raw), "X-B: " + typed), phase)
    got = dict(msg(f).headers.fields)
    assert (got[b"X-A"], got[b"X-B"], got[b"X-T"]) == (raw, typed.encode(), b"a")
    f = make()
    hold_edit(bw, conn, f, lambda s: s.replace("\nX-T", typed + "\nX-T").replace(" /p ", f" /p{typed.split()[0]} "), phase)
    got = dict(msg(f).headers.fields)
    assert (got[b"X-A"], got[b"X-B"]) == (raw, raw + typed.encode())
    if phase == "request":
        assert f.request.data.path == b"/p" + typed.split()[0].encode()


# -- a space typed into the request line -----------------------------------------------------------------------------
@pytest.mark.parametrize("line,want", [
    ("GET /item?id=1' OR 1=1--&z=9 HTTP/1.1", ("GET", "/item?id=1'%20OR%201=1--&z=9", "HTTP/1.1")),
    ("GET  /a   HTTP/2.0 ", ("GET", "/a", "HTTP/2.0")),
    ("GET /a b", ("GET", "/a%20b", None)),
    ("GET /a", ("GET", "/a", None)),
])
def test_request_line_keeps_the_whole_target(line, want):
    assert intercept.parse_request_line(line) == want


def test_a_request_line_without_a_target_is_refused():
    for line in ("GET", "GET ", ""):
        with pytest.raises(ValueError):
            intercept.parse_request_line(line)


def test_space_typed_in_intercept_and_in_match_and_replace(bw, conn):
    f = flow_with(path=b"/find?q=1&p=3")
    hold_edit(bw, conn, f, lambda s: s.replace("q=1", "q=1 AND 2=2"))
    assert f.request.path == "/find?q=1%20AND%202=2&p=3" and f.request.http_version == "HTTP/1.1"
    f = flow_with(path=b"/find?q=1&p=3")
    addon.BlackwallAddon._match_replace(f, "req", {"match_replace": [
        {"enabled": True, "type": "req_first_line", "match": "q=1", "replace": "q=1 AND 2=2", "regex": False, "comment": ""}]})
    assert f.request.path == "/find?q=1%20AND%202=2&p=3" and f.request.http_version == "HTTP/1.1"


# -- an event stream across New project --------------------------------------------------------------------------------
@pytest.mark.parametrize("switch", [True, False])
@pytest.mark.parametrize("end", ["error", "response"])
def test_event_stream_of_a_closed_project_is_not_stored_in_the_new_one(bw, conn, monkeypatch, switch, end):
    monkeypatch.setattr(addon.ctx, "log", mock.MagicMock(), raising=False)
    f = flow_with(resp_headers=[(b"Content-Type", b"text/event-stream")])
    bw.responseheaders(f)
    f.response.stream(b"data: secret of A\n\n")
    if switch:
        project.new_project(True)
    if end == "error":
        f.error = tflow.terr("Client disconnected")
        bw.error(f)
    else:
        asyncio.run(bw.response(f))
    rows = [bytes(r[0]) for r in conn.execute("SELECT resp_body FROM flows")]
    assert rows == ([] if switch else [b"data: secret of A\n\n"])


# -- database ------------------------------------------------------------------------------------------------------------
def test_two_processes_may_migrate_an_old_database_at_once(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "old.db")
    db.init_db()
    other = db.connect()
    other.execute("ALTER TABLE cookie_jar DROP COLUMN secure")
    other.execute("BEGIN IMMEDIATE")            # the other process is migrating
    failed: list = []

    def start():
        try:
            db.init_db()
        except Exception as exc:  # noqa: BLE001
            failed.append(exc)
    t = threading.Thread(target=start)
    t.start()
    time.sleep(0.5)
    other.execute("ALTER TABLE cookie_jar ADD COLUMN secure INTEGER NOT NULL DEFAULT 0")
    other.execute("COMMIT")
    t.join(20)
    other.close()
    assert not t.is_alive() and failed == []


def test_body_search_looks_behind_a_nul(conn):
    from blackwall import agentpolicy
    project.new_project(True)
    fid = one_flow(conn, req_body=b"alpha1\x00\x01beta2&password=hunter2", resp_body=b"gamma3\x00delta4")
    for mask in (None, agentpolicy.search_text):
        for word in ("alpha1", "beta2", "gamma3", "delta4"):
            assert [r["id"] for r in db.list_flows(conn, body_q=word, mask_body=mask)] == [fid], word
        assert db.list_flows(conn, body_q="epsilon", mask_body=mask) == []
    assert db.list_flows(conn, body_q="hunter2") and not db.list_flows(conn, body_q="hunter2",
                                                                       mask_body=agentpolicy.search_text)


# -- 63: line endings in an edited Intercept message --------------------------------------------------------------
PNG = b"\x89PNG\r\n\x1a\n\x00\rab\rcd\xff\r\r\n"


def test_header_edit_leaves_a_binary_body_alone(bw, conn):
    f = flow_with([(b"X-T", b"a")])
    f.request.content = PNG
    hold_edit(bw, conn, f, lambda s: s.replace("X-T: a", "X-T: b"))
    assert f.request.raw_content == PNG and f.request.headers["X-T"] == "b"


MULTI = (b'--B\r\nContent-Disposition: form-data; name="role"\r\n\r\nuser\r\n'
         b'--B\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\n\r\n' + PNG + b"\r\n--B--\r\n")


@pytest.mark.parametrize("old,new,sent", [
    ("\nuser\n", "\nadmin\n", [(b"\r\nuser\r\n", b"\r\nadmin\r\n")]),
    ("\nuser\n", "\nad\nmin\n", [(b"\r\nuser\r\n", b"\r\nad\r\nmin\r\n")]),                    # a line added
    ('--B\nContent-Disposition: form-data; name="role"\n\nuser\n', "",
     [(b'--B\r\nContent-Disposition: form-data; name="role"\r\n\r\nuser\r\n', b"")]),            # a part removed
])
def test_edited_multipart_field_keeps_every_other_byte(old, new, sent):
    _t, head, enc = intercept.render("POST / HTTP/1.1", [("Content-Type", "multipart/form-data; boundary=B")], MULTI)
    area = (head + "\r\n\r\n" + MULTI.decode("latin-1")).replace("\r\n", "\n").replace("\r", "\n")
    want = MULTI
    for a, b in sent:
        want = want.replace(a, b, 1)
    assert area.count(old) == 1
    assert intercept.diff_edit(head, MULTI, enc, area.replace(old, new)) == (None, want)


def test_line_ends_of_other_edited_bodies():
    def edit(body, new):
        _t, head, enc = intercept.render("POST / HTTP/1.1", [("A", "b")], body)
        return intercept.diff_edit(head, body, enc, head + "\n\n" + new)[1]
    assert edit(b"a\nb", "a\nc\nd") == b"a\nc\nd"
    assert edit(b"a\r\nb", "a\nc\nd") == b"a\r\nc\r\nd"
    assert edit(b"", "x\ny") == b"x\ny"
    assert edit(b"x\ny", "") == b""
    assert edit(b"a", "a\rb") == b"a\rb"             # not from a <textarea>: a CR written on purpose


# -- 11: responses that break off -----------------------------------------------------------------------------------
def test_live_broken_off_and_abandoned_responses_are_stored(proxy, origin, conn):
    project.new_project(True)
    origin.answers[b"/cut"] = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nX-Seen: 1\r\n\r\npart"

    def slow(c):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\npart")
        time.sleep(3)
    origin.answers[b"/left"] = slow
    read_all(ask(proxy, origin, "/cut"))
    s = ask(proxy, origin, "/left")
    time.sleep(0.7)
    s.close()
    for path in ("/cut", "/left"):
        r = row_of(conn, path)
        assert r is not None, path
        assert r["status_code"] == 200 and r["error"].startswith("response incomplete: ")
    assert ["X-Seen", "1"] in json.loads(row_of(conn, "/cut")["resp_headers"])
    read_all(ask(proxy, origin, "/fine"))
    assert row_of(conn, "/fine")["error"] is None
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 3


def test_live_client_leaving_a_held_response_gives_one_row(proxy, origin, conn, settings):
    project.new_project(True)
    settings(intercept={"requests": False, "responses": True, "hosts": [], "methods": [], "skip_ext": []})
    s = ask(proxy, origin, "/heldresp")
    for _ in range(50):
        if db.intercept_pending(conn):
            break
        time.sleep(0.1)
    item = db.intercept_pending(conn)[0]
    s.close()
    time.sleep(0.5)
    db.intercept_decide(conn, item["id"], "forward")
    assert row_of(conn, "/heldresp") is not None
    time.sleep(0.4)
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 1


# -- 10: event streams -------------------------------------------------------------------------------------------------
def _sse(gate: threading.Event):
    def run(c):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Frame-Options: DENY\r\n\r\ndata: old\n\n")
        gate.wait(8)
        c.sendall(b"data: two\n\n")
    return run


def test_live_event_stream_arrives_at_once_and_is_stored(proxy, origin, conn, settings):
    project.new_project(True)
    settings(match_replace=RULES)
    gate = threading.Event()
    origin.answers[b"/sse"] = _sse(gate)
    s = ask(proxy, origin, "/sse")
    got = b""
    while b"data: old" not in got:
        more = s.recv(65536)
        assert more
        got += more
    assert not gate.is_set() and b"X-Frame-Options" not in got        # header rules still apply
    gate.set()
    assert b"data: two" in read_all(s)
    r = row_of(conn, "/sse")
    assert r["resp_body"] == b"data: old\n\ndata: two\n\n" and r["error"] is None
    assert "match & replace" in r["note"]


def test_live_event_stream_closed_by_the_client_is_stored(proxy, origin, conn):
    project.new_project(True)
    origin.answers[b"/sse2"] = _sse(threading.Event())
    s = ask(proxy, origin, "/sse2")
    while b"data: old" not in s.recv(65536):
        pass
    s.close()
    r = row_of(conn, "/sse2")
    assert r["resp_body"] == b"data: old\n\n" and r["status_code"] == 200 and r["note"] is None


def test_event_stream_copy_is_bounded_and_other_responses_are_not_streamed(bw, conn, monkeypatch, settings):
    monkeypatch.setattr(db, "MAX_DECODED_BODY", 10)
    sse = [(b"Content-Type", b"text/event-stream; charset=utf-8")]
    f = flow_with(resp_headers=sse)
    bw.responseheaders(f)
    assert f.response.stream(b"12345678") == b"12345678" and f.response.stream(b"9abcdef") == b"9abcdef"
    asyncio.run(bw.response(f))
    r = conn.execute("SELECT resp_body, note FROM flows").fetchone()
    assert r["resp_body"] == b"123456789a" and "only the first 10 bytes" in r["note"]
    page, blocked, held = flow_with(resp_headers=[(b"Content-Type", b"text/html")]), flow_with(resp_headers=sse), \
        flow_with(resp_headers=sse)
    blocked.metadata["blackwall_blocked"] = True
    held.metadata["bw_intercept_response"] = True
    for f in (page, blocked, held):
        bw.responseheaders(f)
        assert not f.response.stream


# -- 13, 52: WebSocket connections that outlive the project -----------------------------------------------------------
def test_open_websocket_is_listed_in_the_new_project(bw, conn):
    f = tflow.twebsocketflow()
    bw.websocket_start(f)
    bw.websocket_message(f)
    project.new_project(True)
    assert db.ws_list_flows(conn) == []
    bw.websocket_message(f)
    (row,) = db.ws_list_flows(conn)
    assert row["flow_id"] == f.id and row["state"] == "open" and row["msg_count"] == 1
    bw.websocket_end(f)
    bw.websocket_message(f)                   # a late message does not open a closed row again
    assert db.ws_list_flows(conn)[0]["state"] == "closed"


# -- 14: a listener that cannot be opened -------------------------------------------------------------------------------
def test_live_busy_reverse_port_is_reported(proxy, origin, conn, settings):
    def error():
        r = conn.execute("SELECT value FROM proxy_status WHERE key='network'").fetchone()
        return json.loads(r[0])["error"] if r else None

    def wait(ok):
        for _ in range(60):
            if ok(error()):
                return True
            time.sleep(0.1)
        return False
    net = config.load()["network"]
    settings(network={**net, "reverse": [f"http://127.0.0.1:{origin.port}@{origin.port}"]})
    assert wait(lambda e: e and str(origin.port) in e), error()
    settings(network=net)
    assert wait(lambda e: e is None), error()


# -- 51: many gzip members ------------------------------------------------------------------------------------------------
def test_many_gzip_members_decode_in_linear_time():
    data = gzip.compress(b"") * 200_000
    t = time.process_time()
    out, cut = db.decode_bounded(gzip.compress(data), "gzip, gzip")
    assert time.process_time() - t < 2 and (out, cut) == (b"", True)
    assert db.decode_body(data, [("Content-Encoding", "gzip")])[2] is True


@pytest.mark.parametrize("size", [1, 700, 9000])
def test_ordinary_gzip_members_still_decode_in_full(size):
    parts = [bytes([i % 251]) * size + str(i).encode() for i in range(900)]
    data = b"".join(gzip.compress(p) for p in parts)
    assert db.decode_bounded(data + b"trailing junk", "gzip") == (b"".join(parts), False)
    assert db.decode_bounded(data[:-9], "gzip")[0].startswith(parts[0])
    big = zlib.compress(b"".join(parts))
    assert db.decode_bounded(big, "deflate") == (b"".join(parts), False)
    assert db.decode_bounded(big, "deflate", 100) == (b"".join(parts)[:100], True)


# -- 83: what a project file holds ----------------------------------------------------------------------------------------
def test_saved_project_holds_only_project_tables(bw, conn):
    from blackwall import agentpolicy
    conn.executescript(agentpolicy.AUDIT_SCHEMA)
    conn.execute("CREATE TABLE IF NOT EXISTS proxy_status (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("INSERT OR REPLACE INTO proxy_status VALUES ('other', 'user:upstream-secret')")
    conn.execute("INSERT INTO agent_audit (ts, run_id, tool, method, path, summary, decision)"
                 " VALUES (1, 'runA', 't', 'GET', '/', 'http://client-a.test/secret', 'allowed')")
    db.plugin_log(conn, "proxy", "p", "info", "client-a.test log")
    try:
        project.new_project(True)
        one_flow(conn)
        project.save("only-b")
        path = project._path("only-b")
        c = sqlite3.connect(path)
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        c.close()
        assert names - {"sqlite_sequence"} == {*project.TABLES, "project_meta"}
        assert b"client-a.test" not in path.read_bytes() and b"upstream-secret" not in path.read_bytes()
        assert project.open_project("only-b")["rows"]["flows"] == 1
        assert conn.execute("SELECT COUNT(*) FROM agent_audit WHERE run_id='runA'").fetchone()[0] == 1
    finally:
        project.delete("only-b")
        conn.execute("DELETE FROM agent_audit WHERE run_id='runA'")
        conn.execute("DELETE FROM proxy_status WHERE key='other'")


# -- 84, 85: New project while a message is held -------------------------------------------------------------------------
@pytest.mark.parametrize("phase", ["request", "response"])
def test_new_project_releases_held_messages(bw, conn, phase):
    ids = []

    def decide(row_id):
        ids.append(row_id)
        project.new_project(True)
    f = flow_with()
    f.live = True
    asyncio.run(_hold_and(bw, f, phase, decide))
    assert not bw.held and not f.intercepted
    assert bool(f.error) == (phase == "request")        # a held request is not sent any more
    bw._store(f)
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 0
    new = db.intercept_add(conn, phase="request", flow_key="k", method="GET", url="u", host="h", status_code=None,
                           head="h", body=b"", encoding="utf-8")
    assert new > ids[0]


def test_live_held_request_ends_with_new_project(proxy, origin, conn, settings):
    project.new_project(True)
    settings(intercept={"requests": True, "responses": False, "hosts": [], "methods": [], "skip_ext": []})
    s = ask(proxy, origin, "/held", b"X-Raw: \xe9\r\n")
    for _ in range(50):
        if db.intercept_pending(conn):
            break
        time.sleep(0.1)
    assert db.intercept_pending(conn)
    project.new_project(True)
    s.settimeout(5)
    read_all(s)                                 # ends (a timeout would raise)
    assert origin.seen == []


# -- 86: a URL urlsplit refuses ------------------------------------------------------------------------------------------------
def test_har_export_survives_a_malformed_url(api, conn):
    project.new_project(True)
    one_flow(conn, path="http://[::1/?a=b", url="http://[::1/?a=b")
    one_flow(conn)
    r = api.get("/api/export/history?fmt=har")
    entries = r.json()["log"]["entries"]
    assert r.status_code == 200 and len(entries) == 2
    assert entries[1]["request"]["queryString"] == [{"name": "a", "value": "b"}]


# -- 87: HAR import ----------------------------------------------------------------------------------------------------------------
def _entry(url="http://h.test/ok", **resp):
    return {"startedDateTime": "2026-01-01T00:00:00Z", "request": {"method": "GET", "url": url, "headers": []},
            "response": {"status": 200, **resp}}


@pytest.mark.parametrize("bad", [
    _entry("http://[a/"), _entry("http://h.test:99999/"), _entry("/no-host"), "text", None,
    _entry(content={"text": "abc", "encoding": "base64"}), _entry(content={"text": {"a": 1}})])
def test_har_import_skips_a_bad_entry_and_says_so(api, conn, bad):
    project.new_project(True)
    r = api.post("/api/import/har", content=json.dumps({"log": {"entries": [_entry(), bad, _entry()]}}))
    assert r.status_code == 200, r.text
    out = r.json()
    assert (out["imported"], out["skipped"], out["skipped_entries"][0]["entry"]) == (2, 1, 2)
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 2


def test_har_import_accepts_cut_emoji_and_odd_field_types(api, conn):
    project.new_project(True)
    e = _entry(content={"text": "cut \ud83d"}, headers=[{"name": "X", "value": "\ud83d"}], statusText={"a": 1})
    e["time"] = "fast"
    r = api.post("/api/import/har", content=json.dumps({"log": {"entries": [e]}}))
    assert r.json()["imported"] == 1
    assert conn.execute("SELECT resp_body FROM flows").fetchone()[0] == "cut \ufffd".encode()


@pytest.mark.parametrize("har", [[], {"log": []}, {"log": {"entries": {"a": 1}}}])
def test_har_import_refuses_another_document(api, har):
    assert api.post("/api/import/har", content=json.dumps(har)).status_code == 400


# -- 129: the export is complete ------------------------------------------------------------------------------------------------------
def test_export_holds_every_flow(api, conn, tmp_path):
    project.new_project(True)
    row = dict(source="proxy", method="GET", scheme="http", host="h.test", port=80, http_version="HTTP/1.1",
               req_headers=[], req_body=None, status_code=200)
    db.insert_flows(conn, [dict(row, path=f"/{i}", url=f"http://h.test/{i}") for i in range(20_050)])
    har = api.get("/api/export/history?fmt=har").json()["log"]["entries"]
    assert len(har) == 20_050 and har[-1]["request"]["url"] == "http://h.test/0"
    out = api.post("/api/export/save", json={"kind": "json"}).json()
    try:
        flows = json.loads(open(out["path"], encoding="utf-8").read())["flows"]
        assert len(flows) == 20_050 and flows[0]["path"] == "/20049"
    finally:
        import os
        os.unlink(out["path"])
    r = api.get("/api/export/history?fmt=json&flow_ids=3,1,999999")
    assert [f["id"] for f in r.json()["flows"]] == [3, 1] and "attachment" in r.headers["content-disposition"]
    project.new_project(True)
    assert api.get("/api/export/history?fmt=har").json()["log"]["entries"] == []


# -- next to 78 / 80: the decoded copy and a project switch --------------------------------------------------------------------
def test_backfill_does_not_write_into_another_project(conn, monkeypatch):
    project.new_project(True)
    enc = [("Content-Encoding", "gzip"), ("Content-Type", "text/plain")]
    one_flow(conn, resp_headers=enc, resp_body=gzip.compress(b"client A"), created_at=1.0)
    conn.execute("UPDATE flows SET resp_plain=NULL")
    plain = db._plain

    def switch(body, headers):
        out = plain(body, headers)
        monkeypatch.setattr(db, "_plain", plain)
        project.new_project(True)
        one_flow(conn, created_at=2.0)
        return out
    monkeypatch.setattr(db, "_plain", switch)
    db.backfill_plain(conn)
    assert conn.execute("SELECT resp_plain FROM flows").fetchone()[0] is None
    assert conn.execute("SELECT 1 FROM scan_meta WHERE key='plain_upto'").fetchone() is None


