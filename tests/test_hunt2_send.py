"""Second hunt, sending: the rate limit on redirect hops, responses that never end or are cut off, requests that go out
as written (method case, ``*``, Race), chunked and LF-only answers on the verbatim path, bad ports and host names, and
responses that are only shown in part."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import gzip
import json
import socket
import threading
import time

import httpx
import pytest

from blackwall import active, authz, config, db, httpsend, plugins, ratelimit, raw, rawrequest
from blackwall.proof import replay
from test_hunt_raw import h2serve, ok, read_head, resp, rq, rst, serve  # noqa: F401 - fixtures
from test_hunt_send import _attack, _resp, _rule, _macro, _saved, cfg  # noqa: F401 - fixture
from test_hunt_ui import _page

HEAD = "HTTP/1.1 200 OK\r\nConnection: close\r\n"


@pytest.fixture(scope="module", autouse=True)
def _no_crawl_left():
    yield                          # other files count the crawler's flows in the shared test database
    conn = db.connect()
    try:
        conn.execute("DELETE FROM flows WHERE source = 'crawler'")
    finally:
        conn.close()


def rep(api, port, text, **kw):
    r = api.post("/api/repeater/send", json={"raw": text, "target": f"http://127.0.0.1:{port}", "timeout": 5, **kw})
    assert r.status_code == 200, r.text
    return r.json()


def answers(serve, data: bytes, end=None):
    """A server that sends ``data`` to every request, then calls ``end(conn)``."""
    seen: list[bytes] = []

    def handler(c, _n):
        seen.append(read_head(c))
        c.sendall(data)
        if end:
            end(c)
    port = serve(handler)
    return port, seen


def drips(ctype: str, piece: bytes, gap: float = 0.05, times: int = 60):
    """A handler that keeps sending; it gives up after about three seconds, so a test without the limit still ends."""
    def handler(c, _n):
        read_head(c)
        c.sendall((HEAD + f"Content-Type: {ctype}\r\n\r\n").encode())
        for _ in range(times):
            c.sendall(piece)
            time.sleep(gap)
    return handler


def body_limit(monkeypatch, seconds: float) -> None:
    """The total limit of an ordinary body; the head of the response keeps its time (a slow test machine)."""
    monkeypatch.setattr(httpsend, "BODY_MIN_S", seconds)
    monkeypatch.setattr(httpsend, "BODY_TIMEOUTS", 0.0)
    monkeypatch.setattr(httpsend, "_limit_head", lambda req, is_async: None)


def wait_open(c):
    with contextlib.suppress(OSError):
        c.recv(1)               # until the client goes away


# -- send-0 / session-2: every redirect hop takes a rate-limit slot ----------------------------------------
@pytest.mark.parametrize("is_async", [False, True])
def test_each_redirect_hop_waits_for_its_own_host(wire, monkeypatch, is_async):
    wire.responses[b"GET /a"] = _resp("302 Found", f"Location: http://localhost:{wire.port}/b")
    wire.responses[b"GET /b"] = _resp("302 Found", f"Location: {wire.origin}/c")
    asked = []

    def slot(host, tool):
        asked.append((host, tool))
        return 0.01

    async def slot_async(host, tool):
        return slot(host, tool)
    monkeypatch.setattr(ratelimit, "wait_sync", slot)
    monkeypatch.setattr(ratelimit, "wait_async", slot_async)
    if is_async:
        async def go():
            async with httpx.AsyncClient() as c:
                req, _ = httpsend.build_request(c, method="GET", url=wire.origin + "/a", headers=[], body=None, tool="intruder")
                return req, await httpsend.send_async(c, req, True)
        req, got = asyncio.run(go())
    else:
        with httpx.Client() as c:
            req, _ = httpsend.build_request(c, method="GET", url=wire.origin + "/a", headers=[], body=None, tool="intruder")
            got = httpsend.send_sync(c, req, True)
    assert got.status_code == 200 and len(got.history) == 2
    assert asked == [("127.0.0.1", "intruder"), ("localhost", "intruder"), ("127.0.0.1", "intruder")]
    assert req.extensions["bw_rate_wait"] == pytest.approx(0.03)       # callers subtract it from the first request


def test_a_job_cancelled_while_a_hop_waits_does_not_send_it(wire, monkeypatch):
    wire.responses[b"GET /a"] = _resp("302 Found", "Location: /b")
    running = [True]

    async def wait(host, tool):
        running[0] = not wire.requests        # cancelled during the second wait
        return 0.0
    monkeypatch.setattr(ratelimit, "wait_async", wait)

    async def go():
        async with httpx.AsyncClient() as c:
            req, _ = httpsend.build_request(c, method="GET", url=wire.origin + "/a", headers=[], body=None, tool="intruder")
            return await httpsend.send_async(c, req, True, lambda: running[0])
    got = asyncio.run(go())
    assert got.status_code == 302 and len(wire.requests) == 1
    assert "cancelled" in httpsend.redirect_note(got)


# -- send-1 / target-2: a response that never ends ---------------------------------------------------------
def test_repeater_ends_an_event_stream_with_heartbeats_at_the_timeout(api, serve):
    port = serve(drips("text/event-stream", b": ping\n\n"))
    f = rep(api, port, "GET /events HTTP/1.1\nHost: a\n\n", timeout=0.4)
    assert f["status_code"] == 200 and f["resp_body"]["text"].startswith(": ping")
    assert [n for n in f["session_notes"] if "still open at the timeout" in n]
    assert "cut short" in replay._failed(f)              # how much arrived is chance: no evidence


def test_intruder_row_of_an_endless_stream_ends_and_says_so(api, serve):
    port = serve(drips("multipart/x-mixed-replace; boundary=x", b"--x\r\n\r\nimg\r\n"))

    class W:
        pass
    W.port = port
    st = _attack(api, W, "GET /cam?a=§1§ HTTP/1.1\nHost: a\n\n", ["1"], timeout=0.4)
    row = st["results"][0]
    assert row["status"] == 200 and "response truncated: not complete after 0.4 s" in row["session"][0]


def test_a_plain_body_gets_a_longer_total_limit(api, serve, monkeypatch):
    body_limit(monkeypatch, 0.2)
    f = rep(api, serve(drips("text/plain", b"x")), "GET / HTTP/1.1\nHost: a\n\n", timeout=5)
    assert f["status_code"] == 200 and "response truncated: not complete after 0.2 s" in f["session_notes"][0]


def test_a_complete_body_is_not_called_truncated(api, wire, monkeypatch):
    body_limit(monkeypatch, 0.0)
    f = rep(api, wire.port, "GET / HTTP/1.1\nHost: a\n\n")
    assert f["resp_body"]["text"] == "ok" and f["session_notes"] == []


def test_a_cancelled_job_drops_the_response_it_is_reading(serve, monkeypatch):
    monkeypatch.setattr(httpsend, "CANCEL_GRACE_S", 0.0)
    port = serve(drips("text/plain", b"x"))
    asked = []

    async def go():
        async with httpx.AsyncClient(timeout=30) as c:
            req, _ = httpsend.build_request(c, method="GET", url=f"http://127.0.0.1:{port}/", headers=[], body=None, tool="crawler")
            return await httpsend.send_async(c, req, False, lambda: asked.append(1) or len(asked) < 3)
    got = asyncio.run(go())
    assert "cancelled" in got.extensions["bw_cut"] and 1 <= len(got.content) < 60


PAGE = b"".join(b"<p>line %d of the same page</p>\n" % i for i in range(400))


class SlowPage:
    """The same page for every request; from connection ``slow_from`` on, one that stops in the middle until ``go`` is
    set, sends a bit more and then waits for the client to leave."""

    def __init__(self, serve, slow_from: int):
        self.slow_from, self.reading, self.go = slow_from, threading.Event(), threading.Event()
        self.port = serve(self.handler)

    def handler(self, c, n):
        read_head(c)
        head = (HEAD + f"Content-Type: text/html\r\nContent-Length: {len(PAGE)}\r\n\r\n").encode()
        if n < self.slow_from:
            return c.sendall(head + PAGE)
        half = len(PAGE) // 2
        c.sendall(head + PAGE[:half])
        self.reading.set()
        self.go.wait(20)
        c.sendall(PAGE[half:half + 500])
        wait_open(c)


def test_param_miner_cancelled_in_the_middle_of_a_page_reports_nothing(api, serve, monkeypatch):
    monkeypatch.setattr(httpsend, "CANCEL_GRACE_S", 0.0)
    page = SlowPage(serve, 3)               # the captured request and two baselines are answered in full
    f = rep(api, page.port, "GET /pm?x=1 HTTP/1.1\nHost: 127.0.0.1\n\n")
    jid = api.post("/api/paramminer", json={"flow_id": f["id"], "params": False, "headers": True}).json()["job_id"]
    assert page.reading.wait(20)
    api.post(f"/api/tools/job/{jid}/cancel")
    page.go.set()
    from blackwall.web import tool_routes
    end = time.monotonic() + 20
    while tool_routes.TOOL_JOBS[jid]["requests"] < 3 and time.monotonic() < end:
        time.sleep(0.02)
    time.sleep(0.05)                        # the answer is judged right after it was counted
    j = api.get(f"/api/tools/job/{jid}").json()
    assert j["requests"] == 3 and j["found"] == []


def test_an_authorization_test_cancelled_in_the_middle_of_a_page_gives_no_verdict(api, serve, monkeypatch):
    from blackwall.web import tool_routes
    monkeypatch.setattr(httpsend, "CANCEL_GRACE_S", 0.0)
    page = SlowPage(serve, 1)               # the original is answered in full, the low session's replay is cut
    job = tool_routes._new_tool_job("authz", low_headers=[["Cookie", "s=low"]], enforce_regex="", unauth=False)
    base = active.Base("GET", f"http://127.0.0.1:{page.port}/admin/users", [("Cookie", "s=high")], b"")

    async def go():
        async with tool_routes._tool_client() as c:
            run = asyncio.create_task(authz.test_request(job, base, tool_routes._sender(job, c, "authz", "GET", history=True),
                                                         lambda *a: None))
            await asyncio.to_thread(page.reading.wait, 20)
            job["state"] = "cancelled"
            page.go.set()
            return await run
    row = asyncio.run(go())
    assert row["orig_status"] == 200 and row["low"]["verdict"] == "error" and "cancelled" in row["low"]["reason"]
    conn = db.connect()
    try:                                    # History keeps what arrived, marked
        got = conn.execute("SELECT status_code, error FROM flows WHERE source='authz' ORDER BY id DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    assert got["status_code"] == 200 and "response truncated: cancelled" in got["error"]


def _scan_answer(monkeypatch, url, during=None) -> active.Resp:
    """What the active scanner's own sender returns for one request."""
    from blackwall.web import scan_routes
    got = []

    async def scan_request(job, base, send, report, oast_new):
        task = asyncio.create_task(send(base.url, [], b""))
        if during:
            await asyncio.to_thread(during, job)
        got.append(await task)
    monkeypatch.setattr(active, "scan_request", scan_request)
    job = {"id": "h2send", "state": "running", "oast": [], "delay_ms": 0, "requests": 0, "blocked": 0, "log": [], "found": [],
           "verify_tls": False, "sleep_s": 0, "requests_done": 0, "scope": {"allowed_hosts": ["127.0.0.1"]}, "oast_wait": 0}
    monkeypatch.setattr(config, "host_in_strict_scope", lambda h, data=None: True)
    try:
        asyncio.run(scan_routes._run_scan(job, [(1, active.Base("GET", url, [], b""))]))
    finally:
        scan_routes.SCAN_PAYLOADS.pop("h2send", None)
    assert got, job["log"]
    return got[0]


def test_a_scan_cancelled_in_the_middle_of_a_page_has_no_answer(api, serve, monkeypatch):
    monkeypatch.setattr(httpsend, "CANCEL_GRACE_S", 0.0)
    page = SlowPage(serve, 0)

    def cancel(job):
        page.reading.wait(20)
        job["state"] = "cancelled"
        page.go.set()
    r = _scan_answer(monkeypatch, f"http://127.0.0.1:{page.port}/", cancel)
    assert r.status is None and r.text == "" and "cancelled" in r.error
    assert r.error != active.CANCELLED       # that one means "never sent": the scanner would not undo a change


def test_a_stream_that_never_pauses_is_no_answer_to_compare(api, serve, monkeypatch):
    real = httpsend._ReadLimit.__init__

    def short(self, *a):
        real(self, *a)
        self.seconds = 0.1
    monkeypatch.setattr(httpsend._ReadLimit, "__init__", short)
    r = _scan_answer(monkeypatch, f"http://127.0.0.1:{serve(drips('text/event-stream', b': ping' + bytes([10, 10])))}/")
    assert r.status is None and "still open" in r.error


def test_discovery_does_not_take_a_cut_not_found_page_for_a_hit(api, serve, monkeypatch):
    from blackwall import target
    monkeypatch.setattr(target, "load_wordlist", lambda name: ["one"])

    def handler(c, n):
        path = read_head(c).split(b" ")[1]
        c.sendall((HEAD + "Content-Type: text/html\r\n\r\n").encode() + PAGE[:1000])
        if not path.endswith(b"/one"):      # that one is cut, see below
            c.sendall(PAGE[1000:])
    port = serve(handler)
    real = httpsend._read_raw_async

    async def read(resp, should_send=None):
        if not str(resp.url).endswith("/one"):
            return await real(resp, should_send)
        return PAGE[:1000], httpsend._ReadLimit(resp).cut("not complete after 60 s")
    monkeypatch.setattr(httpsend, "_read_raw_async", read)
    r = api.post("/api/target/discover", json={"base_url": f"http://127.0.0.1:{port}/", "wordlist": "common", "timeout": 5})
    assert r.status_code == 200, r.text
    end = time.monotonic() + 20
    while (j := api.get(f"/api/target/job/{r.json()['job_id']}").json())["state"] == "running" and time.monotonic() < end:
        time.sleep(0.02)
    assert not [h for h in j["hits"] if h["url"].endswith("/one")]
    assert [e for e in j["errors"] if "/one: response truncated" in e]


@pytest.mark.parametrize("line", [b"X-%d: 1\r\n", b"HTTP/1.1 103 Early Hints\r\n\r\n"])
@pytest.mark.parametrize("is_async", [False, True])
def test_a_response_head_that_never_ends_is_given_up(serve, monkeypatch, line, is_async):
    monkeypatch.setattr(httpsend, "BODY_MIN_S", 0.2)
    monkeypatch.setattr(httpsend, "BODY_TIMEOUTS", 0.0)
    ended = threading.Event()

    def handler(c, _n):
        read_head(c)
        try:
            c.sendall(b"" if line.startswith(b"HTTP") else b"HTTP/1.1 200 OK\r\n")
            for i in range(200):
                c.sendall(line % i if b"%" in line else line)
                time.sleep(0.05)
            ended.set()
        except OSError:
            pass
    url = f"http://127.0.0.1:{serve(handler)}/"

    async def go():
        async with httpx.AsyncClient(timeout=5) as c:
            req, _ = httpsend.build_request(c, method="GET", url=url, headers=[], body=None, tool="intruder")
            await httpsend.send_async(c, req, False)
    with pytest.raises(httpx.ReadTimeout):
        if is_async:
            asyncio.run(go())
        else:
            with httpx.Client(timeout=5) as c:
                req, _ = httpsend.build_request(c, method="GET", url=url, headers=[], body=None, tool="repeater")
                httpsend.send_sync(c, req, False)
    assert not ended.is_set()


def test_the_head_limit_ends_with_the_head_and_holds_on_a_reused_connection(serve, monkeypatch):
    conns, during = [], []

    def handler(c, n):
        conns.append(n)
        for _ in range(2):                  # the same connection twice
            read_head(c)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    monkeypatch.setattr(httpsend._ReadLimit, "reached", lambda self: during.append(httpsend._head_until.get()))
    url = f"http://127.0.0.1:{serve(handler)}/"
    with httpx.Client(timeout=5) as c:
        def send():
            req, _ = httpsend.build_request(c, method="GET", url=url, headers=[], body=None, tool="repeater")
            return httpsend.send_sync(c, req, False).content
        assert send() == b"ok" and during == [None]
        monkeypatch.setattr(httpsend, "BODY_MIN_S", -1.0)      # over before it starts
        monkeypatch.setattr(httpsend, "BODY_TIMEOUTS", 0.0)
        with pytest.raises(httpx.ReadTimeout, match="headers were not complete"):
            send()
    assert conns == [0] and httpsend._head_until.get() is None


def test_a_crawl_with_an_endless_page_finishes_and_names_it(api, serve):
    stream = drips("text/event-stream", b": ping\n\n")

    def handler(c, n):
        first = c.recv(65536, socket.MSG_PEEK).split(b"\r\n", 1)[0]
        if b"/events" in first:
            return stream(c, n)
        read_head(c)
        page = b'<a href="/events">e</a><a href="/z">z</a>'
        c.sendall((HEAD + f"Content-Type: text/html\r\nContent-Length: {len(page)}\r\n\r\n").encode() + page)
    r = api.post("/api/target/crawl", json={"start_url": f"http://127.0.0.1:{serve(handler)}/", "robots": False,
                                            "timeout": 0.4, "concurrency": 2})
    end = time.monotonic() + 20
    while (j := api.get(f"/api/target/job/{r.json()['job_id']}").json())["state"] == "running" and time.monotonic() < end:
        time.sleep(0.05)
    pages = {p["url"].rsplit("/", 1)[1]: p for p in j["pages"]}
    assert j["state"] == "done" and pages["z"]["error"] is None
    assert pages["events"]["status"] == 200 and "still open" in pages["events"]["error"]


# -- send-2: Repeater keeps what arrived -------------------------------------------------------------------
@pytest.mark.parametrize("extra,end", [("Content-Length: 100\r\n", None), ("", wait_open), ("Content-Length: 100\r\n", rst)])
def test_repeater_keeps_a_response_that_was_cut_off(api, serve, extra, end):
    port, _ = answers(serve, (HEAD.replace("200 OK", "500 Oops") + extra + "X-Leak: 1\r\n\r\nstack trace").encode(), end)
    f = rep(api, port, "GET / HTTP/1.1\nHost: a\n\n", timeout=0.4)
    assert f["status_code"] == 500 and ["x-leak", "1"] in [list(h) for h in f["resp_headers"]]
    assert "response truncated: " in f["session_notes"][0] and replay._failed(f)
    if end is not rst:            # a reset may overtake the last bytes
        assert f["resp_body"]["text"] == "stack trace"


def test_a_cut_gzip_body_shows_what_can_be_decoded(api, serve):
    page = gzip.compress(b"<h1>secret</h1>" + bytes(range(256)) * 40)
    port, _ = answers(serve, (HEAD + f"Content-Encoding: gzip\r\nContent-Length: {len(page)}\r\n\r\n").encode() + page[:-20])
    f = rep(api, port, "GET / HTTP/1.1\nHost: a\n\n")
    b = f["resp_body"]
    assert (b["text"] or "").startswith("<h1>secret") or base64.b64decode(b["base64"]).startswith(b"<h1>secret")


def test_a_broken_body_stays_an_error_for_the_other_tools(serve):
    port, _ = answers(serve, (HEAD + "Content-Length: 100\r\n\r\npart").encode())
    with httpx.Client() as c:
        req, _ = httpsend.build_request(c, method="GET", url=f"http://127.0.0.1:{port}/", headers=[], body=None, tool="active")
        with pytest.raises(httpx.RemoteProtocolError):
            httpsend.send_sync(c, req, False)


def test_a_cut_response_does_not_start_a_new_login(api, serve, wire, cfg):
    port, seen = answers(serve, (HEAD + "Content-Length: 100\r\n\r\nplease log in").encode())
    _rule(cfg, _saved(_macro(("127.0.0.1", wire.port, "GET /login HTTP/1.1\nHost: a\n\n", []))), name="r", when="invalid",
          hosts=["127.0.0.1"], invalid_regex="log in", enabled=True)
    f = rep(api, port, "GET / HTTP/1.1\nHost: a\n\n")
    assert f["resp_body"]["text"] == "please log in" and len(seen) == 1 and wire.requests == []


def test_a_cut_response_does_not_start_a_new_login_in_intruder(api, serve, wire, cfg, monkeypatch):
    body_limit(monkeypatch, 0.1)
    _rule(cfg, _saved(_macro(("127.0.0.1", wire.port, "GET /login HTTP/1.1\nHost: a\n\n", []))), name="r", when="invalid",
          hosts=["127.0.0.1"], invalid_regex="log in", enabled=True)

    class W:
        port = serve(drips("text/html", b"please log in "))
    row = _attack(api, W, "GET /?a=§1§ HTTP/1.1\nHost: a\n\n", ["1"], timeout=5)["results"][0]
    assert wire.requests == [] and len(row["session"]) == 1 and "response truncated" in row["session"][0]


@pytest.mark.parametrize("kw", [{}, {"update_content_length": False}])
def test_history_keeps_the_reason_next_to_a_cut_response(api, serve, kw, monkeypatch):
    from blackwall import mcp_server
    from blackwall.web import authz_routes
    port, _ = answers(serve, (HEAD + "Content-Length: 500\r\n\r\npart").encode())
    f = rep(api, port, "GET /cut HTTP/1.1\nHost: a\n\n", **kw)
    g = api.get(f"/api/flows/{f['id']}").json()
    assert (g["status_code"], g["resp_body"]["text"]) == (200, "part") and g["error"].startswith("response truncated: ")
    assert f["error"] == g["error"]
    conn = db.connect()
    try:                                    # no original to compare a replay with
        assert authz_routes._resp_of_row(db.get_flow_raw(conn, f["id"])) is None
    finally:
        conn.close()

    class Engine:
        def __enter__(self):
            return api

        def __exit__(self, *a):
            pass
    from blackwall.mcp_tools import engine
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(engine, "_client", lambda *a, **k: Engine())
    out = mcp_server.get_flow(f["id"])["response"]
    assert out.startswith("ERROR: response truncated: ") and out.endswith("\n\npart")
    parts = mcp_server.get_flow(f["id"], parts=["response_body"])
    assert parts["response_body"] == "part" and "truncated" in parts["error"]


def test_history_marks_the_hop_that_was_cut_and_not_the_final_answer(api, serve):
    def handler(c, _n):
        if b"GET /a" in read_head(c):
            c.sendall(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nConnection: close\r\nContent-Length: 50\r\n\r\npart")
        else:
            c.sendall((HEAD + "Content-Length: 2\r\n\r\nok").encode())
    f = rep(api, serve(handler), "GET /a HTTP/1.1\nHost: a\n\n", follow_redirects=True)
    hop = api.get(f"/api/flows/{f['id']}").json()
    assert hop["status_code"] == 302 and hop["error"].startswith("response truncated: ")
    assert f["status_code"] == 200 and f["error"] is None and f["resp_body"]["text"] == "ok"


def test_the_page_shows_a_cut_response_with_its_reason():
    out = _page("""const cut = { error: "response truncated: x", status_code: 200, resp_body: { size: 4, text: "part" } };
      renderDetail(flow(1, undefined, cut)); const a = $("#resp-view").textContent;
      renderDetail(flow(1, undefined, { error: "ConnectError", status_code: null })); done([a, $("#resp-view").textContent]);""")
    assert out[0].startswith("# response truncated: x\n\n") and " 200 " in out[0] and out[0].endswith("part")
    assert out[1].endswith("ConnectError")


def test_repeater_shows_the_part_of_a_cut_response():
    out = _page("""const f = flow(1, undefined, { error: "response truncated: x", status_code: 500, resp_body: { size: 4, text: "part" },
        session_notes: ["response truncated: x"], sent_raw: "GET /" });
      engine = (m, u) => u === "/api/repeater/send" ? f : undefined;
      repNewTab(repInitFromFlow(flow(2))); await $("#rep-send").onclick(); done([repActive().resp, repActive().meta.status]);""")
    assert out[0].startswith("# response truncated: x\n\n") and out[0].endswith("part") and out[1] == 500


# -- send-3: chunked answers on the verbatim path ----------------------------------------------------------
VERBATIM = {"update_content_length": False}


def chunked(body: bytes, tail=b"0\r\n\r\n", extra="") -> bytes:
    cut = len(body) // 2
    parts = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in (body[:cut], body[cut:]))
    return (HEAD + extra + "Transfer-Encoding: chunked\r\n\r\n").encode() + parts + tail


def test_a_chunked_gzip_page_is_readable_on_the_verbatim_path(api, serve):
    port, _ = answers(serve, chunked(gzip.compress(b"<h1>page</h1>"), extra="Content-Encoding: gzip\r\n"))
    f = rep(api, port, "GET / HTTP/1.1\nHost: a\n\n", **VERBATIM)
    assert f["resp_body"]["text"] == "<h1>page</h1>"
    assert "chunked framing removed from the response body" in f["session_notes"]


@pytest.mark.parametrize("tail,shown", [
    (b"0\r\nX-T: v\r\n\r\n", b"secret"),                            # trailers are named in the note
    (b"0\r\n\r\nHTTP/1.1 404 Not Found\r\n\r\n", None), (b"0\r\n", None), (b"zz\r\n", None)])
def test_only_clean_chunked_framing_is_removed(api, serve, tail, shown):
    data = chunked(b"secret", tail)
    port, _ = answers(serve, data)
    f = rep(api, port, "GET / HTTP/1.1\nHost: a\n\n", **VERBATIM)
    assert f["resp_body"]["text"].encode() == (shown or data.partition(b"\r\n\r\n")[2])
    assert any("X-T: v" in n for n in f["session_notes"]) == bool(shown)


@pytest.mark.parametrize("body,want", [
    (b"3;a=b\r\nabc\r\n0\r\n\r\n", (b"abc", ["a=b"])), (b"0\r\n\r\n", (b"", [])), (b"", None), (b"3\r\nabcXX0\r\n\r\n", None),
    (b"-1\r\n\r\n", None), (b"9\r\nabc\r\n0\r\n\r\n", None)])
def test_dechunk(body, want):
    assert rawrequest.dechunk(body) == want


# -- send-4 / intruder-0: Race sends what was typed, or says why not ----------------------------------------
def race(api, port, text, **kw):
    return api.post("/api/race/run", json={"host": "127.0.0.1", "port": port, "request": text, "count": 1,
                                           "prefix_delay_ms": 0, "read_idle": 0.3, **kw})


@pytest.mark.parametrize("mode", ["last-byte", "single-packet"])
@pytest.mark.parametrize("text,why", [
    ("POST /r HTTP/1.1\nHost: x\nTransfer-Encoding: chunked\n\n3\nabc\n0\n\n", "Transfer-Encoding"),
    ("GET /r HTTP/1.1\nHost: x\nnocolon\n\n", "nocolon"), ("GET /r HTTP/1.1\nHost: x\nX : y\n\n", "X : y")])
def test_race_refuses_what_it_would_change(api, wire, mode, text, why):
    r = race(api, wire.port, text, sync_mode=mode)
    assert r.status_code == 400 and why in r.json()["detail"] and "nothing was sent" in r.json()["detail"]
    assert wire.requests == []


@pytest.mark.parametrize("line", ["GET http://int.example/admin HTTP/1.0", "OPTIONS * HTTP/1.1", "gEt /a HTTP/1.1"])
def test_race_sends_the_request_line_as_typed(api, wire, line):
    r = race(api, wire.port, line + "\nHost: a\nX: 1\n\n")
    assert r.status_code == 200, r.text
    assert wire.requests == [f"{line}\r\nHost: a\r\nX: 1\r\n\r\n".encode()]


@pytest.mark.parametrize("line", ["GET http://int.example/admin HTTP/1.0", "OPTIONS * HTTP/1.1"])
def test_race_keeps_the_typed_line_when_a_plugin_adds_a_header(api, wire, monkeypatch, line):
    monkeypatch.setattr(plugins, "run_request", lambda tool, m, u, h, b: (m, u, [*h, ("X-Sig", "1")], b, True))
    assert race(api, wire.port, line + "\nHost: a\n\n").status_code == 200
    assert wire.requests == [f"{line}\r\nHost: a\r\nX-Sig: 1\r\n\r\n".encode()]


def test_race_sends_the_url_and_method_of_a_plugin(api, wire, monkeypatch):
    monkeypatch.setattr(plugins, "run_request", lambda tool, m, u, h, b: ("PUT", wire.origin + "/p?sig=1", h, b, True))
    assert race(api, wire.port, "GET http://int.example/admin HTTP/1.0\nHost: a\n\n").status_code == 200
    assert wire.requests[0].startswith(b"PUT /p?sig=1 HTTP/1.0\r\n")


def test_race_still_sends_two_host_headers(api, wire):
    assert race(api, wire.port, "GET /a HTTP/1.1\nHost: a\nHost: b\n\n").status_code == 200
    assert wire.requests[0].count(b"Host: ") == 2


# -- send-5 / send-6 / uitools-5: the method and "*" -------------------------------------------------------
@pytest.mark.parametrize("kw", [{}, VERBATIM])
def test_repeater_sends_the_method_as_written(api, wire, kw):
    f = rep(api, wire.port, "pOST /x HTTP/1.1\nHost: a\n\n", **kw)
    assert wire.requests[0].startswith(b"pOST /x HTTP/1.1\r\n") and f["method"] == "pOST"
    s = api.post("/api/repeater/send", json={"method": f["method"], "url": f["url"], "headers": f["req_headers"], **kw})
    assert s.status_code == 200 and wire.requests[1].startswith(b"pOST /x ")          # replayed (proofs) as it was


def test_the_method_case_over_http2_and_after_a_307(api, h2server, wire):
    api.post("/api/repeater/send", json={"raw": "get /x HTTP/1.1\nHost: a\n\n", "http2": True, "timeout": 5,
                                         "target": f"https://127.0.0.1:{h2server.port}"})
    assert dict(h2server.requests[0])[b":method"] == b"get"
    wire.responses[b" /a "] = _resp("307 Temporary Redirect", "Location: /b")
    rep(api, wire.port, "pUt /a HTTP/1.1\nHost: a\n\nx", follow_redirects=True)
    assert [r.split(b" ")[0] for r in wire.requests] == [b"pUt", b"pUt"]


def test_an_agent_method_in_lower_case_is_still_state_changing(api):
    from blackwall import agentpolicy
    from blackwall.web import app as eng
    _c, facts, _s = agentpolicy._plan_send_request(eng.RepeaterRequest(raw="delete /x HTTP/1.1\nHost: a.test\n\n"))
    assert facts[0]["unsafe"]


def test_options_star(api, wire):
    f = rep(api, wire.port, "OPTIONS * HTTP/1.1\nHost: a\n\n")
    assert wire.requests == [b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n"] and f["path"] == "*"
    r = api.post("/api/repeater/send", json={"raw": "OPTIONS * HTTP/1.1\nHost: a\n\n", "http2": True, "target": "https://a.test"})
    assert r.status_code == 400
    st = _attack(api, wire, "OPTIONS * HTTP/1.1\nHost: a\nX: §1§\n\n", ["1"])
    assert "'*'" in st["results"][0]["error"] and len(wire.requests) == 1


def test_a_stored_options_star_opens_in_repeater_with_its_target():
    out = _page("""const f = flow(1, "http://a.test:81/x", { source: "repeater", method: "OPTIONS", path: "*" }); f.url = "*";
      const i = repInitFromFlow(f); done([i.target, i.raw.split("\\n")[0], repInitFromFlow(flow(2)).target]);""")
    assert out == ["http://a.test:81", "OPTIONS * HTTP/1.1", "http://a.test"]


# -- send-7 / intruder-8: responses shown in part ----------------------------------------------------------
BIG = b"x" * 100_000 + b"THE-END"


def big_h2(conn, s, sid):
    conn.send_headers(sid, [(":status", "200")])
    left = BIG
    # the client's first windows (65535 bytes) are not enough: wait for its WINDOW_UPDATE frames
    while left:
        n = min(len(left), conn.local_flow_control_window(sid), conn.max_outbound_frame_size)
        if n:
            conn.send_data(sid, left[:n], end_stream=n == len(left))
            left = left[n:]
        s.sendall(conn.data_to_send())
        if not n:
            conn.receive_data(s.recv(65536))


def small_then_big(conn, s, sid):
    (ok if sid == 1 else lambda c, i: big_h2(c, s, i))(conn, sid)        # stream 1: the smuggle request


def test_a_large_http2_answer_is_whole_in_raw_and_marked_in_race(h2serve):
    kw = {"host": "127.0.0.1", "port": h2serve(big_h2), "timeout": 5}
    assert resp(raw.h2_send(requests=[rq()], **kw)["requests"][0]).endswith(b"THE-END")
    follow = raw.h2_smuggle_followup(smuggle=rq(), followup=rq(), **{**kw, "port": h2serve(small_then_big)})["requests"][1]
    assert resp(follow).endswith(b"THE-END") and follow["response_truncated"] is False
    row = raw.race_single_packet(requests=[rq()], **kw)["results"][0]
    assert row["response_truncated"] is True and len(resp(row)) == raw.RACE_BODY_CAP and row["error"] is None


def test_smuggle_rounds_share_the_kept_size_and_say_when_they_cut(h2serve, monkeypatch):
    monkeypatch.setattr(raw, "H2_SMUGGLE_KEEP", 1)
    row = raw.h2_smuggle_followup(host="127.0.0.1", port=h2serve(small_then_big), smuggle=rq(), followup=rq(), timeout=5)["requests"][1]
    assert row["response_truncated"] is True and len(resp(row)) == raw.RACE_BODY_CAP < row["response_size"]


def test_a_matched_raw_round_keeps_the_part_with_the_match(api, serve):
    port, _ = answers(serve, (HEAD + f"Content-Length: {len(BIG)}\r\n\r\n").encode() + BIG)
    r = api.post("/api/raw/send", json={"host": "127.0.0.1", "port": port, "request1": "GET / HTTP/1.1\nHost: a\n\n",
                                        "repeat": 2, "stop_regex": "THE-END", "timeout": 5})
    end = time.monotonic() + 20
    while (j := api.get(f"/api/raw/jobs/{r.json()['job_id']}").json())["state"] == "running" and time.monotonic() < end:
        time.sleep(0.02)
    m = j["match_results"][0]
    first, last, size = m["responses_part"][0]
    kept = base64.b64decode(m["responses_base64"][0])
    assert b"THE-END" in kept and first > 0 and last == size == j["last_responses"][0]["size"] and len(kept) == last - first


def test_the_page_says_that_a_response_is_shown_in_part():
    out = _page("""const r = { index: 0, status: 200, signature: "s", response_size: 9, response_base64: btoa("abc"), response_truncated: true };
      lastRaceData = { results: [r], group_size: 1, sent_request: "GET /" }; showRaceDetail(0);
      done($("#race-detail").textContent);""")
    assert "only bytes 0–3 of 9 are shown" in out


# -- send-8: global headers under leading blank lines ------------------------------------------------------
@pytest.mark.parametrize("text,mode,want", [
    ("\nGET / HTTP/1.1\nHost: a\n\nb", "crlf", "\nGET / HTTP/1.1\nHost: a\nX-Res: me\n\nb"),
    ("\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", "lf", "\n\r\nGET / HTTP/1.1\r\nHost: a\r\nX-Res: me\r\n\r\n"),
    ("\\r\\n\\r\\nGET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n", "escape",
     "\\r\\n\\r\\nGET / HTTP/1.1\\r\\nHost: a\\r\\nX-Res: me\\r\\n\\r\\n"),
    ("\n\n", "crlf", "\n\n")])
def test_global_headers_are_added_below_leading_blank_lines(text, mode, want):
    data = {"global_headers": [{"name": "X-Res", "value": "me", "enabled": True}]}
    assert config.inject_into_raw_text(text, data, mode) == want


def test_a_pasted_blank_line_does_not_lose_the_researcher_header(api, wire, cfg):
    cfg["global_headers"] = [{"name": "X-Res", "value": "me", "enabled": True}]
    config.save(cfg)
    rep(api, wire.port, "\nGET /x HTTP/1.1\nHost: a\n\n", **VERBATIM)
    assert b"X-Res: me\r\n" in wire.requests[0]


# -- send-9: answers with bare LF line ends ----------------------------------------------------------------
def test_an_lf_only_answer_is_read_and_ends_by_its_length(api, serve):
    port, _ = answers(serve, b"HTTP/1.1 200 OK\nServer: old\nContent-Length: 5\n\nhello", wait_open)
    f = rep(api, port, "GET / HTTP/1.1\nHost: a\n\n", timeout=2, **VERBATIM)
    assert (f["reason"], f["resp_body"]["text"]) == ("OK", "hello") and ["Server", "old"] in [list(h) for h in f["resp_headers"]]
    assert not any("truncated" in n for n in f["session_notes"])


def test_lf_heads_byte_by_byte_and_a_crlf_head_with_a_bare_lf_inside():
    data = b"HTTP/1.1 103 Early\nA: b\n\nHTTP/1.0 200\nContent-Length: 2\n\r\nok"
    fr, buf = rawrequest._Framing(False), bytearray()
    done = []
    for b in data:
        buf.append(b)
        done.append(fr.complete(buf))
    assert done.index(True) == len(data) - 1
    assert rawrequest.parse_response(data)[1:] == (200, None, [("Content-Length", "2")], b"ok")
    split = b"HTTP/1.1 200 OK\r\nX: a\n\ninjected\r\nContent-Length: 2\r\n\r\nok"      # a header injection stays visible
    assert rawrequest.parse_response(split)[3:] == ([("X", "a\n\ninjected"), ("Content-Length", "2")], b"ok")


# -- send-10: ports and host names -------------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    {"raw": "GET / HTTP/1.1\nHost: a\n\n", "target": "http://127.0.0.1:%d"}, {"url": "http://127.0.0.1:%d/"},
    {"raw": "GET / HTTP/1.1\nHost: a\n\n", "target": "http://127.0.0.1:%d", **VERBATIM}, {"url": "http://127.0.0.1:%d/", **VERBATIM}])
def test_a_port_above_65535_is_refused(api, wire, body):
    body = {k: v % (wire.port + 65536) if isinstance(v, str) and "%d" in v else v for k, v in body.items()}
    r = api.post("/api/repeater/send", json=body)
    assert r.status_code == 400 and "is not 1-65535" in r.json()["detail"] and wire.requests == []


def test_a_port_above_65535_in_a_location_or_an_attack_is_not_dialled(api, wire):
    wire.responses[b"GET /a"] = _resp("302 Found", f"Location: http://127.0.0.1:{wire.port + 65536}/b")
    f = rep(api, wire.port, "GET /a HTTP/1.1\nHost: a\n\n", follow_redirects=True)
    assert f["status_code"] == 302 and any("not followed" in n for n in f["session_notes"])

    class W:
        port = wire.port + 65536
    assert "is not 1-65535" in _attack(api, W, "GET /§1§ HTTP/1.1\nHost: a\n\n", ["1"])["results"][0]["error"]
    assert len(wire.requests) == 1


@pytest.mark.parametrize("host", ["a..b.test", "a" * 70 + ".test"])
def test_a_malformed_host_name_is_an_error_not_a_500(api, host):
    f = api.post("/api/repeater/send", json={"raw": "GET / HTTP/1.1\nHost: x\n\n", "target": "http://" + host, **VERBATIM})
    assert f.status_code == 200 and "invalid host name" in f.json()["error"] and f.json()["id"]
    r = api.post("/api/raw/send", json={"host": host, "port": 80, "request1": "GET / HTTP/1.1\n\n"})
    assert r.status_code == 200 and "invalid host name" in r.json()["error"]


# -- send-11: a redirect's fragment ------------------------------------------------------------------------
def test_history_shows_a_followed_hop_without_the_fragment(api, wire):
    wire.responses[b"GET /a"] = _resp("302 Found", "Location: /app/%7Ex/?x=a%2Fb&y=[1]#/login")
    f = rep(api, wire.port, "GET /a#typed HTTP/1.1\nHost: a\n\n", follow_redirects=True)
    hop = api.get(f"/api/flows/{f['redirect_flow_ids'][0]}").json()
    sent = wire.requests[1].split(b" ")[1].decode()
    assert hop["path"] == sent and "#" not in hop["url"] and hop["url"].endswith(sent) and f["path"] == "/a#typed"


# -- uitools-4: loading a captured request into Race -------------------------------------------------------
def test_race_loads_a_body_with_its_own_syntax_as_data(api, wire):
    body = "title: x\n---\nGET /admin HTTP/1.1\n\n§ 5 Abs. 1 und § 6\n---- \n---"
    text = _page("""current = flow(1, undefined, { method: "POST", path: "/c", req_body: { size: 9, text: %s }, req_headers: [["Host", "a"]] });
      $("#race-load").click(); done($("#race-req").value);""" % json.dumps(body))
    r = race(api, wire.port, text)
    assert r.status_code == 200 and r.json()["group_size"] == 1
    assert [q.partition(b"\r\n\r\n")[2] for q in wire.requests] == [body.encode()]


# -- uitools-8: the hex view of an HTTP/2 race -------------------------------------------------------------
def test_the_hex_view_of_an_http2_race_shows_the_bytes_sent(api, h2server):
    r = race(api, h2server.port, "POST /b HTTP/1.1\nHost: a\nX: ş\n\nü=ş", tls=True, sync_mode="single-packet").json()
    assert h2server.bodies[b"/b"] == "ü=ş".encode()
    assert r["sent_request"].encode("latin-1").endswith("x: ş\r\n\r\nü=ş".encode())
    assert r["sent_request_hex"] == raw.hexdump(r["sent_request"].encode("latin-1"))
    out = _page("""const d = { group_size: 1, sent_request: %s, sent_request_hex: "" };
      done([raceSentOf(d, 0, false)[1], raceSentOf({ ...d, sent_request: "\\xfc" }, 0, false)[1]]);"""
                % json.dumps(r["sent_request"]))
    assert out[0].endswith("ü=ş") and out[1] == "\xfc"


# -- intruder-1: a race answer that stops before its end ---------------------------------------------------
@pytest.mark.parametrize("head,tail", [("Content-Length: 20\r\n\r\n", b"0123456789"), ("Transfer-Encoding: chunked\r\n\r\n", b"5\r\nab"),
                                       ("X: 1\r\n", b"")])
def test_an_unfinished_race_answer_is_no_winner(serve, head, tail):
    def handler(c, n):
        read_head(c)
        if n == 0:
            c.sendall((HEAD + head).encode() + tail)
            wait_open(c)
        else:
            c.sendall((HEAD + "Content-Length: 20\r\n\r\n").encode() + b"0123456789" * 2)
    out = raw.race_last_byte(host="127.0.0.1", port=serve(handler), use_tls=False, payload=b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
                             count=4, read_idle=0.3, prefix_delay_ms=0, timeout=5)
    cut = [r for r in out["results"] if r["error"]]
    assert len(cut) == 1 and cut[0]["error"].startswith("response truncated") and resp(cut[0])
    assert not any(r["distinct"] for r in out["results"])


def test_an_answer_without_a_length_is_no_unfinished_one(serve):
    port, _ = answers(serve, (HEAD + "\r\nabc").encode(), wait_open)
    row = raw.race_last_byte(host="127.0.0.1", port=port, use_tls=False, payload=b"GET / HTTP/1.1\r\n\r\n", read_idle=0.2,
                             prefix_delay_ms=0, timeout=5)["results"][0]
    assert row["error"] is None and row["status"] == 200


# -- desk-4: the client certificate is the proxy's ---------------------------------------------------------
def test_the_certificate_field_says_that_the_tools_do_not_use_it():
    out = _page("""const en = t("nw.cert"); setLang("tr"); done([en, t("nw.cert")]);""")
    assert "proxy only" in out[0] and "yalnız proxy" in out[1]
