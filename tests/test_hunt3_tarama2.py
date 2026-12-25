"""Third hunt, leads of the interrupted second sweep: the proxy's HTTP/2 side, project switches, exports, the scanners,
sessions and the agent's limits."""
from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import ssl
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

import h2.config
import h2.connection
import h2.events
import httpx
import pytest
from conftest import _self_signed
from test_hunt2_proxy import OK, Origin, bw, conn, make, mlog, rows, settings  # noqa: F401 - fixtures
from test_hunt_ui import _page

from blackwall import (
    active, addon, agentpolicy, cdp, config, db, domscan, hunt_agent, jscrawl, mcpclient, netcfg, project, proof, raw, session,
)
from blackwall.mcp_tools import engine
from blackwall.web import oast_routes, project_routes, raw_routes, scan_routes


# -- the proxy -------------------------------------------------------------------------------------------------------
def test_split_http2_cookies_are_stored_as_one_header(bw, conn):  # noqa: F811
    split = [(b"cookie", b"sid=1"), (b"accept", b"*/*"), (b"cookie", b"theme=dark")]
    f = make(split, h2=b"h.test")
    bw._store(f)
    stored = json.loads(rows(conn, "/p")[-1]["req_headers"])
    assert stored == [["cookie", "sid=1; theme=dark"], ["accept", "*/*"]]
    assert len(f.request.headers.get_all("cookie")) == 2            # the message on the wire is not touched
    conn.execute("DELETE FROM flows")
    bw._store(make([(b"Host", b"h.test"), *split]))                 # two headers written over HTTP/1.1 stay two
    assert [k for k, _ in json.loads(rows(conn, "/p")[-1]["req_headers"])].count("cookie") == 2


class Tunnel:
    """An HTTP/2 client in a CONNECT tunnel, kept open for several requests."""

    def __init__(self, port: int, target: int) -> None:
        self.target, self.next = target, 1
        sock = socket.create_connection(("127.0.0.1", port), 5)
        sock.settimeout(10)
        sock.sendall(b"CONNECT localhost:%d HTTP/1.1\r\nHost: localhost:%d\r\n\r\n" % (target, target))
        assert b" 200 " in sock.recv(65536)
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        self.sock = ctx.wrap_socket(sock, server_hostname="localhost")
        self.c = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8"))
        self.c.initiate_connection()

    def ask(self, path: str, body: bytes = b"") -> str:
        sid, self.next = self.next, self.next + 2
        self.c.send_headers(sid, [(":method", "POST" if body else "GET"), (":scheme", "https"),
                                  (":authority", f"localhost:{self.target}"), (":path", path)], end_stream=not body)
        if body:
            self.c.send_data(sid, body, end_stream=True)
        status = ""
        while True:
            self.sock.sendall(self.c.data_to_send())
            data = self.sock.recv(65536)
            assert data, status
            for ev in self.c.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    status = dict(ev.headers)[":status"]
                elif isinstance(ev, h2.events.StreamEnded):
                    return status


class Framed(Origin):
    """Answers once the request is complete by its own framing; ``seen``: (head, body)."""

    def _one(self, c) -> None:
        try:
            c = self.tls.wrap_socket(c, server_side=True)
        except OSError:
            return
        with c:
            data = b""
            while b"\r\n\r\n" not in data:
                data += c.recv(65536)
            head, _, body = data.partition(b"\r\n\r\n")
            low = head.lower()
            size = int(low.split(b"content-length: ")[1].split(b"\r\n")[0]) if b"content-length: " in low else 0
            while len(body) < size or (b"chunked" in low and not body.endswith(b"0\r\n\r\n")):
                body += c.recv(65536)
            self.seen.append((head, body))
            c.sendall(OK.replace(b"\r\n\r\n", b"\r\nConnection: close\r\n\r\n"))


@pytest.fixture
def tls(tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*_self_signed(tmp_path))
    return ctx


def _trusting(proxy, o, settings) -> None:  # noqa: F811
    """The test server's certificate is accepted (the proxy looks at that setting once a second)."""
    settings(scope_enabled=False, network=dict(config.load()["network"], passthrough=[], verify_upstream_tls=False))
    end = time.monotonic() + 10
    while time.monotonic() < end:           # (a connection that is open when the setting is taken is closed)
        with contextlib.suppress(AssertionError, OSError):
            if Tunnel(proxy, o.port).ask("/ready") == "200":
                break
        time.sleep(0.05)
    o.seen.clear()


def test_an_http2_body_without_a_length_reaches_an_http1_server(proxy, tls, conn, settings):  # noqa: F811
    o = Framed({})
    o.tls = tls
    _trusting(proxy, o, settings)
    try:
        assert Tunnel(proxy, o.port).ask("/up", b"hello=world") == "200"
        assert o.seen[0][1] == b"hello=world" and b"content-length: 11" in o.seen[0][0].lower()
        row = rows(conn, "/up")[0]                                  # History keeps what the client sent
        assert row["req_body"] == b"hello=world" and "length" not in row["req_headers"].lower()
    finally:
        o.sock.close()


def test_a_target_that_comes_back_is_reached_over_the_open_connection(proxy, tls, settings):  # noqa: F811
    o = Framed({})
    o.tls = tls
    _trusting(proxy, o, settings)
    port = o.port
    held = socket.socket()                              # the port stays ours while nothing listens there
    held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    o.sock.shutdown(socket.SHUT_RDWR)
    o.sock.close()
    held.bind(("127.0.0.1", port))
    try:
        t = Tunnel(proxy, port)
        assert t.ask("/down") == "502"
        held.listen()
        o.sock = held
        threading.Thread(target=o._serve, daemon=True).start()
        assert t.ask("/up2") == "200"
    finally:
        held.close()


def test_a_new_way_out_closes_the_open_client_connections(monkeypatch):
    closed = []
    handler = SimpleNamespace(client="c", transports={"c": SimpleNamespace(writer=SimpleNamespace(
        close=lambda: closed.append(1)))})
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.conn, a._running, a.tunnels = None, True, {}
    live = SimpleNamespace(mode=["regular"], upstream_auth=None, client_certs=None, ssl_insecure=False, listen_host="",
                           listen_port=1)
    live.update = lambda **k: live.__dict__.update(k)
    monkeypatch.setattr(addon, "ctx", SimpleNamespace(
        log=SimpleNamespace(warn=print), options=live,
        master=SimpleNamespace(addons=SimpleNamespace(get=lambda n: SimpleNamespace(connections={1: handler})))))
    monkeypatch.setattr(a, "_write_network_status", lambda e: None)
    monkeypatch.setattr(a, "_listen_errors", lambda: [])
    monkeypatch.setattr(a, "_tell_lost", lambda: None)
    base = netcfg.normalize_settings({})
    steps = [base, {**base, "passthrough": ["pinned.test"]}, {**base, "upstream": "http://127.0.0.1:9"}]
    monkeypatch.setattr(addon.config, "load", lambda: {"network": steps[0]})
    seen = []

    async def sleep(_s):
        seen.append(len(closed))
        steps.pop(0)
        a._running = bool(steps)
    monkeypatch.setattr(addon.asyncio, "sleep", sleep)
    asyncio.run(a._network_loop())
    assert seen == [0, 0, 1]


# -- projects, exports, settings -------------------------------------------------------------------------------------
@pytest.fixture
def pdir(tmp_path, monkeypatch, settings):  # noqa: F811
    db.init_db()
    monkeypatch.setattr(project, "PROJECT_DIR", tmp_path / "projects")
    project.PROJECT_DIR.mkdir()
    return project.PROJECT_DIR


def _policy(method: str) -> dict:
    now = json.loads(json.dumps(config.load()["agent_policy"]))
    now["approval"]["unsafe_methods"] = method
    return now


def test_an_agent_rule_saved_while_a_project_opens_stays(pdir, monkeypatch):
    config.update(lambda c: {**c, "agent_policy": _policy("ask")})
    project.save("p")
    clear = project.clear_all

    def meanwhile(*a, **k):
        config.update(lambda c: {**c, "agent_policy": _policy("deny")})
        return clear(*a, **k)
    monkeypatch.setattr(project, "clear_all", meanwhile)
    project.open_project("p")
    assert config.load()["agent_policy"]["approval"]["unsafe_methods"] == "deny"


def test_an_open_that_fails_gives_the_settings_back(pdir, monkeypatch):
    config.update(lambda c: {**c, "allowed_hosts": ["in-file.test"]})
    project.save("p")
    config.update(lambda c: {**c, "allowed_hosts": ["live.test"]})

    def full(_conn):
        raise project.sqlite3.OperationalError("disk full")
    monkeypatch.setattr(project, "_commit_switch", full)
    with pytest.raises(ValueError):
        project.open_project("p")
    assert config.load()["allowed_hosts"] == ["live.test"]


def test_a_file_with_another_name_can_be_opened_and_deleted(pdir):
    project.save("acme")
    data = (pdir / "acme.bwproj").read_bytes()
    for name in ("acme (1)", " acme"):
        (pdir / f"{name}.bwproj").write_bytes(data)
        assert project.open_project(name)["name"] == name
        project.delete(name)
        assert [p["name"] for p in project.list_projects()] == ["acme"]
    (pdir / "gone.bwproj").symlink_to(pdir / "nothing")
    (pdir / "dir.bwproj").mkdir()
    assert [p["name"] for p in project.list_projects()] == ["acme"]
    for bad in ("../acme", "x/y", "müşteri"):
        with pytest.raises(ValueError):
            project._path(bad)


@pytest.mark.parametrize("when", ["0001-01-01T00:00:00+02:00", "9999-12-31T23:59:59-05:00"])
def test_a_date_at_the_edge_does_not_break_the_har_export(when):
    ts = project.datetime.fromisoformat(when).timestamp()
    assert project._iso(ts)[:4] == "1970"


def test_two_exports_of_one_second_do_not_share_a_file(api, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "config.json")
    monkeypatch.setattr(project_routes.time, "strftime", lambda f: "20260101-000000")
    inner = []

    def history(kind, host=None):
        yield b"first "
        if not inner:
            inner.append(None)
            inner[0] = api.post("/api/export/save", json={"kind": "json"})
        yield b"last"
    monkeypatch.setattr(project_routes, "_export_history", history)
    outer = api.post("/api/export/save", json={"kind": "har"})
    again = api.post("/api/export/save", json={"kind": "har"})
    files = [r.json()["path"] for r in (outer, inner[0], again)]
    assert len(set(files)) == 3
    assert [project.Path(f).read_bytes() for f in files] == [b"first last"] * 3
    assert len(list((tmp_path / "exports").iterdir())) == 3         # no .part left


def test_the_report_says_that_a_body_is_binary(conn):  # noqa: F811
    fid = db.insert_flow(conn, source="proxy", method="POST", scheme="http", host="h.test", port=80, path="/b",
                         url="http://h.test/b", http_version="HTTP/1.1", req_headers=[], req_body=b"\xff\xfe\x00",
                         status_code=200, reason="OK", resp_headers=[], resp_body=b"\xff\x00\x01\x02")
    req, resp = project._flow_excerpt(conn, fid)
    assert req.endswith("[binary body, 3 bytes]") and resp.endswith("[binary body, 4 bytes]")


def test_the_path_of_a_missing_client_certificate_is_kept(tmp_path):
    cert = tmp_path / "me.pem"
    got = netcfg.normalize_settings({"client_cert": str(cert)})
    assert got["client_cert"] == str(cert) and netcfg.mitm_options(got)["client_certs"] is None
    cert.write_text("x")
    assert netcfg.mitm_options(got)["client_certs"] == str(cert)


def test_a_ui_host_written_with_a_port_is_the_same_name(tmp_path):
    import os
    import subprocess
    import sys
    env = {**os.environ, "BLACKWALL_UI_HOSTS": "bw.lan:8000, fd00::5"}
    code = ("from blackwall import security; from blackwall.web import app; "
            "print([security.host_allowed(h, app._UI_HOSTS) for h in ('bw.lan:8000', '[fd00::5]:8000', 'evil.lan', '')])")
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "[True, True, False, False]", out.stderr[-500:]


# -- the active scanner ----------------------------------------------------------------------------------------------
def test_dom_scan_requests_are_no_scan_bases(conn):  # noqa: F811
    for source, path in (("proxy", "/item?id=5"), ("dom-scan", "/item?id=5&q=canary")):
        db.insert_flow(conn, source=source, method="GET", scheme="http", host="bases.test", port=80, path=path,
                       url=f"http://bases.test{path}", http_version="HTTP/1.1", req_headers=[], req_body=b"",
                       status_code=200, reason="OK", resp_headers=[], resp_body=b"")
    got = scan_routes._scan_bases(conn, scan_routes.ScanIn(host="bases.test"))
    assert [b.url for _, b in got] == ["http://bases.test/item?id=5"]


def test_the_scanners_browser_marks_its_requests(monkeypatch):
    calls = []

    class Browser:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def new_page(self): return "S"
        def mark(self): return 0
        def wait_event(self, *a): pass
        def call(self, m, p, s=None): return calls.append((m, p)) or {"result": {"value": "x"}}
    monkeypatch.setattr(cdp, "Browser", Browser)
    monkeypatch.setattr(active.time, "sleep", lambda s: None)
    active.render_text("http://t.test/?q={{1*2}}", "http://127.0.0.1:9")
    names = [m for m, _ in calls]
    assert names.index("Network.setExtraHTTPHeaders") < names.index("Page.navigate")
    source = calls[names.index("Network.setExtraHTTPHeaders")][1]["headers"]["X-Blackwall-Source"]
    assert source in addon.TOOL_SOURCES and source in scan_routes._SCAN_SKIP_SOURCES


def _scan(monkeypatch, answer: str, scan_request=None, **more) -> dict:
    async def send_async(client, **kw):
        req = httpx.Request(kw["method"], kw["url"])
        return httpx.Response(200, text=answer, request=req), req, b"", []

    async def two(job, base, send, report, oast_new):
        for _ in range(2):
            await send(base.url, [], b"")
    monkeypatch.setattr(scan_routes.session, "send_async", send_async)
    monkeypatch.setattr(active, "scan_request", scan_request or two)
    job = {"id": "tarama2", "state": "running", "oast": [], "delay_ms": 0, "requests": 0, "blocked": 0, "log": [],
           "found": [], "verify_tls": False, "sleep_s": 0, "requests_done": 0, "oast_wait": 0,
           "scope": {"scope_enabled": True, "allowed_hosts": ["t.test"], "excluded_hosts": []}, **more}
    asyncio.run(scan_routes._run_scan(job, [(1, active.Base("GET", "http://t.test/p?q=1", [], b""))]))
    return job


def test_a_page_longer_than_the_checks_read_is_not_called_tested(monkeypatch):
    job = _scan(monkeypatch, "x" * (active.MAX_TEXT + 1))
    assert job["not_fully_tested"] == 1 and "NOT FULLY TESTED: http://t.test/p?q=1" in job["log"][0]
    assert not _scan(monkeypatch, "x" * active.MAX_TEXT).get("not_fully_tested")


def test_a_callback_that_waits_at_the_oast_server_is_fetched_before_the_scan_ends(monkeypatch):
    waiting = ["hit"]

    class Client:
        def poll(self):
            out = [{"id": x} for x in waiting]
            waiting.clear()
            return out
    rec = {"hits": 0, "protocols": [], "url": "http://a.oast.test"}

    def attribute(full_id, *_a):
        rec["hits"] += 1
        return "n", "note", True
    for k, v in {"client": Client(), "polling": True, "poll": None, "interactions": [], "next_index": 0, "error": None,
                 "normalize": lambda i: {"full_id": i["id"]}}.items():
        monkeypatch.setitem(oast_routes.OAST_STATE, k, v)
    monkeypatch.setattr(oast_routes, "_oast_attribute", attribute)
    monkeypatch.setattr(scan_routes, "_oast_scan_evidence", lambda r: ("1 interaction", "certain"))

    async def scan_request(job, base, send, report, oast_new):
        job["oast"].append({"rec": rec, "note": "ssrf query:q", "url": base.url, "flow_id": 1})
    job = _scan(monkeypatch, "", scan_request)
    assert [f["type"] for f in job["found"]] == ["ssrf"], job["log"]


# -- the DOM scanner -------------------------------------------------------------------------------------------------
def test_a_bound_listener_is_not_a_firm_finding():
    says, confidence = domscan.origin_check("function () { [native code] }")
    assert confidence == "tentative" and "cannot be read" in says
    assert domscan.origin_check("(e) => { x.innerHTML = e.data }")[1] == "firm"


class Site(domscan.DomScanner):
    """A page whose answers are given by ``visit(params) -> (status, sinks, polluted)``; no browser."""

    def __init__(self, visit, checks, script="") -> None:
        self.job = {"state": "running", "checks": checks, "found": [], "log": [], "loads": 0}
        self.visit, self.script, self.timeout, self.found, self.lost = visit, script, 1.0, [], 0
        self.page, self.b, self.seen, self.now = self, SimpleNamespace(), [], {}

    def load(self, url, actions=None, name=None, click=None, wait=0.15):
        self.now = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
        obs = domscan.Obs()
        obs.status, sinks = self.visit(self.now)
        obs.sinks = [{"sink": "innerHTML", "value": v, "stack": ""} for v in sinks]
        self.seen.append(self.now)
        return obs

    def eval(self, expr, **kw):
        if expr == domscan.SCRIPTS_JS:
            return self.script
        if expr == domscan.CLICKABLE_JS:
            return 0
        if "!== undefined" in expr:                                  # which of the probes were set
            return [k[10:-1] for k in self.now if k.startswith("__proto__[bwpp")]
        return None


def test_a_parameter_the_server_refuses_does_not_hide_the_others():
    s = Site(lambda q: (404, []) if "page" in q else (200, [q["q"]] if "q" in q else []), ["url"])
    s.scan("http://t.test/blog")
    assert any(f["source"] == "query:q" for f in s.found), s.found
    s = Site(lambda q: (404, []) if q else (200, []), ["url"])      # a site that refuses every unknown name
    s.scan("http://t.test/blog")
    assert len([q for q in s.seen if q]) == domscan.MAX_PARAM_LOADS and "refuses unknown parameters" in s.job["log"][0]


def test_the_names_that_break_define_property_are_tried_apart():
    def visit(q):
        names = {k[10:-1]: v for k, v in q.items() if k.startswith("__proto__[")}
        return 200, [] if "value" in names else [names[n] for n in ("transport_url",) if n in names]
    s = Site(visit, ["proto"])
    s.scan("http://t.test/p")
    assert any("transport_url" in f["source"] for f in s.found), s.found
    assert any("__proto__[value]" in q for q in s.seen)             # still tried


def test_an_event_stream_does_not_keep_the_crawler_waiting():
    def event(method, **p):
        return {"method": method, "params": p}
    evs = [event("Network.requestWillBeSent", requestId="1", type="EventSource"),
           event("Network.requestWillBeSent", requestId="2", type="Fetch")]
    b = SimpleNamespace(wait_event=lambda *a: None, events_since=lambda mark, s: (evs if mark == 0 else [], 1))
    page = jscrawl._Page(b, "S")
    began = time.monotonic()
    page.settle(0, 0.3, quiet=0.05)
    assert time.monotonic() - began >= 0.29              # the fetch is waited for
    evs.append(event("Network.loadingFinished", requestId="2"))
    began = time.monotonic()
    page.settle(0, 5.0, quiet=0.05)
    assert time.monotonic() - began < 2.5


# -- sessions --------------------------------------------------------------------------------------------------------
def test_a_login_that_keeps_the_session_id_repairs_the_request(monkeypatch, settings):  # noqa: F811
    """The site logs in the session it is given and sets no new cookie."""
    settings(scope_enabled=False)
    db.init_db()
    known = set()

    def site(request: httpx.Request) -> httpx.Response:
        sid = session._cookie_values(list(request.headers.multi_items())).get("sid")
        if request.url.path == "/login":
            known.add(sid)
            return httpx.Response(200, stream=httpx.ByteStream(b"welcome"))
        return httpx.Response(200 if sid in known else 302,
                              stream=httpx.ByteStream(b"hello" if sid in known else b"please log in"))
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(site),
                                                          event_hooks=kw.get("event_hooks") or {}))
    c = db.connect()
    try:
        c.execute("DELETE FROM cookie_jar")
        session.jar_store(c, "keep.test", "/", ["sid=fresh; Path=/", "other=1; Path=/admin"])
    finally:
        c.close()
    macro = session.normalize_macro({"name": "login", "steps": [
        {"scheme": "http", "host": "keep.test", "request_text": "GET /login HTTP/1.1\nHost: keep.test\n\n"}]})
    monkeypatch.setattr(session, "_macro_for", lambda rule: macro)
    monkeypatch.setattr(session, "active_rules", lambda *a: [
        session.normalize_rule({"name": "r", "enabled": True, "when": "invalid", "invalid_regex": "please log in",
                                "macro_id": 1, "tools": ["repeater"], "hosts": ["keep.test"]})])
    with httpx.Client() as client:
        resp, req, _raw, notes = session.send_sync(
            client, tool="repeater", method="GET", url="http://keep.test/me",
            headers=[("Cookie", "sid=expired; theme=dark")], body=None, follow_redirects=False)
    assert resp.text == "hello", notes
    assert session._cookie_values(list(req.headers.multi_items())) == {"sid": "fresh", "theme": "dark"}
    assert any("replaced your sid" in n for n in notes)


# -- Raw -------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("sequential", [False, True])
def test_cancel_during_the_pause_sends_nothing_more(sequential):
    srv = socket.create_server(("127.0.0.1", 0))
    got, first, stop = [], threading.Event(), threading.Event()

    def serve():
        c, _ = srv.accept()
        with c:
            while data := c.recv(65536):
                got.append(data)
                first.set()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    threading.Thread(target=lambda: first.wait(5) and stop.set(), daemon=True).start()
    began = time.monotonic()
    out = raw.send_raw(host="127.0.0.1", port=srv.getsockname()[1], use_tls=False, timeout=5, sequential=sequential,
                       payloads=[b"POST / HTTP/1.1\r\n\r\nrest", b"GET /second HTTP/1.1\r\n\r\n"], pause_ms=8000,
                       stopped=stop.is_set)
    t.join(5)
    srv.close()
    assert b"".join(got) == b"POST / HTTP/1.1\r\n\r\n" and time.monotonic() - began < 5
    assert "cancelled" in out["requests"][0]["send_error"]


def test_a_raw_job_hands_its_cancel_on(monkeypatch):
    asked = []

    def send_raw(stopped=None, **kw):
        asked.append(stopped())
        job["state"] = "cancelled"
        asked.append(stopped())
        return {"requests": []}
    monkeypatch.setattr(raw, "send_raw", send_raw)
    job = {"params": {}, "stop_rx": None, "repeat": 2, "state": "running", "max_seconds": 0, "rows": [], "repeat_delay_ms": 0,
           "stopped": None, "error": None, "check_url": ""}
    monkeypatch.setitem(raw_routes.RAW_JOBS, "t2", job)
    asyncio.run(raw_routes._run_raw_repeat("t2"))
    assert asked == [False, True]


# -- the agent -------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("status,detail", [(429, "Agent budget exceeded: max_duration_s=60"), (401, "This agent token has ended")])
def test_a_refused_agent_is_told_why_and_not_that_the_scope_is_unreadable(monkeypatch, status, detail):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "@scope")
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(
        base_url="http://127.0.0.1:9", transport=httpx.MockTransport(lambda r: httpx.Response(status, json={"detail": detail}))))
    with pytest.raises(RuntimeError, match=detail):
        engine._require_allowed("t.test")
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(
        base_url="http://127.0.0.1:9", transport=httpx.MockTransport(lambda r: httpx.Response(500))))
    with pytest.raises(ValueError, match="fail closed"):
        engine._require_allowed("t.test")


def test_a_proof_stops_when_its_agent_may_send_no_more():
    sent = []
    why = [""]

    def send(row, timeout):
        sent.append(row["id"])
        why[0] = "the agent token has ended (revoked or expired)"
        return {"id": 1, "status_code": 200}
    rp = proof.Replayer({1: {"id": 1}}, send, stopped=lambda: why[0])
    rp.replay(1)
    with pytest.raises(proof.Stop, match="token has ended"):
        rp.replay(1)
    assert sent == [1] and rp.sent_cost == 1


def test_when_an_agent_may_send_no_more(monkeypatch):
    key = "run-tarama2"
    run = agentpolicy.get_run(key, "x")
    try:
        assert agentpolicy.over(key) == ""
        run.started -= 10 ** 6
        assert "time budget" in agentpolicy.over(key)
        run.started = time.time()
        agentpolicy.cancel_jobs(key)
        assert "ended" in agentpolicy.over(key)
    finally:
        agentpolicy.drop_run(key)
        agentpolicy._ended.pop(key, None)


def test_a_hunt_does_not_offer_the_tools_it_refuses(tmp_path):
    pytest.importorskip("claude_agent_sdk")
    args = SimpleNamespace(target="http://t.test/", model="m", max_turns=1, max_usd=None, out=str(tmp_path))
    o = hunt_agent.build_options(args, hunt_agent.Findings(str(tmp_path), hunt_agent.Redactor()), hunt_agent.RunState(),
                                 env={"BLACKWALL_URL": "http://127.0.0.1:1"})
    assert {f"mcp__blackwall__{t}" for t in hunt_agent.HUNT_DROPPED_BLACKWALL_TOOLS} <= set(o.disallowed_tools)
    assert not set(o.disallowed_tools) & set(o.allowed_tools)


def test_a_hunt_waits_for_a_proof_that_still_runs(tmp_path, monkeypatch):
    monkeypatch.setattr(hunt_agent, "PROOF_POLL_S", 0.0)
    f = {"id": 1, "status": "candidate", "title": "t", "proof_result": {"state": "verifying"}}
    answers = [[f], [f], [{**f, "status": "proven", "proof_result": {"passed": True}}]]
    args = SimpleNamespace(target="http://t.test/", out=str(tmp_path), max_minutes=5)
    state = hunt_agent.RunState()
    state.finished = True
    findings = hunt_agent.Findings(str(tmp_path), hunt_agent.Redactor())
    hunt_agent._finish(args, str(tmp_path), time.monotonic(), state, findings, hunt_agent.Redactor(), {"assistant": 1}, False,
                       lambda: answers.pop(0))
    assert json.loads((tmp_path / "result.json").read_text())["findings_proven"] == 1 and not answers
    answers += [[f], [f]]                               # interrupted, or out of time: the report is written at once
    hunt_agent._finish(args, str(tmp_path), time.monotonic(), state, findings, hunt_agent.Redactor(), {"assistant": 1}, True,
                       lambda: answers.pop(0))
    hunt_agent._finish(args, str(tmp_path), time.monotonic() - 301, state, findings, hunt_agent.Redactor(), {"assistant": 1},
                       False, lambda: answers.pop(0))
    assert not answers


# -- MCP discovery ---------------------------------------------------------------------------------------------------
def _discover(monkeypatch, results: dict) -> dict:
    def answer(request: httpx.Request) -> httpx.Response:
        m = json.loads(request.content)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": m.get("id"), "result": results.get(m["method"], {})})

    def send_sync(client, *, method, url, headers, body, **kw):
        req = httpx.Request(method, url, headers=headers, content=body)
        resp = answer(req)
        resp.request = req
        return resp, req, b"", []
    db.init_db()
    monkeypatch.setattr(session, "send_sync", send_sync)
    return mcpclient.discover("http://mcp.test/mcp", [])


@pytest.mark.parametrize("odd", [None, "text", [1], 5])
def test_an_mcp_server_that_answers_oddly_is_reported(monkeypatch, odd):
    out = _discover(monkeypatch, {"initialize": odd, "tools/list": odd, "prompts/list": {"prompts": odd},
                                  "resources/list": {"resources": [None, {"uri": "a"}]}})
    assert out["tools"] == [] and out["prompts"] == [] and out["resources"] == [{"uri": "a"}]
    assert any(e.startswith("initialize: ") for e in out["errors"]) and any(e.startswith("tools/list: ") for e in out["errors"])


def test_mcp_prompts_with_odd_arguments_are_shown():
    out = _page("""const odd = [{ name: "a", arguments: { x: 1 } }, { name: "b", arguments: 5 }, { name: "c", arguments: [null, { name: "k" }] }];
      mcpRender({ tools: [], resources: [], resource_templates: [], prompts: odd });
      done([odd.map((p) => mcpArgs(p).length), mcpSkeleton({ properties: { a: null, b: { type: "integer" } } })]);""")
    assert out == [[0, 0, 1], {"a": "", "b": 0}]


# -- screens ---------------------------------------------------------------------------------------------------------
def test_the_oast_screen_shows_a_session_that_another_window_started():
    out = _page("""engine = (m, u) => u === "/api/oast/status" ? { active: true, polling: true, urls: [], interactions: [], count: 0 } : undefined;
      doc.querySelector(`.tab[data-pane="oast"]`).click(); await new Promise((r) => setTimeout(r, 20));
      done([$("#oast-start").disabled, $("#oast-stop").disabled, !!oast.poll]);""")
    assert out == [True, False, True]


def test_the_findings_search_knows_the_dotted_capital_i():
    out = _page("""const hit = (a, b) => searchFold(a).includes(searchFold(b));
      done([hit("İlginç dosya", "ilginç"), hit("Kapalı", "KAPALI"), hit("SQL INJECTION", "injection"), hit("XSS", "sql")]);""")
    assert out == [True, True, True, False]
