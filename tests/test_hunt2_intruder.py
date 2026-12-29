"""Second hunt, Intruder and session handling: bytes of payloads and of rewritten requests, session rules, the cookie
jar, the per-host rate, response times, and what an attack leaves behind when it is cancelled."""
from __future__ import annotations

import asyncio
import socket
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from blackwall import config, db, mcp_server, payloads, project, ratelimit, recon, session
from blackwall.mcp_tools import engine as mcp_engine
from blackwall.web import intruder_routes, repeater_routes, tool_routes
from test_hunt_cross import empty_project  # noqa: F401
from test_hunt_send import _attack, _resp, _rule, _send, cfg  # noqa: F401
from test_hunt_ui import _page
from test_tool_options import _cookie_of

GET = "GET /t?x=§1§ HTTP/1.1\nHost: h\n\n"
POST = "POST /t HTTP/1.1\nHost: h\n\nq=§1§"


def _until(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if (got := cond()):
            return got
        time.sleep(0.01)
    raise AssertionError("timed out")


def _status(api, jid):
    return api.get(f"/api/intruder/status/{jid}").json()


def _finished(api, jid):
    return _until(lambda: (s := _status(api, jid)).get("finished") and s)


def _body(raw: bytes) -> bytes:
    return raw.split(b"\r\n\r\n", 1)[1]


def _macro(wire, *extracts, path="/login"):
    conn = db.connect()
    try:
        return db.macro_save(conn, session.normalize_macro({"name": "m", "steps": [
            {"scheme": "http", "host": "127.0.0.1", "port": wire.port, "request_text": f"GET {path} HTTP/1.1\nHost: h\n\n",
             "extracts": [{"name": n, "regex": r} for n, r in extracts]}]}))
    finally:
        conn.close()


@pytest.fixture
def gate():
    """A target that answers only after ``gate.open``; ``gate.hits`` counts what reached it."""
    class Gate:
        def __init__(self):
            import socketserver
            self.open, self.hits, self.lock = threading.Event(), 0, threading.Lock()
            me = self

            class H(socketserver.BaseRequestHandler):
                def handle(self):
                    if not self.request.recv(65536):
                        return
                    with me.lock:
                        me.hits += 1
                    me.open.wait(20)
                    self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            socketserver.ThreadingTCPServer.daemon_threads = True
            self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
            self.port = self.srv.server_address[1]
            threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    g = Gate()
    yield g
    g.open.set()
    g.srv.shutdown()
    g.srv.server_close()


# -- session-0: a rule for no tool ------------------------------------------------------------------------------------
def test_a_rule_without_tools_applies_to_none():
    assert session.normalize_rule({"tools": []})["tools"] == []
    assert session.normalize_rule({"tools": None})["tools"] == session.normalize_rule({})["tools"] == list(session.TOOLS)


def test_the_rule_form_keeps_the_tools_it_has_no_box_for():
    out = _page("""$("#sr-rows").appendChild(srRow({ enabled: true, name: "r", tools: ["repeater", "intruder", "scanner"], hosts: [],
        macro_id: 1, when: "always", invalid_where: "any", invalid_regex: "", update_params: true }));
      const row = $("#sr-rows").querySelector(".ss-row");
      row.querySelector(".sr-rep").checked = row.querySelector(".sr-intr").checked = false;
      const a = srRules()[0].tools; ssRedraw(); done([a, srRules()[0].tools]);""")
    assert out == [["scanner"], ["scanner"]]


# -- session-1, 4, 5: what a rule changes in a request, and nothing else -------------------------------------------------
PART = (b'--b\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n%s\r\n'
        b'--b\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\n\r\n\x89PNG\xff\xfe\r\n--b--\r\n')
MULTI = [("Content-Type", "multipart/form-data; boundary=b")]


def test_a_binary_upload_gets_the_fresh_token():
    assert session.update_params("/", MULTI, PART % b"OLD", {"csrf": "NEWş"})[1] == PART % "NEWş".encode()
    assert session.fill_request("/", MULTI, PART % b"{{csrf}}", {"csrf": "NEW"})[2] == PART % b"NEW"


@pytest.mark.parametrize("value, sent", [("ab%2Bcd%3D", "ab%2Bcd%3D"), ("a+b=", "a%2Bb%3D"), ("50% off", "50%25%20off")])
def test_an_encoded_value_is_not_encoded_again(value, sent):
    form = [("Content-Type", "application/x-www-form-urlencoded")]
    url, body = session.update_params("/a?token=x&b=1", form, b"b=1&token={{token}}", {"token": value})
    assert (url, body) == (f"/a?token={sent}&b=1", f"b=1&token={sent}".encode())


@pytest.mark.parametrize("before, after", [
    ('{"csrf":"OLD","role":"user","role":"admin","n":1.10,"big":1e999,"t":"ç"}',
     '{"csrf":"N\\"","role":"user","role":"admin","n":1.10,"big":1e999,"t":"ç"}'),
    (' {\n "a" : {"csrf": "inner"} , "csrf" : [1, {"x": "}"}],\t"csrf":null }\n', ' {\n "a" : {"csrf": "inner"} , "csrf" : "N\\"",\t"csrf":"N\\"" }\n'),
    ('{"\\u0063srf":1}', '{"\\u0063srf":"N\\""}'), ('{}', '{}'), ('{"b":1}', '{"b":1}'), ('[{"csrf":1}]', '[{"csrf":1}]'),
    ('{"csrf":1', '{"csrf":1')])
def test_only_the_named_json_values_change(before, after):
    got = session.update_params("/", [("Content-Type", "application/json")], before.encode(), {"csrf": 'N"'})[1]
    assert got == after.encode()


# -- session-3, scope-5: the rate of a host --------------------------------------------------------------------------
@pytest.mark.parametrize("per_host, host, rps", [
    ({"*.x.test": 5, "api.x.test": 1}, "api.x.test", 1), ({"api.x.test": 9, "*.x.test": 5}, "api.x.test", 9),
    ({"*.x.test": 5, "*api*": 2}, "api.x.test", 2), ({"münchen.de": 1}, "xn--mnchen-3ya.de", 1),
    ({"*.münchen.de": 1}, "www.münchen.de", 1), ({"api.x.test.": 1}, "api.x.test", 1),
    ({"api.x.test:443": 1}, "api.x.test", 1), ({"https://api.x.test/v1": 1}, "api.x.test", 1),
    ({"API.x.test": 3, "api.x.test": 2}, "api.x.test", 2), ({"api.x.test": 2, "API.x.test": 3}, "api.x.test", 2),
    ({"10.0.0.0/8": 1}, "10.1.2.3", 1), ({"a.test": 1}, "b.test", 10)])
def test_the_rate_set_for_a_host_counts(per_host, host, rps):
    c = {"rate_limit": ratelimit.normalize({"rps": 10, "per_host": per_host})}
    assert ratelimit.rate_for(host, "intruder", c) == rps


def test_a_rate_for_no_host_is_refused_but_an_old_file_still_loads(api, cfg):  # noqa: F811
    r = api.post("/api/scope", json={"rate_limit": {"rps": 3, "per_host": {"a.test": 1, "a b": 2}}})
    assert r.status_code == 400 and "a b" in r.json()["detail"] and config.load()["rate_limit"]["rps"] != 3
    assert ratelimit.normalize({"per_host": {"a b": 2}})["per_host"] == {"a b": 2}


# -- session-8: slots nobody uses ------------------------------------------------------------------------------------
def test_a_cancelled_job_leaves_no_reserved_slots(cfg, monkeypatch):  # noqa: F811
    config.save(dict(cfg, rate_limit={"enabled": True, "rps": 0.1, "exempt_hosts": [], "per_host": {}}))
    ratelimit.reset()
    clock = [1000.0]
    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=time.sleep))

    async def run():
        jobs = [asyncio.create_task(ratelimit.wait_async("t.test", "intruder")) for _ in range(20)]
        await asyncio.sleep(0.02)
        for j in jobs:
            j.cancel()
        await asyncio.gather(*jobs, return_exceptions=True)
        # one was sent: the next job waits for one slot, not for twenty; and a raised rate counts at once
        clock[0] += 10.01
        first = await asyncio.wait_for(ratelimit.wait_async("t.test", "scanner"), 5)
        config.save(dict(config.load(), rate_limit=dict(config.load()["rate_limit"], rps=100)))
        clock[0] += 0.0101
        return first, await asyncio.wait_for(ratelimit.wait_async("t.test", "scanner"), 5)
    try:
        assert asyncio.run(run()) == (0.0, 0.0)
        assert ratelimit._queue == {}
    finally:
        ratelimit.reset()


def test_a_waiting_request_of_a_cancelled_job_goes_away(cfg):  # noqa: F811
    config.save(dict(cfg, rate_limit={"enabled": True, "rps": 0.1, "exempt_hosts": [], "per_host": {}}))
    ratelimit.reset()
    running = [True]

    async def run():
        assert await ratelimit.wait_async("t.test", "intruder") == 0
        ratelimit.should_send.set(lambda: running[0])
        waiting = asyncio.create_task(ratelimit.wait_async("t.test", "intruder"))
        await asyncio.sleep(0.02)
        running[0] = False
        await asyncio.wait_for(waiting, 5)          # its slot is due in 10 s
    try:
        asyncio.run(run())
    finally:
        ratelimit.reset()


# -- session-6: response times ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("when", ["always", "invalid"])
def test_a_duration_is_the_requests_own(api, wire, cfg, monkeypatch, when):  # noqa: F811
    _rule(cfg, _macro(wire), when=when, invalid_regex="200", invalid_where="status")
    real, perf, wall, slept = session.run_macro, time.perf_counter, time.time, [0.0]

    def slow(*a, **kw):
        slept[0] += 1000.0           # the macro "takes" 1000 s: the clocks jump, nobody waits
        return real(*a, **kw)
    monkeypatch.setattr(session, "run_macro", slow)
    monkeypatch.setattr(time, "perf_counter", lambda: perf() + slept[0])
    monkeypatch.setattr(repeater_routes, "time", SimpleNamespace(time=lambda: wall() + slept[0]))
    row = _attack(api, wire, GET, ["1"])["results"][0]
    took = _send(api, wire)["duration_ms"]
    assert slept[0] == 2000 and row["error"] is None and 0 < row["duration_ms"] < 500_000 and 0 < took < 500_000


def test_a_failed_request_has_its_own_duration_too(api, wire, cfg, monkeypatch):  # noqa: F811
    wire.responses[b"GET /t"] = b"garbage\r\n\r\n"
    _rule(cfg, _macro(wire), when="always")
    macro, perf, wall, waited = session.run_macro, time.perf_counter, time.time, [0.0]

    def slow(*a, **kw):
        waited[0] += 1000.0          # as above: the clocks jump
        return macro(*a, **kw)

    async def slot(host, tool):
        waited[0] += 1000.0
        return 1000.0
    monkeypatch.setattr(session, "run_macro", slow)
    monkeypatch.setattr(ratelimit, "wait_async", slot)
    monkeypatch.setattr(time, "perf_counter", lambda: perf() + waited[0])
    monkeypatch.setattr(repeater_routes, "time", SimpleNamespace(time=lambda: wall() + waited[0]))
    row = _attack(api, wire, GET, ["1"])["results"][0]
    assert waited[0] == 2000 and "RemoteProtocolError" in row["error"] and 0 < row["duration_ms"] < 500_000
    sent = _send(api, wire, "/t")
    assert waited[0] == 3000 and "RemoteProtocolError" in sent["error"] and 0 < sent["duration_ms"] < 500_000


def test_a_request_that_was_never_sent_has_no_duration(api, wire, cfg, monkeypatch):  # noqa: F811
    _rule(cfg, _macro(wire), when="always")

    def refused(*a, **kw):
        raise RuntimeError("macro refused")
    monkeypatch.setattr(session, "run_macro", refused)
    row = _attack(api, wire, GET, ["1"])["results"][0]
    assert "macro refused" in row["error"] and row["duration_ms"] is None and wire.requests == []


def test_a_failed_probe_shows_its_own_time(cfg, monkeypatch):  # noqa: F811
    async def send(client, **kw):
        exc = httpx.ReadTimeout("", request=httpx.Request("GET", kw["url"]))
        exc.bw_elapsed = 7.0         # the call itself took no time at all here
        raise exc
    monkeypatch.setattr(session, "send_async", send)
    job = {"state": "running", "total": 0, "done": 0, "requests": 0, "live": 0,
           **recon.new_probe_fields(["127.0.0.1"], ["http"], False, 1, 0, 1, 5)}
    asyncio.run(recon.probe(job))
    assert "ReadTimeout" in job["rows"][0]["error"] and job["rows"][0]["time_ms"] == 7000.0


def test_the_scanners_compare_the_requests_own_time(monkeypatch):
    async def send(client, **kw):
        req = httpx.Request("GET", "http://a.test/")
        req.extensions.update(bw_elapsed=0.5, bw_rate_wait=0.0)        # the call took longer or shorter: a macro ran
        return httpx.Response(200, request=req), req, "", []
    monkeypatch.setattr(session, "send_async", send)
    job = {"state": "running", "requests": 0}
    assert asyncio.run(tool_routes._sender(job, None, "paramminer", "GET")("http://a.test/", [], b"")).elapsed == 0.5


# -- session-7: internationalised names ------------------------------------------------------------------------------
IDN = "www.xn--iek-1la.example"          # www.çiek.example


def test_a_cookie_of_the_proxy_reaches_an_internationalised_host(api, cfg):  # noqa: F811
    conn = db.connect()
    try:
        db.jar_upsert(conn, {"domain": "www.çiek.example", "name": "old", "value": "1"})       # stored by an older version
        session.jar_store(conn, "www.çiek.example", "/", ["sid=S; Path=/", "dom=D; Domain=çiek.example; Path=/"])
        assert dict(session.jar_cookies_for(conn, IDN, "/")) == {"old": "1", "sid": "S", "dom": "D"}
        assert dict(session.jar_cookies_for(conn, "x.çiek.example", "/")) == {"dom": "D"}
        session.jar_store(conn, IDN, "/", ["old=; Max-Age=0; Path=/"])      # and the server can still delete it
        assert "old" not in dict(session.jar_cookies_for(conn, IDN, "/"))
        assert session.jar_cookies_for(conn, "a b", "/") == []              # no name: matches nothing
    finally:
        conn.close()


@pytest.mark.parametrize("host", ["www.çiek.example", IDN])
@pytest.mark.parametrize("rule", ["www.çiek.example", IDN, "*.çiek.example", "*.xn--iek-1la.example"])
def test_a_rule_host_matches_in_either_spelling(host, rule):
    assert session.host_match(host, [rule]) and not session.host_match("www.ciek.example", [rule])


# -- session-9, 10, 11: the cookie jar --------------------------------------------------------------------------------
@pytest.mark.parametrize("record, kept", [(False, "HAND"), (True, "FRESH")])
def test_a_macro_records_cookies_only_when_the_jar_does(api, wire, cfg, record, kept):  # noqa: F811
    wire.responses[b"GET /login"] = _resp("200 OK", "Set-Cookie: sess=FRESH; Path=/")
    cfg["session"] = session.normalize_settings({"cookie_jar": {"enabled": record},
                                                 "rules": [{"macro_id": _macro(wire), "tools": ["repeater"]}]})
    config.save(cfg)
    api.post("/api/cookies", json={"domain": "127.0.0.1", "name": "sess", "value": "HAND"})
    _send(api, wire)
    assert _cookie_of(wire.requests[-1]) == "sess=FRESH"           # the run's own cookies are used either way
    assert [c["value"] for c in api.get("/api/cookies").json()["cookies"]] == [kept]


@pytest.mark.parametrize("sent, host_only", [({"domain": ".Shop.test"}, 0), ({"domain": "shop.test"}, 1),
                                             ({"domain": ".shop.test", "host_only": True}, 1)])
def test_a_leading_dot_means_the_subdomains_too(api, cfg, sent, host_only):  # noqa: F811
    assert api.post("/api/cookies", json={"name": "sid", "value": "1", **sent}).status_code == 200
    assert [(c["domain"], c["host_only"]) for c in api.get("/api/cookies").json()["cookies"]] == [("shop.test", host_only)]


def test_a_refreshed_cookie_leaves_no_old_one_and_the_rest_alone():
    def merged(cookie, new, **kw):
        return session.merge_cookies([("Cookie", cookie)], new, **kw)[0][1]
    assert merged("flag; sid=OLD; a=1; sid=OLD2; a=2", [("sid", "S"), ("n", "1")]) == "flag; sid=S; a=1; a=2; n=1"
    assert merged("sid=P; sid=Q", [("sid", "S"), ("n", "1")], keep_names={"sid"}) == "sid=P; sid=Q; n=1"
    assert merged("sid=P; flag", [("sid", "S")], keep_existing=True) == "sid=P; flag"


# -- intruder-3, 5: a cancelled attack --------------------------------------------------------------------------------
def test_a_cancelled_attack_still_collects_what_was_sent(api, gate, cfg):  # noqa: F811
    jid = _attack(api, gate, GET, [str(i) for i in range(12)], wait=False, concurrency=4)
    _until(lambda: gate.hits == 4)
    api.post(f"/api/intruder/cancel/{jid}")
    st = _status(api, jid)
    assert (st["state"], st["done"], st["sent"], st["in_flight"], st["finished"]) == ("cancelled", 0, 4, 4, False)
    gate.open.set()
    st = _finished(api, jid)
    assert (st["done"], st["sent"], st["in_flight"], gate.hits) == (4, 4, 0, 4)
    assert all(r["status"] == 200 and r["flow_id"] for r in st["results"])


def test_a_request_without_a_connection_was_not_sent(api, wire, cfg):  # noqa: F811
    st = _attack(api, wire, GET, ["1", "2"])
    assert (st["sent"], st["done"]) == (2, 2)
    with socket.socket() as s:                  # bound, not listening: refuses, and nobody else gets the port
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        st = _attack(api, SimpleNamespace(port=port), GET, ["1", "2"])
        assert all("ConnectError" in r["error"] for r in st["results"])
        assert (st["sent"], st["in_flight"], st["done"]) == (0, 0, 2)
        # the first request did reach the target, only the hop after it did not
        wire.responses[b"GET /t"] = _resp("302 Found", f"Location: http://127.0.0.1:{port}/")
        st = _attack(api, wire, GET, ["1"], follow_redirects=True)
        assert (st["sent"], st["in_flight"], st["done"]) == (1, 0, 1)


def test_the_agent_is_told_how_many_were_sent(api, gate, cfg, monkeypatch):  # noqa: F811
    # hold the cancel back until two requests are on the wire, and let the answers come after it
    monkeypatch.setattr(mcp_engine, "_client", lambda: _McpClient(
        api, before=lambda: _until(lambda: gate.hits >= 2), after=gate.open.set))
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    out = mcp_server.run_intruder(GET, [["1", "2", "3", "4", "5"]], target=f"http://127.0.0.1:{gate.port}",
                                  concurrency=2, max_wait=0, timeout=10)
    assert out["state"] == "cancelled" and gate.hits == 2 and "2 of 5 requests sent" in out["note"]
    assert out["sent"] == out["done"] == len(out["results"]) == 2 and all(r["flow_id"] for r in out["results"])


class _McpClient:
    """The test client as the MCP server's httpx client."""

    def __init__(self, api, before, after):
        self.api, self.before, self.after = api, before, after

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, *a, **kw):
        return self.api.get(*a, **kw)

    def post(self, url, **kw):
        if "/cancel/" not in url:
            return self.api.post(url, **kw)
        self.before()
        r = self.api.post(url, **kw)
        self.after()
        return r


def test_the_table_follows_the_answers_after_a_cancel():
    out = _page("""intr.jobId = "j"; let st = { state: "cancelled", finished: false, in_flight: 2, done: 1, total: 9, results: [{ index: 0 }] };
      engine = (m, u) => u === "/api/intruder/status/j" ? st : undefined;
      const real = setTimeout, next = []; globalThis.setTimeout = (f, ms) => ms === 500 ? next.push(f) : real(f, ms);
      await pollIntruder(); const a = [$("#intr-progress").textContent, $("#intr-start").disabled];
      st = { ...st, finished: true, in_flight: 0, done: 3, results: [{ index: 0 }, { index: 1 }, { index: 2 }] };
      await next[0]();
      done([a, intr.results.length, $("#intr-progress").textContent, next.length]);""")
    assert out == [["cancelled · 1/9 · waiting for the answers to 2 requests already sent", False], 3, "cancelled · 3/9", 1]


def test_a_cancelled_throttled_attack_ends_at_once_and_is_in_history(api, wire, cfg):  # noqa: F811
    jid = _attack(api, wire, GET, [str(i) for i in range(10)], wait=False, concurrency=10, delay_ms=60_000)
    _until(lambda: _status(api, jid)["done"] == 1)
    api.post(f"/api/intruder/cancel/{jid}")
    st = _finished(api, jid)
    assert len(wire.requests) == 1 and st["results"][0]["flow_id"]


# -- intruder-5, life-2: History while the attack runs ------------------------------------------------------------------
def test_a_slow_attack_is_in_history_while_it_runs(api, wire, cfg, monkeypatch):  # noqa: F811
    monkeypatch.setattr(intruder_routes, "INTRUDER_HISTORY_EVERY", 0.05, raising=False)
    jid = _attack(api, wire, GET, ["1", "2"], wait=False, delay_ms=60_000)
    try:
        st = _until(lambda: (s := _status(api, jid))["results"] and s["results"][0].get("flow_id") and s, 5)
        assert st["state"] == "running" and api.get(f"/api/flows/{st['results'][0]['flow_id']}").json()["source"] == "intruder"
    finally:
        api.post(f"/api/intruder/cancel/{jid}")
        _finished(api, jid)


def test_the_last_rows_are_written_when_no_worker_thread_is_left(api, wire, cfg, monkeypatch):  # noqa: F811
    real = asyncio.to_thread

    async def closing(fn, *a, **kw):
        if fn is intruder_routes._intruder_flush:
            raise RuntimeError("cannot schedule new futures after shutdown")
        return await real(fn, *a, **kw)
    monkeypatch.setattr(asyncio, "to_thread", closing)
    assert all(r.get("flow_id") for r in _attack(api, wire, GET, ["1", "2"])["results"])


# -- intruder-4, 7, tools-0: payloads ----------------------------------------------------------------------------------
def _cases(text, attack="sniper", **kw):
    return intruder_routes._intruder_cases(intruder_routes.IntruderStart(request_text=text, attack=attack, **kw))[3]


SKIP = [{"op": "skip-if", "regex": "^#"}]


@pytest.mark.parametrize("kw", [
    {"payload_sets": [["alice", "#x", "bob"], ["pa", "px", "pb"]], "processing": [SKIP]},
    {"payload_specs": [{"items": ["alice", "#x", "bob"], "processing": SKIP}, {"items": ["pa", "px", "pb"]}]}])
def test_a_skipped_pitchfork_payload_takes_its_partner_with_it(kw):
    text = "GET /?u=§a§&p=§b§ HTTP/1.1\nHost: h\n\n"
    assert _cases(text, "pitchfork", **kw) == [["alice", "pa"], ["bob", "pb"]]
    assert ["bob", "px"] in _cases(text, "cluster", **kw) and len(_cases(text, "cluster", **kw)) == 6


def _rules(*names):
    return [{"op": "transform", "name": n} for n in names]


@pytest.mark.parametrize("rules, payload, want", [
    (_rules("hex-decode", "base64-encode"), "ff", "/w=="), (_rules("hex-decode", "url-encode"), "c0ae", "%C0%AE"),
    (_rules("hex-decode", "md5"), "ff", "00594fd4f42ba43fc1ca0427a0576295"),
    ([*_rules("hex-decode"), {"op": "url-encode-all"}], "ff41", "%FF%41"),
    ([*_rules("hex-decode"), {"op": "prefix", "value": "ş"}, {"op": "suffix", "value": "!"}, *_rules("hex-encode")], "ff", "c59fff21"),
    ([*_rules("base64-decode"), {"op": "upper"}], "xZ9h", "ŞA")])
def test_payload_rules_pass_bytes_on(rules, payload, want):
    assert payloads.process_one(payload, rules) == want


def test_a_binary_payload_goes_out_as_its_bytes_in_the_body(api, wire, cfg):  # noqa: F811
    st = _attack(api, wire, POST, ["c0ae", "41"], processing=[_rules("hex-decode")])
    assert [_body(r) for r in wire.requests] == [b"q=\xc0\xae", b"q=A"] and st["done"] == 2


@pytest.mark.parametrize("text, rules", [
    (GET, _rules("hex-decode")), ("POST /§a§ HTTP/1.1\nHost: h\n\nq=§b§", _rules("hex-decode")),
    ("POST / HTTP/1.1\nHost: h\n\n{{hex:§aa§}}", _rules("hex-decode")),
    (POST, [*_rules("hex-decode"), {"op": "upper"}]), (POST, _rules("hex-decode", "html-encode"))])
def test_a_binary_payload_is_refused_where_it_cannot_go(api, wire, cfg, text, rules):  # noqa: F811
    r = api.post("/api/intruder/start", json={"request_text": text, "scheme": "http", "host": "127.0.0.1", "port": wire.port,
                                              "payload_sets": [["c0ae"]], "processing": [rules]})
    assert r.status_code == 400 and "c0 ae" in r.json()["detail"] and wire.requests == []


def test_a_crlf_in_a_body_payload_is_sent_as_written(api, wire, cfg):  # noqa: F811
    lst = ["a\r\nb", "a\rb", "a\nb", "{{hex:41\r\n42}}\r\n"]
    st = _attack(api, wire, POST, lst)
    assert [_body(r) for r in wire.requests] == [b"q=a\r\nb", b"q=a\rb", b"q=a\nb", b"q=AB\r\n"]
    assert [r["payloads"][0] for r in st["results"]] == lst
    # the template's own line ends keep their rule: LF as typed, CRLF in multipart
    wire.requests.clear()
    _attack(api, wire, "POST / HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n--b\r\nX: 1\r\n\r\n§v§\r\n--b--",
            ["1\r\n2"])
    assert _body(wire.requests[0]) == b"--b\r\nX: 1\r\n\r\n1\r\n2\r\n--b--"


def test_a_crlf_in_a_race_payload_is_sent_as_written(api, wire, cfg):  # noqa: F811
    r = api.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, "request": POST, "prefix_delay_ms": 0,
                                        "payloads": ["a\r\nb", "a\nb", "c"]})
    assert r.status_code == 200, r.text
    assert sorted(_body(x) for x in wire.requests) == [b"q=a\nb", b"q=a\r\nb", b"q=c"]


# -- intruder-6: memory ------------------------------------------------------------------------------------------------
def test_old_responses_make_room_for_new_ones(api, wire, cfg, monkeypatch):  # noqa: F811
    monkeypatch.setattr(intruder_routes, "INTRUDER_JOBS", jobs := {})
    monkeypatch.setattr(intruder_routes, "MAX_KEPT_BYTES", 60_000, raising=False)
    wire.responses[b"GET /t"] = _resp("200 OK", body=b"x" * 20_000)
    result = lambda jid, i=0: api.get(f"/api/intruder/result/{jid}/{i}").json()["response"]  # noqa: E731
    one = _attack(api, wire, GET, ["1", "2"], wait=False)
    fid = _finished(api, one)["results"][0]["flow_id"]
    assert result(one).endswith("xxx")
    two = _attack(api, wire, GET, ["1", "2", "3", "4"], wait=False, save_history=False)
    _finished(api, two)
    assert f"request {fid})" in result(one) and "no longer kept" in result(one)
    assert result(two).endswith("xxx") and "no longer kept" in result(two, 3)      # larger than the limit by itself
    assert sum(len(t) for j in jobs.values() for t in j["responses"].values()) <= 60_000
    assert len(_status(api, two)["results"]) == 4


def test_a_project_switch_drops_the_old_responses(api, wire, cfg, empty_project):  # noqa: F811
    jid = _attack(api, wire, GET, ["1"], wait=False)
    _finished(api, jid)
    assert api.post("/api/project/new", json={}).status_code == 200
    got = api.get(f"/api/intruder/result/{jid}/0").json()
    assert "project was changed" in got["response"] and got["request"] == ""
    assert "flow_id" not in _status(api, jid)["results"][0]


def test_a_new_project_whose_settings_were_not_saved_drops_them_too(api, wire, cfg, monkeypatch):  # noqa: F811
    jid = _attack(api, wire, GET, ["1"], wait=False)
    _finished(api, jid)

    def cleared(keep_config):
        raise config.NotSaved("disk full")      # raised after the data was cleared
    monkeypatch.setattr(project, "new_project", cleared)
    assert api.post("/api/project/new", json={}).status_code == 500
    assert "project was changed" in api.get(f"/api/intruder/result/{jid}/0").json()["response"]
    assert "flow_id" not in _status(api, jid)["results"][0]


def test_the_intruder_screen_is_empty_after_a_project_switch():
    out = _page("""Object.assign(intr, { jobId: "j", results: [{ index: 0 }], selIdx: 0, detail: { request: "R", response: "S" } });
      intrProgress({ state: "done", done: 1, total: 1 }); intrDetail(); await projectChanged();
      done([intr.jobId, intr.results, intr.detail, $("#intr-detail").textContent, $("#intr-progress").textContent]);""")
    assert out == [None, [], None, "", ""]


# -- intruder-9: the request line ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("text", ["GET /a §HTTP/1.1§\nHost: h\n\n", "GET /a HTTP/§1.1§\nHost: h\n\n"])
def test_a_version_that_cannot_be_sent_fails_the_row(api, wire, cfg, text):  # noqa: F811
    full = "§H" in text
    rows = _attack(api, wire, text, ["HTTP/1.0", "HTTP/1.1"] if full else ["1.0", "1.1"])["results"]
    assert "HTTP/1.0" in rows[0]["error"] and "not sent" in rows[0]["error"] and rows[1]["status"] == 200
    assert len(wire.requests) == 1


@pytest.mark.parametrize("version", ["2", "2.0"])
def test_http2_is_not_reported_as_tested_over_http1(api, wire, cfg, version):  # noqa: F811
    text = "GET /a HTTP/§1.1§\nHost: h\n\n"
    row = _attack(api, wire, text, [version])["results"][0]
    assert f"HTTP/{version}" in row["error"] and "not sent" in row["error"] and wire.requests == []
    row = _attack(api, wire, text, [version], http2=True)["results"][0]         # plain http: nothing to negotiate it with
    assert f"went out as HTTP/1.1, not as written (HTTP/{version})" in row["error"] and len(wire.requests) == 1
    # a fixed line keeps working as it is typed
    assert _attack(api, wire, "GET /§a§ HTTP/2\nHost: h\n\n", ["1"])["results"][0]["error"] is None


def test_http1_is_not_reported_as_tested_over_http2(api, h2server, cfg):  # noqa: F811
    rows = _attack(api, h2server, "GET /a HTTP/§1.1§\nHost: h\n\n", ["1.1", "2", "1.0"], scheme="https", http2=True)["results"]
    assert "went out as HTTP/2, not as written (HTTP/1.1)" in rows[0]["error"]
    assert (rows[1]["status"], rows[1]["error"]) == (200, None) and "not sent" in rows[2]["error"]
    assert len(h2server.requests) == 2


def test_a_method_in_another_case_is_not_reported_as_tested(api, wire, cfg):  # noqa: F811
    rows = _attack(api, wire, "§GET§ /a HTTP/1.1\nHost: h\n\n", ["gEt", "GET"])["results"]
    assert wire.requests[0].startswith(b"gEt ") and rows[0]["error"] is None and rows[1]["error"] is None
    # a fixed line keeps working as it is typed
    assert _attack(api, wire, "get /§a§ HTTP/1.0\nHost: h\n\n", ["1"])["results"][0]["error"] is None


# -- intruder-10, 11 -----------------------------------------------------------------------------------------------------
def test_recursive_grep_tells_a_failed_request_from_a_no_match(api, wire, cfg):  # noqa: F811
    wire.responses[b"GET /t?x=0"] = _resp("200 OK", body=b"next=1")
    wire.responses[b"GET /t?x=1"] = b"garbage\r\n\r\n"
    spec = [{"type": "recursive", "regex": r"next=(\w+)", "initial": "0", "count": 5}]
    st = _attack(api, wire, GET, [], payload_specs=spec)
    assert st["stopped"].startswith("request 1 failed: ") and st["results"][-1]["error"] in st["stopped"] and st["total"] == 2
    wire.responses[b"GET /t?x=1"] = _resp("200 OK", body=b"end")
    assert _attack(api, wire, GET, [], payload_specs=spec)["stopped"].startswith("no match for the recursive grep")


def test_spaces_in_a_search_string_count(api, wire, cfg):  # noqa: F811
    wire.responses[b"GET /t"] = _resp("200 OK", body=b"nonadmin")
    st = _attack(api, wire, GET, ["1"], grep=[" admin", "admin", " ", "", "min\r"])
    assert st["grep_terms"] == [" admin", "admin", "min"] and st["results"][0]["grep"] == [False, True, True]
    assert _page("""done([grepLabel(" admin"), grepLabel("a b")]);""") == ["␣admin", "a b"]


def test_a_job_whose_task_is_ended_from_outside_does_not_stay_running(monkeypatch):
    """It said "running" for good then: polled forever, and one of the agent's job slots was gone."""
    import asyncio
    from blackwall.web import intruder_routes

    async def attack(job_id):
        await asyncio.sleep(60)
    monkeypatch.setattr(intruder_routes, "_attack", attack)
    job = {"state": "running", "finished": False, "stopped": None}
    monkeypatch.setitem(intruder_routes.INTRUDER_JOBS, "ended", job)

    async def main():
        task = asyncio.create_task(intruder_routes._run_intruder("ended"))
        await asyncio.sleep(0)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert task.cancelled()
    asyncio.run(main())
    assert job["state"] == "cancelled" and job["finished"] is True
