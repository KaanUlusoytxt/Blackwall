"""The shared send path: redirects and their cookies, unusable Location values, header bytes, charsets, macro cookies
and values, the Intruder request line, cancel and end states, History rows of a redirect chain."""
from __future__ import annotations

import asyncio
import socket
import threading
import time

import httpx
import pytest

from blackwall import agentpolicy, config, db, httpsend, netguard, ratelimit, session, tools
from test_tool_options import _cookie_of, _wait


def _resp(status: str, *headers: str, body: bytes = b"") -> bytes:
    head = "\r\n".join([f"HTTP/1.1 {status}", *headers, f"Content-Length: {len(body)}", "Connection: close"])
    return head.encode("latin-1") + b"\r\n\r\n" + body


def _send(api, wire, path="/", headers=(), **kw):
    r = api.post("/api/repeater/send", json={"method": "GET", "url": wire.origin + path,
                                             "headers": [list(h) for h in headers], **kw})
    assert r.status_code == 200, r.text
    return r.json()


def _attack(api, wire, text, payloads, wait=True, **kw):
    r = api.post("/api/intruder/start", json={
        "request_text": text, "scheme": "http", "host": "127.0.0.1", "port": wire.port, "attack": "sniper",
        "payload_sets": [payloads], "concurrency": 1, **kw})
    assert r.status_code == 200, r.text
    return _wait(api, r.json()["job_id"]) if wait else r.json()["job_id"]


@pytest.fixture
def cfg():
    """Default config and an empty jar, restored afterwards."""
    old = config.load()
    db.init_db()            # a test without ``api`` may be the first one of its worker
    conn = db.connect()
    try:
        db.jar_delete(conn)
    finally:
        conn.close()
    yield dict(old)
    config.save(old)


def _rule(cfg, macro_id, **kw):
    cfg["session"] = session.normalize_settings({"rules": [{"macro_id": macro_id, "tools": ["repeater", "intruder"],
                                                            **kw}]})
    config.save(cfg)


def _macro(*steps, follow=False) -> dict:
    return session.normalize_macro({"name": "m", "steps": [
        {"scheme": "http", "host": h, "port": p, "request_text": t, "extracts": x, "follow_redirects": follow}
        for h, p, t, x in steps]})


def _saved(macro) -> int:
    conn = db.connect()
    try:
        return db.macro_save(conn, macro)
    finally:
        conn.close()


# -- 55: cookies on followed redirects ----------------------------------------------------------------------
def test_redirect_keeps_the_cookies_on_the_same_origin(api, wire, cfg):
    wire.responses[b"GET /a"] = _resp("302 Found", "Location: /b", "Set-Cookie: new=1; Path=/")
    wire.responses[b"GET /b"] = _resp("302 Found", "Location: /c", "Set-Cookie: session=T; Path=/",
                                      "Set-Cookie: adm=1; Path=/admin", "Set-Cookie: s=1; Secure")
    f = _send(api, wire, "/a", [("Cookie", "session=S; x=1")], follow_redirects=True)
    assert f["status_code"] == 200
    assert [_cookie_of(r) for r in wire.requests] == ["session=S; x=1", "session=S; x=1; new=1",
                                                      "x=1; new=1; session=T; s=1"]


def test_redirect_drops_a_deleted_cookie(api, wire, cfg):
    wire.responses[b"GET /a"] = _resp("302 Found", "Location: /b", "Set-Cookie: session=; Max-Age=0; Path=/")
    _send(api, wire, "/a", [("Cookie", "session=S; x=1")], follow_redirects=True)
    assert [_cookie_of(r) for r in wire.requests] == ["session=S; x=1", "x=1"]


def test_redirect_never_carries_cookies_to_another_host_or_port(api, wire, cfg):
    from conftest import WireServer
    other = WireServer()
    try:
        for name, origin in (("host", f"http://localhost:{wire.port}"), ("port", other.origin)):
            wire.responses[f"GET /{name} ".encode()] = _resp("302 Found", f"Location: {origin}/x",
                                                             "Set-Cookie: hostonly=1; Path=/x-only")
            _send(api, wire, f"/{name}", [("Cookie", "session=S"), ("Authorization", "Bearer T")],
                  follow_redirects=True)
        for raw in (wire.requests[1], other.requests[0]):
            assert raw.startswith(b"GET /x ") and b"ookie:" not in raw and b"Bearer" not in raw
    finally:
        other.sock.close()


def test_redirect_back_to_the_first_origin_gets_its_cookies_again(api, wire, cfg):
    wire.responses[b"GET /a"] = _resp("302 Found", f"Location: http://localhost:{wire.port}/sso")
    wire.responses[b"GET /sso"] = _resp("302 Found", f"Location: {wire.origin}/done", "Set-Cookie: sso=1")
    _send(api, wire, "/a", [("Cookie", "session=S")], follow_redirects=True)
    assert [_cookie_of(r) for r in wire.requests] == ["session=S", None, "session=S"]


def _hop(start, cookie, rows=()):
    req = httpx.Request("GET", start, headers=[("Cookie", cookie)])
    req.extensions["bw_cookies"] = list(rows)
    return session.HopCookies(req)


def _row(set_cookie, host="a.test", path="/"):
    return {**session.parse_set_cookie(set_cookie, host, path), "updated_at": time.time()}


@pytest.mark.parametrize("url, got", [
    ("https://a.test/x", b"s=1"), ("http://a.test/x", b""), ("https://b.test/x", b""),
    ("https://sub.a.test/", b""), ("https://a.test:8443/", b""), ("https://a.test.evil.test/", b"")])
def test_typed_cookie_stays_on_its_origin(url, got):
    assert _hop("https://a.test/", "s=1").header_for(httpx.URL(url)) == got


def test_typed_cookie_follows_the_https_upgrade():
    assert _hop("http://a.test/", "s=1").header_for(httpx.URL("https://a.test/")) == b"s=1"


@pytest.mark.parametrize("attrs, url, sent", [
    ("; Path=/adm", "https://a.test/adm/x", True), ("; Path=/adm", "https://a.test/admin", False),
    ("; Path=/adm", "https://a.test/", False), ("; Secure", "http://a.test/adm", False),
    ("; Secure", "https://a.test/adm", True), ("; Domain=a.test", "https://sub.a.test/", True),
    ("; Domain=a.test", "https://xa.test/", False), ("", "https://sub.a.test/", False)])
def test_known_cookie_goes_only_where_its_attributes_allow(attrs, url, sent):
    """A jar cookie in the header is judged by its own domain, path and Secure, not carried like a typed one."""
    chain = _hop("https://a.test/adm", "k=1", [_row("k=1" + attrs)])
    assert chain.header_for(httpx.URL(url)) == (b"k=1" if sent else b"")


def test_typed_value_is_kept_over_the_jar_on_the_next_hop():
    chain = _hop("https://a.test/", "s=MINE", [_row("s=JAR")])
    assert chain.header_for(httpx.URL("https://a.test/x")) == b"s=MINE"


def test_macro_login_with_a_redirect_keeps_the_new_session(wire, cfg):
    wire.responses[b"POST /login"] = _resp("302 Found", "Location: /acc", "Set-Cookie: session=GOOD; Path=/")
    res = session.run_macro(_macro(("127.0.0.1", wire.port, "POST /login HTTP/1.1\nHost: h\n\nu=1", []), follow=True))
    assert _cookie_of(wire.requests[1]) == "session=GOOD"
    assert res["ok"] and res["cookies"] == {"session": "GOOD"}


def test_async_path_keeps_cookies_and_the_redirect_limit(wire, cfg):
    wire.responses[b"GET /a"] = _resp("302 Found", "Location: /b")
    wire.responses[b"GET /loop"] = _resp("302 Found", "Location: /loop")

    async def go(path):
        async with httpx.AsyncClient(max_redirects=3) as client:
            return await session.send_async(client, tool="intruder", method="POST", url=wire.origin + path,
                                            headers=[("Cookie", "session=S")], body=b"x", follow_redirects=True)
    resp, *_ = asyncio.run(go("/a"))
    assert resp.status_code == 200 and [r.status_code for r in resp.history] == []
    wire.responses[b"POST /a"] = _resp("307 T", "Location: /b")
    wire.requests.clear()
    resp, _req, _raw, notes = asyncio.run(go("/a"))
    assert [_cookie_of(r) for r in wire.requests] == ["session=S"] * 2
    assert wire.requests[1].startswith(b"POST /b ") and wire.requests[1].endswith(b"\r\n\r\nx")
    assert resp.request.content == b"x" and notes == ["redirects followed: 307 /a -> 200 /b"]
    wire.responses[b"POST /loop"] = wire.responses[b"GET /loop"]
    wire.requests.clear()
    with pytest.raises(httpx.TooManyRedirects):
        asyncio.run(go("/loop"))
    assert len(wire.requests) == 4          # the first request and max_redirects hops


# -- 58: a Location httpx cannot parse ------------------------------------------------------------------------
BAD_LOCATIONS = ["javascript:alert(1)", "data:text/html,x", "mailto:x@y", "https:evil.example", "myapp:callback",
                 "http://evil.example:80:80/", "http://xn--/", "ftp://127.0.0.1/x", "/" + "a" * 70_000,
                 "http://" + "a" * 70 + ".com/", "http://a..b/"]


@pytest.mark.parametrize("follow", [False, True])
@pytest.mark.parametrize("loc", BAD_LOCATIONS, ids=lambda v: v[:20])
def test_unusable_location_keeps_the_response(api, wire, cfg, loc, follow):
    wire.responses[b"GET /go"] = _resp("302 Found", f"Location: {loc}", "Set-Cookie: a=1", body=b"HELLO")
    f = _send(api, wire, "/go", follow_redirects=follow)
    assert (f["status_code"], f["error"], f["resp_body"]["text"]) == (302, None, "HELLO")
    assert ["Location", loc] in [[k.title(), v] for k, v in f["resp_headers"]]
    assert len(wire.requests) == 1
    assert any("not a usable http(s) URL" in n for n in f["session_notes"]) is follow


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.parametrize("why", ["OutOfScope", "ConnectError", "TooManyRedirects"])
def test_repeater_keeps_the_3xx_when_the_next_hop_fails(api, wire, cfg, why):
    loc = {"OutOfScope": f"http://localhost:{wire.port}/x", "ConnectError": f"http://127.0.0.1:{_closed_port()}/x",
           "TooManyRedirects": "/go"}[why]
    config.save(dict(cfg, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    wire.responses[b"GET /go"] = _resp("302 Found", f"Location: {loc}", body=b"HELLO")
    f = _send(api, wire, "/go", follow_redirects=True)
    assert (f["status_code"], f["error"], f["resp_body"]["text"]) == (302, None, "HELLO")
    assert any(f"redirect not completed: {why}" in n for n in f["session_notes"])
    assert len(wire.requests) == (1 if why != "TooManyRedirects" else 1 + netguard.max_redirects())
    assert len(f.get("redirect_flow_ids") or []) == len(wire.requests) - 1


def test_a_macro_step_whose_redirect_fails_is_still_an_error(wire, cfg):
    wire.responses[b"GET /go"] = _resp("302 Found", f"Location: http://127.0.0.1:{_closed_port()}/x")
    res = session.run_macro(_macro(("127.0.0.1", wire.port, "GET /go HTTP/1.1\nHost: h\n\n", []), follow=True))
    assert not res["ok"] and "ConnectError" in res["steps"][0]["error"]


@pytest.mark.parametrize("follow", [False, True])
def test_unusable_location_in_intruder(api, wire, cfg, follow):
    wire.responses[b"GET /go"] = _resp("302 Found", "Location: javascript:alert(1)", body=b"HELLO")
    st = _attack(api, wire, "GET /go?x=§x§ HTTP/1.1\nHost: h\n\n", ["1"], follow_redirects=follow)
    assert [(r["status"], r["error"], r["length"]) for r in st["results"]] == [(302, None, 5)]


def test_exploit_server_delivery_goes_on_after_a_location_that_cannot_be_joined(api, wire, cfg):
    wire.responses[b"POST"] = _resp("302 Found", "Location: http://127.0.0.1:x/")       # httpx.URL.join raises
    r = api.post("/api/poc/exploit-server", json={"server": wire.origin, "html": "<p>x</p>", "action": "DELIVER_TO_VICTIM"})
    assert r.status_code == 200 and r.json()["delivered"]
    assert [q.split(b" ")[1] for q in wire.requests] == [b"/", b"/deliver-to-victim"]


# -- 56 / 57: non-ASCII header values -----------------------------------------------------------------------
def test_non_ascii_header_values_are_sent(api, wire, cfg):
    f = _send(api, wire, "/r", [("X-Name", "é")])
    assert f["error"] is None and b"\r\nX-Name: \xc3\xa9\r\n" in wire.requests[-1]
    _send(api, wire, "/r", [("Cookie", "n=Şehir")])
    sent = "n=Şehir".encode("utf-8")
    assert sent in wire.requests[-1]
    # what History recorded is sent again as the same bytes
    conn = db.connect()
    try:
        row = db.list_flows(conn, limit=1)
        row = db.get_flow(conn, (row["items"] if isinstance(row, dict) else row)[0]["id"])
    finally:
        conn.close()
    _send(api, wire, "/again", row["req_headers"])
    assert sent in wire.requests[-1]
    st = _attack(api, wire, "GET /i HTTP/1.1\nHost: h\nX-Name: §x§\n\n", ["ş", "ÿ"])
    assert [r["error"] for r in st["results"]] == [None, None]
    assert b"X-Name: \xc5\x9f\r\n" in wire.requests[-2] and b"X-Name: \xc3\xbf\r\n" in wire.requests[-1]


def test_non_ascii_value_matches_the_verbatim_path():
    from blackwall import rawrequest
    for v in ("é", "ş", "éş"):
        with httpx.Client() as c:
            req, _ = httpsend.build_request(c, method="GET", url="http://h/", headers=[("Host", "h"), ("X", v)],
                                            body=None)
        assert httpsend.request_wire_bytes(req) == rawrequest.build_wire(f"GET / HTTP/1.1\nHost: h\nX: {v}\n\n")


def test_a_stored_header_keeps_its_bytes_next_to_typed_text(api, wire, cfg):
    """The untouched cookie is not encoded a second time, on the httpx and on the verbatim path."""
    raw = "ad=Çiğdem".encode()
    shown = db.header_text(b"n=\xe9")
    for cookie, sent in ((raw.decode("latin-1"), raw), (raw.decode(), raw), (shown, b"n=\xe9"),
                         (raw.decode("latin-1") + "; z=ş", raw + "; z=ş".encode())):
        for extra in ([], [("Host", "b.test")]):                # two Host headers: verbatim
            for typed in ("€", "İzmir", "Gürkan"):
                f = _send(api, wire, "/r", [("Host", "a.test"), *extra, ("Cookie", cookie), ("X-T", typed)])
                assert f["error"] is None and bool(f.get("verbatim")) == bool(extra)
                assert b"\r\nCookie: " + sent + b"\r\n" in wire.requests[-1]
                assert b"\r\nX-T: " + typed.encode() + b"\r\n" in wire.requests[-1]
                assert ["X-T", typed] in f["req_headers"]           # and History shows it as typed


def test_jar_cookie_of_a_tool_answer_next_to_typed_text(api, wire, cfg):
    cfg["session"] = session.normalize_settings({"cookie_jar": {"enabled": True, "tools": ["repeater"]}})
    config.save(cfg)
    wire.responses[b"GET /set"] = (b"HTTP/1.1 200 OK\r\nSet-Cookie: n=" + "Şehir".encode()
                                   + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    _send(api, wire, "/set", use_jar=True)
    _send(api, wire, "/r", [("Cookie", "t=ş"), ("X-City", "İzmir")], use_jar=True)
    assert "n=Şehir".encode() in wire.requests[-1] and "t=ş".encode() in wire.requests[-1]


def test_agent_still_cannot_send_a_non_ascii_host():
    tok = netguard.agent_ctx.set(True)
    try:
        with httpx.Client() as c, pytest.raises(ValueError, match="non-ASCII Host"):
            httpsend.build_request(c, method="GET", url="http://h/", headers=[("Host", "ａdmin.h")], body=None)
    finally:
        netguard.agent_ctx.reset(tok)


# -- 109: responses a target makes unreadable ------------------------------------------------------------------
@pytest.mark.parametrize("attr", ["Max-Age=" + "9" * 320, "Max-Age=-" + "9" * 320, "Max-Age=" + "9" * 5000,
                                  "Expires=Mon, 01 Jan 0001 00:00:00 -0000"])
def test_absurd_cookie_lifetime(api, wire, cfg, attr):
    wire.responses[b"GET /c"] = _resp("200 OK", f"Set-Cookie: a=1; {attr}", body=b"ok")
    f = _send(api, wire, "/c")
    assert (f["status_code"], f["error"]) == (200, None)


def test_jar_failure_never_costs_the_response(api, wire, cfg, monkeypatch, caplog):
    monkeypatch.setattr(session, "jar_store", lambda *a: 1 / 0)
    wire.responses[b"GET /c"] = _resp("200 OK", "Set-Cookie: a=1", body=b"ok")
    assert _send(api, wire, "/c")["status_code"] == 200
    assert "ZeroDivisionError" in caplog.text


@pytest.mark.parametrize("cs", ["undefined", "hex", "base64", "idna", "punycode", "rot13", "zlib", "nope", "utf-16", "utf-16-le"])
def test_odd_charset_in_intruder(api, wire, cfg, cs):
    wire.responses[b"GET /t"] = _resp("200 OK", f"Content-Type: text/html; charset={cs}", body=b"HELLO!")
    st = _attack(api, wire, "GET /t?x=§x§ HTTP/1.1\nHost: h\n\n", ["1"], grep=["HELLO"])
    row = st["results"][0]
    assert (row["status"], row["error"], row["length"]) == (200, None, 6)
    assert row["grep"] == [cs != "utf-16-le"]        # a real charset is still honoured


def test_every_python_codec_gives_text():
    import encodings.aliases
    for cs in sorted(set(encodings.aliases.aliases.values()) | {"undefined", "idna", "punycode", "unicode_escape",
                                                               "raw_unicode_escape"}):
        for raw in (b"a\xff\x00\\x\\u12 +AB-z", bytes(range(256))):
            resp = httpx.Response(200, headers={"Content-Type": f"text/html; charset={cs}"})
            httpsend._set_body(resp, raw)
            assert isinstance(resp.text, str), cs


# -- 110: values put into urlencoded data -----------------------------------------------------------------------
def test_macro_value_is_encoded_in_form_and_query_only(wire, cfg):
    wire.responses[b"GET /login"] = _resp("200 OK", body=b'name="csrf" value="a+b/=="')
    x = [{"name": "csrf", "regex": 'value="([^"]+)"'}]
    form = "Host: h\nContent-Type: application/x-www-form-urlencoded\nX-C: {{csrf}}\n\ncsrf={{csrf}}&u=1"
    session.run_macro(_macro(
        ("127.0.0.1", wire.port, "GET /login HTTP/1.1\nHost: h\n\n", x),
        ("127.0.0.1", wire.port, "POST /p?t={{csrf}} HTTP/1.1\n" + form, []),
        ("127.0.0.1", wire.port, 'POST /j HTTP/1.1\nHost: h\nContent-Type: application/json\n\n{"c":"{{csrf}}"}', [])))
    post, js = wire.requests[1:]
    assert post.startswith(b"POST /p?t=a%2Bb%2F%3D%3D HTTP/1.1")
    assert post.endswith(b"\r\n\r\ncsrf=a%2Bb%2F%3D%3D&u=1") and b"X-C: a+b/==\r\n" in post
    assert js.endswith(b'{"c":"a+b/=="}')


def test_tool_request_placeholder_is_encoded():
    res = [{"values": {"csrf": "a+b"}, "cookies": {}, "cookie_rows": [], "update_params": False}]
    u, _h, b = session._prepare(config.load(), "repeater", "http://h/x?c={{csrf}}",
                                [("Content-Type", "application/x-www-form-urlencoded")], b"c={{csrf}}", res, [])
    assert (u, b) == ("http://h/x?c=a%2Bb", b"c=a%2Bb")


@pytest.mark.parametrize("text, value, out", [
    ("t={{v}}", "a%2Bb%3D", "t=a%2Bb%3D"),          # taken from a link: encoded already
    ("t={{v}}", "50% off", "t=50%25%20off"), ("{{v}}", "a=1&b=2", "a=1&b=2"), ("t={{w}}", "x", "t={{w}}")])
def test_fill_urlencoded(text, value, out):
    assert session.fill_urlencoded(text, {"v": value}) == out


# -- 111: macro cookies stay where they belong --------------------------------------------------------------------
def test_macro_cookies_do_not_leak_to_another_host(api, wire, cfg):
    wire.responses[b"GET /login"] = _resp("200 OK", "Set-Cookie: sso=SECRET; Path=/login; Secure; HttpOnly",
                                          "Set-Cookie: plain=SECRET2; Path=/")
    mid = _saved(_macro(("localhost", wire.port, "GET /login HTTP/1.1\nHost: h\n\n", []),
                        ("127.0.0.1", wire.port, "GET /cb HTTP/1.1\nHost: h\nCookie: n=1\n\n", []),
                        ("localhost", wire.port, "GET /login/2 HTTP/1.1\nHost: h\n\n", [])))
    _rule(cfg, mid)
    _send(api, wire, "/t")
    login, cb, again, tool = wire.requests
    assert _cookie_of(cb) == "n=1" and _cookie_of(tool) is None
    assert _cookie_of(again) == "sso=SECRET; plain=SECRET2"     # its own host; Secure is fine on this machine


def test_macro_cookies_still_reach_the_same_host_and_domain(api, wire, cfg):
    wire.responses[b"GET /login"] = _resp("200 OK", "Set-Cookie: session=NEW; Path=/")
    _rule(cfg, _saved(_macro(("127.0.0.1", wire.port, "GET /login HTTP/1.1\nHost: h\n\n", []))))
    _send(api, wire, "/t", [("Cookie", "session=OLD; x=1")])
    assert _cookie_of(wire.requests[-1]) == "session=NEW; x=1"
    rows = [_row("d=1; Domain=corp.test", "login.corp.test"), _row("h=1", "login.corp.test")]
    res = [{"values": {}, "cookies": {}, "cookie_rows": rows}]
    _u, h, _b = session._prepare(config.load(), "repeater", "https://api.corp.test/", [], None, res, [])
    assert h == [("Cookie", "d=1")]


@pytest.mark.parametrize("jar", [False, True])
@pytest.mark.parametrize("host, sent", [("app.test", None), ("127.0.0.1", "s=1"), ("localhost", "s=1")])
def test_secure_macro_cookie_over_http_only_on_this_machine(api, wire, cfg, monkeypatch, host, sent, jar):
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: real(
        "127.0.0.1" if h in ("app.test", b"app.test") else h, *a, **k))
    wire.responses[b"GET /login"] = _resp("200 OK", "Set-Cookie: s=1; Secure; Path=/")
    _rule(cfg, _saved(_macro((host, wire.port, "GET /login HTTP/1.1\nHost: h\n\n", []),
                             (host, wire.port, "GET /step2 HTTP/1.1\nHost: h\n\n", []))))
    r = api.post("/api/repeater/send", json={"method": "GET", "url": f"http://{host}:{wire.port}/t", "use_jar": jar})
    assert r.json()["error"] is None and len(wire.requests) == 3
    assert [_cookie_of(q) for q in wire.requests[1:]] == [sent, sent]
    assert ("Secure cookie not sent over plain http: s" in r.json()["session_notes"]) is (sent is None)


def test_no_note_when_the_user_typed_the_secure_cookie():
    res = [{"values": {}, "cookies": {}, "cookie_rows": [_row("s=1; Secure")]}]
    notes: list[str] = []
    _u, h, _b = session._prepare({"session": session.normalize_settings({})}, "repeater", "http://a.test/",
                                 [("Cookie", "s=MINE")], None, res, notes, jar=False)
    assert h == [("Cookie", "s=MINE")] and notes == []


# -- 112: the retry is charged with its redirect hops -----------------------------------------------------------
@pytest.mark.parametrize("follow", [False, True])
def test_retry_charge_covers_the_hops(monkeypatch, follow):
    n = {"charged": 0, "left": 100}

    def charge(_tool):
        if n["left"] <= n["charged"]:
            raise agentpolicy.BudgetExceeded("spent")
        n["charged"] += 1
    audits = []
    monkeypatch.setattr(agentpolicy, "charge_extra", charge)
    monkeypatch.setattr(agentpolicy, "refund_unsent", lambda: n.update(charged=n["charged"] - 1))
    monkeypatch.setattr(agentpolicy, "audit_extra", lambda *a: audits.append(a[2]))
    tok = netguard.agent_ctx.set(True)
    try:
        session._charge_retry(follow)
        want = agentpolicy._hops(follow)
        assert n["charged"] == want and audits == [want]
        n.update(charged=0, left=want - 1)
        with pytest.raises(agentpolicy.BudgetExceeded):
            session._charge_retry(follow)
        assert n["charged"] == 0                             # nothing was sent, nothing stays charged
    finally:
        netguard.agent_ctx.reset(tok)


# -- 119: the whole payload reaches the wire -------------------------------------------------------------------
@pytest.mark.parametrize("payload, wired", [
    ("' OR 1=1--", b"'%20OR%201=1--"), ("a\tb", b"a%09b"), ("x HTTP/1.1", b"x%20HTTP/1.1"), ("end ", b"end%20"),
    ("a\u00a0b", b"a%C2%A0b")])
def test_payload_with_whitespace_in_the_request_line(api, wire, cfg, payload, wired):
    st = _attack(api, wire, "GET /p/§a§?q=1&id=7 HTTP/1.1\nHost: h\n\n", [payload])
    assert st["results"][0]["error"] is None
    assert wire.requests[-1].startswith(b"GET /p/" + wired + b"?q=1&id=7 HTTP/1.1\r\n")
    _attack(api, wire, "GET /?id=7&q=§a§ HTTP/1.1\nHost: h\n\n", [payload])
    assert wire.requests[-1].startswith(b"GET /?id=7&q=" + wired + b" HTTP/1.1\r\n")


@pytest.mark.parametrize("line, want", [
    ("GET /a HTTP/1.1", ("GET", "/a")), ("GET /a", ("GET", "/a")), ("GET /a b", ("GET", "/a%20b")),
    ("GET http://h/a b HTTP/2", ("GET", "http://h/a%20b")), ("OPTIONS * HTTP/1.1", ("OPTIONS", "*"))])
def test_parse_request_line(line, want):
    assert tools.parse_request(line + "\nHost: h\n\n")[:2] == want


def test_repeater_ignores_extra_spaces_around_the_target(api, wire, cfg):
    f = api.post("/api/repeater/send", json={"raw": "GET  /two   HTTP/1.1\nHost: h\n\n", "target": wire.origin}).json()
    assert f["error"] is None and wire.requests[-1].startswith(b"GET /two HTTP/1.1\r\n")


# -- 120: IPv6 literals ----------------------------------------------------------------------------------------
def test_ipv6_literals_get_brackets():
    assert tools.resolve_url("http", "::1", 9, "/") == "http://[::1]:9/"
    assert tools.resolve_url("http", "[::1]", 9, "/") == "http://[::1]:9/"
    assert tools.resolve_url("http", "[::1]:9", 0, "/x") == "http://[::1]:9/x"
    assert tools.resolve_url("https", "::1", 443, "/") == "https://::1/".replace("::1", "[::1]")
    assert tools.clean_host("http://[::1]:9/x") == ("[::1]", 9)
    assert session._target_of("http://[::1]:9/") == "[::1]:9"
    from blackwall.web.intruder_routes import _same_host
    assert _same_host("http://[::1]:9/", "::1") and _same_host("http://[::1]:9/", "[::1]:9")
    assert not _same_host("http://[::2]:9/", "::1")


def test_intruder_reaches_an_ipv6_target(api, cfg):
    from conftest import _free_port
    srv = socket.socket(socket.AF_INET6)
    try:
        srv.bind(("::1", _free_port()))      # not 0: see serve() in test_hunt_raw.py
    except OSError:
        pytest.skip("no IPv6 loopback here")
    srv.listen(1)

    def serve():
        c, _ = srv.accept()
        c.recv(65536)
        c.sendall(_resp("200 OK", body=b"v6"))
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    try:
        r = api.post("/api/intruder/start", json={
            "request_text": "GET /§x§ HTTP/1.1\nHost: h\n\n", "scheme": "http", "host": "::1",
            "port": srv.getsockname()[1], "payload_sets": [["a"]]})
        st = _wait(api, r.json()["job_id"])
        assert [(x["status"], x["error"]) for x in st["results"]] == [(200, None)]
    finally:
        srv.close()


def test_a_bare_ipv6_target_of_a_verbatim_request_gets_brackets(api, cfg, monkeypatch):
    from blackwall.web import repeater_routes
    config.save(dict(cfg, scope_enabled=False))
    monkeypatch.setattr(repeater_routes.rawrequest, "send", lambda *a, **k: b"HTTP/1.1 200 OK\r\n\r\n")
    r = api.post("/api/repeater/send", json={"raw": "GET /p HTTP/1.1\nHost: a\nHost: b\n\n", "target": "::1"})
    assert r.json()["url"] == "https://[::1]/p"


# -- 125: Intruder and requests Repeater sends as written -------------------------------------------------------
def test_intruder_expands_binary_markers(api, wire, cfg):
    _attack(api, wire, "POST /u HTTP/1.1\nHost: h\n\nA{{hex:ff00}}{{b64:Yg==}}§x§", ["z"])
    assert wire.requests[-1].endswith(b"\r\n\r\nA\xff\x00bz")
    assert b"Content-Length: 5\r\n" in wire.requests[-1]


@pytest.mark.parametrize("head, why", [
    ("Host: a\nHost: §x§", "more than one Host"), ("Host: h\nTransfer-Encoding: chunked\nX: §x§", "Transfer-Encoding"),
    ("Host: h\nTransfer-Encoding : §x§", "header line kept as written"), ("Host: h\nno colon §x§", "header line")])
def test_intruder_says_what_it_cannot_send_as_written(api, wire, cfg, head, why):
    st = _attack(api, wire, f"POST /u HTTP/1.1\n{head}\n\n4\nabcd\n0\n\n", ["z"])
    assert why in st["results"][0]["error"] and "not sent" in st["results"][0]["error"]
    assert wire.requests == []


# -- 126: cancel stops requests that wait for a rate-limit slot ----------------------------------------------------
def test_cancel_stops_waiting_requests(api, wire, cfg, monkeypatch):
    monkeypatch.setattr(ratelimit, "rate_for", lambda *a, **k: 10.0)
    ratelimit.reset()
    try:
        jid = _attack(api, wire, "GET /§x§ HTTP/1.1\nHost: h\n\n", [str(i) for i in range(30)], wait=False,
                      concurrency=30)
        time.sleep(0.35)
        assert api.post(f"/api/intruder/cancel/{jid}").json()["state"] == "cancelled"
        time.sleep(0.15)                                    # a request already on its way may still arrive
        sent = len(wire.requests)
        time.sleep(0.8)
        assert len(wire.requests) == sent < 15
        st = api.get(f"/api/intruder/status/{jid}").json()
        assert st["done"] == len(st["results"]) == sent
    finally:
        ratelimit.reset()


# -- 127: a job always ends ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("rule, sent", [
    ({"op": "transform", "name": "hex-decode"}, 1),
    ({"op": "replace", "regex": True, "match": ".*", "replace": "$3"}, 0)])
def test_recursive_grep_ends_when_processing_fails(api, wire, cfg, rule, sent):
    wire.responses[b"GET /"] = _resp("200 OK", body=b"tok=zz!")
    st = _attack(api, wire, "GET /§x§ HTTP/1.1\nHost: h\n\n", [], payload_specs=[
        {"type": "recursive", "initial": "", "regex": "tok=(.*)", "count": 5, "processing": [rule]}])
    assert st["state"] == "done" and st["done"] == st["total"] == sent == len(wire.requests)
    assert f"payload processing failed for request {sent}" in st["stopped"]


def test_job_ends_when_the_attack_itself_fails(api, wire, cfg, monkeypatch):
    monkeypatch.setattr(tools, "build_request", lambda *a: 1 / 0)
    st = _attack(api, wire, "GET /§x§ HTTP/1.1\nHost: h\n\n", ["a"])
    assert st["state"] == "done" and "ZeroDivisionError" in st["stopped"]


# -- 132: one History row per hop -------------------------------------------------------------------------------------
def _rows_of(ids):
    conn = db.connect()
    try:
        return [(f["method"], f["path"], f["status_code"], f["resp_body"]["text"]) for f in (db.get_flow(conn, i) for i in ids)]
    finally:
        conn.close()


def test_history_has_every_hop_of_a_repeater_redirect(api, wire, cfg):
    wire.responses[b"POST /a"] = _resp("302 Found", "Location: /b?token=T", body=b"moved")
    wire.responses[b"GET /b"] = _resp("200 OK", body=b"page")
    f = _send(api, wire, "/a", method="POST", body_text="x=1", follow_redirects=True)
    assert (f["path"], f["status_code"], f["resp_body"]["text"]) == ("/a", 200, "page")
    assert f["session_notes"] == ["redirects followed: 302 /a -> 200 /b"]           # no query: it may hold a secret
    assert _rows_of([f["id"], *f["redirect_flow_ids"]]) == [("POST", "/a", 302, "moved"),
                                                            ("GET", "/b?token=T", 200, "page")]


def test_history_has_every_hop_of_an_intruder_redirect(api, wire, cfg):
    wire.responses[b"GET /a"] = _resp("302 Found", "Location: /b", body=b"moved")
    wire.responses[b"GET /b"] = _resp("200 OK", body=b"page")
    st = _attack(api, wire, "GET /a?x=§x§ HTTP/1.1\nHost: h\n\n", ["1", "2"], follow_redirects=True)
    ids = [r["flow_id"] for r in st["results"]]
    assert [r["status"] for r in st["results"]] == [200, 200]
    for i, x in zip(ids, "12"):
        assert _rows_of([i, i + 1]) == [("GET", f"/a?x={x}", 302, "moved"), ("GET", "/b", 200, "page")]
