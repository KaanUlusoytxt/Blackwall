"""What the third hunt left to decide: a scan leaves the user's session in the jar alone, and an "always" login replaces an
expired typed cookie also when it keeps the session id."""
from __future__ import annotations

import asyncio
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from blackwall import config, db, session


class _Site(BaseHTTPRequestHandler):
    """Knows the session ``live``. ``/item`` hands an anonymous one to everybody and a cookie ``seen``; a quote in ``id``
    breaks its SQL, for the logged in user only. ``/out`` ends the session. ``/login`` keeps the id it was given."""

    def log_message(self, *a):
        pass

    def _go(self):
        sent = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        cookie = self.headers.get("Cookie") or ""
        self.server.seen.append((self.path, cookie))
        status = {"/refused": 401, "/toapp": 302}.get(self.path, 200)
        if self.path == "/post":            # double submit: the cookie has to be the one of the form
            status = 200 if f"csrf={sent.decode().partition('=')[2]}" in cookie.split("; ") else 403
        self.send_response(status)
        body = b"please log in"
        if "sid=live" in cookie:
            body = b"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server" \
                if "%27" in self.path or "'" in self.path else b"item one"
        if self.path.startswith("/item"):
            self.send_header("Set-Cookie", "sid=anon; Path=/")
            self.send_header("Set-Cookie", "seen=1; Path=/")
        if self.path == "/form":
            body = f"c{len(self.server.seen)}".encode()
            self.send_header("Set-Cookie", f"csrf={body.decode()}; Path=/")
        if self.path == "/setb":
            self.send_header("Set-Cookie", "sid=b; Path=/")
        if self.path == "/app/start":
            self.send_header("Set-Cookie", "appc=1; Path=/app")
        if self.path == "/toapp":
            self.send_header("Location", "/app/x")
        if self.path == "/again":
            body = b"wrong password <form><input name=p type='password'></form>"
        if self.path == "/out":
            self.send_header("Set-Cookie", "sid=; Path=/; Max-Age=0")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = _go


def _jar() -> dict[str, str]:
    conn = db.connect()
    try:
        return {c["name"]: c["value"] for c in db.jar_list(conn)}
    finally:
        conn.close()


@pytest.fixture
def site(api):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.base = f"http://127.0.0.1:{srv.server_address[1]}"
    before = config.load()["session"]
    conn = db.connect()
    db.jar_delete(conn)
    session.jar_store(conn, "127.0.0.1", "/", ["sid=live; Path=/"])
    conn.commit()
    conn.close()
    api.post("/api/session", json={"cookie_jar": {"enabled": True, "tools": ["scanner", "crawler", "discovery"]}, "rules": []})
    yield srv
    api.post("/api/session", json=before)
    conn = db.connect()
    db.jar_delete(conn)
    conn.commit()
    conn.close()
    srv.shutdown()
    srv.server_close()


def _done(api, url):
    end = time.monotonic() + 40
    while time.monotonic() < end:
        job = api.get(url).json()
        if job.get("finished") or job.get("state") not in (None, "running"):
            return job
        time.sleep(0.05)
    raise AssertionError(job)


def test_a_scan_stays_logged_in_and_leaves_the_jar_alone(api, site, scan_scope):
    conn = db.connect()
    port = site.server_address[1]
    fid = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=port, path="/item?id=1",
                         url=site.base + "/item?id=1", http_version="HTTP/1.1", req_headers=[("Host", f"127.0.0.1:{port}")],
                         req_body=None, status_code=200, resp_headers=[], resp_body=b"item one")
    conn.close()
    r = api.post("/api/scan", json={"flow_ids": [fid], "checks": ["sqli"], "insertion_points": ["query"]})
    assert r.status_code == 200, r.text
    job = _done(api, f"/api/scan/{r.json().get('id') or r.json().get('job_id')}")
    assert [f["type"] for f in job["found"]] == ["sqli"], job
    assert _jar() == {"sid": "live"}
    assert all("sid=live" in c for _p, c in site.seen) and any("seen=1" in c for _p, c in site.seen)      # its own copy


def test_own_cookies_fill_in_but_replace_nothing(site):
    asyncio.run(_crawl_like(site))


async def _crawl_like(site):
    async with session.own_cookies(httpx.AsyncClient()) as client:
        async def get(path, headers=()):
            await session.send_async(client, tool="crawler", method="GET", url=site.base + path, headers=list(headers),
                                     body=None, follow_redirects=False)
            return site.seen[-1][1]
        assert await get("/item") == "sid=live"
        assert await get("/a") == "sid=live; seen=1"
        assert await get("/b", [("Cookie", "seen=typed")]) == "seen=typed; sid=live"
        await get("/out")                                   # a logout link the crawler follows
        assert await get("/c") == "sid=live; seen=1"
        conn = db.connect()
        db.jar_delete(conn)
        conn.commit()
        conn.close()
        await get("/item")
        assert await get("/d") == "sid=anon; seen=1"         # without a session of the user's, the site's own
    assert _jar() == {}
    async with session.own_cookies(httpx.AsyncClient()) as other:      # another job starts clean
        await session.send_async(other, tool="crawler", method="GET", url=site.base + "/e", headers=[], body=None,
                                 follow_redirects=False)
    assert site.seen[-1] == ("/e", "")


def test_own_cookies_follow_a_redirect_and_the_forms_csrf_cookie(site):
    async def go():
        async with session.own_cookies(httpx.AsyncClient()) as client:
            async def send(method, path, body=None):
                resp, *_ = await session.send_async(client, tool="crawler", method=method, url=site.base + path, headers=[],
                                                    body=body, follow_redirects=True)
                return resp
            await send("GET", "/app/start")
            await send("GET", "/toapp")
            assert site.seen[-1] == ("/app/x", "csrf=old; sid=live; appc=1")
            form = await send("GET", "/form")
            assert (await send("POST", "/post", b"csrf=" + form.content)).status_code == 200
    conn = db.connect()
    session.jar_store(conn, "127.0.0.1", "/", ["csrf=old; Path=/"])
    conn.commit()
    conn.close()
    asyncio.run(go())
    assert _jar() == {"sid": "live", "csrf": "old"}


def _row(header, host="127.0.0.1", at=1000.0):
    return {**session.parse_set_cookie(header, host, "/"), "updated_at": at}


@pytest.mark.parametrize("jar, own, url, sent", [
    (("JSESSIONID=one; Path=/app1", "a.test"), ("JSESSIONID=two; Path=/app2", "a.test"), "http://a.test/app2/x", "JSESSIONID=two"),
    (("sid=user", "x.test"), ("sid=job", "api.x.test"), "http://api.x.test/", "sid=job"),
    (("sid=user; Domain=x.test", "x.test"), ("sid=job", "api.x.test"), "http://api.x.test/", "sid=user"),
    (("_csrf-frontend=old", "x.test"), ("_csrf-frontend=new", "x.test"), "http://x.test/", "_csrf-frontend=new")])
def test_the_jar_goes_before_the_jobs_own_cookie_only_where_it_applies(monkeypatch, jar, own, url, sent):
    monkeypatch.setattr(db, "jar_list", lambda conn: [_row(*jar)])
    cfg = {"session": {"cookie_jar": {"enabled": True, "tools": ["crawler"]}, "rules": []}}
    _, headers, _ = session._prepare(cfg, "crawler", url, [], None, [], [], own=[_row(*own, at=2000.0)])
    assert dict(headers).get("Cookie") == sent


def test_a_macros_cookie_for_another_host_does_not_undo_the_kept_session():
    kept, other = _row("sid=live"), _row("sid=sso", "localhost")
    results = session._with_session([
        {"ok": True, "values": {}, "cookies": {}, "cookie_rows": [], "session_rows": [kept]},
        {"ok": True, "values": {}, "cookies": {}, "cookie_rows": [other], "session_rows": [other]}])
    cfg = {"session": {"cookie_jar": {"enabled": True, "tools": []}, "rules": []}}
    _, headers, _ = session._prepare(cfg, "repeater", "http://127.0.0.1/", [("Cookie", "sid=old")], None, results, [])
    assert dict(headers)["Cookie"] == "sid=live"


def test_the_session_of_the_retrys_login_is_newer_than_an_always_macros_cookie():
    def result(rows, session_rows):
        return {"ok": True, "values": {}, "cookies": {}, "cookie_rows": rows, "session_rows": session_rows}
    first = session._with_session([result([_row("sid=b")], [])])
    again = session._with_session([result([], [_row("sid=live")])])
    cfg = {"session": {"cookie_jar": {"enabled": False, "tools": []}, "rules": []}}
    _, headers, _ = session._prepare(cfg, "repeater", "http://127.0.0.1/", [("Cookie", "sid=old")], None, first + again, [])
    assert dict(headers)["Cookie"] == "sid=live"


@pytest.mark.parametrize("body, is_one", [
    ("password=x", True), ("LoginForm%5Bpassword%5D=x", True), ("userPass=x", True), ("mot_de_passe=x", True),
    ('{"query": "mutation { login(password: 1) }"}', True), ('{"variables": "{\\"password\\": 1}"}', True),
    ('form-data; name="pass"\r\n\r\nx', True), ("passengers=2", False), ("passenger_name=a", False),
    ("boarding_pass=1", False), ('{"passed": true}', False), ("bypass=1", False), ("", False), (None, False)])
def test_what_counts_as_a_password_field(body, is_one):
    assert session._sends_password(body) is is_one and session._sends_password(body and body.encode()) is is_one


@pytest.mark.parametrize("text", ["passw", "pass", "a_pass", "senha\\", "<input ", "<input type="])
def test_a_long_body_or_page_is_searched_fast(text):
    started = time.process_time()
    session._sends_password(text * (200_000 // len(text)))
    session._refused(httpx.Response(200, text=text * (200_000 // len(text))))
    assert time.process_time() - started < 1


def test_a_broken_regex_that_was_not_compiled_counts_as_a_valid_session():
    notes = []
    assert not session.is_invalid({"name": "b", "invalid_regex": "z{20}("}, httpx.Response(200, text="zz"), notes)
    assert "not a valid regex" in notes[0]


def _repeat(api, site, *macros, record=True):
    """What /me gets for a typed expired session, with an "always" rule per (request line, body)."""
    port, mids = site.server_address[1], []
    for line, body in macros:
        step = {"scheme": "http", "host": "127.0.0.1", "port": port, "extracts": [],
                "request_text": f"{line} HTTP/1.1\nHost: 127.0.0.1:{port}\n\n{body}"}
        mids.append(api.post("/api/macros", json={"name": "m", "steps": [step]}).json()["id"])
    api.post("/api/session", json={"cookie_jar": {"enabled": record, "tools": []}, "rules": [
        {"name": "r", "tools": ["repeater"], "macro_id": m, "when": "always"} for m in mids]})
    try:
        r = api.post("/api/repeater/send", json={
            "raw": f"GET /me HTTP/1.1\nHost: {site.base[7:]}\nCookie: sid=typed; theme=mine\n\n", "target": site.base}).json()
    finally:
        for m in mids:
            api.delete(f"/api/macros/{m}")
    path, cookie = site.seen[-1]
    assert path == "/me" and any("replaced your sid" in n for n in r["session_notes"]) == ("sid=typed" not in cookie)
    return cookie


LOGIN = ("POST /login", "user=a&password=b")


@pytest.mark.parametrize("macro, sid", [
    (LOGIN, "live"),
    (("POST /login", '{"query": "mutation { login(user: \\"a\\", password: \\"b\\") { ok } }"}'), "live"),
    (("POST /login", "user%5Bname%5D=a&user%5Bpassword%5D=b"), "live"), (("POST /login", "user_pass=b"), "live"),
    (("POST /login", "<login><password>b</password></login>"), "live"), (("POST /login", "%C5%9Fifre=b"), "live"),
    (("POST /again", "user=a&password=b"), "typed"),        # refused with 200: the login form once more
    (("GET /page", ""), "typed"), (("POST /token", "for=orders"), "typed"),      # a CSRF token, not a login
    (("POST /refused", "user=a&password=b"), "typed")])
def test_only_a_login_replaces_the_typed_session_with_the_one_it_kept(api, site, macro, sid):
    """The user types another account's session to test access with it: the jar's must not take its place unseen."""
    assert _repeat(api, site, macro) == f"sid={sid}; theme=mine"


@pytest.mark.parametrize("record", [True, False])
def test_the_session_one_macro_set_is_not_undone_by_the_next_login(api, site, record):
    assert _repeat(api, site, ("POST /setb", ""), LOGIN, record=record) == "sid=b; theme=mine"


def test_the_browser_of_a_crawl_does_not_feed_the_jar(proxy, site):  # noqa: F811
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy}", trust_env=False) as client:
        client.get(site.base + "/item", headers={"X-Blackwall-Source": "crawler-js"})
        client.get(site.base + "/form")                      # the user's own browser does
        end = time.monotonic() + 10
        while "csrf" not in _jar() and time.monotonic() < end:
            time.sleep(0.05)
    assert _jar() == {"sid": "live", "csrf": "c2"}


def test_many_rules_with_costly_regexes_load_fast():
    rules = [{"name": str(i), "tools": ["repeater"], "when": "invalid", "macro_id": 1, "invalid_regex": f"{i}" + "[ac\u0100]" * 1900}
             for i in range(60)]
    started = time.monotonic()
    got = session.normalize_settings({"rules": rules})["rules"]
    assert time.monotonic() - started < 1.5 and [r["invalid_regex"] for r in got] == [r["invalid_regex"] for r in rules]


@pytest.mark.parametrize("host, every", [("0", True), ("0x0", True), ("0.0.0.0", True), ("192.0.2.7", False), ("box.test", False)])
def test_every_spelling_of_every_interface_counts(monkeypatch, host, every):
    from blackwall import netguard
    monkeypatch.setattr(netguard, "_own_registered", set())
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", host)
    assert netguard._listens_on_wildcard() is every


def test_a_session_rule_with_a_regex_that_is_slow_to_compile_is_not_compiled():
    slow = "(?:a|b)" * 5000
    rule = {"name": "r", "tools": ["repeater"], "when": "invalid", "invalid_regex": slow, "macro_id": 1}
    macro = {"name": "m", "steps": [{"request_text": "GET / HTTP/1.1\nHost: a.test\n\n", "extracts": [{"name": "x", "regex": slow}]}]}
    started = time.monotonic()
    with pytest.raises(ValueError, match="too long"):
        session.normalize_rule(rule, strict=True)
    with pytest.raises(ValueError, match="too long"):
        session.normalize_macro(macro)
    assert session.normalize_rule(rule)["invalid_regex"] == ""          # from a project file: as any bad pattern
    assert time.monotonic() - started < 1
