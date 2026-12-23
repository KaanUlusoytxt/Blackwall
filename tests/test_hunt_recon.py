"""Regressions of the bug hunt: crawler / content discovery / host probe on odd answers, the OAST poll loop, and what the
MCP tools do with an environment proxy, an odd charset and a refused redirect hop."""
from __future__ import annotations

import asyncio
import base64
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import config, db, mcp_server, recon, target
from blackwall.mcp_tools import engine as mcp_engine
from blackwall.mcp_tools import render
from blackwall.web import oast_routes
from conftest import WireServer, _free_port
from test_field_gaps import engine, sender  # noqa: F401
from test_lab_gaps import _job
from test_recon import _probe


@pytest.fixture(autouse=True)
def _no_leftover_flows():
    yield                          # other files count the crawler's flows in the shared test database
    conn = db.connect()
    try:
        conn.execute("DELETE FROM flows WHERE source IN ('crawler', 'discovery', 'probe')")
        target.init(conn)
        conn.execute("DELETE FROM discovered")
    finally:
        conn.close()


class _Site:
    """HTTP server whose ``answer(path)`` gives (status, headers, body); records the paths."""

    def __init__(self, answer, family=socket.AF_INET, host="127.0.0.1") -> None:
        self.paths: list[str] = []
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                site.paths.append(self.path)
                code, headers, body = answer(self.path)
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class S(ThreadingHTTPServer):
            address_family = family
            daemon_threads = True
        self.srv = S((host, _free_port() if family == socket.AF_INET6 else 0), H)
        self.port = self.srv.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def serve():
    made = []

    def make(answer, **kw):
        made.append(_Site(answer, **kw))
        return made[-1]
    yield make
    for s in made:
        s.close()


HTML = {"Content-Type": "text/html"}


def _pages(pages: dict):
    def answer(path):
        got = pages.get(path, (404, HTML, b"nf"))
        return got if isinstance(got, tuple) else (200, HTML, got)
    return answer


def _crawl(site, **kw):
    job = _job(start_url=site.origin + "/", max_depth=5, robots=False, **kw)
    asyncio.run(target.crawl(job))
    return job


# -- crawler ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["http://[bad/", "http://[domain]/x", "//[x/"])
def test_a_malformed_link_costs_only_itself(api, serve, bad):
    site = serve(_pages({"/": f'<a href="{bad}">x</a><a href="/a">a</a>'.encode(),
                         "/a": f'<form action="{bad}"></form><script src="{bad}"></script><a href="/b">b</a>'.encode(),
                         "/b": f'<base href="{bad}"><a href="/c">c</a>'.encode(),
                         "/c": (302, {"Location": bad}, b""),
                         }))
    job = _crawl(site)
    assert job["state"] == "done" and site.paths == ["/", "/a", "/b", "/c"]
    # (httpx itself refuses a redirect to some of these: then /c is a page with an error)
    assert all(p["error"] is None for p in job["pages"][:3])
    conn = db.connect()
    try:
        target.sitemap(conn, "127.0.0.1")
        links = [i["value"] for i in target.engagement(conn, "127.0.0.1", "links")]
        target.record_links(conn, [(bad, "link")], None)
    finally:
        conn.close()
    assert site.origin + "/c" in links


def test_a_page_the_parser_cannot_take_is_reported_and_the_crawl_goes_on(api, serve, monkeypatch):
    site = serve(_pages({"/": b'<a href="/a">a</a><a href="/b">b</a>', "/a": b"x", "/b": b"y"}))
    real = target.parse_response

    def parse(url, *a):
        if url.endswith("/a"):
            raise RuntimeError("boom")
        return real(url, *a)
    monkeypatch.setattr(target, "parse_response", parse)
    job = _crawl(site, concurrency=1)
    assert job["state"] == "done" and site.paths == ["/", "/a", "/b"]
    assert [p["error"] for p in job["pages"]] == [None, "links not read: RuntimeError: boom", None]


@pytest.mark.parametrize("charset", ["hex", "rot13", "zlib", "idna", "undefined", "utf-16", "utf-7"])
def test_an_odd_charset_does_not_end_the_crawl(api, serve, charset):
    odd = {"Content-Type": f"text/html; charset={charset}"}
    site = serve(_pages({"/": (200, odd, b'\xe9 <a href="/next">n</a>'), "/next": b"ok",
                         "/robots.txt": (200, {"Content-Type": f"text/plain; charset={charset}"}, b"Disallow: /r\n")}))
    job = _job(start_url=site.origin + "/", max_depth=5)
    asyncio.run(target.crawl(job))
    assert job["state"] == "done" and {"/", "/next", "/r"} <= set(site.paths)


def test_parse_robots_is_linear_and_bounded():
    lines = "\n".join(f"Allow: /p{i}" for i in range(200_000))
    t = time.process_time()
    got = target.parse_robots("Disallow: /b\nAllow: /a\nDisallow: /b\n" + lines)
    assert time.process_time() - t < 1
    assert got[:3] == ["/b", "/a", "/p0"] and len(got) == target.MAX_ROBOTS_PATHS
    # cut inside a line: that path is dropped, not shortened
    pad = "#" * (target.MAX_ROBOTS_CHARS - 20)
    assert target.parse_robots(pad + "\nDisallow: /one\nDisallow: /two-is-longer") == ["/one"]


def test_a_cut_robots_txt_is_named_in_the_job(api, serve):
    body = "\n".join(f"Allow: /p{i}" for i in range(target.MAX_ROBOTS_PATHS + 5)).encode()
    site = serve(_pages({"/": b"home", "/robots.txt": (200, {"Content-Type": "text/plain"}, body)}))
    job = _job(start_url=site.origin + "/", max_depth=1, max_pages=1)
    asyncio.run(target.crawl(job))
    assert job["robots_truncated"] is True
    assert mcp_server._target_compact(dict(job, kind="crawl"))["robots_truncated"] is True


# -- content discovery ----------------------------------------------------------------------------------------
def _discover(site, words, **kw):
    kw.setdefault("robots", False)
    job = _job(base_url=site.origin + "/", words=words, **kw)
    asyncio.run(target.discover(job))
    assert job["state"] == "done"
    return job, sorted(h["url"][len(site.origin):] for h in job["hits"])


@pytest.mark.parametrize("php_is_404", [True, False])
def test_every_extension_has_its_own_baseline(api, serve, php_is_404):
    def answer(path):
        if path == "/real" or path == "/real.php":
            return 200, HTML, b"a real page, longer than the other one"
        return (404, HTML, b"nf") if path.endswith(".php") == php_is_404 else (200, HTML, b"<html>app</html>")
    job, hits = _discover(serve(answer), ["one", "two", "real"], extensions=["", "php"])
    assert hits == ["/real", "/real.php"]
    assert len(job["baselines"]) == 2 and job["done"] == 6


def test_a_failed_baseline_skips_only_its_extension(api, serve, monkeypatch):
    site = serve(_pages({"/real": b"r"}))
    real = target._fetch

    async def fetch(client, tool, url, verify):
        if url.endswith(".php"):
            raise OSError("down")
        return await real(client, tool, url, verify)
    monkeypatch.setattr(target, "_fetch", fetch)
    job, hits = _discover(site, ["real"], extensions=["", "php"])
    assert hits == ["/real"] and len(job["errors"]) == 1 and "*.php" in job["errors"][0]


@pytest.mark.parametrize("echo", [False, True])
def test_a_word_on_the_soft_404_page_is_no_hit(api, serve, echo):
    def answer(path):
        if path == "/admin":
            return 200, HTML, b"admin console"
        return 200, HTML, b"<a href=/login>in</a><link href=/static/css>" + (path.encode() * 2 if echo else b"")
    _, hits = _discover(serve(answer), ["login", "css", "static", "zzz", "admin"], extensions=["", "php"])
    assert hits == ["/admin"]


def test_a_directory_also_named_by_robots_txt_is_scanned_once(api, serve):
    site = serve(_pages({"/robots.txt": (200, {"Content-Type": "text/plain"}, b"Disallow: /admin/\n"),
                         "/admin": (301, {"Location": "/admin/"}, b""), "/admin/": b"dir", "/admin/users": b"u"}))
    job, hits = _discover(site, ["admin", "users"], robots=True, recursion=1, total=2)
    assert site.paths.count("/admin/users") == 1 and hits.count("/admin/users") == 1
    assert job["done"] == job["total"] == 4


# -- host probe -----------------------------------------------------------------------------------------------
def test_split_host():
    assert recon.split_host("https://h:99999/") == ("", None) == recon.split_host("h:99999")
    assert recon.split_host("http://[bad/") == ("", None)
    assert recon.split_host("2001:DB8::1") == ("2001:db8::1", None) == recon.split_host("[2001:db8::1]")
    assert recon.split_host("[::1]:8080") == ("::1", 8080)
    assert recon.split_host("127.0.0.1") == ("127.0.0.1", None)


@pytest.fixture
def scope():
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "::1"], excluded_hosts=[]))
    yield
    config.save(before)


def test_probe_with_an_invalid_port_probes_the_others(api, wire, scope):
    st = _probe(api, [f"http://127.0.0.1:{wire.port}/", "https://h:99999/", " "], schemes=["http"])
    assert st["state"] == "done" and st["total"] == st["done"] == 1 and st["live"] == 1
    assert {(r["host"], r["status"], r["error"]) for r in st["rows"]} == {
        ("https://h:99999/", None, "not a valid host or port"), (f"127.0.0.1:{wire.port}", 200, "")}
    assert api.post("/api/recon/probe", json={"hosts": ["https://h:99999/"]}).status_code == 400


def test_probe_reaches_ipv6(api, serve, scope):
    try:
        site = serve(_pages({"/": b"<title>six</title>"}), family=socket.AF_INET6, host="::1")
    except OSError:
        pytest.skip("no IPv6 loopback")
    st = _probe(api, [f"[::1]:{site.port}", "2001:db8::1"], schemes=["http"])
    by = {r["host"]: r for r in st["rows"]}
    assert by[f"[::1]:{site.port}"]["status"] == 200 and by[f"[::1]:{site.port}"]["title"] == "six"
    assert by["[2001:db8::1]"]["skipped"] == "out of scope"


# -- OAST poll loop ------------------------------------------------------------------------------------------
class _OastClient:
    correlation_id = "c"

    def __init__(self) -> None:
        self.polls = 0

    def poll(self):
        self.polls += 1
        return []

    def deregister(self):
        pass


def test_pause_and_resume_keep_one_poll_loop(monkeypatch):
    first, second = _OastClient(), _OastClient()
    st = oast_routes.OAST_STATE
    for k, v in dict(client=first, polling=True, task=None, interval=0.2, normalize=None, error=None).items():
        monkeypatch.setitem(st, k, v)

    async def run():
        st["task"] = asyncio.create_task(oast_routes._oast_loop())
        await asyncio.sleep(0.05)
        for _ in range(5):
            oast_routes.api_oast_pause()
            await oast_routes.api_oast_resume()
        await asyncio.sleep(0.5)
        assert 2 <= first.polls <= 4
        # a pause that outlasts the loop: resume starts a new one
        oast_routes.api_oast_pause()
        await asyncio.sleep(0.3)
        assert st["task"].done()
        n = first.polls
        await oast_routes.api_oast_resume()
        await asyncio.sleep(0.05)
        assert first.polls == n + 1
        # another session takes over: the old loop ends by itself
        old = st["task"]
        st["client"] = second
        await asyncio.sleep(0.3)
        assert old.done() and first.polls == n + 1 and second.polls == 0
    asyncio.run(run())


# -- MCP: engine client, charset, redirects -------------------------------------------------------------------
def test_the_engine_client_ignores_the_environment_proxy(wire, monkeypatch):
    proxy = WireServer()
    try:
        monkeypatch.setattr(mcp_engine, "BASE_URL", wire.origin)
        for var, val in (("HTTP_PROXY", proxy.origin), ("ALL_PROXY", "socks5://127.0.0.1:9")):
            monkeypatch.setenv(var, val)
            with mcp_engine._client() as c:
                assert c.get("/api/scope").status_code == 200
            monkeypatch.delenv(var)
        assert proxy.requests == [] and len(wire.requests) == 2
    finally:
        proxy.close()


ODD = ["utf-7", "UTF7", "hex", "base64", "rot13", "zlib", "uu", "undefined", "idna", "punycode", "unicode_escape", "no-such"]


@pytest.mark.parametrize("charset", ODD)
def test_an_odd_charset_never_hides_a_body(charset):
    raw = rb"caf\x41 " + b"\xe9 ok"
    body = {"base64": base64.b64encode(raw).decode(), "size": len(raw)}
    want = "caf\\x41 \ufffd ok"
    for headers in ([["Content-Type", f"text/html; charset={charset}"]], [["Content-Type", "text/html"]]):
        assert render._agent_body(body, headers) == (want, {"encoding": "utf-8", "lossy": True})
    meta = f"<meta charset={charset}>".encode() + raw
    text, dec = render._agent_body({"base64": base64.b64encode(meta).decode()}, [["Content-Type", "text/html"]])
    assert text.endswith(want) and dec == {"encoding": "utf-8", "lossy": True}
    assert render._decode_text(b"\xe9", "latin-1") == ("\xe9", "iso8859-1", False)


def _redirect(to: str) -> bytes:
    return f"HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()


def test_send_request_and_get_flow_read_a_page_with_charset_hex(sender):
    sender.responses[b"GET /hex "] = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=hex\r\n"
                                      b"Content-Length: 4\r\nConnection: close\r\n\r\nab\xe9c")
    r = mcp_server.send_request(sender.origin + "/hex")
    assert r["status"] == 200 and r["body"] == "ab\ufffdc"
    assert "ab\ufffdc" in str(mcp_server.get_flow(r["flow_id"]))


@pytest.mark.parametrize("charset", ["utf-7", "utf7", "unicode-1-1-utf-7", "u7"])
def test_a_utf7_page_reaches_the_agent(sender, charset):
    """Python's utf-7 decoder makes a lone surrogate of it, and the tool answer could not be encoded."""
    body = b"secret +2AA- \xe9 tail"
    sender.responses[b"GET /u7 "] = (f"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset={charset}\r\n"
                                     f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body

    def call(name, **args):
        return str(asyncio.run(mcp_server.mcp.call_tool(name, args)))
    assert "secret +2AA-" in call("send_request", url=sender.origin + "/u7")
    fid = mcp_server.send_request(sender.origin + "/u7")["flow_id"]
    assert "secret +2AA-" in call("get_flow", flow_id=fid)


def test_a_refused_redirect_hop_keeps_the_response_received(sender):
    to = "https://sso.other.test/cb?password=pw1"
    sender.responses[b"POST /login "] = _redirect("/step")
    sender.responses[b"GET /step "] = _redirect(to)
    r = mcp_server.send_request(sender.origin + "/login", method="POST", body="a=1", follow_redirects=True,
                                headers={"Cookie": "sid=1"})
    assert r["status"] == 302 and r["flow_id"] and r["redirects"] == [sender.origin + "/step"]
    assert "not in the allow-list" in r["redirect_not_followed"]["reason"]
    assert r["redirect_not_followed"]["url"].startswith(to.split("?")[0]) and "pw1" not in str(r)
    assert "session_headers_dropped_on_redirect" not in r          # nothing was sent there
    assert len(sender.requests) == 2


def test_a_location_that_is_no_url_keeps_the_response_too(sender):
    sender.responses[b"GET /a "] = _redirect("http://h:abc/")
    host = f"127.0.0.1:{sender.port}"                # sent verbatim (two Host headers): not through httpx
    r = mcp_server.send_request(sender.origin + "/a", headers=[["Host", host], ["Host", host]], follow_redirects=True)
    assert r["status"] == 302 and r["flow_id"]
    assert r["redirect_not_followed"]["url"] == "http://h:abc/" and "not a valid URL" in r["redirect_not_followed"]["reason"]


@pytest.mark.parametrize("to", ["http://xn--/", "https://xn--a/cb"])
def test_a_location_with_an_invalid_punycode_host_keeps_the_response_too(sender, to):
    sender.responses[b"POST /a "] = _redirect(to)
    r = mcp_server.send_request(sender.origin + "/a", method="POST", body="a=1", follow_redirects=True)
    assert r["status"] == 302 and r["flow_id"] and r["redirects"] == [] and len(sender.requests) == 1
    assert r["redirect_not_followed"]["url"] == to and r["redirect_not_followed"]["reason"]


def test_an_engine_refusal_of_a_later_hop_keeps_the_response_too(sender, monkeypatch):
    sender.responses[b"GET /a "] = _redirect("/b")
    real, calls = mcp_engine._raise_for, []

    def raise_for(resp):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("approval needed (approval_id=ap1)")
        real(resp)
    monkeypatch.setattr(mcp_engine, "_raise_for", raise_for)
    r = mcp_server.send_request(sender.origin + "/a", follow_redirects=True)
    assert r["status"] == 302 and r["redirects"] == []
    assert r["redirect_not_followed"] == {"url": sender.origin + "/b", "reason": "approval needed (approval_id=ap1)"}


@pytest.mark.parametrize("scheme,error", [("http", "ConnectError"), ("ftp", "UnsupportedProtocol")])
def test_a_later_hop_that_cannot_be_reached_keeps_the_response_too(sender, scheme, error):
    with socket.socket() as closed:                  # bound, not listening: refuses connections
        closed.bind(("127.0.0.1", 0))
        to = f"{scheme}://127.0.0.1:{closed.getsockname()[1]}/x"
        sender.responses[b"GET /a "] = _redirect(to)
        r = mcp_server.send_request(sender.origin + "/a", follow_redirects=True)
        alone = mcp_server.send_request(to)
    assert r["status"] == 302 and r["flow_id"] and r["redirects"] == [] and r["error"] is None
    assert r["redirect_not_followed"]["url"] == to and error in r["redirect_not_followed"]["reason"]
    assert alone["status"] is None and error in alone["error"]       # a first request still reports its own error


def test_a_refused_first_request_still_raises(sender):
    with pytest.raises(ValueError, match="allow-list"):
        mcp_server.send_request("http://other.test/", follow_redirects=True)
