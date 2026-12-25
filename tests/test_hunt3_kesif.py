"""Regressions of the third bug hunt: browser crawl, DOM scanner and monitor, crawler, content discovery, site map,
host probe and subdomain search."""
from __future__ import annotations

import asyncio
import json
import time
from urllib.parse import urlsplit

import httpx
import pytest
from mitmproxy.http import Headers
from mitmproxy.test import tflow, tutils

from blackwall import addon, browser, config, db, dommon, passive, recon, target
from test_hunt2_target import (HTML, _browser_crawl, _domscan, _no_leftover_rows, _pages, _posts,  # noqa: F401
                               _types, serve)
from test_lab_gaps import _job

chromium = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
LOGIN = "<form method=POST action=/in><input name=user><input type=password name=pw><button>Log in</button></form>"
AS_ALICE = {"username": "alice", "_password": "S3cret"}


# -- browser crawl ----------------------------------------------------------------------------------------------
@chromium
def test_only_the_login_form_gets_the_login(serve):  # noqa: F811
    site = serve(_pages({
        "/": "<a href=/settings>s</a><a href=/again>a</a>", "/login": LOGIN, "/in": "in", "/again": LOGIN,
        "/settings": "<form method=POST action=/close><input type=password name=confirm><button>Close account</button></form>"
                     "<form method=POST action=/pw><input type=password name=old><input type=password name=new></form>"
                     "<form method=POST action=/mail><input type=email name=mail><input type=password name=pw></form>"}))
    job = _browser_crawl(site, login_url=site.origin + "/login", **AS_ALICE)
    assert _posts(site) == [("/in", {"user": "alice", "pw": "S3cret"})] * 2          # /again: the session may have ended
    assert sum("not the login form" in line for line in job["log"]) == 3


@chromium
def test_a_login_form_met_later_is_used_when_the_start_page_has_none(serve):  # noqa: F811
    site = serve(_pages({"/": "<form method=POST action=/close><input type=password name=confirm></form><a href=/l>l</a>",
                         "/l": LOGIN, "/in": "in"}))
    job = _browser_crawl(site, **AS_ALICE)
    assert [p for p, _ in _posts(site)] == ["/in"] and "no login form" in job["log"][0]


@chromium
def test_no_excluded_form_of_the_start_page_is_taken_for_the_login(serve):  # noqa: F811
    form = "<form method=POST action={}><input name={}><input type=password name=pw><button>{}</button></form>"
    site = serve(_pages({"/": form.format("/bye", "user", "Delete account") + form.format("/in", "kullanici", "Giriş")}))
    _browser_crawl(site, **AS_ALICE)
    assert [p for p, _ in _posts(site)] and {p for p, _ in _posts(site)} == {"/in"}
    assert _posts(site)[0] == ("/in", {"kullanici": "alice", "pw": "S3cret"})


@chromium
def test_the_login_page_the_user_names_may_have_an_unusual_form(serve):  # noqa: F811
    site = serve(_pages({"/": "home", "/login": "<form method=POST action=/in><input name=u><input type=password name=p></form>"}))
    _browser_crawl(site, login_url=site.origin + "/login", **AS_ALICE)
    assert _posts(site) == [("/in", {"u": "alice", "p": "S3cret"})]


@chromium
@pytest.mark.parametrize("more", [AS_ALICE, {"submit_post_forms": True}])
def test_no_form_is_submitted_to_another_host(serve, more):  # noqa: F811
    pages = {"/": "<a href=/idp>i</a>", "/ok": "ok"}
    site = serve(_pages(pages))
    other = site.origin.replace("127.0.0.1", "localhost")
    pages["/idp"] = f"<form method=POST action='{other}/steal'><input name=user><input type=password name=p></form>"
    job = _browser_crawl(site, **more)
    assert _posts(site) == [] and any("another host" in line for line in job["log"])


@chromium
def test_buttons_are_excluded_by_any_name_they_have(serve):  # noqa: F811
    def button(tag, n):
        return tag.replace("ON", f"onclick=\"fetch('/api/{n}',{{method:'POST'}})\"")
    tags = ["<input type=button value='Delete account' ON>", "<button aria-label='Delete user' ON>x</button>",
            "<button title=Remove ON>y</button>", "<button ON><svg><title>Delete</title></svg></button>",
            "<button ON><img alt=delete></button>", "<button ON>Log out</button>",
            "<button aria-label=Delete><i ON>z</i></button>"]
    site = serve(_pages({"/": "".join(button(t, i) for i, t in enumerate(tags)) + button("<button ON>Show</button>", "show")}))
    _browser_crawl(site)
    assert [p for p, _ in _posts(site)] == ["/api/show"]


@chromium
def test_a_form_whose_button_is_excluded_is_not_submitted(serve):  # noqa: F811
    site = serve(_pages({"/": "<form method=POST action=/a><input name=x><button>Delete account</button></form>"
                              "<form action=/g><input name=x><input type=submit value='Remove all'></form>"
                              "<form method=POST action=/b><input name=x><button>Save</button></form>"
                              "<form method=POST action=/c><button><b onclick='1'>icon</b></button></form>"}))
    _browser_crawl(site, submit_post_forms=True)
    assert sorted(p for p, _ in _posts(site)) == ["/b", "/c"] and not any(p.startswith("/g") for _, p, _ in site.sent)


@chromium
def test_a_form_the_browser_refuses_does_not_count_as_submitted(serve):  # noqa: F811
    form = "<form method=POST action=/{0} {1}><input name=zip pattern='[0-9]{{5}}'></form>"
    site = serve(_pages({"/": form.format("zip", "") + form.format("free", "novalidate")}))
    job = _browser_crawl(site, submit_post_forms=True)
    assert [p for p, _ in _posts(site)] == ["/free"] and job["forms_submitted"] == 1
    assert any("refuses the value of the field 'zip'" in line for line in job["log"])


@chromium
def test_field_names_do_not_break_the_reading_of_a_page(serve):  # noqa: F811
    names = "".join(f"<input name={n}>" for n in ("elements", "getAttribute", "requestSubmit", "closest", "querySelectorAll"))
    site = serve(_pages({"/": f"<form method=POST action=/s onclick='1'>{names}</form><a href=/after>x</a>"
                              "<button onclick=\"history.pushState({},'','/routed')\">b</button>",
                         "/after": "x", "/routed": "x", "/s": "x"}))
    job = _browser_crawl(site, submit_post_forms=True)
    assert {urlsplit(p["url"]).path for p in job["pages"]} == {"/", "/after", "/routed", "/s"}
    assert [p for p, _ in _posts(site)] == ["/s"] and job["log"] == []


@chromium
def test_the_browser_crawl_opens_a_start_page_without_a_slash_once(serve):  # noqa: F811
    site = serve(_pages({"/": "<a href=/>home</a>"}))
    assert len(_browser_crawl(site, "")["pages"]) == 1


# -- DOM scanner ------------------------------------------------------------------------------------------------
@chromium
def test_dom_scan_clicks_for_every_source_of_the_url(serve):  # noqa: F811
    show = "<button onclick=\"o.innerHTML={}\">Show</button><div id=o></div>"
    site = serve(_pages({
        "/own": show.format("new URLSearchParams(location.search).get('mine')"),
        "/hash": show.format("decodeURIComponent(location.hash.slice(1))"), "/name": show.format("window.name"),
        "/safe": show.replace("innerHTML", "textContent").format("location.hash+new URLSearchParams(location.search).get('mine')")}))
    job = _domscan(site, ["url"], ["/own?mine=1", "/hash", "/name", "/safe?mine=1"])
    assert {(urlsplit(f["url"]).path, f["type"], f["source"]) for f in job["found"]} == {
        ("/own", "dom-xss", "query:mine"), ("/hash", "dom-xss", "location.hash"), ("/name", "dom-xss", "window.name")}


@chromium
def test_dom_scan_says_how_many_elements_it_clicked(serve):  # noqa: F811
    idle = "<button onclick='void 0'>x</button>"
    site = serve(_pages({"/twelve": idle * 7 + "<div id=o></div><button onclick=\"o.innerHTML=new URLSearchParams("
                         "location.search).get('q')\">s</button>" + idle * 4}))
    job = _domscan(site, ["url"], ["/twelve"])
    assert _types(job, "/twelve") == {("dom-xss", "certain")}
    assert len(job["log"]) == 1 and "/twelve: only the first 10 of 12 clickable" in job["log"][0]


# -- DOM monitor ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("headers, injected", [
    ({"Sec-Fetch-Dest": "empty", "Accept": "*/*"}, False), ({"Accept": "*/*"}, False), ({"Sec-Fetch-Dest": "empty"}, False),
    ({"Accept": "text/html, */*", "X-Requested-With": "XMLHttpRequest"}, False),
    ({"Sec-Fetch-Dest": "document", "Accept": "text/html"}, True), ({"Sec-Fetch-Dest": "iframe"}, True),
    ({"Accept": "text/html,*/*;q=0.8"}, True), ({}, True)])
def test_the_monitor_script_goes_into_pages_only(headers, injected):
    before = dict(config.load())
    config.save(dict(before, dom_monitor={"enabled": True, "hosts": ["h.test"]}))
    try:
        f = tflow.tflow(resp=tutils.tresp(content=b'{"a":1}', headers=Headers(content_type="text/html")))
        f.request.host, f.request.headers = "h.test", Headers([(k.encode(), v.encode()) for k, v in headers.items()])
        addon.BlackwallAddon._dom_inject(f)
    finally:
        config.save(before)
    assert ("__bwdom" in f.response.text) is injected and (injected or f.response.text == '{"a":1}')


def test_a_report_cut_in_the_middle_of_an_emoji_is_stored():
    conn = db.connect()
    try:
        dommon.init(conn)
        conn.execute("DELETE FROM dom_events")
        raw = json.dumps({"page": "http://h.test/", "sink": "innerHTML", "source": "canary", "value": "bwdom\ud83d"}).encode()
        assert dommon.store(conn, raw)
        assert [e["value"] for e in dommon.list_events(conn)] == ["bwdom?"]
    finally:
        conn.execute("DELETE FROM dom_events")
        conn.close()


@chromium
def test_the_monitor_knows_a_search_of_several_words(serve):  # noqa: F811
    from blackwall import cdp
    st = dommon.normalize_settings({"enabled": True})
    page = "<head></head><div id=o></div><script>window.sent=[];navigator.sendBeacon=(u,d)=>sent.push(JSON.parse(d));" \
           "for (const v of ['for mavi araba', 'sum aaa+bbb', 'nothing here']) o.innerHTML=v</script>"
    site = serve(_pages({"/": dommon.inject(page, st)}))
    with cdp.Browser(None) as b:
        s = b.new_page()
        mark = b.mark()
        b.call("Page.navigate", {"url": site.origin + "/?q=mavi+araba&r=aaa+bbb"}, s)
        b.wait_event("Page.loadEventFired", s, mark, 10)
        got = b.call("Runtime.evaluate", {"expression": "sent.map(e => [e.source, e.value])", "returnByValue": True}, s)
    assert got["result"]["value"] == [["location.search", "for mavi araba"], ["location.search", "sum aaa+bbb"]]


# -- crawler, site map ------------------------------------------------------------------------------------------
def _crawl(site, path="/", **kw):
    asyncio.run(target.crawl(_job(start_url=site.origin + path, max_depth=3, robots=False, **kw)))
    return [p for _, p, _ in site.sent]


def _nodes(host="127.0.0.1", flow_ok=None):
    conn = db.connect()
    try:
        return {n["path"]: n["requested"] for n in target.sitemap(conn, host, flow_ok)["nodes"]}
    finally:
        conn.close()


def test_links_are_resolved_as_a_browser_does(serve):  # noqa: F811
    site = serve(_pages({"/": "<base href=/b1/><base href=/b2/><a href=x>x</a><a href='\\win\\page?a=\\b'>w</a>"}))
    assert sorted(_crawl(site)) == ["/", "/b1/x", "/win/page?a=\\b"]
    assert target.resolve("http://a.test/d/", "\\\\b.test\\x") == "http://b.test/x"
    links = target.parse_response("http://a.test/d/", "text/html", "<base href=''><base href=/b2/><a href=x>x</a>")["links"]
    assert links == [("http://a.test/d/x", "link")]


def test_the_pages_in_frames_are_crawled_without_the_resources(serve):  # noqa: F811
    site = serve(_pages({"/": "<frameset><frame src=/menu><frame src=/main></frameset>", "/main": "<img src=/i.png>",
                         "/menu": "<iframe src=/in></iframe><iframe src=//other.test/x></iframe>", "/in": "x"}))
    assert sorted(_crawl(site)) == ["/", "/in", "/main", "/menu"]


def test_the_start_page_without_a_slash_is_requested_once(serve):  # noqa: F811
    site = serve(_pages({"/": "<a href=/>home</a><a href=/a>a</a>", "/a": "a"}))
    assert sorted(_crawl(site, "")) == ["/", "/a"]
    assert target.wire_url("http://a.test?x=1") == "http://a.test/?x=1"


def test_the_site_map_reads_pages_in_their_charset(serve):  # noqa: F811
    def page(text, charset, enc=None):
        return 200, {"Content-Type": f"text/html; charset={charset}"}, text.encode(enc or charset)
    site = serve(_pages({
        "/": "<a href=/tr>t</a><a href=/wide>w</a><a href=/cut>c</a><a href=/broken>b</a>",
        "/tr": page("<a href='/şehir'>x</a>", "windows-1254"), "/wide": page("<a href=/fromwide>x</a>", "utf-16"),
        "/cut": page("<a href='/çok'>x</a>" + "x" * (target.MAX_PARSE - 22) + "ççç", "utf-8"),
        "/broken": (200, HTML, "<a href='/gün'>x</a>".encode() + b"\xff")}))
    _crawl(site)
    assert set(_nodes()) == {"/", "/tr", "/wide", "/cut", "/broken", "/%C5%9Fehir", "/fromwide", "/%C3%A7ok", "/g%C3%BCn"}


def test_a_cut_character_of_another_charset_does_not_make_the_page_latin_1():
    text, _, charset = passive.page_text("<p>日本語日本語".encode("shift_jis"), "text/html; charset=shift_jis", 8)
    assert (text, charset) == ("<p>日本", "shift_jis")


def test_a_link_of_the_browser_crawl_gets_its_source_later():
    conn = db.connect()
    try:
        target.init(conn)
        target.record_links(conn, [("http://a.test/x", "link"), ("http://a.test/js", "link")], None)
        fid = db.insert_flow(conn, source="crawler-js", method="GET", scheme="http", host="a.test", port=80, path="/",
                             url="http://a.test/", http_version="HTTP/1.1", req_headers=[], req_body=None, status_code=200,
                             reason="", resp_headers=[["Content-Type", "text/html"]], resp_body=b"<a href=/x>x</a>",
                             duration_ms=1, created_at=1.0)
        seen = _nodes("a.test", lambda f: f is not None)
        assert seen == {"/": True, "/x": False}            # /js has no known source: still not shown to an agent
        target.record_links(conn, [("http://a.test/x", "link")], fid + 1)         # a source stays what it is
        target.record_links(conn, [("http://a.test/x", "link")], None)
        assert conn.execute("SELECT source_flow FROM discovered WHERE path='/x'").fetchone()[0] == fid
    finally:
        conn.close()


# -- content discovery ------------------------------------------------------------------------------------------
def _discover(site, words, **kw):
    job = _job(base_url=site.origin + "/d/", words=words, extensions=[""], recursion=0, total=len(words), hits=[], errors=[],
               baselines={}, robots=False) | kw
    asyncio.run(target.discover(job))
    return job


@pytest.mark.parametrize("status, headers", [(429, {}), (503, {"Retry-After": "60"})])
def test_a_rate_limit_is_no_hit_and_ends_the_discovery(serve, status, headers):  # noqa: F811
    n = 0

    def answer(method, path, body):
        nonlocal n
        n += 1
        if path == "/d/w3":
            return 200, HTML, "found"
        return (status, HTML | headers, "slow down") if n > 20 else None
    job = _discover(serve(answer), [f"w{i}" for i in range(100)], concurrency=1)
    assert [urlsplit(h["url"]).path for h in job["hits"]] == ["/d/w3"]
    assert job["state"] == "error" and "limits the rate" in job["error"] and job["done"] == 19 + target.LIMITED_STOP
    assert len(job["errors"]) == target.LIMITED_STOP and "not tested" in job["errors"][0]


def test_a_single_refused_word_is_named_and_the_discovery_goes_on(serve):  # noqa: F811
    pages = {"/d/a": (429, HTML, "x"), "/d/b": (503, HTML, "down"), "/d/c": "c", "/robots.txt":
             (200, {"Content-Type": "text/plain"}, "Disallow: /d/r"), "/d/r": (429, HTML, "x")}
    job = _discover(serve(_pages(pages)), ["a", "b", "c", "e"], robots=True)
    assert job["state"] == "done" and sorted(h["status"] for h in job["hits"]) == [200, 503]
    assert sorted(urlsplit(e.split(": ")[0]).path for e in job["errors"]) == ["/d/a", "/d/r"]


def test_a_refused_baseline_is_no_baseline(serve):  # noqa: F811
    n = 0

    def answer(method, path, body):
        nonlocal n
        n += 1
        return (429, HTML, "x") if n == 1 else (200, HTML, "this page does not exist")
    job = _discover(serve(answer), ["a", "b"])
    assert job["hits"] == [] and "limits the rate" in job["errors"][0]


# -- recon ------------------------------------------------------------------------------------------------------
def test_titles_are_read_in_the_declared_charset():
    title = "<title>Şehir Işığı</title>"
    assert recon.extract_title(title.encode("cp1254"), "text/html; charset=windows-1254") == "Şehir Işığı"
    assert recon.extract_title(title.encode() + b"\xff", "text/html; charset=UTF-8") == "Şehir Işığı"


def test_the_probe_passes_the_declared_charset(serve, api):  # noqa: F811
    site = serve(_pages({"/": (200, {"Content-Type": "text/html; charset=windows-1254"}, "<title>Işık</title>".encode("cp1254"))}))
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    try:
        jid = api.post("/api/recon/probe", json={"hosts": [urlsplit(site.origin).netloc], "schemes": ["http"]}).json()["job_id"]
        for _ in range(100):
            job = api.get(f"/api/tools/job/{jid}").json()
            if job["state"] != "running":
                break
            time.sleep(0.05)
    finally:
        config.save(before)
    assert [r["title"] for r in job["rows"]] == ["Işık"]


@pytest.mark.parametrize("text, hosts", [
    ("errors.test,192.0.2.1\napi.errors.test,192.0.2.2", ["api.errors.test", "errors.test"]),
    ("error check your search parameter", None), ("error, try again", None), ("API count exceeded - wait", None)])
def test_a_host_called_error_is_no_error(text, hosts):
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, text=text))) as c:
            return await recon.subdomains("errors.test", client=c, retries=1, backoff=0, sources=("hackertarget",))
    got = asyncio.run(run())
    assert got["hosts"] == (hosts or []) and ("error" in got["sources"]["hackertarget"]) is (hosts is None)
