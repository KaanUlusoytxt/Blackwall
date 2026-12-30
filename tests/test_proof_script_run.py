"""The script_run proof: the engine opens the page in a browser of its own and must see its own random number called.

A small site on 127.0.0.1 with honest XSS holes and with pages that only look like one; the latter must stay candidates."""
from __future__ import annotations

import html
import json
import re
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from blackwall import browser, config, db, headless, hunt_agent, proof
from blackwall.mcp_tools import findings
from blackwall.proof import scriptrun
from test_agent_containment import _clean_history, _set_scope  # noqa: F401

chromium = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
N = 31337
IMG = f"<img src=x onerror=alert({N})>"
TAG = f"<script>alert({N})</script>"
PAGE = "<!doctype html><title>Shop</title><h1>Results of the search in our shop</h1><p>%s</p><p>Nothing else was found today.</p>"


class Site:
    """``pages``: path -> f(request) -> body or (status, headers, body); request: q (query), form, cookie, path, store."""

    def __init__(self):
        self.pages, self.hits, self.store = {}, Counter(), []
        site = self

        class H(BaseHTTPRequestHandler):
            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode("utf-8", "replace")
                u = urlsplit(self.path)
                one = lambda t: {k: v[0] for k, v in parse_qs(t, keep_blank_values=True).items()}      # noqa: E731
                site.hits[f"{self.command} {u.path}"] += 1
                r = SimpleNamespace(q=one(u.query), form=one(body), body=body, cookie=self.headers.get("Cookie") or "", path=u.path,
                                    agent=self.headers.get("User-Agent") or "", store=site.store)
                f = site.pages.get(u.path) or next((v for k, v in site.pages.items() if k.endswith("*") and u.path.startswith(k[:-1])), None)
                got = f(r) if f else (404, {}, "no such page")
                status, headers, text = got if isinstance(got, tuple) else (200, {}, got)
                data = text.encode()
                self.send_response(status)
                for k, v in ({"Content-Type": "text/html; charset=utf-8"} | headers).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            do_GET = do_POST = do_HEAD = _do

            def log_message(self, *a):
                pass
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.origin = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture
def site(agent_api):
    s = Site()
    _set_scope("127.0.0.1")
    s.api = agent_api

    def send(path, method="GET", body=None, cookie=None, **headers):
        hs = [*([["Cookie", cookie]] if cookie else []), *([["Content-Type", "application/x-www-form-urlencoded"]] if body else []),
              *([k.replace("_", "-"), v] for k, v in headers.items())]
        r = agent_api.post("/api/repeater/send", json={"method": method, "url": s.origin + path, "headers": hs, "body_text": body})
        assert r.status_code == 200, r.text
        return r.json()["id"]

    def record(fid, path, vuln="xss", **p):
        r = agent_api.post("/api/agent/findings", json={
            "title": "XSS", "severity": "high", "confidence": "high", "vuln_class": vuln, "url": s.origin + path, "flow_ids": [fid],
            "evidence": "alert", "proof": {"kind": "script_run", "flow_id": fid, "number": N, **p}})
        return r
    s.send, s.record = send, record
    yield s
    s.srv.shutdown()
    s.srv.server_close()


@pytest.fixture(autouse=True)
def _foreground(monkeypatch):
    """The result is in the answer: no test waits for a background thread."""
    from blackwall.web import agent_routes
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 120)


@pytest.fixture(autouse=True)
def _short_waits(monkeypatch):
    from blackwall.proof import scriptrun_run
    monkeypatch.setattr(scriptrun_run, "DWELL_S", 1.0)
    monkeypatch.setattr(scriptrun_run, "RETEST_DWELL_S", 1.5)


def _reflected(site, page, payload=IMG, path="/s", **kw):
    site.pages[path] = page
    fid = site.send(f"{path}?q={quote(payload)}", **kw)
    r = site.record(fid, path)
    assert r.status_code == 200, r.text
    return r.json()


def _echo(r):
    return PAGE % r.q.get("q", "")


# -- it runs ----------------------------------------------------------------------------------------------------------
@chromium
@pytest.mark.parametrize("payload, page", [
    (IMG, _echo), (TAG, _echo), (f"<svg onload=confirm({N})>", _echo),
    (f"<img src=x onerror=&#97;lert({N})>", _echo),
    (f'"-prompt({N})-"', lambda r: f'<script>var q = "{r.q["q"]}";</script>'),
    (f"javascript:alert({N})", lambda r: f'<iframe src="{html.escape(r.q["q"])}"></iframe>'),
], ids=["img", "script", "confirm", "entity", "in_a_script", "frame"])
def test_a_reflected_payload_that_runs_is_proven(site, payload, page):
    f = _reflected(site, page, payload)
    assert f["status"] == "proven", f["proof_result"]
    got = f["proof_result"]
    assert got["mode"] == "script_run" and got["origin"] == site.origin and not got["stored"]
    assert site.hits["GET /s"] == 5         # the agent's own, twice the payload, two controls


@chromium
def test_a_dom_xss_in_the_fragment_is_proven_and_never_sent(site):
    seen = []
    site.pages["/app"] = lambda r: seen.append(r.path) or PAGE % "<b id=o></b><script>o.innerHTML = decodeURIComponent(location.hash.slice(3))</script>"
    fid = site.send("/app")
    f = site.record(fid, "/app", vuln="DOM XSS", fragment=f"q={IMG}").json()
    assert f["status"] == "proven", f["proof_result"]
    site.pages["/app"] = lambda r: PAGE % "<b id=o></b><script>o.textContent = decodeURIComponent(location.hash.slice(3))</script>"
    assert site.record(fid, "/app", fragment=f"q={IMG}").json()["status"] == "candidate"


def _board(site, show=lambda t: t, guard=lambda r: True):
    site.pages |= {"/add": lambda r: r.store.append(r.form.get("text", "")) or (302, {"Location": "/board"}, ""),
                   "/board": lambda r: PAGE % ("".join(f"<li>{show(t)}</li>" for t in r.store) if guard(r) else "please log in")}


@chromium
def test_a_stored_payload_is_proven_for_a_visitor_without_a_session(site):
    _board(site)
    a, v = site.send("/add", "POST", "id=1&text=" + quote(IMG), cookie="sid=writer"), site.send("/board", cookie="sid=writer")
    f = site.record(a, "/add", vuln="stored xss", view_flow_id=v).json()
    assert f["status"] == "proven", f["proof_result"]
    assert f["proof_result"]["stored"] and len(site.store) == 5
    assert site.store[0] == IMG and N not in [int(x) for x in re.findall(r"\d+", " ".join(site.store[1:]))]


@chromium
def test_a_stored_payload_in_json_or_a_header_is_proven_too(site):
    _board(site)
    site.pages["/api"] = lambda r: r.store.append(json.loads(r.body)["c"]["text"]) or "ok"
    site.pages["/log"] = lambda r: r.store.append(r.agent) or "ok"
    v = site.send("/board")
    a = site.api.post("/api/repeater/send", json={"method": "POST", "url": site.origin + "/api", "headers": [["Content-Type", "application/json"]],
                                                  "body_text": json.dumps({"c": {"text": f'<b title="1">{TAG}'}})}).json()["id"]
    assert site.record(a, "/api", view_flow_id=v).json()["status"] == "proven"
    b = site.send("/log", User_Agent=IMG)
    assert site.record(b, "/log", view_flow_id=v).json()["status"] == "proven"


# -- it only looks like it ----------------------------------------------------------------------------------------------
@chromium
@pytest.mark.parametrize("page", [
    lambda r: PAGE % html.escape(r.q["q"]),
    lambda r: (200, {"Content-Type": "text/plain", "X-Content-Type-Options": "nosniff"}, r.q["q"]),
    lambda r: (200, {"Content-Security-Policy": "default-src 'self'"}, PAGE % r.q["q"]),
    lambda r: (200, {"Content-Security-Policy": "sandbox allow-scripts allow-modals"}, PAGE % r.q["q"]),
    lambda r: PAGE % f'<iframe sandbox="allow-scripts allow-modals" srcdoc="{html.escape(r.q["q"])}"></iframe>',
    lambda r: PAGE % f"<textarea>{r.q['q']}</textarea>",
    # the page's own script reads the number and calls with it
    lambda r: PAGE % "<script>alert(new URLSearchParams(location.search).get('q').match(/0x[0-9a-f_]+|[0-9]+/)[0])</script>",
    lambda r: PAGE % "<script>const m = location.search.match(/0x[0-9a-f_]+|[0-9]+/g).pop(); alert(Number(m)); alert(parseInt(m)); alert(+m)</script>",
    # ... or evaluates any number it is given
    lambda r: PAGE % "<script>alert(eval(decodeURIComponent(location.search).match(/0x[0-9a-f_]+/) + ''))</script>",
    lambda r: PAGE % f"<script>alert({(re.search('0x[0-9a-f_]+|[0-9]+', r.q['q']) or ['0'])[0]})</script>",
], ids=["escaped", "plain_text", "csp", "csp_sandbox", "sandbox_frame", "textarea", "copies", "parses", "evals", "server_evals"])
def test_what_only_looks_like_it_stays_a_candidate(site, page):
    f = _reflected(site, page)
    assert f["status"] == "candidate" and f["proof_result"]["passed"] is False, f["proof_result"]


@chromium
def test_a_frame_of_another_host_or_port_is_not_the_page(site):
    other = Site()
    try:
        other.pages["/s"] = _echo
        f = _reflected(site, lambda r: PAGE % f'<iframe src="{other.origin}/s?q={quote(r.q["q"])}"></iframe>')
        assert f["status"] == "candidate" and other.origin in f["proof_result"]["reason"], f["proof_result"]
        far = other.origin.replace("127.0.0.1", "127.0.0.2")
        f = _reflected(site, lambda r: PAGE % f'<iframe src="{far}/s?q={quote(r.q["q"])}"></iframe>', path="/t")
        assert f["status"] == "candidate", f["proof_result"]
    finally:
        other.srv.shutdown()
        other.srv.server_close()


@chromium
def test_our_own_refusal_of_a_request_is_no_proof(site):
    """The handler runs only because the engine does not load the picture of another host; for a visitor it never would."""
    f = _reflected(site, lambda r: PAGE % f'<img src="http://127.0.0.2:9/logo.png" onerror="{html.escape(r.q["q"])}">', payload=f"alert({N})")
    assert f["status"] == "candidate" and "second" in f["proof_result"]["reason"], f["proof_result"]


Q = "new URLSearchParams(location.search).get('q')"
CDN = '<script src="http://127.0.0.2:9/lib.js"></script>'


@chromium
@pytest.mark.parametrize("head, body", [
    ("", f"const w = new WebSocket('ws://' + location.host + '/live'); w.onerror = () => o.innerHTML = {Q}"),
    ("", f"fetch('http://127.0.0.2:9/api', {{mode: 'no-cors', signal: AbortSignal.timeout(400)}}).catch(() => o.innerHTML = {Q})"),
    ("", f"fetch('/save', {{method: 'POST', signal: AbortSignal.timeout(400)}}).catch(() => o.innerHTML = {Q})"),
    ("", f"""let t = setTimeout(() => o.innerHTML = {Q}, 400); const s = document.createElement('script');
         s.src = 'http://127.0.0.2:9/lib.js'; s.onload = () => clearTimeout(t); document.body.append(s)"""),
    (CDN, f"if (!window.jQuery) o.innerHTML = {Q}"),
    (f"<script>window.late = () => o.innerHTML = {Q}</script>" + CDN.replace("<script ", '<script defer onload="late()" onerror="late()" '), ""),
], ids=["websocket", "other_host_and_timeout", "own_post_and_timeout", "script_and_timer", "missing_library", "script_events"])
def test_what_runs_only_because_the_engine_sent_nothing_is_no_proof(site, head, body):
    f = _reflected(site, lambda r: head + PAGE % f"<b id=o></b><script>{body}</script>")
    assert f["status"] == "candidate" and "only after" in f["proof_result"]["reason"], f["proof_result"]
    assert site.hits["POST /save"] == 0


@chromium
@pytest.mark.parametrize("page", [
    # the server writes the payload into the page, but it is the page's script or handler that decides whether it runs
    lambda r: CDN + PAGE % f"<b id=o></b><script>if (!window.jQuery) {{ o.innerHTML = {json.dumps(r.q['q'])} }}</script>",
    lambda r: CDN + PAGE % f"<template id=t>{r.q['q']}</template><b id=o></b><script>if (!window.jQuery) o.append(t.content)</script>",
    lambda r: CDN + PAGE % f"<noscript id=t>{r.q['q']}</noscript><b id=o></b><script>if (!window.jQuery) o.innerHTML = t.textContent</script>",
], ids=["string", "template", "noscript"])
def test_a_fallback_for_a_missing_library_is_no_proof(site, page):
    f = _reflected(site, page)
    assert f["status"] == "candidate" and "only after" in f["proof_result"]["reason"], f["proof_result"]


@chromium
@pytest.mark.parametrize("payload, page", [
    (f"');alert({N});('", lambda r: CDN + PAGE % f"<script>if (!window.jQuery) {{ String('{r.q['q']}') }}</script>"),
    (f"');alert({N});('", lambda r: CDN + PAGE % f"""<img src=/x onerror="if (!window.jQuery) String('{r.q['q']}')">"""),
    (f'"onerror="alert({N})', lambda r: PAGE % f'<script src="http://127.0.0.2:9/a.js?q={r.q["q"]}"></script>'),
], ids=["in_a_script", "in_a_handler", "handler_of_a_foreign_script"])
def test_a_payload_inside_the_pages_own_code_is_no_proof_after_a_refusal(site, payload, page):
    f = _reflected(site, page, payload)
    assert f["status"] == "candidate" and "only after" in f["proof_result"]["reason"], f["proof_result"]


@chromium
@pytest.mark.parametrize("payload, head", [
    (IMG, CDN), (TAG, '<link rel=stylesheet href="http://127.0.0.2:9/a.css">'), (f"<svg onload=alert&#40;{N})>", CDN + "<img src=http://127.0.0.2:9/p.png>"),
    (f'"autofocus onfocus="alert({N})', CDN + "<script>new WebSocket('ws://' + location.host)</script>"),
], ids=["script", "stylesheet", "script_and_picture", "attribute"])
def test_a_page_with_files_of_another_host_is_proven_all_the_same(site, payload, head):
    """Most pages: a library from another host in the head, which the engine does not load, and an honest hole below."""
    f = _reflected(site, lambda r: f"<!doctype html><head>{head}</head>" + PAGE % (f'<input value="{r.q["q"]}">' if payload[0] == '"' else r.q["q"]), payload)
    assert f["status"] == "proven" and "no script but the payload's own" in f["proof_result"]["reason"], f["proof_result"]
    assert site.hits["GET /s"] == 5


@chromium
def test_a_stored_payload_is_proven_on_such_a_page_too(site):
    _board(site, show=lambda t: CDN + t)
    site.pages["/api"] = lambda r: r.store.append(json.loads(r.body)["text"]) or "ok"
    v = site.send("/board")
    a = site.api.post("/api/repeater/send", json={"method": "POST", "url": site.origin + "/api", "headers": [["Content-Type", "application/json"]],
                                                  "body_text": json.dumps({"text": f'<b title="ç">{IMG}'})}).json()["id"]
    site.store.clear()
    f = site.record(a, "/api", view_flow_id=v).json()
    assert f["status"] == "proven", f["proof_result"]


@chromium
@pytest.mark.parametrize("name, status", [("Cookie", "candidate"), ("X-Api-Key", "candidate"), ("X-Bug-Bounty", "proven")])
def test_a_global_header_with_an_identity_is_a_session(site, name, status):
    site.pages["/s"] = _echo
    fid = site.send("/s?q=" + quote(IMG))
    config.save(dict(config.load(), global_headers=[{"name": name, "value": "sid=somebody", "enabled": True}]))
    try:
        f = site.record(fid, "/s").json()
    finally:
        config.save(dict(config.load(), global_headers=[]))
    assert f["status"] == status, f["proof_result"]
    if status == "candidate":
        assert name in f["proof_result"]["reason"] and "somebody" not in f["proof_result"]["reason"] and site.hits["GET /s"] == 1


@chromium
def test_a_control_that_breaks_a_graphql_query_is_no_control(site):
    _board(site)
    v = site.send("/board")

    def graphql(r):
        m = re.search(r'text: "([^"]*)"', json.loads(r.body)["query"])
        if m:
            r.store.append(m[1])
        return 200, {"Content-Type": "application/json"}, '{"data": {}}' if m else '{"errors": ["syntax"]}'
    site.pages["/graphql"] = graphql
    a = site.api.post("/api/repeater/send", json={"method": "POST", "url": site.origin + "/graphql", "headers": [["Content-Type", "application/json"]],
                                                  "body_text": json.dumps({"query": 'mutation { add(text: "%s") }' % IMG})}).json()["id"]
    f = site.record(a, "/graphql", view_flow_id=v).json()
    assert f["status"] == "candidate" and "control" in f["proof_result"]["reason"], f["proof_result"]


@chromium
def test_a_link_that_would_have_to_be_clicked_is_not_clicked(site):
    f = _reflected(site, lambda r: PAGE % f'<a href="{html.escape(r.q["q"])}">x</a>', payload=f"javascript:alert({N})")
    assert f["status"] == "candidate", f["proof_result"]


@chromium
def test_what_needs_the_senders_session_stays_a_candidate(site):
    f = _reflected(site, lambda r: _echo(r) if "sid=me" in r.cookie else PAGE % "please log in", cookie="sid=me")
    assert f["status"] == "candidate" and f["proof_result"]["with_session"], f["proof_result"]
    _board(site, guard=lambda r: "sid=me" in r.cookie)
    a, v = site.send("/add", "POST", "text=" + quote(IMG), cookie="sid=me"), site.send("/board", cookie="sid=me")
    f = site.record(a, "/add", view_flow_id=v).json()
    assert f["status"] == "candidate" and "session" in f["proof_result"]["reason"], f["proof_result"]


@chromium
def test_the_page_may_only_read_and_only_from_its_host(site):
    f = _reflected(site, lambda r: PAGE % (r.q["q"] + "<script>fetch('/del', {method: 'POST'}); fetch('/more')</script>"))
    assert f["status"] == "proven", f["proof_result"]
    assert site.hits["POST /del"] == 0 and site.hits["GET /more"] == f["proof_result"]["page_requests"] - site.hits["GET /x"] > 0


# -- what is refused before anything is sent -----------------------------------------------------------------------------
def test_proofs_that_cannot_show_it_are_refused(site):
    site.pages |= {"/s": _echo, "/add": lambda r: "ok"}
    q = "/s?q=" + quote(IMG)
    good, post = site.send(q), site.send("/add", "POST", "text=" + quote(IMG))
    before = sum(site.hits.values())

    def no(fid, path, why, **p):
        r = site.record(fid, path, **p)
        assert r.status_code == 400 and why in r.json()["detail"], r.text
    no(good, "/s", "only for XSS", vuln="sqli")
    no(good, "/s", "5 to 9 digits", number=7)
    no(good, "/s", "0 times", number=99999)
    no(post, "/add", "plain GET")                                                   # a POST nobody else can be made to send as it is
    no(good, "/s", "must be another flow", view_flow_id=good)
    no(good, "/s", "too, not only in the fragment", fragment=IMG)
    no(post, "/add", "may hold no payload", view_flow_id=good)
    twice, header, cookie = (site.send(q + f"&n={N}"), site.send("/s", X_Name=IMG), site.send("/s", cookie="q=" + quote(IMG)))
    no(twice, "/s", "2 times")
    no(header, "/s", "only against the one who sends it")
    no(cookie, "/s", "nobody but the sender")
    xml = site.api.post("/api/repeater/send", json={"method": "POST", "url": site.origin + "/add", "headers": [["Content-Type", "text/xml"]],
                                                    "body_text": f"<a>{N}</a>"}).json()["id"]
    no(xml, "/add", "another kind of body", view_flow_id=site.send("/s"))
    assert sum(site.hits.values()) == before + 5
    human = site.api.human.post("/api/repeater/send", json={"method": "GET", "url": site.origin + q}).json()["id"]
    no(human, "/s", "only use flows you sent yourself")


def test_without_a_browser_the_finding_stays_and_says_why(site, monkeypatch):
    monkeypatch.setattr(browser, "find_browser", lambda *a: None)
    f = _reflected(site, _echo)
    assert f["status"] == "candidate" and "Chromium" in f["proof_result"]["reason"]
    assert site.hits["GET /s"] == 1


@pytest.mark.parametrize("url, want", [
    ("http://a.test/s?a=1&q=<b>31337&c=2#x", "http://a.test/s?a=1&q=Z&c=2#x"),
    ("http://a.test/s?q=a%26b%2831337%29", "http://a.test/s?q=Z"), ("http://a.test/x/<b>31337/y?z=1", "http://a.test/x/Z/y?z=1"),
    ("http://a.test/31337", "http://a.test/Z"), ("http://a.test/#31337=1", "http://a.test/#Z"),
    ("http://a.test/?a=1#/r?q=(31337)&b=2", "http://a.test/?a=1#/r?q=Z&b=2"), ("http://a.test/?31337", "http://a.test/?Z"),
])
def test_a_control_replaces_the_value_that_holds_the_number(url, want):
    row = {"url": url, "req_headers": "[]", "req_body": None}
    assert scriptrun._make(row, "31337", "value", "Z")["url"] == want


def test_the_words_of_a_payload_hold_no_markup():
    row = {"url": f"http://a.test/?q={quote(quote(IMG))}", "req_headers": "[]", "req_body": None}
    assert unquote(scriptrun._make(row, "31337", "words", "0x1_2")["url"]).endswith("?q=img src x onerror alert 0x1_2")


def test_the_engines_number_is_read_by_javascript_only():
    for _ in range(200):
        literal, decimal = scriptrun.number(scriptrun._rng)
        assert re.fullmatch(r"0x[0-9a-f]{2}_[0-9a-f]{5}", literal) and int(literal, 16) == int(decimal) and decimal not in literal


# -- cost, policy, leftovers -----------------------------------------------------------------------------------------------
@chromium
def test_every_request_is_charged_and_in_history(site):
    used = lambda: site.api.get("/api/agent/status").json()["requests"]["used"]      # noqa: E731
    f = _reflected(site, _echo, TAG)
    assert f["status"] == "proven" and used() == sum(site.hits.values()) == 5
    conn = db.connect()
    rows = conn.execute("SELECT id, source, owner FROM flows WHERE id IN (%s)" % ",".join(map(str, f["proof_result"]["replay_flow_ids"]))).fetchall()
    conn.close()
    assert len(rows) == 4 and all(r["owner"] for r in rows) and {r["source"] for r in rows} == {"agent-page"}
    f = _reflected(site, lambda r: PAGE % html.escape(r.q["q"]), path="/e")
    assert used() == sum(site.hits.values()) == 7 and f["proof_result"]["attempts"] == 1


@chromium
def test_a_page_slower_than_the_look_is_charged_and_is_an_attempt(site, monkeypatch):
    """The target has the request, whoever still waits for the answer."""
    from blackwall.proof import scriptrun_run
    monkeypatch.setattr(scriptrun_run, "LOAD_S", 2.0)
    slow, used = threading.Event(), lambda: site.api.get("/api/agent/status").json()["requests"]["used"]
    f = _reflected(site, lambda r: (slow.wait(6) if site.hits["GET /s"] > 1 else None, _echo(r))[1])
    assert f["status"] == "candidate" and f["proof_result"]["attempts"] == 1, f["proof_result"]
    assert used() == site.hits["GET /s"] == 2
    f = site.api.post(f"/api/agent/findings/{f['id']}/verify", json={}).json()
    assert f["proof_result"]["attempts"] == 2 and used() == site.hits["GET /s"] == 3


@chromium
def test_a_store_that_needs_leave_waits_for_it(site):
    config.save(dict(config.load(), agent_policy=dict(config.load()["agent_policy"], unsafe_methods="ask")))
    _board(site)
    site.pages["/put"] = lambda r: r.store.append(r.form["text"]) or "ok"
    v, a = site.send("/board"), site.send("/add", "POST", "text=" + quote(IMG))
    conn = db.connect()
    conn.execute("UPDATE flows SET method='DELETE' WHERE id=?", (a,))
    conn.commit()
    conn.close()
    f = site.record(a, "/add", view_flow_id=v).json()
    assert "needs approval" in f["proof_result"]["reason"] and len(site.store) == 1
    text = json.dumps(site.api.human.get("/api/agent/approvals").json())
    assert "script_run proof: stores the payload" in text and scriptrun.PLAIN[0] in text


@chromium
def test_a_run_that_is_over_ends_the_proof(site, monkeypatch):
    from blackwall.proof import scriptrun_run
    site.pages["/s"] = _echo
    rows = proof.load_flows([site.send("/s?q=" + quote(IMG))])
    p = {"kind": "script_run", "flow_id": next(iter(rows)), "view_flow_id": None, "number": N}
    res = proof.run(p, rows, costs={}, stopped=lambda: "the token has ended")
    assert not res["passed"] and "the token has ended" in res["reason"] and res["requests_sent"] == 0
    monkeypatch.setattr(headless.Headless, "__enter__", lambda self: (_ for _ in ()).throw(headless.HeadlessError("busy")))
    res = proof.run(p, rows, costs={})
    assert not res["passed"] and "busy" in res["reason"] and scriptrun_run.LOOK_S < 60


# -- after a fix ----------------------------------------------------------------------------------------------------------
@chromium
def test_a_retest_tells_a_fix_from_a_login_page(site):
    f = _reflected(site, _echo)
    again = lambda: site.api.post(f"/api/agent/findings/{f['id']}/retest", json={}).json()      # noqa: E731
    assert again()["verdict"] == "still_vulnerable"
    site.pages["/s"] = lambda r: "<form>Log in to go on<input name=user></form>"
    assert again()["verdict"] == "inconclusive"
    site.pages["/s"] = lambda r: PAGE % html.escape(r.q["q"])
    got = again()
    assert got["verdict"] == "fixed", got
    assert len(got["responses"]) == 4 and got["recorded"]


@chromium
def test_a_retest_of_a_stored_one_needs_the_control_text_on_the_page(site):
    _board(site)
    a, v = site.send("/add", "POST", "text=" + quote(IMG)), site.send("/board")
    f = site.record(a, "/add", view_flow_id=v).json()
    assert f["status"] == "proven"
    again = lambda: site.api.post(f"/api/agent/findings/{f['id']}/retest", json={}).json()      # noqa: E731
    site.store.clear()
    site.pages["/add"] = lambda r: (302, {"Location": "/board"}, "")
    assert again()["verdict"] == "inconclusive"
    _board(site, show=html.escape)
    got = again()
    assert got["verdict"] == "fixed", got


@chromium
def test_a_retest_waits_longer_for_a_timer_than_the_proof_did(site, monkeypatch):
    from blackwall.proof import scriptrun_run
    monkeypatch.setattr(scriptrun_run, "RETEST_DWELL_S", 10.0)
    ms = [200]
    f = _reflected(site, lambda r: PAGE % f"<b id=o></b><script>setTimeout(() => o.innerHTML = {Q}, {ms[0]})</script>")
    assert f["status"] == "proven", f["proof_result"]
    ms[0] = 4000
    assert site.api.post(f"/api/agent/findings/{f['id']}/retest", json={}).json()["verdict"] == "still_vulnerable"


@chromium
def test_a_block_page_with_status_200_is_no_fix(site):
    f = _reflected(site, _echo)
    again = lambda g: site.api.post(f"/api/agent/findings/{g['id']}/retest", json={}).json()      # noqa: E731
    block = "<!doctype html><title>Blocked</title><h1>Request blocked by the firewall</h1><p>Reference 123</p>"
    for word in ("<img", "onerror"):                # the second one stops the control without punctuation too
        site.pages["/s"] = lambda r, word=word: block if word in r.q["q"] else _echo(r)
        got = again(f)
        assert got["verdict"] == "inconclusive" and "block page" in got["reason"], got
    _board(site)
    a, v = site.send("/add", "POST", "text=" + quote(IMG)), site.send("/board")
    f = site.record(a, "/add", view_flow_id=v).json()
    site.store.clear()
    add = site.pages["/add"]
    site.pages["/add"] = lambda r: (302, {"Location": "/board"}, block) if "<img" in r.form["text"] else add(r)
    got = again(f)
    assert f["status"] == "proven" and got["verdict"] == "inconclusive" and "storing" in got["reason"], got


@chromium
@pytest.mark.parametrize("slow", ["/a.js", "/b.js"])
def test_a_page_that_was_still_loading_is_no_fix(site, monkeypatch, slow):
    """The payload runs after a chain of the site's own scripts; they got slow."""
    from blackwall.proof import scriptrun_run
    monkeypatch.setattr(scriptrun_run, "LOAD_S", 2.0)
    monkeypatch.setattr(scriptrun_run, "DWELL_S", 1.0)
    monkeypatch.setattr(headless, "QUIET_S", 1.0)
    late, free = [], threading.Event()
    js = lambda text: lambda r: (free.wait(60) if r.path in late else None, (200, {"Content-Type": "text/javascript"}, text))[1]      # noqa: E731
    site.pages |= {"/a.js": js("addEventListener('load', () => { const s = document.createElement('script'); s.src = '/b.js'; document.body.append(s) })"),
                   "/b.js": js(f"o.innerHTML = {Q}")}
    f = _reflected(site, lambda r: PAGE % '<b id=o></b><script src="/a.js"></script>')
    assert f["status"] == "proven", f["proof_result"]
    late.append(slow)
    try:
        got = site.api.post(f"/api/agent/findings/{f['id']}/retest", json={}).json()
    finally:
        free.set()
    assert got["verdict"] == "inconclusive" and ("loading" in got["reason"] or "no answer yet" in got["reason"]), got


def test_the_agent_is_told_how():
    for text in (hunt_agent.SYSTEM_PROMPT, findings.record_finding.__doc__):
        assert "script_run" in text and "view_flow_id" in text and "fragment" in text
