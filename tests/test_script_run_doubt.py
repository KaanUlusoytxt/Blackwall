"""The script_run proof: what only looks like a payload that runs, or runs only because of the engine, stays a candidate."""
from __future__ import annotations

import html
import json
import re
import time
from urllib.parse import quote

import pytest

from blackwall import config
from test_proof_script_run import (  # noqa: F401 - fixtures
    CDN, IMG, N, PAGE, Q, TAG, Site, _board, _clean_history, _echo, _foreground, _reflected, _set_scope, _short_waits, chromium, site,
)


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


@chromium
@pytest.mark.parametrize("head, body", [
    ("", f"const w = new WebSocket('ws://' + location.host + '/live'); w.onerror = () => o.innerHTML = {Q}"),
    ("", f"fetch('http://127.0.0.2:9/api', {{mode: 'no-cors', signal: AbortSignal.timeout(400)}}).catch(() => o.innerHTML = {Q})"),
    ("", f"fetch('/save', {{method: 'POST', signal: AbortSignal.timeout(400)}}).catch(() => o.innerHTML = {Q})"),
    ("", f"""let t = setTimeout(() => o.innerHTML = {Q}, 400); const s = document.createElement('script');
         s.src = 'http://127.0.0.2:9/lib.js'; s.onload = () => clearTimeout(t); document.body.append(s)"""),
    ("", f"const w = new WebTransport('https://127.0.0.1:9/x'); w.ready.catch(() => o.innerHTML = {Q})"),
    ("", f"let t = setTimeout(() => o.innerHTML = {Q}, 600); const c = new RTCPeerConnection(); c.onicecandidate = () => clearTimeout(t); c.createDataChannel('a')"),
    (CDN, f"if (!window.jQuery) o.innerHTML = {Q}"),
    (f"<script>window.late = () => o.innerHTML = {Q}</script>" + CDN.replace("<script ", '<script defer onload="late()" onerror="late()" '), ""),
], ids=["websocket", "other_host_and_timeout", "own_post_and_timeout", "script_and_timer", "webtransport", "webrtc", "missing_library",
        "script_events"])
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


JSON = {"Content-Type": "application/json"}


def _pieces(kind="text/event-stream"):
    return lambda r: (200, {"Content-Type": kind}, ((time.sleep(0.4), "data: x\n\n")[1] for _ in range(20)))


@chromium
@pytest.mark.parametrize("script", [
    f"const t = setTimeout(() => o.innerHTML = {Q}, 1800), s = new EventSource('/live'); s.onopen = () => clearTimeout(t)",
    f"const t = setTimeout(() => o.innerHTML = {Q}, 1800); fetch('/live').then(() => clearTimeout(t))",
], ids=["events", "fetch"])
def test_a_stream_that_the_engine_collects_is_nothing_of_the_site(site, monkeypatch, script):
    """The page's own answer had begun, but the page is given it at its end, and takes the way out for a broken connection."""
    from blackwall.proof import scriptrun_run
    monkeypatch.setattr(scriptrun_run, "DWELL_S", 3.0)
    site.pages["/live"] = _pieces()
    f = _reflected(site, lambda r: PAGE % f"<b id=o></b><script>{script}</script>")
    assert f["status"] == "candidate" and "piece by piece" in f["proof_result"]["reason"], f["proof_result"]


@chromium
@pytest.mark.parametrize("script", [
    f"j('/api/me'); o.innerHTML = {Q}",
    f"j('/slow/0'); j('/slow/1'); j('/api/me').then(() => j('/api/list')).then(() => o.innerHTML = {Q})",
    f"new EventSource('/live'); j('/api/me').then(() => o.innerHTML = {Q})",
], ids=["at_once", "after_its_own_data", "beside_a_stream"])
def test_an_ordinary_single_page_app_is_proven_with_requests_on_their_way(site, script):
    site.pages |= {"/api*": lambda r: (time.sleep(0.2), (200, JSON, "{}"))[1], "/slow*": lambda r: (time.sleep(1.5), (200, JSON, "{}"))[1],
                   "/live": _pieces()}
    f = _reflected(site, lambda r: f"<!doctype html><div id=o></div><script>const j = u => fetch(u).then(r => r.json()); {script}</script>")
    assert f["status"] == "proven", f["proof_result"]


@chromium
@pytest.mark.parametrize("picture", [
    '<img crossorigin src="http://127.0.0.2:9/logo.png" onerror="%s">', '<img crossorigin=use-credentials src="http://127.0.0.2:9/logo.png" onerror="%s">',
    '<svg><image crossorigin href="http://127.0.0.2:9/logo.png" onerror="%s"/></svg>',
], ids=["anonymous", "credentials", "svg"])
def test_a_picture_that_the_page_asks_for_with_cors_does_not_fail_because_of_us(site, picture):
    f = _reflected(site, lambda r: PAGE % picture % html.escape(r.q["q"]), payload=f"alert({N})")
    assert f["status"] == "candidate" and "second" in f["proof_result"]["reason"], f["proof_result"]


@pytest.fixture
def slow_pace():
    """The pace of a real target: this machine is exempt from it."""
    def pace(rps):
        config.save(dict(config.load(), rate_limit={"enabled": True, "rps": rps, "exempt_hosts": [], "per_host": {}}))
    yield pace
    config.save(dict(config.load(), rate_limit={}))


@chromium
def test_what_our_own_closing_refuses_came_after_the_call(site, slow_pace):
    """Eight pictures wait for their turn when the payload runs and the visit ends."""
    slow_pace(10.0)
    f = _reflected(site, lambda r: PAGE % ("".join(f"<img src=/v{i}.png>" for i in range(8)) + f"<script>var q = '{r.q['q']}'</script>"), f"'-alert({N})-'")
    assert f["status"] == "proven", f["proof_result"]


@chromium
def test_many_short_waits_of_the_engine_are_a_long_one(site, slow_pace):
    slow_pace(2.0)
    js = "{ const s = document.createElement('script'); s.src = '/z%d.js'; document.head.append(s) }"
    site.pages |= {f"/z{i}.js": lambda r, i=i: (200, {"Content-Type": "text/javascript"}, js % (i + 1) if i < 4 else "clearTimeout(t)") for i in range(5)}
    f = _reflected(site, lambda r: PAGE % f"<b id=o></b><script>const t = setTimeout(() => o.innerHTML = {Q}, 1500)</script><script src=/z0.js></script>")
    assert f["status"] == "candidate" and "kept waiting" in f["proof_result"]["reason"], f["proof_result"]


@chromium
def test_a_status_no_browser_knows_is_given_to_the_page(site):
    site.pages["/api"] = lambda r: (999, {}, "ok")
    f = _reflected(site, lambda r: PAGE % f"<b id=o></b><script>const t = setTimeout(() => o.innerHTML = {Q}, 700); fetch('/api').then(() => clearTimeout(t))</script>")
    assert f["status"] == "candidate" and "did not call" in f["proof_result"]["reason"], f["proof_result"]


@chromium
def test_the_icon_of_a_tab_is_no_request_of_the_page(site):
    f = _reflected(site, lambda r: '<link rel=icon href="http://127.0.0.2:9/i.png">' + PAGE % f"<script>var q = '{r.q['q']}'</script>", f"'-alert({N})-'")
    assert f["status"] == "proven", f["proof_result"]


@chromium
@pytest.mark.parametrize("name, status", [("Cookie", "candidate"), ("X-Api-Key", "candidate"), ("Api-Key", "candidate"), ("Token", "candidate"),
                                          ("X-Auth", "candidate"), ("X-Jwt-Assertion", "candidate"), ("X-Bug-Bounty", "proven")])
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
@pytest.mark.parametrize("no", ['{"errors": ["syntax"]}', '[{"errors": ["syntax"]}]', '{"ok": false}'], ids=["graphql", "batched", "ok_false"])
def test_a_control_that_is_refused_with_status_200_is_no_control(site, no):
    _board(site)
    v = site.send("/board")

    def graphql(r):
        m = re.search(r'text: "([^"]*)"', json.loads(r.body)["query"])
        if m:
            r.store.append(m[1])
        return 200, JSON, '{"data": {}}' if m else no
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
