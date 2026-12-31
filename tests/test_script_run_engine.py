"""The script_run proof and the engine's own part in a page: what it does not send, keeps waiting or collects is no proof, and
an ordinary page is proven in spite of it."""
from __future__ import annotations

import html
import json
import time
from urllib.parse import quote

import pytest

from blackwall import config
from test_proof_script_run import (  # noqa: F401 - fixtures
    CDN, IMG, N, PAGE, Q, TAG, _board, _clean_history, _foreground, _reflected, _set_scope, _short_waits, chromium, site,
)

JSON = {"Content-Type": "application/json"}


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


def _pieces(kind="text/event-stream"):
    return lambda r: (200, {"Content-Type": kind}, ((time.sleep(0.4), "data: x\n\n")[1] for _ in range(8)))


@chromium
@pytest.mark.parametrize("script", [
    f"const t = setTimeout(() => o.innerHTML = {Q}, 1800), s = new EventSource('/live'); s.onopen = () => clearTimeout(t)",
    f"const t = setTimeout(() => o.innerHTML = {Q}, 1800); fetch('/live').then(() => clearTimeout(t))",
], ids=["events", "fetch"])
def test_a_stream_that_the_engine_collects_is_nothing_of_the_site(site, monkeypatch, script):
    """The page's own answer had begun, but the page is given it at its end, and takes the way out for a broken connection."""
    from blackwall.proof import scriptrun_run
    monkeypatch.setattr(scriptrun_run, "DWELL_S", 2.5)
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
def test_a_page_that_comes_slowly_behind_a_redirect_is_proven(site):
    """Nothing of the page runs before its own answer is there, however many hops that takes."""
    slow = lambda r: (200, {}, (time.sleep(0.4) or t for t in ("<h1>Shop</h1>", " ", " ", " ", f"<script>var q = '{r.q['q']}'</script>")))       # noqa: E731
    site.pages |= {"/b": lambda r: (302, {"Location": "/c?q=" + quote(r.q["q"])}, ""), "/c": slow}
    f = _reflected(site, lambda r: (301, {"Location": "/b?q=" + quote(r.q["q"])}, ""), f"'-alert({N})-'")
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
