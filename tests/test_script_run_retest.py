"""The retest of a script_run proof: "fixed" needs the page to load as it did when the payload ran."""
from __future__ import annotations

import html
import json
import threading
import time
from urllib.parse import quote

import pytest

from blackwall import db, headless
from blackwall.mcp_tools import findings
from test_proof_script_run import (  # noqa: F401 - fixtures
    IMG, PAGE, Q, _board, _clean_history, _echo, _foreground, _reflected, _set_scope, _short_waits, chromium, site,
)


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


def _again(site, f):
    return site.api.post(f"/api/agent/findings/{f['id']}/retest", json={}).json()


JS, JSON = {"Content-Type": "text/javascript"}, {"Content-Type": "application/json"}
LOGIN = "<!doctype html><title>Log in</title><form>Log in to go on<input name=user></form>"
DOM = {"/s": lambda r: PAGE % "<b id=o></b><script src=/app.js></script>", "/config": lambda r: (200, JSON, '{"ok": 1}'),
       "/app.js": lambda r: (200, JS, f"fetch('/config').then(r => r.json()).then(c => {{ if (c.ok) o.innerHTML = {Q} }})")}
APP = PAGE % "<b id=o></b><script>fetch('/api' + location.search).then(r => r.json()).then(d => o.innerHTML = d.q)</script>"


@chromium
@pytest.mark.parametrize("pages, path, broken, reason", [
    ({"/s": lambda r: PAGE % "<b id=o></b><script src=/app.js></script>", "/app.js": lambda r: (200, JS, f"o.innerHTML = {Q}")},
     "/app.js", lambda r: (404, {}, "gone"), "/app.js is answered 404"),
    ({"/s": lambda r: APP, "/api": lambda r: (200, JSON, json.dumps(r.q))}, "/api", lambda r: (503, JSON, "{}"), "/api is answered 503"),
    ({"/s": lambda r: APP, "/api": lambda r: (200, JSON, json.dumps(r.q))}, "/api", lambda r: (200, JSON, '{"q": "blocked"}'), "come back in /api"),
    ({"/s": lambda r: (302, {"Location": "/r?q=" + quote(r.q["q"])}, ""), "/r": _echo, "/login": lambda r: LOGIN}, "/s", lambda r: (302, {"Location": "/login"}, ""), "lead to /r"),
    ({"/s": lambda r: PAGE % "<script>location = '/r' + location.search</script>", "/r": _echo}, "/r", lambda r: (403, {}, "no"), "/r is answered 403"),
    ({"/s": lambda r: PAGE % f'<iframe src="/f?q={quote(r.q["q"])}"></iframe>', "/f": _echo}, "/f", lambda r: LOGIN, "come back in /f"),
    # a DOM XSS: the number is in no answer, but the page showed it
    (DOM, "/config", lambda r: (200, JSON, '{"error": "log in"}'), "as the browser shows it"),
    (DOM, "/app.js", lambda r: (200, JS, "/* back soon */"), "as the browser shows it"),
], ids=["script", "data_fails", "data_blocked", "redirect", "script_redirect", "frame", "dom_data_says_no", "dom_script_empty"])
def test_a_page_that_does_not_come_as_far_as_it_did_is_no_fix(site, pages, path, broken, reason):
    """The first answer is the same as ever; what the payload needs comes later, and that is what is missing."""
    site.pages |= pages
    f = _reflected(site, pages["/s"])
    assert f["status"] == "proven", f["proof_result"]
    site.pages[path] = broken
    got = _again(site, f)
    assert got["verdict"] == "inconclusive" and reason in got["reason"], got


@chromium
@pytest.mark.parametrize("extra, more", [
    ("<script src=/gone.js></script><script>fetch('/me')</script>", {"/me": lambda r: (401, JSON, "{}")}),
    ("<script>navigator.sendBeacon('/rum', 'x'); fetch('/count', {method: 'POST'})</script>", {}),
    ("<script>navigator.sendBeacon('http://127.0.0.2:9/rum', 'x')</script>", {}),
    ("<script>new EventSource('/live')</script>",
     {"/live": lambda r: (200, {"Content-Type": "text/event-stream"}, ((time.sleep(0.4), "data: x\n\n")[1] for _ in range(20)))}),
], ids=["always_missing", "own_post", "foreign_beacon", "stream"])
def test_a_real_fix_is_seen_on_a_page_where_something_always_fails(site, extra, more):
    site.pages |= more
    f = _reflected(site, lambda r: PAGE % (r.q["q"] + extra))
    assert f["status"] == "proven", f["proof_result"]
    site.pages["/s"] = lambda r: PAGE % (html.escape(r.q["q"]) + extra)
    got = _again(site, f)
    assert got["verdict"] == "fixed", got


@chromium
def test_a_real_fix_of_a_dom_xss_is_seen(site):
    site.pages |= DOM
    f = _reflected(site, DOM["/s"])
    assert f["status"] == "proven" and f["proof_result"]["page_state"]["draws"], f["proof_result"]
    assert "page_state" not in findings._finding_row(f)["proof_result"]
    site.pages["/app.js"] = lambda r: (200, JS, DOM["/app.js"](r)[2].replace("innerHTML", "textContent"))
    got = _again(site, f)
    assert got["verdict"] == "fixed", got


@chromium
def test_a_real_fix_is_seen_on_a_list_that_grows(site):
    _board(site)
    v, a = site.send("/board"), site.send("/add", "POST", "text=" + quote(IMG))
    f = site.record(a, "/add", view_flow_id=v).json()
    assert f["status"] == "proven", f["proof_result"]
    _board(site, show=html.escape)
    for n in (1, 2):
        got = _again(site, f)
        assert got["verdict"] == "fixed" and len(site.store) == 5 + 4 * n, got


@chromium
def test_a_payload_that_is_gone_from_the_page_is_left_to_a_human(site):
    """A filter that refuses it and a sanitizer that removes it look the same from outside."""
    f = _reflected(site, _echo)
    site.pages["/s"] = lambda r: PAGE % r.q["q"].split("<")[0]
    got = _again(site, f)
    assert got["verdict"] == "inconclusive" and "would be a fix" in got["reason"] and "human" in got["reason"], got


@chromium
def test_a_payload_whose_number_the_page_never_showed_is_left_to_a_human(site):
    """It went to setTimeout: a page that has lost its data is as silent as a repaired one."""
    site.pages |= DOM | {"/app.js": lambda r: (200, JS, f"fetch('/config').then(r => r.json()).then(c => {{ if (c.ok) setTimeout({Q}) }})")}
    f = _reflected(site, DOM["/s"], "alert(31337)")
    assert f["status"] == "proven", f["proof_result"]
    site.pages["/config"] = lambda r: (200, JSON, '{"error": "log in"}')
    got = _again(site, f)
    assert got["verdict"] == "inconclusive" and "never showed" in got["reason"], got


@chromium
def test_a_proof_that_does_not_say_how_the_page_loaded_is_never_called_fixed(site):
    f = _reflected(site, _echo)
    old = {k: v for k, v in f["proof_result"].items() if k != "page_state"}
    assert len(old) == len(f["proof_result"]) - 1
    conn = db.connect()
    conn.execute("UPDATE agent_findings SET proof_result=? WHERE id=?", (json.dumps(old), f["id"]))
    conn.commit()
    conn.close()
    site.pages["/s"] = lambda r: PAGE % html.escape(r.q["q"])
    got = _again(site, f)
    assert got["verdict"] == "inconclusive" and "record it again" in got["reason"], got
