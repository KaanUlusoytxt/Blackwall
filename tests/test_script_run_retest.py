"""The retest of a script_run proof: "fixed" needs the page to load as it did when the payload ran."""
from __future__ import annotations

import contextlib
import html
import json
import time
from types import SimpleNamespace
from urllib.parse import quote

import httpx
import pytest

from blackwall import hunt_agent
from blackwall.mcp_tools import engine, findings
from blackwall.proof import scriptrun_run
from test_proof_script_run import (  # noqa: F401 - fixtures
    IMG, N, PAGE, Q, TAG, _board, _clean_history, _echo, _foreground, _reflected, _set_scope, chromium, site,
)


@pytest.fixture(autouse=True)
def _shorter_waits(monkeypatch):
    """Eight looks for each test, and nothing here comes late unless the test says so."""
    from blackwall.proof import scriptrun_run
    monkeypatch.setattr(scriptrun_run, "DWELL_S", 0.4)
    monkeypatch.setattr(scriptrun_run, "RETEST_DWELL_S", 0.4)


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


def _again(site, f):
    return site.api.post(f"/api/agent/findings/{f['id']}/retest", json={}).json()


JS, JSON = {"Content-Type": "text/javascript"}, {"Content-Type": "application/json"}
DOM = {"/s": lambda r: PAGE % "<b id=o></b><script src=/app.js></script>", "/config": lambda r: (200, JSON, '{"ok": 1}'),
       "/app.js": lambda r: (200, JS, f"fetch('/config').then(r => r.json()).then(c => {{ if (c.ok) o.innerHTML = {Q} }})")}


@chromium
@pytest.mark.parametrize("extra, more", [
    ("<script src=/gone.js></script><script>fetch('/me')</script>", {"/me": lambda r: (401, JSON, "{}")}),
    ("<script>navigator.sendBeacon('/rum', 'x'); fetch('/count', {method: 'POST'})</script>", {}),
    ("<script>navigator.sendBeacon('http://127.0.0.2:9/rum', 'x')</script>", {}),
    ("<script>new EventSource('/live')</script>",
     {"/live": lambda r: (200, {"Content-Type": "text/event-stream"}, ((time.sleep(0.4), "data: x\n\n")[1] for _ in range(5)))}),
    # two requests that look the same to the engine, one of them answered well
    ("<img src=/avatar/12><img src=/avatar/13>", {"/avatar/12": lambda r: (200, {"Content-Type": "image/gif"}, "x")}),
    ("<script>fetch('/api?id=1'); fetch('/api?id=2')</script>", {"/api": lambda r: (200 if r.q["id"] == "1" else 401, JSON, "{}")}),
], ids=["always_missing", "own_post", "foreign_beacon", "stream", "one_of_two_pictures", "one_of_two_queries"])
def test_a_real_fix_is_seen_on_a_page_where_something_always_fails(site, extra, more):
    site.pages |= more
    f = _reflected(site, lambda r: PAGE % (r.q["q"] + extra))
    assert f["status"] == "proven", f["proof_result"]
    site.pages["/s"] = lambda r: PAGE % (html.escape(r.q["q"]) + extra)
    got = _again(site, f)
    assert got["verdict"] == "fixed", got


@chromium
def test_a_real_fix_is_seen_on_a_page_that_is_little_more_than_the_payload(site):
    f = _reflected(site, lambda r: f"<h1>Hello {r.q['q']}</h1>")
    assert f["status"] == "proven", f["proof_result"]
    site.pages["/s"] = lambda r: f"<h1>Hello {html.escape(r.q['q'])}</h1>"
    got = _again(site, f)
    assert got["verdict"] == "fixed", got
    site.pages["/s"] = lambda r: "<h1>Blocked</h1>"
    assert _again(site, f)["verdict"] == "inconclusive"


@pytest.mark.parametrize("write", [
    str, html.escape, lambda t: html.escape(html.escape(t)), quote, lambda t: quote(t).replace("%20", "+"), json.dumps,
    lambda t: json.dumps(t).replace("<", "\\u003c").replace("&", "\\u0026"), lambda t: t.replace("'", "\\'").replace("/", "\\/").replace("<", "\\x3C"),
    lambda t: json.dumps(html.escape(t)), lambda t: t.replace("<", "&#60;").replace(">", "&#x3E;").replace("'", "&apos;"),
], ids=["raw", "html", "html_twice", "address", "form", "json", "json_in_a_script", "script", "html_in_json", "numbers"])
def test_a_payload_that_was_made_harmless_is_known_again(write):
    for payload in (IMG, TAG, f"\"' autofocus onfocus=alert({N}) x='ç", f"</script><svg onload=alert&#40;{N})>", f"';alert({N});//"):
        shown = scriptrun_run._as_shown(payload)
        assert shown.search(f"<p>{write(payload)}</p>"), (payload, write(payload))
        for part in ("<", "onerror=", "script>", "alert"):
            if part in payload:
                assert not shown.search(f"<p>{write(payload.replace(part, ''))}</p>"), (payload, part)


@chromium
def test_a_real_fix_of_a_dom_xss_is_seen(site):
    site.pages |= DOM
    f = _reflected(site, DOM["/s"])
    assert f["status"] == "proven" and f["proof_result"]["page_state"]["draws"], f["proof_result"]
    assert "page_state" not in findings._finding_row(f)["proof_result"]
    site.pages["/app.js"] = lambda r: (200, JS, DOM["/app.js"](r)[2].replace("innerHTML", "textContent"))
    got = _again(site, f)
    assert got["verdict"] == "fixed", got


def test_what_only_a_retest_reads_is_not_told_to_the_agent(monkeypatch, tmp_path):
    got = {"passed": True, "reason": "ran", "page_state": {"echo": {}}, "previous": {"page_state": {}}}
    answer = httpx.Response(200, json={"id": 1, "status": "proven", "title": "XSS", "proof_result": got})
    monkeypatch.setattr(engine, "_require_allowed", lambda host: None)
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(findings, "_require_finding_allowed", lambda c, i: None)
    monkeypatch.setattr(engine, "_client", lambda: contextlib.nullcontext(SimpleNamespace(post=lambda *a, **k: answer)))
    report = hunt_agent.Findings(str(tmp_path), hunt_agent.Redactor([]))
    report.refresh(lambda: [answer.json()])
    told = [findings.record_finding("XSS", "xss", "http://a.test/", [1], "e", "high"), findings.verify_finding(1),
            findings._finding_row(answer.json()), *json.loads((tmp_path / "findings.json").read_text())]
    assert [f["proof_result"] for f in told] == [{"passed": True, "reason": "ran"}] * 4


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
