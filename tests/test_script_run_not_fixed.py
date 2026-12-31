"""The retest of a script_run proof: a silent payload on a page that does not load as it did is no fix."""
from __future__ import annotations

import html
import json
import re
import threading
from urllib.parse import quote

import pytest

from blackwall import db, headless
from test_proof_script_run import IMG, PAGE, Q, TAG, _clean_history, _echo, _foreground, _reflected, _set_scope, chromium, site  # noqa: F401 - fixtures
from test_script_run_retest import DOM, JS, JSON, _again, _shorter_waits  # noqa: F401

LOGIN = "<!doctype html><title>Log in</title><form>Log in to go on<input name=user></form>"
APP = PAGE % "<b id=o></b><script>fetch('/api' + location.search).then(r => r.json()).then(d => o.innerHTML = d.q)</script>"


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


@chromium
@pytest.mark.parametrize("pages, path, broken, reason", [
    ({"/s": lambda r: PAGE % "<b id=o></b><script src=/app.js></script>", "/app.js": lambda r: (200, JS, f"o.innerHTML = {Q}")},
     "/app.js", lambda r: (404, {}, "gone"), "/app.js is answered 404"),
    ({"/s": lambda r: APP, "/api": lambda r: (200, JSON, json.dumps(r.q))}, "/api", lambda r: (503, JSON, "{}"), "/api?q={text} is answered 503"),
    ({"/s": lambda r: APP, "/api": lambda r: (200, JSON, json.dumps(r.q))}, "/api", lambda r: (200, JSON, '{"q": "blocked"}'), "come back in /api"),
    ({"/s": lambda r: (302, {"Location": "/r?q=" + quote(r.q["q"])}, ""), "/r": _echo, "/login": lambda r: LOGIN}, "/s", lambda r: (302, {"Location": "/login"}, ""), "lead to /r"),
    ({"/s": lambda r: PAGE % "<script>location = '/r' + location.search</script>", "/r": _echo}, "/r", lambda r: (403, {}, "no"), "/r?q={text} is answered 403"),
    ({"/s": lambda r: PAGE % f'<iframe src="/f?q={quote(r.q["q"])}"></iframe>', "/f": _echo}, "/f", lambda r: LOGIN, "come back in /f"),
    # a DOM XSS: the number is in no answer, but the page showed it
    (DOM, "/config", lambda r: (200, JSON, '{"error": "log in"}'), "as the browser shows it"),
    (DOM, "/app.js", lambda r: (200, JS, "/* back soon */"), "as the browser shows it"),
    # one of two requests to the same address had failed at the proof too, but not both
    ({"/s": lambda r: PAGE % f"<b id=o></b><script>fetch('/d/1'); fetch('/d/2').then(r => {{ if (r.ok) o.innerHTML = {Q} }})</script>",
      "/d/2": lambda r: "ok"}, "/d/2", lambda r: (404, {}, "gone"), "/d/{id} is answered 404, and it was answered 2xx or 4xx"),
], ids=["script", "data_fails", "data_blocked", "redirect", "script_redirect", "frame", "dom_data_says_no", "dom_script_empty", "one_of_two"])
def test_a_page_that_does_not_come_as_far_as_it_did_is_no_fix(site, pages, path, broken, reason):
    """The first answer is the same as ever; what the payload needs comes later, and that is what is missing."""
    site.pages |= pages
    f = _reflected(site, pages["/s"])
    assert f["status"] == "proven", f["proof_result"]
    site.pages[path] = broken
    got = _again(site, f)
    assert got["verdict"] == "inconclusive" and reason in got["reason"], got


def _box(r):
    """The search box of the site, which escapes: the number comes back there whatever happens below."""
    return f'<input name=q value="{html.escape(r.q["q"])}">'


@chromium
@pytest.mark.parametrize("pages, path, broken, reason", [
    ({"/s": lambda r: PAGE % (_box(r) + f"<h2>Results for {r.q['q']}</h2>")},
     "/s", lambda r: PAGE % (_box(r) + (f"<h2>Results for {r.q['q']}</h2>" if "<" not in r.q["q"] else "<h2>Blocked</h2>")), "come back in the page itself as often"),
    (DOM | {"/s": lambda r: _box(r) + DOM["/s"](r)}, "/config", lambda r: (200, JSON, '{"error": "log in"}'), "as the browser shows it as often"),
    # two uses of one address, told apart by the plain words of their query
    ({"/s": lambda r: PAGE % ("<b id=o></b><i id=s></i><script>const j = a => fetch(`/ajax?action=${a}&n=${Math.random()}&q=` + encodeURIComponent(%s)).then(r => r.json());"
                              "j('suggest').then(d => s.textContent = d.q); j('search').then(d => o.innerHTML = d.q)</script>" % Q),
      "/ajax": lambda r: (200, JSON, json.dumps(r.q))},
     "/ajax", lambda r: (200, JSON, json.dumps(r.q if r.q["action"] == "suggest" else {"q": "blocked"})), "come back in /ajax?action=search&n={v}&q={text} as often"),
], ids=["blocked_inside_the_page", "data_says_no", "one_of_two_actions"])
def test_a_number_that_stands_elsewhere_too_does_not_hide_that_it_is_missing(site, pages, path, broken, reason):
    site.pages |= pages
    f = _reflected(site, pages["/s"])
    assert f["status"] == "proven", f["proof_result"]
    site.pages[path] = broken
    got = _again(site, f)
    assert got["verdict"] == "inconclusive" and reason in got["reason"], got


@chromium
@pytest.mark.parametrize("payload, taken", [(TAG, "</?script>"), (IMG, "onerror=")], ids=["tag", "handler"])
def test_a_filter_that_takes_a_part_of_the_payload_out_is_no_fix(site, payload, taken):
    f = _reflected(site, _echo, payload)
    site.pages["/s"] = lambda r: PAGE % re.sub(taken, "", r.q["q"])
    got = _again(site, f)
    assert got["verdict"] == "inconclusive" and "part of it missing" in got["reason"], got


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
