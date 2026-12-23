"""DOM scanner (DOM Invader-like): headless Chromium through a real Blackwall proxy
against a fake DOM lab (tests/domlab.py), plus the pure helpers."""
from __future__ import annotations

import time

import pytest

from blackwall import browser, cdp, config, domscan

import domlab

needs_browser = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")


# -- helpers -----------------------------------------------------------------------------
def test_canary_host():
    t = domscan.new_token()
    assert domscan.canary_host(domscan.canary_url(t)) == t
    assert domscan.canary_host(f"http://127.0.0.1/?next={domscan.canary_url(t)}") == ""
    assert domscan.canary_host("https://evil.example/") == ""


def test_message_shapes_from_listener():
    src = 'function (e) { var m = JSON.parse(e.data); if (m.action === "open-video") f.src = m.link; else if (m.action === "resize") f.height = m.size; }'
    shapes = domscan.message_shapes([src])
    tried = [{k: v for k, v in s.items() if v is not None} for s in shapes]
    # literals go only into the property they are compared with
    assert tried == [{}, {"action": "open-video"}, {"action": "resize"}]
    assert {"action", "link", "size"} <= set(shapes[0])
    sw = 'function (e) { var d = JSON.parse(e.data); switch (d.kind) { case "play": a.src = d.url; break; case "stop": break; } }'
    assert [{k: v for k, v in s.items() if v} for s in domscan.message_shapes([sw])] == [{}, {"kind": "play"}, {"kind": "stop"}]


def test_payload_families():
    assert domscan.payloads_for("innerHTML") == domscan.HTML_PAYLOADS
    assert domscan.payloads_for("eval") == domscan.JS_PAYLOADS
    assert domscan.payloads_for("script.src")[0].startswith("data:")
    assert domscan.payloads_for("iframe.src")[0].startswith("javascript:")
    assert domscan.payloads_for("document.cookie") == ()


def test_clobbering_candidates():
    assert domscan.clobbering_candidates("var appConfig = window.appConfig || {};") == ["appConfig"]


def test_gadget_names_skip_builtins():
    names = domscan.gadget_names("x.loaderUrl; y.length; z.call(); a.__proto__")
    assert "loaderUrl" in names and "length" not in names and "call" not in names


# -- the API ---------------------------------------------------------------------------------
def test_domscan_needs_scope(api):
    before = dict(config.load())
    try:
        config.save(dict(before, scope_enabled=False, allowed_hosts=[]))
        r = api.post("/api/tools/domscan", json={"urls": ["http://127.0.0.1:1/"]})
        assert r.status_code == 400
        config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
        assert api.post("/api/tools/domscan", json={"urls": ["http://other.test/"]}).status_code == 403
        assert api.post("/api/tools/domscan", json={"urls": ["http://127.0.0.1/"], "checks": ["nope"]}).status_code == 400
    finally:
        config.save(before)


# -- end to end ------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def lab():
    srv = domlab.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(scope="module")
def results(proxy, lab):
    """Every lab page scanned through the API: four jobs side by side (a browser each), results put together."""
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    try:
        with TestClient(app, base_url="http://127.0.0.1:8000") as c:
            c.headers["X-Blackwall-Token"] = "test-token"
            urls = [lab + p + (("?" + domlab.START_QUERY[p]) if p in domlab.START_QUERY else "") for p in domlab.PAGES]
            jids = []
            for i in range(4):
                r = c.post("/api/tools/domscan", json={"urls": urls[i::4], "timeout": 10})
                assert r.status_code == 200, r.text
                jids.append(r.json()["job_id"])
            deadline = time.time() + 400
            while time.time() < deadline:
                jobs = [c.get(f"/api/tools/job/{j}").json() for j in jids]
                if all(j["state"] != "running" for j in jobs):
                    break
                time.sleep(0.5)
            job = dict(jobs[0], state=next((j["state"] for j in jobs if j["state"] != "done"), "done"),
                       error=[j["error"] for j in jobs if j.get("error")],
                       **{k: [x for j in jobs for x in j[k]] for k in ("found", "log")})
            issues = c.get("/api/issues").json()["issues"]
    finally:
        config.save(before)
    assert job["state"] == "done", (job.get("error"), job["log"])
    return job, issues


def _found(results, path, kind=None):
    job, _ = results
    return [f for f in job["found"] if f["url"].split("?")[0].endswith(path) and (kind is None or f["type"] == kind)]


@needs_browser
@pytest.mark.parametrize("path,source,sink", [
    ("/innerhtml", "query:search", "innerHTML"),
    ("/docwrite-select", "query:storeId", "document.write"),     # needs the </select> breakout
    ("/product", "query:storeId", "document.write"),             # page 400s without its own productId
    ("/hash-jq", "location.hash (hashchange)", "jQuery()"),
    ("/slow/hash", "location.hash (hashchange)", "innerHTML"),   # the payload runs only after its slow image failed
    ("/webmsg", "postMessage (string)", "innerHTML"),
    ("/webmsg-js", "postMessage (string)", "navigation"),        # javascript: URL with "https:" in it
    ("/webmsg-json", "postMessage (JSON) .link", "iframe.src"),  # message built from the listener
    ("/name", "window.name", "innerHTML"),
    ("/pp", "loaderUrl", "script.src"),                         # gadget read from the page's script
    ("/pp-sanitized", "counterStart", "eval"),                   # __pro__proto__to__ bypass
    ("/pp-api", "→ value", "script.src"),                        # defineProperty descriptor gadget
    ("/pp-api-short", "→ value", "script.src"),                  # gadget batch split after a 400
    ("/pp-hash", "onDone", "setTimeout"),                        # pollution through the fragment
])
def test_confirmed_dom_xss(results, path, source, sink):
    got = _found(results, path, "dom-xss")
    assert any(source in f["source"] and f["sink"] == sink and f["confidence"] == "certain" for f in got), \
        (got, results[0]["log"])


@needs_browser
def test_open_redirect_after_click(results):
    got = _found(results, "/redirect", "dom-open-redirect")
    assert got and got[0]["source"] == "query:next"
    assert not _found(results, "/redirect", "dom-xss")


@needs_browser
def test_cookie_manipulation_is_one_finding(results):
    got = [f for f in _found(results, "/cookie", "dom-cookie") if f["source"].startswith(("query", "location ("))]
    assert len(got) == 1 and got[0]["source"] == "location (whole URL)"


@needs_browser
def test_prototype_pollution_sources(results):
    srcs = {f["source"] for f in _found(results, "/pp-sanitized", "proto-pollution")}
    assert any("__pro__proto__to__" in s for s in srcs)
    assert not any(s.startswith("query: __proto__") for s in srcs)     # the sanitizer does strip those
    assert any(f["source"].startswith("hash:") for f in _found(results, "/pp-hash", "proto-pollution"))


@needs_browser
def test_no_false_positives(results):
    assert not _found(results, "/safe")
    escaped = _found(results, "/escaped")
    assert escaped and all(f["type"] == "dom-flow" and f["confidence"] == "tentative" for f in escaped)


@needs_browser
def test_listener_and_clobbering_reported(results):
    assert _found(results, "/webmsg", "web-message")[0]["confidence"] == "firm"     # no origin check
    assert _found(results, "/clobber", "dom-clobbering")[0]["source"] == "window.appConfig"


@needs_browser
def test_findings_in_issues_and_nothing_left_the_machine(results):
    job, issues = results
    assert any(i["type"] == "dom-xss" and i["origin"] == "dom" for i in issues)
    from blackwall import db
    conn = db.connect()
    try:
        leaked = conn.execute("SELECT COUNT(*) FROM flows WHERE host LIKE ?", (f"%{cdp.CANARY_DOMAIN}",)).fetchone()[0]
        tagged = conn.execute("SELECT COUNT(*) FROM flows WHERE source = 'dom-scan'").fetchone()[0]
    finally:
        conn.close()
    assert leaked == 0, "canary hosts must never reach the proxy"
    assert tagged > 0, "the scan's page loads are in History as dom-scan"
