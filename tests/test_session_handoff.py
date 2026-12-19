"""Agent browser session hand-over (``browser_open(url, session_from_flow_id=N)``): the human logs in in the
normal Open Browser window (e.g. behind a bot check that refuses the automated window), the agent window takes
over that flow's Cookie header. Same origin only, bot-check cookies never, values never in any output."""
from __future__ import annotations

import json

import pytest

from blackwall import agentbrowser, browser, cdp, config, db
from test_agentbrowser import FakeBrowser, fake  # noqa: F401  (fixture re-use)

COOKIE = "sid=SECRET-SID; cf_clearance=SECRET-CF; theme=dark; _px3=SECRET-PX; sid=SHADOWED"


@pytest.fixture(autouse=True)
def _clean_history():
    db.init_db()
    conn = db.connect()
    mark = conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
    conn.close()
    yield
    conn = db.connect()
    conn.execute("DELETE FROM flows WHERE id > ?", (mark,))
    conn.close()


def _flow(url: str, cookies: list[str] = (COOKIE,), extra=()) -> int:
    import httpx
    u = httpx.URL(url)
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method="GET", scheme=u.scheme, host=u.host,
                              port=u.port or {"http": 80, "https": 443}[u.scheme], path=u.raw_path.decode(), url=url,
                              http_version="HTTP/1.1",
                              req_headers=[("Host", u.host), *(("Cookie", c) for c in cookies), *extra],
                              req_body=None, status_code=200, reason="OK", resp_headers=[], resp_body=b"ok",
                              duration_ms=1.0)
    finally:
        conn.close()


def _set_cookie_calls(fb) -> list[dict]:
    return [p for n, p in fb.calls if n == "Storage.setCookies"]


def _no_values(text: str) -> None:
    assert "SECRET" not in text and "SHADOWED" not in text


def test_bot_check_cookie_names():
    for n in ("cf_clearance", "__CF_BM", "_cfuvid", "cf_chl_rc_m", "__cflb", "datadome", "_px", "_px2", "_px3", "_pxhd",
              "_pxvid", "_abck", "ak_bmsc", "bm_sv", "bm_sz", "bm_mi", "incap_ses_123_45", "visid_incap_9", "nlbi_9",
              "reese84", "__ddg1_", "__ddgid_", "aws-waf-token", "bm_s", "bm_so", "bm_lso", "sbsd", "pxcts",
              "KP_UIDz", "KP_UIDz-ssn"):
        assert agentbrowser.is_bot_check_cookie(n), n
    for n in ("sid", "session", "cf", "px", "abck", "theme", "__Host-sid", "bm", "kp_uid", "aws-waf"):
        assert not agentbrowser.is_bot_check_cookie(n), n


def test_cookies_set_before_navigation_for_the_origin_only(api, fake):
    fid = _flow("http://target.test/account")
    r = api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/app",
                                                  "session_from_flow_id": fid})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["cookies_set"] == ["sid", "theme"] and out["cookies_skipped_bot_check"] == ["_px3", "cf_clearance"]
    _no_values(r.text)
    fb = fake.instances[0]
    names = fb.names()
    assert names.index("Storage.setCookies") < names.index("Page.navigate")
    (call,) = _set_cookie_calls(fb)
    assert call["cookies"] == [
        {"name": "sid", "value": "SECRET-SID", "url": "http://target.test/", "path": "/", "secure": False},
        {"name": "theme", "value": "dark", "url": "http://target.test/", "path": "/", "secure": False}]
    assert all("domain" not in c and "httpOnly" not in c and "expires" not in c for c in call["cookies"])


def test_https_origin_with_port_is_secure_and_keeps_the_port(api, fake):
    fid = _flow("https://target.test:8443/x")
    r = api.post("/api/agent-browser/open", json={"name": "A", "url": "https://target.test:8443/",
                                                  "session_from_flow_id": fid})
    assert r.status_code == 200, r.text
    (call,) = _set_cookie_calls(fake.instances[0])
    assert {c["url"] for c in call["cookies"]} == {"https://target.test:8443/"}
    assert all(c["secure"] for c in call["cookies"])


@pytest.mark.parametrize("flow_url", ["http://target.test:8080/", "https://target.test/", "http://other.target.test/"])
def test_flow_on_another_origin_is_refused(api, fake, flow_url):
    config.save(dict(config.load(), allowed_hosts=["target.test", "*.target.test"]))
    fid = _flow(flow_url)
    r = api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/",
                                                  "session_from_flow_id": fid})
    assert r.status_code == 400 and "never sent to another host" in r.json()["detail"]
    _no_values(r.text)
    assert fake.instances == []          # refused before any window opened


def test_flow_without_cookie_or_with_only_bot_cookies_is_refused(api, fake):
    fid = _flow("http://target.test/", cookies=[], extra=[("Authorization", "Bearer SECRET-TOKEN")])
    r = api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/", "session_from_flow_id": fid})
    assert r.status_code == 400 and "no Cookie header" in r.json()["detail"] and "send_request" in r.json()["detail"]
    _no_values(r.text)
    fid = _flow("http://target.test/", cookies=["cf_clearance=SECRET-CF; __cf_bm=SECRET-BM", "datadome=SECRET-DD"])
    r = api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/", "session_from_flow_id": fid})
    assert r.status_code == 400 and "only bot-check cookies" in r.json()["detail"]
    assert "__cf_bm" in r.json()["detail"]
    _no_values(r.text)
    assert fake.instances == []


def test_url_is_required(api, fake):
    fid = _flow("http://target.test/")
    r = api.post("/api/agent-browser/open", json={"name": "A", "session_from_flow_id": fid})
    assert r.status_code == 400 and "needs a url" in r.json()["detail"]
    assert fake.instances == []


def test_without_hand_over_nothing_changes(api, fake):
    r = api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/"})
    assert r.status_code == 200 and "cookies_set" not in r.json()
    assert _set_cookie_calls(fake.instances[0]) == []


def test_agent_out_of_scope_flow_looks_absent(agent_api, fake):
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["target.test"]))
    out = _flow("http://other.test/")      # out of the agent's scope
    conn = db.connect()
    missing = conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0] + 1000
    conn.close()
    got = []
    for fid in (out, missing):
        r = agent_api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/",
                                                            "session_from_flow_id": fid})
        got.append((r.status_code, r.json()))
        assert "other.test" not in r.text
        _no_values(r.text)
    assert got[0] == got[1] and got[0][0] == 404
    assert all(_set_cookie_calls(b) == [] for b in fake.instances)


def test_agent_in_scope_hand_over_is_audited_without_values(agent_api, fake):
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["target.test"]))
    fid = _flow("http://target.test/")
    r = agent_api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/",
                                                        "session_from_flow_id": fid})
    assert r.status_code == 200, r.text
    assert r.json()["cookies_set"] == ["sid", "theme"]
    rows = [a for a in agent_api.human.get("/api/agent/audit", params={"limit": 50}).json()["audit"]
            if a["tool"] == "browser_open"]
    assert rows and rows[-1]["summary"]["session_from_flow_id"] == fid
    _no_values(json.dumps(rows))


def test_mcp_browser_open_passes_the_flow_id(monkeypatch):
    from blackwall import mcp_server as m
    sent = []
    monkeypatch.setattr(m, "_ab_guard", lambda: None)
    monkeypatch.setattr(m, "_require_allowed", lambda host: None)
    monkeypatch.setattr(m, "_ab", lambda path, body=None, **k: sent.append((path, body)) or {"url": "x"})
    m.browser_open("A", "http://target.test/", session_from_flow_id=7)
    m.browser_open("A", "http://target.test/")
    assert sent[0] == ("/open", {"name": "A", "url": "http://target.test/", "session_from_flow_id": 7})
    assert "session_from_flow_id" not in sent[1][1]


@pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")
def test_real_browser_sends_the_handed_over_cookie_on_its_first_request(tmp_path, monkeypatch, wire):
    """The wire server is the proxy (the browser sends absolute URLs): the very first request to the site carries
    the handed-over cookie and no bot-check cookie; another host gets none of them."""
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True, "timeout": 10.0}))
    s = agentbrowser.AgentSession("H", f"127.0.0.1:{wire.port}", profile=tmp_path / "prof")
    try:
        cookies, skipped = agentbrowser.handoff_cookies([COOKIE])
        s.set_cookies("http://site.test", cookies)
        s.nav("http://site.test/app/page")
        first = next(r for r in wire.requests if b"site.test/app/page" in r.split(b"\r\n", 1)[0])
        head = first.decode("latin-1").lower()
        cookie = next(line for line in head.split("\r\n") if line.startswith("cookie:"))
        assert "sid=secret-sid" in cookie and "theme=dark" in cookie
        assert "cf_clearance" not in head and "_px3" not in head and "shadowed" not in head
        assert skipped == ["_px3", "cf_clearance"]
        s.nav("http://other.test/")
        other = next(r for r in wire.requests if b"other.test" in r.split(b"\r\n", 1)[0])
        assert b"cookie:" not in other.lower()
    finally:
        s.close()
