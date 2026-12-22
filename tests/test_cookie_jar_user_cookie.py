"""The cookie jar must not overwrite a cookie the user typed in Repeater/Intruder.

Real case (PortSwigger "Modifying serialized objects"): the session cookie was
edited to admin=b:1 in Repeater, the jar silently put the original b:0 back and
the request came back 401.
"""
import pytest

from blackwall import db, session

CFG = {"session": {"cookie_jar": {"enabled": True, "from_proxy": True,
                                  "tools": ["repeater", "intruder", "scanner"]}, "rules": []}}


@pytest.fixture(autouse=True)
def _database():
    db.init_db()            # the jar table is read; this file may be the first one of its worker


def _prep(monkeypatch, tool, headers, macro_results=()):
    monkeypatch.setattr(session, "jar_cookies_for", lambda conn, host, path: [("session", "JAR"), ("lang", "en")])
    notes: list[str] = []
    _u, h, _b = session._prepare(CFG, tool, "https://lab.example/admin", headers, None, list(macro_results), notes)
    return dict(h).get("Cookie"), notes


def test_repeater_keeps_typed_cookie_and_adds_missing(monkeypatch):
    cookie, notes = _prep(monkeypatch, "repeater", [("Cookie", "session=EDITED")])
    assert cookie == "session=EDITED; lang=en"
    assert any("kept your session" in n for n in notes)


def test_intruder_payload_in_cookie_survives(monkeypatch):
    cookie, _ = _prep(monkeypatch, "intruder", [("Cookie", "session=PAYLOAD1")])
    assert "session=PAYLOAD1" in cookie and "JAR" not in cookie


def test_scanner_still_takes_fresh_cookie_from_jar(monkeypatch):
    cookie, _ = _prep(monkeypatch, "scanner", [("Cookie", "session=STALE")])
    assert cookie == "session=JAR; lang=en"


def test_repeater_without_cookie_gets_jar(monkeypatch):
    cookie, _ = _prep(monkeypatch, "repeater", [("Host", "lab.example")])
    assert cookie == "session=JAR; lang=en"


def test_macro_relogin_cookie_still_wins_in_repeater(monkeypatch):
    res = [{"cookies": {"session": "NEWLOGIN"}, "values": {}}]
    cookie, _ = _prep(monkeypatch, "repeater", [("Cookie", "session=EXPIRED")], res)
    assert "session=NEWLOGIN" in cookie


# Real case (PortSwigger "Scanning non-standard data structures"): the active
# scanner put its payloads into the session cookie, and the jar put the real
# session value back before every request: cookie insertion points were never tested.
def test_scanner_payload_cookie_survives_jar(monkeypatch):
    cookie, notes = _prep(monkeypatch, "scanner", [("Cookie", "session=PAYLOAD; lang=fr")])
    assert cookie == "session=JAR; lang=en"            # unmarked: the jar still refreshes all
    h, keep = session.pop_keep_cookies([("Cookie", "session=PAYLOAD"), ("X-Blackwall-Keep-Cookie", "session")])
    assert keep == {"session"} and all(k.lower() != "x-blackwall-keep-cookie" for k, _ in h)
    monkeypatch.setattr(session, "jar_cookies_for", lambda conn, host, path: [("session", "JAR"), ("lang", "en")])
    _u, h2, _b = session._prepare(CFG, "scanner", "https://lab.example/", h, None, [], [], keep)
    assert dict(h2)["Cookie"] == "session=PAYLOAD; lang=en"


def test_marked_cookie_survives_macro_relogin(monkeypatch):
    monkeypatch.setattr(session, "jar_cookies_for", lambda conn, host, path: [])
    res = [{"cookies": {"session": "NEWLOGIN", "other": "x"}, "values": {}}]
    _u, h, _b = session._prepare(CFG, "scanner", "https://lab.example/", [("Cookie", "session=PAYLOAD")], None,
                                 res, [], frozenset({"session"}))
    assert dict(h)["Cookie"] == "session=PAYLOAD; other=x"


def test_cookie_insertion_point_marks_its_cookie():
    from blackwall import active
    base = active.Base(method="GET", url="https://lab.example/", headers=[("Cookie", "a=1; session=wiener:tok")], body=b"")
    ip = next(p for p in active.insertion_points(base) if p.kind == "cookie" and p.name == "session") \
        if hasattr(active, "insertion_points") else active.InsertionPoint("cookie", "session", "wiener:tok", 1)
    _url, headers, _body = active.build(base, ip, "PAYLOAD")
    assert ("X-Blackwall-Keep-Cookie", "session") in headers
    assert "session=PAYLOAD" in dict(headers)["Cookie"]


def test_tampered_cookie_probe_never_triggers_relogin(monkeypatch):
    """Scanning the session cookie: a probe gets "session invalid" on purpose. A macro
    re-login there rotated the token and every later probe of the scan used a dead one."""
    import httpx
    rule = {"name": "lab", "enabled": True, "tools": ["scanner"], "hosts": [], "macro_id": 1,
            "when": "invalid", "invalid_where": "location", "invalid_regex": "/login"}
    from blackwall import config
    cfg = dict(config.load(), session={"cookie_jar": {"enabled": True, "from_proxy": True, "tools": ["scanner"]},
                                       "rules": [rule]})
    monkeypatch.setattr(config, "load", lambda *a, **k: cfg)
    monkeypatch.setattr(session, "jar_cookies_for", lambda conn, host, path: [("session", "JAR")])
    observed = []
    monkeypatch.setattr(session, "_observe", lambda resp, cfg: observed.append(resp))
    calls = []

    def macro(*a, **k):
        calls.append(a)
        raise RuntimeError("macro ran")
    monkeypatch.setattr(session, "_run_rule_macros", macro)
    seen = []
    from blackwall import httpsend

    def fake_send(client, req, follow_redirects):
        seen.append(req.headers.get("cookie"))
        return httpx.Response(302, headers={"Location": "/login"}, request=req)
    monkeypatch.setattr(httpsend, "send_sync", fake_send)
    monkeypatch.setattr(session, "_plugin_response", lambda *a, **k: None)
    with httpx.Client() as client:
        session.send_sync(client, tool="scanner", method="GET", url="https://lab.example/my-account",
                          headers=[("Cookie", "session=PAYLOAD"), ("X-Blackwall-Keep-Cookie", "session")],
                          body=None, follow_redirects=False)
        assert calls == [] and seen == ["session=PAYLOAD"]
        # its Set-Cookie (here the server re-issued ":token" with no user) must not reach the jar
        assert observed == []
        # an ordinary scanner request still re-logs in when the session expires
        import pytest
        with pytest.raises(RuntimeError, match="macro ran"):
            session.send_sync(client, tool="scanner", method="GET", url="https://lab.example/my-account",
                              headers=[("Cookie", "session=OLD")], body=None, follow_redirects=False)
        assert len(calls) == 1
