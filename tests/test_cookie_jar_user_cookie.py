"""The cookie jar must not overwrite a cookie the user typed in Repeater/Intruder.

Real case (PortSwigger "Modifying serialized objects"): the session cookie was
edited to admin=b:1 in Repeater, the jar silently put the original b:0 back and
the request came back 401.
"""
from blackwall import session

CFG = {"session": {"cookie_jar": {"enabled": True, "from_proxy": True,
                                  "tools": ["repeater", "intruder", "scanner"]}, "rules": []}}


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
