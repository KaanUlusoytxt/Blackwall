"""Field gap (round 5): ``send_request(session_from_flow_id=...)`` borrows a History flow's session
headers (Cookie, Authorization, CSRF/XSRF) for the same origin only. Raw bytes seen by a local server."""
from __future__ import annotations

import json

import pytest

from blackwall import db, mcp_server
from conftest import WireServer
from test_field_gaps import _hdr_lines, engine, sender  # noqa: F401

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ2aWN0aW0ifQ.c2lnbmF0dXJl"


def _flow(url: str, headers, method: str = "GET") -> int:
    from urllib.parse import urlsplit
    sp = urlsplit(url)
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method=method, scheme=sp.scheme, host=sp.hostname,
                              port=sp.port or (443 if sp.scheme == "https" else 80), path=sp.path or "/", url=url,
                              http_version="HTTP/1.1", req_headers=list(headers), req_body=None, status_code=200)
    finally:
        conn.close()


def _hdrs(raw: bytes) -> dict[str, str]:
    out = {}
    for ln in _hdr_lines(raw):
        k, _, v = ln.decode("latin-1").partition(":")
        out[k.strip().lower()] = v.strip()
    return out


# -- 1) send_request(session_from_flow_id=...) ---------------------------------------------------------
SESSION = [("Host", "x"), ("Authorization", f"Bearer {JWT}"), ("Cookie", "sid=abc"), ("X-XSRF-TOKEN", "xs-1"),
           ("User-Agent", "victim-ua"), ("X-Other", "not-a-session-header")]


def test_session_from_flow_lifts_only_session_headers_and_reports_names(sender):
    fid = _flow(sender.origin + "/me", SESSION)
    r = mcp_server.send_request(sender.origin + "/api/rpc", session_from_flow_id=fid)
    assert r["status"] == 200
    h = _hdrs(sender.requests[-1])
    assert h["authorization"] == f"Bearer {JWT}" and h["cookie"] == "sid=abc" and h["x-xsrf-token"] == "xs-1"
    assert "x-other" not in h and h.get("user-agent") != "victim-ua"          # only session headers travel
    assert r["session_headers_from_flow"] == ["authorization", "cookie", "x-xsrf-token"]
    dumped = json.dumps(r)
    assert JWT not in dumped and "sid=abc" not in dumped and "xs-1" not in dumped   # names only, never values


def test_session_from_flow_typed_header_wins(sender):
    fid = _flow(sender.origin + "/me", SESSION)
    r = mcp_server.send_request(sender.origin + "/p", headers={"authorization": "Bearer MINE"},
                                session_from_flow_id=fid)
    h = _hdr_lines(sender.requests[-1])
    auth = [ln for ln in h if ln.lower().startswith(b"authorization:")]
    assert auth == [b"authorization: Bearer MINE"]                             # not overwritten, not doubled
    assert "authorization" not in r["session_headers_from_flow"] and "cookie" in r["session_headers_from_flow"]


@pytest.mark.parametrize("src", ["http://127.0.0.1:{other}/me", "https://127.0.0.1:{port}/me", "http://localhost:{port}/me"])
def test_session_from_flow_on_another_origin_is_refused_and_nothing_sent(sender, monkeypatch, src):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1 localhost")
    fid = _flow(src.format(port=sender.port, other=sender.port + 1 if sender.port < 65535 else 1), SESSION)
    with pytest.raises(ValueError, match="another origin"):
        mcp_server.send_request(sender.origin + "/p", session_from_flow_id=fid)
    assert sender.requests == []


def test_session_from_flow_does_not_bypass_the_allow_list(sender):
    fid = _flow("http://evil.example/me", SESSION)
    with pytest.raises(ValueError, match="allow-list"):
        mcp_server.send_request("http://evil.example/p", session_from_flow_id=fid)
    assert sender.requests == []


def test_session_from_flow_unknown_or_sessionless_flow(sender):
    with pytest.raises(ValueError, match="no such flow"):
        mcp_server.send_request(sender.origin + "/p", session_from_flow_id=99999999)
    bare = _flow(sender.origin + "/me", [("Host", "x"), ("Accept", "*/*")])
    with pytest.raises(ValueError, match="no Cookie/Authorization"):
        mcp_server.send_request(sender.origin + "/p", session_from_flow_id=bare)
    assert sender.requests == []


def test_session_from_flow_leaves_bot_check_cookies_out_and_names_them(sender):
    """The same bot-check filter as browser_open's hand-over: the borrowed Cookie header carries no
    cf_clearance / _px* / ..., their names (never values) are reported. A flow with nothing else is refused."""
    fid = _flow(sender.origin + "/me", [("Cookie", "sid=abc; cf_clearance=CF-SECRET; theme=dark; _px3=PX-SECRET"),
                                        ("Authorization", f"Bearer {JWT}")])
    r = mcp_server.send_request(sender.origin + "/p", session_from_flow_id=fid)
    h = _hdrs(sender.requests[-1])
    assert h["cookie"] == "sid=abc; theme=dark" and h["authorization"] == f"Bearer {JWT}"
    assert r["cookies_skipped_bot_check"] == ["_px3", "cf_clearance"]
    assert "SECRET" not in json.dumps(r)
    # nothing to leave out: the Cookie header goes exactly as recorded
    plain = _flow(sender.origin + "/me", [("Cookie", "sid=abc; sid=old")])
    r = mcp_server.send_request(sender.origin + "/p", session_from_flow_id=plain)
    assert _hdrs(sender.requests[-1])["cookie"] == "sid=abc; sid=old" and r["cookies_skipped_bot_check"] == []
    n = len(sender.requests)
    only_bot = _flow(sender.origin + "/me", [("Cookie", "datadome=DD-SECRET; __cf_bm=BM-SECRET")])
    with pytest.raises(ValueError, match="only bot-check cookies") as exc:
        mcp_server.send_request(sender.origin + "/p", session_from_flow_id=only_bot)
    assert "SECRET" not in str(exc.value) and len(sender.requests) == n


def test_session_from_flow_is_dropped_when_a_redirect_leaves_the_origin(sender):
    other = WireServer()
    try:
        sender.responses[b"GET /same "] = (b"HTTP/1.1 302 Found\r\nLocation: /cross\r\nContent-Length: 0\r\n"
                                           b"Connection: close\r\n\r\n")
        sender.responses[b"GET /cross "] = (f"HTTP/1.1 302 Found\r\nLocation: {other.origin}/landing\r\n"
                                            "Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
        fid = _flow(sender.origin + "/me", SESSION)
        r = mcp_server.send_request(sender.origin + "/same", session_from_flow_id=fid, follow_redirects=True,
                                    headers={"X-Mine": "1"})
        assert r["status"] == 200 and len(r["redirects"]) == 2
        first, second = sender.requests[-2:]
        assert _hdrs(first)["authorization"] == f"Bearer {JWT}"
        assert _hdrs(second)["authorization"] == f"Bearer {JWT}"                 # same-origin hop keeps it
        (landing,) = other.requests
        lh = _hdrs(landing)
        assert "authorization" not in lh and "cookie" not in lh and "x-xsrf-token" not in lh
        assert lh["x-mine"] == "1"                                              # the caller's own headers: as before
        assert r["session_headers_dropped_on_redirect"] == [other.origin + "/landing"]
    finally:
        other.close()


# -- 2) send_request: the caller's own session headers stay on the first request's origin -----------------
TYPED = {"Authorization": f"Bearer {JWT}", "Cookie": "sid=typed", "X-CSRF-Token": "cs-1", "X-Mine": "1"}


def test_typed_session_headers_are_dropped_when_a_redirect_leaves_the_origin_and_come_back(sender):
    """sender /a -> other /b -> sender /c: the caller's Cookie / Authorization / CSRF headers go to /a and /c
    (the first request's origin), not to /b on another port; other headers travel on every hop."""
    other = WireServer()
    try:
        sender.responses[b"GET /a "] = (f"HTTP/1.1 302 Found\r\nLocation: {other.origin}/b\r\n"
                                        "Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
        other.responses[b"GET /b "] = (f"HTTP/1.1 307 Temporary Redirect\r\nLocation: {sender.origin}/c\r\n"
                                       "Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
        r = mcp_server.send_request(sender.origin + "/a", headers=TYPED, follow_redirects=True)
        assert r["status"] == 200 and r["redirects"] == [other.origin + "/b", sender.origin + "/c"]
        first, back = sender.requests[-2:]
        for raw in (first, back):                                            # the first origin: all of them
            h = _hdrs(raw)
            assert (h["authorization"], h["cookie"], h["x-csrf-token"], h["x-mine"]) == \
                (f"Bearer {JWT}", "sid=typed", "cs-1", "1")
        (cross,) = other.requests
        ch = _hdrs(cross)
        assert "authorization" not in ch and "cookie" not in ch and "x-csrf-token" not in ch
        assert ch["x-mine"] == "1"                                           # non-session headers: as before
        assert r["headers_dropped_on_redirect"] == ["authorization", "cookie", "x-csrf-token"]
        assert r["session_headers_dropped_on_redirect"] == [other.origin + "/b"]
        dumped = json.dumps(r)
        assert JWT not in dumped and "sid=typed" not in dumped and "cs-1" not in dumped   # names only
    finally:
        other.close()


def test_typed_session_headers_same_origin_redirect_keeps_them_and_reports_nothing(sender):
    sender.responses[b"GET /s1 "] = (b"HTTP/1.1 302 Found\r\nLocation: /s2\r\nContent-Length: 0\r\n"
                                     b"Connection: close\r\n\r\n")
    r = mcp_server.send_request(sender.origin + "/s1", headers=TYPED, follow_redirects=True)
    assert r["redirects"] == [sender.origin + "/s2"]
    assert _hdrs(sender.requests[-1])["authorization"] == f"Bearer {JWT}"
    assert "headers_dropped_on_redirect" not in r and "session_headers_dropped_on_redirect" not in r


def test_typed_session_headers_redirect_off_the_allow_list_is_still_refused(sender):
    sender.responses[b"GET /out "] = (b"HTTP/1.1 302 Found\r\nLocation: http://evil.example/x\r\n"
                                      b"Content-Length: 0\r\nConnection: close\r\n\r\n")
    r = mcp_server.send_request(sender.origin + "/out", headers=TYPED, follow_redirects=True)
    assert r["status"] == 302 and "allow-list" in r["redirect_not_followed"]["reason"]
    assert len(sender.requests) == 1
