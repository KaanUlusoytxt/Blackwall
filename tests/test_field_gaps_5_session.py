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
