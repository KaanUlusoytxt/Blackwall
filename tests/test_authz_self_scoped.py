"""authz: a self-scoped path (``/api/v2/users/me/mfa``) answering two accounts identically is not a bypass.

Field (a cloud console): ``/api/v2/users/me/mfa`` and ``/api/v2/users/me/console_banners`` came back "bypassed"
(same status and content as the original) because both test accounts happened to have the same MFA state /
banners. Each caller gets their OWN record there. The existing "own earlier response" rule needs the low user
to have called the path before; this one does not. Paths that carry an object id keep the old verdict."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import active, authz

from test_authz import _flow, _wait

SAME = json.dumps({"mfa_enabled": False, "methods": [], "banners": [], "note": "identical for every account " * 4})


class _Same(BaseHTTPRequestHandler):
    """Every logged-in caller (sessA / sessB) gets the same body on every path; no session: 401."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        ok = self.headers.get("Cookie", "") in ("s=sessA", "s=sessB")
        body = (SAME if ok else '{"err":"login"}').encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = _handle


@pytest.fixture
def same_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Same)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def _run(api, port, path, method="GET", body=b""):
    a = _flow(port, "sessA", path, method=method, body=body, resp_body=SAME.encode())
    b = _flow(port, "sessB", "/somewhere/else")          # the low session; it never called `path`
    r = api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": False,
                                     "resend_original": True})
    assert r.status_code == 200, r.text
    return _wait(api, r.json()["job_id"])


@pytest.mark.parametrize("path", ["/api/v2/users/me/mfa", "/api/v2/users/me/console_banners",
                                  "/api/v1/users/me", "/account/self", "/api/current_user", "/api/profile",
                                  "/api/me?include=banners"])
def test_self_scoped_identical_reply_is_unknown_without_issue(api, scan_scope, same_server, path):
    job = _run(api, same_server, path)
    low = job["rows"][0]["low"]
    assert low["verdict"] == "unknown" and low["reason"] == authz.SELF_SCOPED_WHY
    assert job["found"] == []


@pytest.mark.parametrize("path", ["/users/123/mfa", "/organizations/org-x7/banners", "/organizations/org-x/banners",
                                  "/api/v2/users/me/orgs/acme", "/api/v2/users/me/projects/2f1c9a",
                                  "/profile/alice", "/api/me?user_id=200", "/api/me/mfa?org=acme",
                                  "/api/v2/users/550e8400-e29b-41d4-a716-446655440000/mfa"])
def test_paths_with_an_object_id_keep_the_bypass(api, scan_scope, same_server, path):
    job = _run(api, same_server, path)
    low = job["rows"][0]["low"]
    assert low["verdict"] == "bypassed" and "same status and content" in low["reason"]
    assert "authz-bypass" in [x["type"] for x in job["found"]]


def test_body_with_an_id_keeps_the_bypass(api, scan_scope, same_server):
    job = _run(api, same_server, "/api/v2/users/me/mfa", method="PUT", body=b'{"device_id": "abc", "enabled": true}')
    assert job["rows"][0]["low"]["verdict"] == "bypassed"
    job = _run(api, same_server, "/api/v2/users/me/mfa", method="PUT", body=b'{"enabled": true}')
    assert job["rows"][0]["low"]["verdict"] == "unknown"


def test_self_scoped_unit():
    B = lambda url, body=None: active.Base("GET", url, [], body)  # noqa: E731
    assert authz.self_scoped(B("https://x/api/v2/users/me/mfa"))
    assert authz.self_scoped(B("https://x/me"))
    assert not authz.self_scoped(B("https://x/api/v2/users/123/mfa"))
    assert not authz.self_scoped(B("https://x/users/me/a/b"))              # two segments after "me"
    assert not authz.self_scoped(B("https://x/profile/alice"))             # someone's profile
    assert not authz.self_scoped(B("https://x/api/users/mfa"))             # no self segment
    assert not authz.self_scoped(B("https://x/api/me", b"id=7&x=1"))
    assert not authz.self_scoped(B("https://x/api/me", b'{"filter": {"ownerId": "u"}}'))
    assert authz.self_scoped(B("https://x/api/me", b'{"filter": {"active": true}}'))


def test_unauth_replay_is_not_softened_by_the_self_scope():
    """No credentials has no "own record": an identical reply there is still bypassed."""
    mk = lambda t: active.Resp(200, t, [], 0.0)  # noqa: E731
    v, _ = authz.judge(mk(SAME), mk(SAME), None, url="https://x/api/v2/users/me/mfa")
    assert v == "bypassed"           # judge itself only softens with self_scope=True (low replay)
    v, why = authz.judge(mk(SAME), mk(SAME), None, url="https://x/api/v2/users/me/mfa", self_scope=True)
    assert (v, why) == ("unknown", authz.SELF_SCOPED_WHY)


# -- MCP output: no body snippet on "enforced" replays by default -------------------------------------------------
def _job():
    return {"id": "j", "state": "done", "found": [], "log": [], "rows": [
        {"flow_id": 1, "method": "GET", "url": "https://t.test/a", "orig_status": 200, "orig_len": 900,
         "low": {"status": 403, "len": 30, "verdict": "enforced", "reason": "denied (403)", "snippet": "DENIED PAGE"},
         "unauth": {"status": 401, "len": 30, "verdict": "enforced", "reason": "denied (401)", "snippet": "LOGIN PAGE"}},
        {"flow_id": 2, "method": "GET", "url": "https://t.test/b", "orig_status": 200, "orig_len": 900,
         "low": {"status": 200, "len": 900, "verdict": "bypassed", "reason": "same", "snippet": "LEAKED"},
         "unauth": {"status": 200, "len": 50, "verdict": "unknown", "reason": "x", "snippet": "MAYBE"}},
        {"flow_id": 3, "method": "GET", "url": "https://t.test/c", "orig_status": 200, "orig_len": 900,
         "low": {"status": None, "len": 0, "verdict": "error", "reason": "timeout", "snippet": "ERR"}}]}


def test_authz_compact_drops_enforced_snippets_by_default():
    from blackwall import mcp_server
    out = mcp_server._authz_compact(_job())
    r1, r2, r3 = out["rows"]
    assert r1["low"] == {"status": 403, "len": 30, "verdict": "enforced", "reason": "denied (403)"}
    assert "snippet" not in r1["unauth"]
    assert r2["low"]["snippet"] == "LEAKED" and r2["unauth"]["snippet"] == "MAYBE" and r3["low"]["snippet"] == "ERR"
    assert out["summary"]["low"] == {"enforced": 1, "bypassed": 1, "error": 1}
    old = mcp_server._authz_compact(_job(), enforced_snippets=True)
    assert old["rows"][0]["low"]["snippet"] == "DENIED PAGE" and old["rows"][0]["unauth"]["snippet"] == "LOGIN PAGE"
