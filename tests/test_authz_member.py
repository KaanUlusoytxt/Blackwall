"""authz: the low account is a member of the tested organisation (``low_member_of``).

Field (neon console): account B was a viewer of A's organisation, so 16 reads it was entitled to came back "Broken access
control". Declared, a read of that organisation is "unknown" and no issue; everything next to it is judged as before."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import active, authz
from blackwall.mcp_tools.authz import _authz_compact, _check_identity_args

from test_authz import _flow, _wait

ORG, PROJ, OTHER, BRANCH = "org-weathered-paper-15846184", "delicate-star-46257026", "royal-paper-64836571", "br-fancy-bird-w2x5"
SAME = json.dumps({"items": [{"name": "production", "size": 32473088}], "note": "the same for both accounts " * 4})
ROLE = {ORG: "viewer", PROJ: ""}


class _Same(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _handle(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ok = self.headers.get("Cookie", "") in ("s=sessA", "s=sessB")
        body = (SAME if ok else '{"err":"login"}').encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PATCH = do_DELETE = _handle


@pytest.fixture
def same_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Same)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def _get(path, body=b"", headers=()):
    return active.Base("GET", "https://t.example" + path, list(headers), body)


@pytest.mark.parametrize("path, want", [
    (f"/api/v2/organizations/{ORG}/consumption", (ORG, [])),
    (f"/api/v2/projects/{PROJ}/branches/{BRANCH}/roles", (PROJ, [BRANCH])),
    (f"/api/v2/projects?limit=200&org_id={ORG}", (ORG, [])),
    (f"/api/v2/usage?project_ids={PROJ},{ORG}", (PROJ, [])),
    (f"/api/v2/usage?project_ids={PROJ},{OTHER}", None),                 # someone else's next to the declared one
    (f"/api/v2/usage?project_ids={PROJ}&project_ids={OTHER}", None),
    (f"/api/v2/organizations/{OTHER}/projects/{PROJ}", None),            # the id above it is not declared
    (f"/api/v2/projects/{PROJ}/connection_uri?branch_id={BRANCH}", None),
    (f"/api/v2/projects/{PROJ}-2/roles", None),                          # a longer id is another id
    (f"/api/v2/projects/{PROJ.upper()}/roles", None),
    ("/api/v2/projects/count", None),
    (f"/api/v2/projects/usage-status?project_ids={PROJ},{ORG}", (PROJ, [])),
    (f"/api/v2/billing/credit_balance?org_id={ORG}", (ORG, [])),
    (f"/api/v1beta1/organizations/{ORG}/consumption?from=2026-12-01T00:00:00Z&to=2026-12-18&granularity=daily&_=1766000000000",
     (ORG, [])),
    (f"/api/v2/projects?org_ids[]={ORG}&recoverable=true", (ORG, [])),
    # not certainly about the declared id
    (f"/orgs/globex/projects/{PROJ}", None),
    (f"/users/alice/tokens?org_id={ORG}", None),
    (f"/projects/{PROJ}/..%2f{OTHER}/roles", None),
    (f"/projects/{PROJ}/%2e%2e/{OTHER}/roles", None),
    (f"/projects/{PROJ}/..;/{OTHER}/roles", None),
    (f"/projects/{PROJ}/%252e%252e/{OTHER}/roles", None),
    (f"/projects/{PROJ}?email=alice@corp.example", None),
    (f"/projects/{PROJ}?{OTHER}", None),
    (f"/api/usage?org_ids[]={ORG}&org_ids[]=globex", None),
    (f"/api/usage?org_id={ORG}&org_name=globex", None),
    (f"/globex/{PROJ}/secrets", None),
    (f"/globex/settings?project_id={PROJ}", None),
    (f"/projects/{PROJ}/compare?from={PROJ}&to={OTHER}", None),
    (f"/projects/{PROJ}?page[project_id]={OTHER}", None),
    (f"/projects/{PROJ}?limit=5;project_id={OTHER}", None),
    (f"/projects/{PROJ}?{OTHER}=true", None),
    (f"/projects?org_id={ORG}&all_orgs=true", None),
    (f'/api/usage?org_id={ORG}&filter={{"org":"globex"}}', None),
])
def test_only_a_request_about_the_declared_ids_counts(path, want):
    assert authz.member_access(_get(path), ROLE) == want


def test_a_plain_name_can_be_declared_and_a_body_is_not_looked_through():
    assert authz.member_access(_get("/orgs/acme/projects/77001"), authz.member_map({"orgs/acme": ""})) == ("org/acme", ["77001"])
    assert authz.member_access(_get("/orgs/other/projects/77001"), {"org/acme": ""}) is None
    assert authz.member_access(_get(f"/projects/{PROJ}", b'{"id": "x"}'), ROLE) is None
    assert authz.member_access(_get(f"/projects/{PROJ}/branches/{BRANCH}"), ROLE, [BRANCH]) is None
    assert authz.member_access(_get(f"/projects/{PROJ}"), {}) is None


@pytest.mark.parametrize("path, want", [
    ("/orgs/7/invoices", True), ("/api/usage?org_id=7", True), ("/organizations/7", True), ("/usage?team=acme", True),
    ("/projects/7/secrets", False), ("/accounts/7", False), ("/api/usage?account_id=7", False), ("/orgs/acme", False),
    ("/globex/members?team=acme", False), ("/globex?org_id=7", False), ("/usage?team=acme&from=globex", False),
    ("/api/invoices/7", False), ("/users/7/private", False), ("/api/users?page=7", False), ("/api/x?id=7", False),
    ("/orgs/globex/invoices/7", False), ("/orgs/globex/teams/acme/secrets", False), ("/users/acme", False),
    ("/api/admin/users?limit=7", False), ("/api/usage?org_ids%5B%5D=7&org_ids%5B%5D=8", False),
])
def test_a_short_or_plain_id_counts_only_as_an_organisation(path, want):
    assert bool(authz.member_access(_get(path), authz.member_map({"orgs/7": "viewer", "teams/acme": ""}))) is want


def test_an_encoded_id_is_declared_as_it_stands_in_the_url():
    for seg in ("T3JnOjE%3D", "acme%20inc-2026", "plain-id-1"):
        assert authz.member_access(_get(f"/orgs/{seg}/billing"), authz.member_map({seg: ""}))


@pytest.mark.parametrize("bad", [{"a%2Fb": ""}, {"7": ""}, {"acme": ""}, {"invoices/7": ""}, {"orgs/": ""}, {"..": ""}, {"": "x"}, {"a/b": ""}, {"a b": ""}, {"a,b": ""}, {"x" * 201: ""}, {"a": "r" * 61},
                                 {str(i): "" for i in range(51)}])
def test_a_bad_entry_is_refused_by_the_tool_and_the_engine(api, bad):
    with pytest.raises(ValueError, match="low_member_of"):
        _check_identity_args(None, None, bad)
    r = api.post("/api/authz", json={"flow_ids": [1], "low_headers": "Cookie: s=1", "low_member_of": bad})
    assert r.status_code == 400 and "low_member_of" in r.json()["detail"]


def _run(api, port, path, method="GET", body=b"", member=None, **kw):
    a = _flow(port, "sessA", path, method=method, body=body, resp_body=SAME.encode())
    b = _flow(port, "sessB", "/somewhere/else")
    r = api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "resend_original": True,
                                     "low_member_of": ROLE if member is None else member, **kw})
    assert r.status_code == 200, r.text
    return _wait(api, r.json()["job_id"])


def test_a_members_read_is_no_issue(api, scan_scope, same_server):
    job = _run(api, same_server, f"/api/v2/organizations/{ORG}/billing")
    low = job["rows"][0]["low"]
    assert low["verdict"] == "unknown" and low["member"] == {"id": ORG, "role": "viewer"} and "(viewer)" in low["reason"]
    assert low["snippet"]           # still there to be looked at
    assert job["found"] == []
    assert job["rows"][0]["unauth"]["verdict"] == "enforced"
    out = _authz_compact(job)
    assert out["summary"]["member_reads"] == 1 and "still a finding" in out["member_note"]
    assert out["rows"][0]["low"]["member"]["id"] == ORG


@pytest.mark.parametrize("method, body", [("PATCH", b'{"name": "x"}'), ("DELETE", b""), ("POST", b"{}")])
def test_a_members_write_is_still_an_issue(api, scan_scope, same_server, method, body):
    job = _run(api, same_server, f"/api/v2/projects/{PROJ}", method, body)
    assert job["rows"][0]["low"]["verdict"] == "bypassed"
    assert [f["type"] for f in job["found"]] == ["authz-bypass"]


def test_another_organisation_and_no_declaration_are_judged_as_before(api, scan_scope, same_server):
    for path, member in ((f"/api/v2/projects/{OTHER}/roles", None), (f"/api/v2/projects/{PROJ}/roles", {})):
        job = _run(api, same_server, path, member=member)
        assert job["rows"][0]["low"]["verdict"] == "bypassed"
        assert [(f["type"], f.get("confidence", "firm")) for f in job["found"]] == [("authz-bypass", "firm")]


def test_access_without_a_session_is_not_softened(api, scan_scope, same_server, monkeypatch):
    monkeypatch.setattr(_Same, "do_GET", lambda self: (self.headers.replace_header("Cookie", "s=sessA") if "Cookie" in
                        self.headers else self.headers.add_header("Cookie", "s=sessA"), self._handle())[1])
    job = _run(api, same_server, f"/api/v2/organizations/{ORG}/billing")
    assert job["rows"][0]["low"]["verdict"] == "unknown"
    assert [f["type"] for f in job["found"]] == ["authz-unauth"]


def test_the_baseline_of_a_swapped_run_knows_the_membership(api, scan_scope, same_server):
    job = _run(api, same_server, f"/api/v2/projects/{PROJ}/branches/{BRANCH}", replace=[{"from": BRANCH, "to": "br-9"}])
    assert job["rows"][0]["low_baseline"]["verdict"] == "unknown" and job["rows"][0]["low_baseline"]["member"]["id"] == PROJ
    assert "member" not in job["rows"][0]["low"]
    assert job["found"] == []
    out = _authz_compact(job)           # the suppressed read is told, not lost
    assert out["rows"][0]["low_baseline"]["member"]["id"] == PROJ and out["summary"]["member_reads"] == 1


def test_an_undeclared_run_asks_about_the_membership(api, scan_scope, same_server):
    assert "low_member_of" in _authz_compact(_run(api, same_server, f"/api/v2/projects/{PROJ}", member={}))["member_note"]
    row = {"flow_id": 1, "method": "DELETE", "url": "https://t.example/x", "low": {"verdict": "bypassed"}}
    assert "member_note" not in _authz_compact({"rows": [row], "found": [{"type": "authz-bypass"}]})      # a write: no advice


def test_declaring_needs_a_low_session(api, scan_scope, same_server):
    a = _flow(same_server, "sessA", f"/api/v2/projects/{PROJ}")
    r = api.post("/api/authz", json={"flow_ids": [a], "low_member_of": ROLE})
    assert r.status_code == 400 and "low_member_of" in r.json()["detail"]


@pytest.mark.parametrize("extra", [{"low_headers": "Cookie: s=1", "low_member_of": {"a b": ""}}, {"low_member_of": ROLE}])
def test_an_agent_call_the_engine_would_refuse_asks_nobody(api, agent_api, scan_scope, same_server, extra):
    fid = _flow(same_server, "sessA", f"/api/v2/projects/{PROJ}", method="DELETE")
    r = agent_api.post("/api/authz", json={"flow_ids": [fid], **extra})
    assert r.status_code in (400, 403) and "low_member_of" in r.text and "pending approval" not in r.text


@pytest.mark.parametrize("header, want", [
    (("X-Tenant-Id", "globex"), False), (("X-Org-Id", OTHER), False), (("X-Original-URL", "/admin/users"), False),
    (("X-TenantId", "9"), False), (("OpenAI-Organization", "globex"), False), (("X-User-Id", "42"), False),
    (("X-User", "alice"), False), (("X-User-Email", "a@b.example"), False), (("X-Forwarded-User", "alice"), False),
    (("X-Remote-User", "alice"), False), (("X-Customer-Id", "99"), False), (("X-Client-Id", "99"), False),
    (("X-Namespace", "globex"), False), (("X-Tenant-Domain", "globex.example"), False), (("XTenantId", "9"), False),
    (("X-Forwarded-Host", "globex.example"), False), (("X-Original-Path", "/admin"), False), (("X-View-As", "alice"), False),
    (("X-HTTP-Path", "/admin"), False), (("X-Hasura-Role", "admin"), False), (("X-Goog-AuthUser", "1"), False),
    (("X-Tenant-Code", ORG), False), (("X-Forwarded-For", "127.0.0.1"), True), (("X-Client-Version", "3"), True),
    (("Referer", "https://t.example/"), True), (("Origin", "https://t.example"), True), (("X-CSRF-Token", "ab"), True),
    (("Authorization", "Bearer x"), True), (("Accept-Language", "tr"), True), (("Sec-Fetch-User", "?1"), True),
    (("X-Org-Id", ORG), True), (("Sec-Fetch-Site", "same-origin"), True), (("User-Agent", "x"), True),
    (("X-Requested-With", "XMLHttpRequest"), True), (("X-Request-Id", "9f1c"), True),
])
def test_a_header_that_chooses_someone_else_keeps_the_verdict(header, want):
    assert bool(authz.member_access(_get(f"/api/v2/projects/{PROJ}", headers=[("Host", "t.example"), header]), ROLE)) is want


@pytest.mark.parametrize("query, want", [
    ("order=1200", False), (f"sort={OTHER}", False), ("to=8", False), ("to=64836571", False), ("page[x]=1", False),
    ("from=1766000000&to=1766000000000", True), ("order=created_at&sort=desc&interval=15m&tz=%2B03:00", True),
    ("offset=20&limit=100&cursor=3", True), ("sort=-created_at&format=json", True),
])
def test_a_layout_choice_is_told_from_an_id(query, want):
    assert bool(authz.member_access(_get(f"/projects/{PROJ}/x?{query}"), ROLE)) is want


def test_a_swapped_in_id_is_declared_only_as_its_collection():
    seven = authz.member_map({"orgs/7": ""})
    assert authz.member_access(_get("/orgs/7/users"), seven, ["7"])
    assert authz.member_access(_get("/orgs/7/users/7"), seven, ["7"]) is None


def test_thousands_of_brackets_take_no_time():
    t0 = time.perf_counter()
    assert authz.member_access(_get(f"/projects/{PROJ}?{'[]' * 30000}x=1"), ROLE) is None
    assert time.perf_counter() - t0 < 1


def test_a_method_override_of_the_low_session_is_a_write(api, scan_scope, same_server):
    job = _run(api, same_server, f"/api/v2/projects/{PROJ}", low_headers="X-HTTP-Method-Override: DELETE")
    assert job["rows"][0]["low"]["verdict"] == "bypassed" and job["found"]
