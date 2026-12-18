"""False-positive fixes: passive CORS confidence/severity, DNS-only OAST hits, port in issue keys."""
from __future__ import annotations

import asyncio

import pytest

from blackwall import db, passive
from blackwall.web import app as webapp


def _flow(url: str, req_headers=(), resp_headers=(), host: str | None = None, fid: int = 1,
          ctype: str = "application/json") -> dict:
    from urllib.parse import urlsplit
    sp = urlsplit(url)
    return {"id": fid, "url": url, "scheme": sp.scheme, "host": host or sp.hostname, "path": sp.path or "/",
            "method": "GET", "source": "proxy", "req_headers": list(req_headers), "req_body": None,
            "status_code": 200, "resp_headers": [("Content-Type", ctype), *resp_headers],
            "resp_text": "{}"}


def _one(issues, itype):
    found = [i for i in issues if i["type"] == itype]
    assert len(found) == 1, issues
    return found[0]


def _store(issue, f):
    conn = db.connect()
    try:
        passive.init(conn)
        passive.record(conn, issue, f)
        conn.commit()
    finally:
        conn.close()


def _row(key):
    conn = db.connect()
    try:
        passive.init(conn)
        return conn.execute("SELECT * FROM issues WHERE key=?", (key,)).fetchone()
    finally:
        conn.close()


# -- 1. passive CORS -----------------------------------------------------------------------
def test_cors_reflect_single_origin_is_tentative_with_note():
    # SPA on a sibling sub-domain calling its API: a static allow-list echoes the Origin too.
    f = _flow("https://api.shop.test/me", req_headers=[("Origin", "https://app.shop.test")],
              resp_headers=[("Access-Control-Allow-Origin", "https://app.shop.test"),
                            ("Access-Control-Allow-Credentials", "true")])
    issue = _one(passive.check_flow(f), "cors-reflect")
    assert "forged Origin" in issue["detail"] and "allow-list" in issue["detail"]
    _store(issue, f)
    row = _row(issue["key"])
    assert row["confidence"] == "tentative" and row["severity"] == "medium"


@pytest.mark.parametrize("acac, sev", [(False, "info"), (True, "medium")])
def test_cors_null_severity_depends_on_credentials(acac, sev):
    hdrs = [("Access-Control-Allow-Origin", "null")] + ([("Access-Control-Allow-Credentials", "true")] if acac else [])
    f = _flow(f"https://null{int(acac)}.cors.test/data", resp_headers=hdrs)
    issue = _one(passive.check_flow(f), "cors-null")
    _store(issue, f)
    assert _row(issue["key"])["severity"] == sev


# -- 2. OAST protocol ----------------------------------------------------------------------
@pytest.fixture
def oast_urls():
    before = webapp.OAST_STATE["urls"]
    webapp.OAST_STATE["urls"] = [{"url": "x", "label": "abc123xyz456", "nonce": "n1", "note": "note1", "hits": 0}]
    yield webapp.OAST_STATE["urls"][0]
    webapp.OAST_STATE["urls"] = before


def test_oast_attribute_keeps_protocols(oast_urls):
    for proto in ("dns", "DNS", "http", ""):
        assert webapp._oast_attribute("abc123xyz456", "", proto)[2] is True
    assert oast_urls["hits"] == 4 and oast_urls["protocols"] == ["dns", "http"]
    assert webapp._oast_attribute("abc123xyz456") == ("n1", "note1", True)   # old call form still works


@pytest.mark.parametrize("protos, conf, dns_note", [
    (["dns"], "tentative", True),
    (["dns", "?"], "tentative", True),
    (["http"], "certain", False),
    (["dns", "http"], "certain", False),
    (["smtp", "dns"], "certain", False),
    ([], "certain", False),             # older record without protocol information: old behaviour
    (["?"], "certain", False),
])
def test_oast_scan_evidence(protos, conf, dns_note):
    rec = {"url": "https://abc.oast.example", "hits": 2, "protocols": protos}
    evidence, confidence = webapp._oast_scan_evidence(rec)
    assert confidence == conf and ("DNS only" in evidence) is dns_note
    for p in protos:
        assert p in evidence


@pytest.mark.parametrize("protos, conf", [(["dns"], "tentative"), (["http"], "certain"), (["dns", "https"], "certain")])
def test_scan_end_records_oast_confidence(protos, conf):
    url = f"http://oast-{'-'.join(protos)}.test/fetch"
    rec = {"url": "https://zz.oast.example", "label": "zz", "nonce": "", "note": "", "hits": len(protos),
           "protocols": protos}
    job = {"id": "t", "state": "running", "scope": {}, "verify_tls": False, "sleep_s": 1, "current": "",
           "log": [], "found": [], "oast_wait": 0, "delay_ms": 0,
           "oast": [{"rec": rec, "note": "ssrf query:u", "url": url, "flow_id": 1}]}
    asyncio.run(webapp._run_scan(job, []))
    assert job["state"] == "done", job["log"]
    row = _row(f"ssrf|oast-{'-'.join(protos)}.test|/fetch|query:u|ssrf|oast")
    assert row["type"] == "ssrf" and row["confidence"] == conf
    assert ("DNS only" in row["evidence"]) is (conf == "tentative")
    assert ", ".join(protos) in row["evidence"]


# -- 3. port in issue keys -----------------------------------------------------------------
@pytest.mark.parametrize("url, host, want", [
    ("http://a.test/x", None, "a.test"),
    ("http://a.test:80/x", None, "a.test"),
    ("https://a.test:443/x", None, "a.test"),
    ("https://a.test:8443/x", None, "a.test:8443"),
    ("http://a.test:443/x", None, "a.test:443"),
    ("http://127.0.0.1:28314/s", None, "127.0.0.1:28314"),
    ("https://A.Test/x", "A.Test", "A.Test"),          # the given host is kept as-is (passive uses f['host'])
    ("http://a.test:99999/x", None, "a.test"),          # invalid port: no crash
])
def test_key_host(url, host, want):
    assert passive.key_host(url, host) == want


def test_same_host_two_ports_are_two_issues():
    keys = set()
    for port in (28314, 28315):
        f = _flow(f"http://keyport.test:{port}/s", ctype="text/html")
        keys.add(_one(passive.check_flow(f), "csp-missing")["key"])
    assert len(keys) == 2
    job = {"found": []}
    for port in (28314, 28315):
        webapp._record_tool_issue(job, "xss", f"http://keyport.test:{port}/s?q=1", "q", "ev", None, 1)
    a, b = _row("xss|keyport.test:28314|/s|q"), _row("xss|keyport.test:28315|/s|q")
    assert a and b and a["url"].endswith(":28314/s?q=1") and b["url"].endswith(":28315/s?q=1")


def test_default_port_keys_are_unchanged():
    for url in ("https://keydef.test/p", "https://keydef.test:443/p"):
        assert _one(passive.check_flow(_flow(url, ctype="text/html")), "csp-missing")["key"] == "csp-missing|keydef.test|"
    job = {"found": []}
    webapp._record_tool_issue(job, "xss", "http://keydef.test:80/p?q=1", "q", "ev", None, 1)
    webapp._record_tool_issue(job, "xss", "http://keydef.test/p?q=1", "q", "ev", None, 1)
    assert _row("xss|keydef.test|/p|q")["count"] == 2
