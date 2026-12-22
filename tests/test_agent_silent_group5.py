"""Group 5, "the agent must not be silently wrong":

1. a body that is not UTF-8 is decoded for the agent (charset / lossy note, multipart summary), real binary
   stays "[binary N bytes]", and the password mask covers the newly decoded text;
2. probe_hosts says which hosts max_hosts left out;
3. a probe still running is read with get_probe_job (probe_hosts is not called again);
4. probe_hosts(domain=) reports a failed / unfinished subdomain lookup as such;
5. run_intruder says when it assumed https for a custom Host port.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import json

import pytest

from blackwall import config, db, ratelimit, recon
from blackwall import mcp_server as m
from blackwall.mcp_tools import engine as mcp_engine

PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"


# -- 1. non-UTF-8 bodies -----------------------------------------------------------------------------------
@pytest.fixture
def mcp_agent(agent_api, monkeypatch):
    """The MCP tools talk to the real engine app with the agent token."""
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["app.test"]))
    return agent_api


@pytest.fixture
def add_flow():
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.commit()

    def add(*, req_body=b"", req_ct="application/json", resp_body=b'{"ok":true}', resp_ct="application/json"):
        fid = db.insert_flow(conn, source="proxy", method="POST", scheme="https", host="app.test", port=443,
                             path="/x", url="https://app.test/x", http_version="HTTP/1.1",
                             req_headers=[["Content-Type", req_ct]], req_body=req_body, status_code=200,
                             reason="OK", resp_headers=[["Content-Type", resp_ct]], resp_body=resp_body,
                             error=None, duration_ms=1.0)
        conn.commit()
        return fid
    yield add
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()


TR_PAGE = "<html><title>Giriş</title><p>Şifrenizi mi unuttunuz? Çıkış ğüşöç</p></html>"


def test_cp1254_page_is_readable(mcp_agent, add_flow):
    fid = add_flow(resp_body=TR_PAGE.encode("cp1254"), resp_ct="text/html; charset=windows-1254")
    out = m.get_flow(fid, parts=["response_body"])
    assert out["response_body"] == TR_PAGE
    assert out["body_decoding"] == {"response_body": {"encoding": "cp1254", "lossy": False}}
    full = m.get_flow(fid)
    assert TR_PAGE in full["response"] and "[binary" not in full["response"]
    assert full["body_decoding"]["response_body"]["lossy"] is False


def test_utf8_body_has_no_decoding_note(mcp_agent, add_flow):
    fid = add_flow(resp_body=TR_PAGE.encode("utf-8"), resp_ct="text/html; charset=windows-1254")
    out = m.get_flow(fid, parts=["response_body"])
    assert out["response_body"] == TR_PAGE and "body_decoding" not in out     # unchanged path


def test_no_charset_text_is_decoded_lossy(mcp_agent, add_flow):
    fid = add_flow(resp_body="hata: kullanıcı yok".encode("cp1254"), resp_ct="text/plain")
    out = m.get_flow(fid, parts=["response_body"])
    assert out["response_body"].startswith("hata: kullan") and "�" in out["response_body"]
    assert out["body_decoding"]["response_body"] == {"encoding": "utf-8", "lossy": True}


def test_meta_charset_is_used(mcp_agent, add_flow):
    page = '<html><head><meta charset="windows-1254"></head><body>Şifre</body></html>'
    fid = add_flow(resp_body=page.encode("cp1254"), resp_ct="text/html")
    out = m.get_flow(fid, parts=["response_body"])
    assert out["response_body"] == page and out["body_decoding"]["response_body"]["encoding"] == "cp1254"


def test_png_stays_binary(mcp_agent, add_flow):
    fid = add_flow(resp_body=PNG, resp_ct="image/png")
    out = m.get_flow(fid, parts=["response_body"])
    assert out["response_body"] == f"[binary {len(PNG)} bytes, base64 omitted]" and "body_decoding" not in out
    fid = add_flow(resp_body=PNG, resp_ct="application/octet-stream")
    assert m.get_flow(fid, parts=["response_body"])["response_body"].startswith("[binary ")
    fid = add_flow(resp_body=b"\x00\x81\x02\xff" * 50, resp_ct="")          # no type, NUL-heavy, not UTF-8
    assert m.get_flow(fid, parts=["response_body"])["response_body"].startswith("[binary ")


def _multipart(fields: list[tuple[str, bytes, str]]) -> tuple[bytes, str]:
    b = "----bwBoundary7"
    out = b""
    for head, content, _ in fields:
        out += f"--{b}\r\n{head}\r\n\r\n".encode() + content + b"\r\n"
    out += f"--{b}--\r\n".encode()
    return out, f"multipart/form-data; boundary={b}"


def test_multipart_fields_are_text_and_file_is_summarised(mcp_agent, add_flow):
    file_bytes = PNG + b"<?php system($_GET['c']); ?>"
    body, ct = _multipart([
        ('Content-Disposition: form-data; name="csrf"', b"tok-123", ""),
        ('Content-Disposition: form-data; name="avatar"; filename="shell.php"\r\nContent-Type: image/png',
         file_bytes, ""),
    ])
    fid = add_flow(req_body=body, req_ct=ct)
    out = m.get_flow(fid, parts=["request_body"])
    text = out["request_body"]
    assert 'name="csrf"' in text and "tok-123" in text
    assert 'filename="shell.php"' in text and "Content-Type: image/png" in text
    assert f"[file content: {len(file_bytes)} bytes; first bytes: \\x89PNG" in text
    assert "<?php system" in text            # the first bytes reach the polyglot's code
    assert text.rstrip().endswith("--")
    dec = out["body_decoding"]["request_body"]
    assert "multipart" in dec and dec["encoding"] == "utf-8"


def test_cp1254_form_password_is_masked(mcp_agent, add_flow):
    body = "kullanici=ayşe&password=Güvenli123&not=çok".encode("cp1254")
    fid = add_flow(req_body=body, req_ct="application/x-www-form-urlencoded; charset=windows-1254")
    out = m.get_flow(fid, parts=["request_body"])
    assert out["request_body"] == "kullanici=ayşe&password=«masked»&not=çok"
    assert out["masked_fields"] == ["password"]
    full = m.get_flow(fid)
    assert "Güvenli123" not in json.dumps(full, ensure_ascii=False) and "«masked»" in full["request"]
    # History keeps the real bytes: the engine still serves them as base64 to the UI (unchanged)
    conn = db.connect()
    try:
        stored = db.get_flow(conn, fid)["req_body"]
    finally:
        conn.close()
    assert stored["text"] is None and base64.b64decode(stored["base64"]) == body


def test_multipart_password_next_to_a_file_is_masked(mcp_agent, add_flow):
    body, ct = _multipart([
        ('Content-Disposition: form-data; name="password"', "Gizli-şifre".encode("cp1254"), ""),
        ('Content-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png', PNG, ""),
    ])
    fid = add_flow(req_body=body, req_ct=ct)
    out = m.get_flow(fid, parts=["request_body"])
    assert "Gizli" not in out["request_body"] and "«masked»" in out["request_body"]
    assert out["masked_fields"] == ["password"]


def test_send_request_decodes_cp1254(monkeypatch):
    body = TR_PAGE.encode("cp1254")
    resp = {"id": 7, "status_code": 200, "reason": "OK",
            "resp_headers": [["Content-Type", "text/html; charset=windows-1254"]],
            "resp_body": {"text": None, "base64": base64.b64encode(body).decode(), "size": len(body)}}
    out = _send_with(monkeypatch, resp)
    assert out["body"] == TR_PAGE and out["body_decoding"] == {"encoding": "cp1254", "lossy": False}
    resp["resp_headers"], resp["resp_body"] = [["Content-Type", "image/png"]], {
        "text": None, "base64": base64.b64encode(PNG).decode(), "size": len(PNG)}
    out = _send_with(monkeypatch, resp)
    assert out["body"] == f"[binary {len(PNG)} bytes]" and "body_decoding" not in out


class _R:
    status_code = 200
    is_success = True

    def __init__(self, d):
        self.d = d

    def json(self):
        return self.d


def _send_with(monkeypatch, resp):
    class C:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None):
            return _R(resp)

        def get(self, url, **kw):
            return _R(resp)
    monkeypatch.setattr(mcp_engine, "_client", lambda: C())
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_require_allowed", lambda h: None)
    return m.send_request("https://app.test/x")


# -- 2-4. probe_hosts / get_probe_job / find_subdomains ---------------------------------------------------
@pytest.fixture
def probe_engine(api, monkeypatch):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "*.invalid"], excluded_hosts=[],
                     global_headers=[]))
    ratelimit.reset()
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(api))
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1 *.invalid")
    yield api
    config.save(before)
    ratelimit.reset()


def test_max_hosts_cut_is_reported_even_when_done(probe_engine, wire):
    hosts = [f"127.0.0.1:{wire.port}", "a.invalid", "b.invalid", "c.invalid"]
    out = m.probe_hosts(hosts=hosts, max_hosts=1, rps=0, schemes=["http"])
    assert out["state"] == "done" and out["total"] == 1
    assert out["not_probed_max_hosts"] == 3
    assert out["not_probed_sample"] == ["a.invalid", "b.invalid", "c.invalid"]
    assert "3 host(s) were NOT probed" in out["warning"] and "max_hosts=1" in out["warning"]
    # nothing cut: no warning
    out = m.probe_hosts(hosts=[f"127.0.0.1:{wire.port}"], rps=0, schemes=["http"])
    assert "warning" not in out and "not_probed_max_hosts" not in out


def test_get_probe_job_reads_the_job_without_sending(probe_engine, wire):
    out = m.probe_hosts(hosts=[f"127.0.0.1:{wire.port}", "a.invalid"], max_hosts=1, rps=0, schemes=["http"])
    sent = len(wire.requests)
    again = m.get_probe_job(out["job_id"])
    assert len(wire.requests) == sent                     # nothing was sent again
    assert again["rows"] == out["rows"] and again["live"] == 1 and again["not_probed_max_hosts"] == 1
    with pytest.raises(ValueError):
        m.get_probe_job("../x")
    with pytest.raises(RuntimeError):
        m.get_probe_job("nope")                           # 404 from the engine


def test_running_probe_hint_points_to_get_probe_job():
    job = {"id": "abc123", "state": "running", "done": 1, "total": 5, "rows": [], "skipped": []}
    out = m._probe_compact(job)
    assert "get_probe_job('abc123')" in out["hint"] and "do NOT call probe_hosts again" in out["hint"]
    assert m._probe_compact(dict(job, state="done"))["hint"] is None


def _slow_subdomains(hosts=(), sources=None, delay=0.0):
    async def fake(domain, **kw):
        await asyncio.sleep(delay)
        return {"domain": domain, "hosts": list(hosts), "sources": sources or {"crtsh": {"count": len(hosts)}}}
    return fake


def test_find_subdomains_running_is_not_an_empty_result(probe_engine, monkeypatch):
    monkeypatch.setattr(recon, "subdomains", _slow_subdomains(["a.example.com"], delay=3))
    out = m.find_subdomains("example.com", timeout=1)
    assert out["state"] == "running" and out["hosts"] == []
    assert "no result yet" in out["hint"]


def test_probe_by_domain_reports_a_failed_lookup(probe_engine, monkeypatch):
    monkeypatch.setattr(recon, "subdomains", _slow_subdomains(
        sources={"crtsh": {"error": "HTTP 503"}, "hackertarget": {"error": "timeout"}}))
    with pytest.raises(RuntimeError) as ei:
        m.probe_hosts(domain="example.com")
    msg = str(ei.value)
    assert "failed" in msg and "HTTP 503" in msg and "no subdomains found" not in msg


def test_probe_by_domain_reports_an_unfinished_lookup(probe_engine, monkeypatch):
    monkeypatch.setattr(recon, "subdomains", _slow_subdomains(["a.example.com"], delay=3))
    with pytest.raises(RuntimeError, match="still running"):
        m.probe_hosts(domain="example.com", timeout=1)


def test_probe_by_domain_none_found_is_said_plainly(probe_engine, monkeypatch):
    monkeypatch.setattr(recon, "subdomains", _slow_subdomains(
        sources={"crtsh": {"count": 0}, "hackertarget": {"count": 0}}))
    with pytest.raises(RuntimeError, match="no subdomains found"):
        m.probe_hosts(domain="example.com")


def test_probe_by_domain_keeps_a_partial_source_error(probe_engine, wire, monkeypatch):
    monkeypatch.setattr(recon, "subdomains", _slow_subdomains(
        [f"127.0.0.1:{wire.port}"], sources={"crtsh": {"error": "HTTP 502"}, "hackertarget": {"count": 1}}))
    out = m.probe_hosts(domain="example.com", rps=0, schemes=["http"])
    assert out["live"] == 1
    assert out["subdomain_sources_failed"] == {"crtsh": "HTTP 502"}
    assert "may be incomplete" in out["subdomain_note"]


# -- 5. run_intruder: https assumed for a custom Host port ------------------------------------------------
def _intruder(monkeypatch, request_text, results, target=None):
    sent = {}

    class C:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None):
            sent.setdefault("start", json)
            return _R({"job_id": "j"})

        def get(self, url):
            return _R({"state": "done", "total": len(results), "done": len(results), "results": results})
    monkeypatch.setattr(mcp_engine, "_client", lambda: C())
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_raise_for", lambda r: None)
    monkeypatch.setattr(mcp_engine, "_require_allowed", lambda h: None)
    out = m.run_intruder(request_text=request_text, payload_sets=[["a", "b"]], target=target)
    return out, sent["start"]


def _row(i, error=None):
    return {"index": i, "payloads": ["a"], "status": None if error else 200, "length": 0 if error else 2,
            "duration_ms": 3, "error": error}


def test_custom_port_all_errors_names_the_https_assumption(monkeypatch):
    req = "GET /§a§ HTTP/1.1\r\nHost: lab.test:8080\r\n\r\n"
    out, start = _intruder(monkeypatch, req, [_row(1, "TLS handshake failed"), _row(2, "TLS handshake failed")])
    assert start["scheme"] == "https" and start["port"] == 8080
    assert "assumed https://lab.test:8080" in out["scheme_note"]
    assert "target='http://lab.test:8080'" in out["scheme_note"]
    assert out["note"].startswith("every request failed") and "assumed https://lab.test:8080" in out["note"]


def test_custom_port_with_answers_keeps_only_the_scheme_note(monkeypatch):
    out, _ = _intruder(monkeypatch, "GET /§a§ HTTP/1.1\r\nHost: lab.test:8443\r\n\r\n", [_row(1), _row(2)])
    assert "assumed https://lab.test:8443" in out["scheme_note"] and out["note"] is None


@pytest.mark.parametrize("host,scheme", [("lab.test:80", "http"), ("lab.test", "https"), ("lab.test:443", "https")])
def test_default_ports_need_no_note(monkeypatch, host, scheme):
    out, start = _intruder(monkeypatch, f"GET /§a§ HTTP/1.1\r\nHost: {host}\r\n\r\n", [_row(1, "refused")])
    assert start["scheme"] == scheme and "scheme_note" not in out


def test_explicit_target_needs_no_note(monkeypatch):
    out, start = _intruder(monkeypatch, "GET /§a§ HTTP/1.1\r\nHost: lab.test:8080\r\n\r\n", [_row(1, "x")],
                           target="http://lab.test:8080")
    assert start["scheme"] == "http" and "scheme_note" not in out
