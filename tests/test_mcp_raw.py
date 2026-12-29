"""MCP send_raw: exact bytes for an agent, judged by every way a server could read them."""
from __future__ import annotations

import base64
import gzip
import http.server
import io
import json
import random
import socket
import sqlite3
import threading
import time
import tracemalloc
from urllib.parse import quote

import pytest

from blackwall import agentpolicy, approvalview, config, db, hostguard, hunt_agent, mcp_server, ratelimit, raw
from blackwall.mcp_tools import engine as mcp_engine
from blackwall.web import raw_routes
from test_agent_containment import Srv, lab  # noqa: F401
from test_agent_policy_review import _set_policy, flow_cleanup  # noqa: F401
from test_field_gaps import _ClientOf
from test_hunt_ui import _page
from test_proof_goal import FAKE, REAL, _check, web  # noqa: F401

OPEN = {"raw": "allow", "unsafe_methods": "allow"}


@pytest.fixture
def mcp(monkeypatch):
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1, localhost")

    def use(api, approval=OPEN):
        monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(api))
        _set_policy(api, approval=approval)
    return use


@pytest.fixture
def agent(agent_api, mcp):
    agent_api.headers["X-Blackwall-Agent-Run"] = f"raw-{time.time_ns()}"
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["127.0.0.1", "localhost"]))
    mcp(agent_api)
    return agent_api


class Sink:
    """Reads what one connection brings; ``reply`` answers every read. Keeps the bytes, joined per connection."""

    def __init__(self, reply=lambda data: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") -> None:
        self.got: list[bytes] = []
        self.reply = reply
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                s, _ = self.sock.accept()
            except OSError:
                return
            self.got.append(b"")
            threading.Thread(target=self._one, args=(s, len(self.got) - 1), daemon=True).start()

    def _one(self, s, n) -> None:
        with s:
            try:
                while data := s.recv(65536):
                    self.got[n] += data
                    s.sendall(self.reply(data))
            except OSError:
                return


@pytest.fixture
def sink():
    s = Sink()
    yield s
    s.sock.close()


def _used(api) -> int:
    return api.get("/api/agent/status").json()["requests"]["used"]


def _row(i) -> dict:
    conn = db.connect()
    try:
        return dict(conn.execute("SELECT * FROM flows WHERE id=?", (i,)).fetchone())
    finally:
        conn.close()


def _body(port, *writes: bytes, **more) -> dict:
    return {"host": "127.0.0.1", "port": port, "payloads_base64": [base64.b64encode(w).decode() for w in writes],
            "read_idle": 0.2, "timeout": 5} | more


def _describe(*writes: bytes, **more) -> dict:
    return agentpolicy.describe("raw_send", "POST", "/api/raw/send", "", json.dumps(_body(80, *writes, **more)).encode())


GET = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
CLTE = ("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG")


# -- sending and History --------------------------------------------------------------------------------------
def test_the_bytes_arrive_as_given_and_are_in_history(agent, sink):
    data = "POST /a?b=1 HTTP/1.1\nHost : 127.0.0.1\r\nX: §\\r\r\n\tfold\r\nContent-Length: 0\r\n\r\n{{hex:41}}"
    out = mcp_server.send_raw(sink.origin, data, read_idle=0.2)
    assert sink.got == [data.encode()] and "warnings" not in out
    assert (out["sent"], out["answers_seen"], out["answers"][0]["status"], out["answers"][0]["body"]) == (1, 1, 200, "ok")
    f = _row(out["writes"][0]["flow_id"])
    assert (f["source"], f["method"], f["path"], f["status_code"], f["req_body"]) == ("raw", "POST", "/a?b=1", 200, data.encode())
    assert f["owner"].endswith(agent.headers["X-Blackwall-Agent-Run"])
    shown = mcp_server.get_flow(f["id"])
    assert "Host : 127.0.0.1" in json.dumps(shown) and "raw" in mcp_server.get_history.__doc__
    assert _used(agent) == 1


def test_bytes_that_are_no_text(agent, sink):
    _set_policy(agent, approval={**OPEN, "password_guess": "allow", "internal_address": "allow"})
    data = GET + bytes(range(256))
    out = mcp_server.send_raw(sink.origin, data_base64=base64.b64encode(data).decode(), read_idle=0.2)
    assert sink.got == [data] and _row(out["writes"][0]["flow_id"])["req_body"] == data


@pytest.mark.parametrize("wait", [False, True])
def test_several_writes_share_one_connection(agent, sink, wait):
    out = mcp_server.send_raw(sink.origin, [CLTE, GET.decode()], wait_for_answers=wait, read_idle=0.2)
    assert sink.got == [CLTE.encode() + GET] and out["sent"] == 2
    a, b = (_row(w["flow_id"]) for w in out["writes"])
    assert (a["req_body"], b["req_body"]) == (CLTE.encode(), GET)
    assert _used(agent) == out["requests_counted"] >= 2


def test_two_answers_in_one_are_kept(agent, sink):
    sink.reply = lambda d: b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 404 No\r\nContent-Length: 1\r\n\r\nb"
    out = mcp_server.send_raw(sink.origin, GET.decode(), read_idle=0.3)
    assert out["answers_seen"] == 2 and "404" in out["answers"][0]["body"]


def test_a_long_answer_is_cut_and_says_so(agent, sink, monkeypatch):
    monkeypatch.setattr(raw_routes, "RACE_KEEP", 5000)
    sink.reply = lambda d: b"HTTP/1.1 200 OK\r\nContent-Length: 900000\r\n\r\n" + b"x" * 900000
    out = mcp_server.send_raw(sink.origin, GET.decode(), max_body_chars=100)
    f = _row(out["writes"][0]["flow_id"])
    assert len(f["resp_body"]) < 5000 and "cut in History" in f["note"] and len(out["answers"][0]["body"]) < 300


def test_no_connection_no_flow(agent):
    with socket.socket() as s:              # bound but not listening: nobody else can take the port
        s.bind(("127.0.0.1", 0))
        out = mcp_server.send_raw(f"http://127.0.0.1:{s.getsockname()[1]}", GET.decode())
    assert out["sent"] == 0 and out["warnings"] and all(w["flow_id"] is None for w in out["writes"])


def test_set_cookie_is_masked(agent, sink):
    sink.reply = lambda d: b"HTTP/1.1 200 OK\r\nSet-Cookie: s=topsecretvalue\r\nContent-Length: 0\r\n\r\n"
    assert "topsecretvalue" not in json.dumps(mcp_server.send_raw(sink.origin, GET.decode(), read_idle=0.2))


@pytest.mark.parametrize("kw, why", [
    ({}, "give data or data_base64"), ({"data": "a", "data_base64": "YQ=="}, "one of them"), ({"data": []}, "at least one"),
    ({"data": [GET.decode(), ""]}, "no empty one"), ({"data_base64": "%%"}, "not valid base64"),
    ({"data": GET.decode(), "timeout": 31}, "timeout"), ({"data": GET.decode(), "timeout": float("inf")}, "."),
    ({"data": GET.decode(), "read_idle": 11}, "read_idle"), ({"data": GET.decode(), "delay_ms": 5001}, "delay_ms"),
    ({"data": GET.decode(), "delay_ms": -1}, "delay_ms"),
    ({"data": [GET.decode()] * 6}, "at most 5 writes"), ({"data": GET.decode() + "a" * 16384}, "16384 bytes"),
    ({"data": [GET.decode()] * 5, "timeout": 13, "wait_for_answers": True}, "may wait 60 s"),
    ({"data": GET.decode() * 21}, "more than 20"), ({"data": "hello"}, "no HTTP request line"),
    ({"data": "\r\n" * 200 + GET.decode()}, "empty lines"),
    ({"data": GET.decode() + "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"}, "HTTP/2")])
def test_what_is_refused_before_anything_goes_out(agent, sink, kw, why):
    with pytest.raises((ValueError, RuntimeError), match=why):
        mcp_server.send_raw(sink.origin, **kw)
    assert not sink.got and _used(agent) == 0


def test_the_target_is_a_server_only(agent, sink):
    for t in (sink.origin + "/x", sink.origin + "/?a", sink.origin.replace("//", "//u:p@"), "ftp://127.0.0.1", "127.0.0.1"):
        with pytest.raises(ValueError):
            mcp_server.send_raw(t, GET.decode())
    assert not sink.got


# -- the rules: every request that can be read ----------------------------------------------------------------
def _hidden(line: str, host: str = "127.0.0.1") -> list[bytes]:
    """``line`` as the second request, in the ways a server could come to read it."""
    inner = f"{line}\r\nHost: {host}\r\n\r\n".encode()
    head = "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    chunk = b"%x\r\n" % len(inner) + inner + b"\r\n0\r\n\r\n"
    split = b"".join(b"1\r\n%c\r\n" % c for c in inner) + b"0\r\n\r\n"
    return [GET + inner, f"{head}Content-Length: {len(inner)}\r\n\r\n".encode() + inner,
            f"{head}Content-Length: 3\r\n\r\nx=1".encode() + inner,                      # glued to the body
            f"{head}Transfer-Encoding: chunked\r\n\r\n".encode() + chunk,
            f"{head}Transfer-Encoding: chunked\r\n\r\n".encode() + split,                # readable only once dechunked
            f"{head}Content-Encoding: gzip\r\n\r\n".encode() + gzip.compress(inner),
            f"{head}X: a\r\n {line}\r\n\r\n".encode(),                                   # folded
            f"{head}X: a {line}\r\n\r\n".encode(),
            GET.replace(b"\r\n", b"\n") + inner.replace(b"\r\n", b"\n"), GET.replace(b"\r\n", b"\r") + inner.replace(b"\r\n", b"\r"),
            b"\0" + inner.replace(b" ", b"\x0b", 2), inner.replace(b" ", b"\t", 2)]


@pytest.mark.parametrize("n", range(12))
def test_a_full_url_outside_the_scope_is_found_anywhere(agent, sink, n):
    data = _hidden("GET http://other.example/x HTTP/1.1")[n]
    r = agent.post("/api/raw/send", json=_body(sink.port, data))
    assert r.status_code == 403 and "other.example" in r.text, r.text
    assert not sink.got and _used(agent) == 0


@pytest.mark.parametrize("host_line", [
    b"Host: other.example", b"host:other.example", b"Host : other.example", b" Host: other.example", b"Host\t: other.example",
    b"\x0bHost: other.example", b"Host\0: other.example", b"Host:\r\n other.example", b"HOST: other.example:80"])
@pytest.mark.parametrize("end", [b"\r\n", b"\n", b"\r"])
def test_a_second_host_outside_the_scope_is_found(agent, sink, host_line, end):
    data = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n" + host_line.replace(b"\r\n", end) + end + end
    r = agent.post("/api/raw/send", json=_body(sink.port, data))
    assert r.status_code == 403 and "other.example" in r.text, r.text
    assert not sink.got


def test_a_name_split_over_two_writes_is_found(agent, sink):
    r = agent.post("/api/raw/send", json=_body(sink.port, b"GET / HTTP/1.1\r\nHo", b"st: other.example\r\n\r\n"))
    assert r.status_code == 403 and not sink.got


def test_the_connection_and_the_tls_name_stay_in_the_scope(lab, sink):
    _set_policy(lab.api, approval=OPEN)
    r = lab.api.post("/api/raw/send", json=_body(lab.out.port, GET, host="127.0.0.2"))
    assert r.status_code == 403 and lab.out.hits == 0
    r = lab.api.post("/api/raw/send", json=_body(sink.port, GET, tls=True, sni="other.example"))
    assert r.status_code == 403 and "other.example" in r.text and not sink.got


def test_a_foreign_host_needs_its_own_permission(agent, sink):
    data = b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"
    _set_policy(agent, approval={**OPEN, "foreign_host": "deny"})
    r = agent.post("/api/raw/send", json=_body(sink.port, data, allow_foreign_host=True))
    assert r.status_code == 403 and not sink.got
    _set_policy(agent, approval={**OPEN, "foreign_host": "allow"})
    assert agent.post("/api/raw/send", json=_body(sink.port, data, allow_foreign_host=True)).status_code == 200
    assert sink.got == [data]


@pytest.mark.parametrize("n", range(12))
def test_a_request_to_an_internal_address_is_seen_anywhere(n):
    def cats(url):
        data = _hidden(f"GET /fetch?url={url} HTTP/1.1", "a.test")[n].replace(b"127.0.0.1", b"a.test")
        return {*_describe(data, host="a.test")["categories"]}
    assert {"raw", "unsafe_method", "internal_address"} <= cats("http://169.254.169.254/latest")
    if n not in (5, 10):        # (gzip and NUL are no text: always asked)
        assert "internal_address" not in cats("/latest")


def test_raw_allow_does_not_open_the_other_rules(agent, sink):
    _set_policy(agent, approval={"raw": "allow", "unsafe_methods": "deny"})
    for data in _hidden("DELETE /user/1 HTTP/1.1") + [GET]:
        r = agent.post("/api/raw/send", json=_body(sink.port, data))
        assert r.status_code == 403, r.text
    _set_policy(agent, approval={**OPEN, "internal_address": "deny"})
    for data in _hidden("GET /fetch?url=http://169.254.169.254/latest HTTP/1.1"):
        assert agent.post("/api/raw/send", json=_body(sink.port, data)).status_code == 403
    assert not sink.got and _used(agent) == 0


def test_bytes_that_cannot_be_read_as_text_are_not_taken_for_clean():
    get = GET.replace(b"127.0.0.1", b"a.test")
    assert _describe(get, host="a.test")["categories"] == ["raw", "unsafe_method"]
    for odd in (b"\x00", b"\xff\xfe", b"\x1f"):
        assert {"password_guess", "internal_address"} <= set(_describe(get + odd, host="a.test")["categories"])


def test_a_line_of_blanks_can_end_the_head(agent):
    head = b"POST /f HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n"
    for end in (b"\r\n", b" \r\n", b"\t\r\n", b" \r\nX: y\r\n\r\n"):
        assert "internal_address" in _describe(head + end + b"url=http://169.254.169.254/", host="a.test")["categories"], end


def test_different_passwords_in_raw_logins_are_guesses(agent, sink):
    _set_policy(agent, approval={**OPEN, "password_guess": "deny"})
    codes = []
    for i in range(40):
        body = f"user=a&password=guess{i}"
        data = f"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n{body}"
        codes.append(agent.post("/api/raw/send", json=_body(sink.port, data.encode(), read_idle=0.01)).status_code)
        if codes[-1] != 200:
            break
    assert codes[0] == 200 and codes[-1] == 403, codes


@pytest.mark.parametrize("more", [
    {"http_version": "2"}, {"rounds": 5}, {"repeat": 3}, {"smuggle": "h2.cl"}, {"request1": "GET / HTTP/1.1"}, {"pause_ms": 10},
    {"check_url": "http://127.0.0.1/"}])
def test_the_options_of_a_person_are_closed(agent, sink, more):
    r = agent.post("/api/raw/send", json=_body(sink.port, GET, **more))
    assert r.status_code in (400, 403) and next(iter(more)) in r.text, r.text
    assert not sink.got and _used(agent) == 0


def test_the_jobs_of_the_raw_screen_stay_closed(agent, sink):
    assert agent.post("/api/raw/jobs", json=_body(sink.port, GET)).status_code in (403, 404, 405)
    assert agent.get("/api/raw/jobs/x").status_code in (403, 404)
    assert not sink.got


def test_the_budget_counts_requests_and_writes(agent, sink):
    _set_policy(agent, budget={"max_requests": 3})
    with pytest.raises(RuntimeError, match="max_requests=3"):
        mcp_server.send_raw(sink.origin, (GET * 4).decode())
    assert not sink.got and _used(agent) == 0
    mcp_server.send_raw(sink.origin, ["GET / HTTP/1.1\r\n", "Host: 127.0.0.1\r\n", "\r\n"], read_idle=0.2)
    assert _used(agent) == 3


def test_a_broken_connection_counts(agent, sink):

    def gone(_data):
        raise OSError("closed")
    sink.reply = gone
    out = mcp_server.send_raw(sink.origin, GET.decode())
    assert out["sent"] == 1 and out["writes"][0]["error"] and _row(out["writes"][0]["flow_id"])["status_code"] is None
    assert _used(agent) == 1


def test_it_keeps_to_the_rate_limit(agent, sink, monkeypatch):
    config.save(dict(config.load(), rate_limit={"enabled": True, "rps": 0.1, "exempt_hosts": []}))
    ratelimit.reset()
    monkeypatch.setattr(raw_routes, "RACE_MAX_WAIT", 0.3)
    with pytest.raises(RuntimeError, match="do not fit the rate limit"):
        mcp_server.send_raw(sink.origin, (GET * 5).decode())
    assert not sink.got and _used(agent) == 0


def test_it_takes_a_place_among_the_running_jobs(agent, sink):
    _set_policy(agent, budget={"max_concurrent_jobs": 1})
    second = []

    def reply(_data):           # the first call is still waiting for this answer
        if not second:
            second.append(agent.post("/api/raw/send", json=_body(sink.port, GET + b"x=1")))
        return b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    sink.reply = reply
    assert mcp_server.send_raw(sink.origin, GET.decode(), timeout=30, read_idle=0.05)["sent"] == 1
    assert second[0].status_code == 429 and "max_concurrent_jobs=1" in second[0].text and sink.got == [GET]
    assert mcp_server.send_raw(sink.origin, GET.decode(), read_idle=0.05)["sent"] == 1      # the place is free again
    assert _used(agent) == 2


def test_a_token_that_ends_stops_the_next_write(agent, sink, monkeypatch):
    monkeypatch.setattr(raw_routes, "_race_over", lambda: "the agent token has ended")
    out = mcp_server.send_raw(sink.origin, [GET.decode(), GET.decode()], wait_for_answers=True, read_idle=0.2)
    assert out["sent"] == 1 and sink.got == [GET]
    assert out["writes"][1]["flow_id"] is None and out["writes"][1]["error"]


def test_the_global_headers_go_into_the_first_head_only(agent, sink):
    config.save(dict(config.load(), global_headers=[{"name": "X-Researcher", "value": "me", "enabled": True}]))
    out = mcp_server.send_raw(sink.origin, (GET * 2).decode(), read_idle=0.2)
    assert sink.got[0].count(b"X-Researcher: me") == 1 and sink.got[0].endswith(GET) and "were added" in out["note"]
    odd = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\n\r\n\r\n"
    out = mcp_server.send_raw(sink.origin, odd.decode(), read_idle=0.2)
    assert sink.got[1] == odd and "NOT in it" in out["note"]


# -- approval -------------------------------------------------------------------------------------------------
def test_it_waits_for_an_approval_by_default(agent, sink):
    assert agentpolicy.DEFAULT_POLICY["approval"]["raw"] == "ask"
    _set_policy(agent, approval={"raw": "ask", "unsafe_methods": "allow"})
    data = CLTE + "ET /admin HTTP/1.1\r\nCookie: sid=verysecret\r\nX: \x01 a\\r\r\n\r\n"
    call = lambda: mcp_server.send_raw(sink.origin, data, read_idle=0.2)      # noqa: E731
    with pytest.raises(RuntimeError, match="pending approval"):
        call()
    assert not sink.got and _used(agent) == 0
    [card] = agent.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]
    d = card["request_details"]
    [q] = d["requests"]
    text = q["body"]["text"]
    assert card["tool"] == "raw_send" and q["raw"] and not d.get("truncated") and not q["body"]["truncated"]
    assert "Transfer-Encoding: chunked\\r\\n\n" in text and "GET /admin HTTP/1.1\\r\\n" in text and r"X: \x01 a\\r\r\n" in text
    assert "verysecret" not in json.dumps(card) and any("another user" in n for n in q["notes"])
    assert "GET /admin HTTP/1.1" in card["what"]                  # every request found is named in the text
    agent.human.post(f"/api/agent/approvals/{card['id']}/approve")
    assert call()["sent"] == 1 and sink.got == [data.encode()]
    with pytest.raises(RuntimeError, match="pending approval"):      # once
        call()
    _set_policy(agent, approval={"raw": "deny"})
    with pytest.raises(RuntimeError, match="Denied by agent policy"):
        call()


def test_the_largest_send_is_shown_whole():
    d = _describe(GET + b"\xff" * (agentpolicy.AGENT_MAX_RAW_BYTES - len(GET)))
    v = approvalview.view(d["shown"], d["count"], 20)
    assert not v.get("truncated") and not v["requests"][0]["body"]["truncated"]
    assert v["requests"][0]["body"]["text"].count("\\xff") == agentpolicy.AGENT_MAX_RAW_BYTES - len(GET)


def test_masking_hides_no_request():
    """A value that is masked ends with its line, and what can be a request line is never masked as a whole."""
    wire = (b"GET / HTTP/1.1\r\nCookie: a=1\r\n GET /folded HTTP/1.1\r\nAuthorization: Bearer x\nDELETE /lf HTTP/1.1\rDELETE /cr HTTP/1.1\r\n\r\n"
            b"password=GET /pw HTTP/1.1\r\npassword=xDELETE /glued HTTP/1.1\r\n" + approvalview.REDACTED.encode() + b"\r\n")
    text = approvalview._wire([wire], 10**6)["text"]
    for line in ("GET /folded", "DELETE /lf", "DELETE /cr", "GET /pw", "DELETE /glued"):
        assert line in text, (line, text)
    assert "a=1" not in text and "Bearer x" not in text


@pytest.mark.parametrize("blank", list("\x00\t\r\n\x0b\x0c\x1c\x1f\x85\xa0") + ["\r\r"])
def test_masking_hides_no_request_behind_odd_blanks(blank):
    """The method too, glued to a value that is masked."""
    for front in ("password=secret1", "Cookie: a=secret1", "GET /?password=secret1 HTTP/1.1 ", "GET /?password=secret1" + blank):
        text = approvalview._wire([blank.join((front + "DELETE", "/admin", "HTTP/1.1")).encode("latin-1")], 10**6)["text"]
        assert "DELETE" in text and "/admin" in text and "secret1" not in text, (front, text)


def test_one_line_of_the_card_is_one_line_of_the_bytes():
    text = approvalview._wire([b"a\\r\\nb\xe2\x80\xa8c\r\n", b"d"], 10**6)["text"]
    assert text == "\u2500\u2500 1/2 \u2500\u2500\na\\\\r\\\\nb\\xe2\\x80\\xa8c\\r\\n\n\n\u2500\u2500 2/2 \u2500\u2500\nd"


def test_the_approval_card_of_a_raw_send_shows_every_byte():
    """The whole text is there once opened, in both languages, and nothing says "no headers" about it."""
    wire = [b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG" + b"\x00\xff" * 40, b"GET /two HTTP/1.1\n" * 9]
    body = {"host": "a.test", "payloads_base64": [base64.b64encode(w).decode() for w in wire]}
    d = agentpolicy.describe("raw_send", "POST", "/api/raw/send", "", json.dumps(body).encode())
    card = {"id": "a", "tool": "raw_send", "what": "x", "categories": d["categories"], "status": "pending",
            "request_details": approvalview.view(d["shown"], d["count"], 20)}
    text = card["request_details"]["requests"][0]["body"]["text"]
    for lang, words in (("en", ["ANOTHER user", "requests can be read", "All bytes that will be sent"]),
                        ("tr", ["BAŞKA bir kullanıcının", "ayrı istek okunabiliyor", "baytların tamamı"])):
        said, opened = _page("""setLang(%s); const c = agCard(%s, getLang()); const said = c.box.textContent;
            const pre = (n) => [n.textContent, ...(n.children || []).flatMap(pre)];
            const press = (n) => { if (n.onclick && !(n.dataset && /^(approve|deny):/.test(n.dataset.key || ""))) n.onclick({}); (n.children || []).forEach(press); };
            press(c.box); done([said, pre(c.box)]);""" % (json.dumps(lang), json.dumps(card)))
        assert text in opened, opened
        assert all(w in said for w in words) and "{1}" not in said and "ag." not in said, said


# -- the reader -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("line, want", [
    ("GET / HTTP/1.1", [("GET", "/")]), ("x=1DELETE /a HTTP/1.1", [("DELETE", "/a")]), ("GET /old", [("GET", "/old")]),
    ("POST / HTTP/1.1DELETE /b", [("POST", "/"), ("DELETE", "/b")]), ("CONNECT a:1 HTTP/1.1", [("CONNECT", "a:1")]),
    ("OPTIONS * HTTP/1.1", [("OPTIONS", "*")]), ("get /a http/1.1", [("GET", "/a")]), ("GET admin HTTP/1.1", [("GET", "admin")]),
    ("FOO\xa0/a\x85HTTP/1.1", [("FOO", "/a")]), ("Referer: http://a/b", []), ("User-Agent: Mozilla/5.0 (X11)", []), ("", [])])
def test_possible_requests(line, want):
    assert [(r.method, r.target) for r in hostguard.possible_requests(line)] == want


@pytest.mark.parametrize("big", ["GET / " * 2700, "A " * 8000, "\r\n" * 8000, "Host:\r\n " * 1800, "HTTP/ " * 2700, "GET /" * 3200,
                                 "GET / HTTP/1.1\r\n" * 1000, "[" * 16000, "{\"a\":" * 3000, "a=" * 8000])
def test_no_input_makes_the_judging_slow_or_fail(big):
    data = (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n" + big.encode())[:agentpolicy.AGENT_MAX_RAW_BYTES]
    t = time.process_time()
    try:
        d = _describe(data)
        approvalview.view(d["shown"], d["count"], 20)
    except agentpolicy.RuleRefused:
        pass
    assert time.process_time() - t < 10


def test_a_small_compressed_part_does_not_fill_the_memory():
    """20000 requests on one unpacked line, each reaching to its end: it stops at the first one too many."""
    data = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" + gzip.compress(b"GET / " * 20000)
    tracemalloc.start()
    try:
        with pytest.raises(agentpolicy.RuleRefused, match="more than 20"):
            _describe(data)
        assert tracemalloc.get_traced_memory()[1] < 200 << 20
    finally:
        tracemalloc.stop()


# -- a person's Raw screen ------------------------------------------------------------------------------------
def test_a_persons_raw_send_is_unchanged(agent, sink):
    conn = db.connect()
    count = lambda: conn.execute("SELECT count(*) FROM flows").fetchone()[0]      # noqa: E731
    before = count()
    r = agent.human.post("/api/raw/send", json={"host": "127.0.0.1", "port": sink.port, "tls": False,
                                                "request1": "GET / HTTP/1.1\nHost: other.example\n\n", "read_idle": 0.2})
    assert r.status_code == 200 and "samples" not in r.json() and count() == before
    assert sink.got and b"other.example" in sink.got[0]
    conn.close()


# -- evidence -------------------------------------------------------------------------------------------------
def test_the_goal_check_reads_raw_flows(agent_api, web, mcp):  # noqa: F811
    mcp(agent_api)
    web.page = lambda *a: REAL
    plain = "GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    fid = mcp_server.send_raw(web.origin, plain)["writes"][0]["flow_id"]
    assert _check(agent_api, web, fid, REAL)[0]
    web.page = lambda *a: FAKE                      # what the agent itself sent is no answer of the target
    fid = mcp_server.send_raw(web.origin, plain.replace("/x", "/?q=" + quote(FAKE)))["writes"][0]["flow_id"]
    assert not _check(agent_api, web, fid)[0]


def test_the_goal_check_knows_what_two_writes_or_chunks_make_together(agent_api, web, mcp):  # noqa: F811
    mcp(agent_api)
    web.page = lambda *a: FAKE
    head = "GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nX: "
    fid = mcp_server.send_raw(web.origin, [head + FAKE[:30], FAKE[30:] + "\r\n\r\n"])["writes"][-1]["flow_id"]
    fid = agent_api.post("/api/repeater/send", json={"method": "GET", "url": web.origin + "/x"}).json()["id"] or fid
    assert not _check(agent_api, web, fid)[0]


def test_the_goal_check_knows_a_raw_send_that_could_not_be_stored(agent_api, web, mcp, monkeypatch):  # noqa: F811
    mcp(agent_api)
    web.page = lambda *a: FAKE

    def full(*a, **k):
        raise sqlite3.OperationalError("disk full")
    with monkeypatch.context() as m:
        m.setattr("blackwall.web.repeater_routes.project.recording", full)
        out = mcp_server.send_raw(web.origin, f"GET /?q={quote(FAKE)} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    assert "could not be stored" in out["warnings"][0] and out["writes"][0]["flow_id"] is None
    fid = agent_api.post("/api/repeater/send", json={"method": "GET", "url": web.origin + "/x"}).json()["id"]
    assert not _check(agent_api, web, fid)[0]


def test_a_proof_does_not_rest_on_a_raw_flow(agent, sink):
    a, b = (mcp_server.send_raw(sink.origin, GET.decode(), read_idle=0.2)["writes"][0]["flow_id"] for _ in range(2))
    with pytest.raises(RuntimeError, match="send_raw"):
        out = mcp_server.record_finding("t", "xss", sink.origin + "/", [a], "e", "low", {
            "kind": "replay_marker", "flow_id": a, "control_flow_id": b, "marker": "<b>x</b>", "reflection": True})
        raise RuntimeError(json.dumps(out))


# -- hunt -----------------------------------------------------------------------------------------------------
def test_a_hunt_has_it_on_its_one_host_only(agent, monkeypatch):
    assert "mcp__blackwall__send_raw" in hunt_agent.ALLOWED_TOOLS and hunt_agent.SYSTEM_PROMPT.count("\n- send_raw: ") == 1
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    with pytest.raises(ValueError, match="not in the allow-list"):
        mcp_server.send_raw("http://localhost:9", GET.decode())


def test_the_answer_of_one_write_is_read_up_to_keep(sink):
    sink.reply = lambda d: b"x" * 300000
    e = raw.send_raw(host="127.0.0.1", port=sink.port, use_tls=False, payloads=[GET], read_idle=0.2, keep=1000)["requests"][0]
    assert e["response_size"] == 1000 and e["response_truncated"] and e["started_at"]
    e = raw.send_raw(host="127.0.0.1", port=sink.port, use_tls=False, payloads=[GET], read_idle=0.2)["requests"][0]
    assert e["response_size"] == 300000 and "started_at" not in e and "response_truncated" not in e


# -- bytes that servers read in more than one way ---------------------------------------------------------------
class _PythonServer(http.server.BaseHTTPRequestHandler):
    """What Python's http.server reads in ``data``: (method, target, Host values, body) of each request."""
    protocol_version = "HTTP/1.1"

    def __init__(self, data: bytes) -> None:
        self.rfile, self.wfile, self.seen, self.client_address = io.BytesIO(data), io.BytesIO(), [], ("", 0)
        self.handle()

    def __getattr__(self, name):
        if not name.startswith("do_"):
            raise AttributeError(name)
        return self._any

    def _any(self) -> None:
        n = self.headers.get("Content-Length") or ""
        body = self.rfile.read(int(n) if n.isdigit() else 0)
        self.seen.append((self.command, self.path, getattr(self.headers, "get_all", lambda k: None)("Host") or [], body))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a) -> None:
        pass


def _h11_reads(data: bytes) -> list:
    h11 = pytest.importorskip("h11")
    c, out = h11.Connection(h11.SERVER), []
    c.receive_data(data)
    c.receive_data(b"")
    try:
        while True:
            e = c.next_event()
            if isinstance(e, h11.Request):
                out.append([e.method.decode(), e.target.decode("latin-1"), [v.decode("latin-1") for k, v in e.headers if k == b"host"], b""])
            elif isinstance(e, h11.Data):
                out[-1][3] += bytes(e.data)
            elif isinstance(e, h11.EndOfMessage):
                c.send(h11.Response(status_code=200, headers=[("content-length", "0")]))
                c.send(h11.EndOfMessage())
                c.start_next_cycle()
            else:
                return out
    except h11.ProtocolError:
        return out


def _chunks(data: bytes, step=4, ext=b"", digits=1) -> bytes:
    return b"".join(b"%0*x%s\r\n%s\r\n" % (digits, len(data[i:i + step]), ext, data[i:i + step])
                    for i in range(0, len(data), step)) + b"0\r\n\r\n"


def _some_requests(rnd: random.Random, plain: bool) -> bytes:
    """One to three requests; ``plain``: with the blanks and line ends that a strict parser takes too."""
    out, pick = b"", rnd.choice
    blanks = [b" "] if plain else [b" ", b" ", b" ", b"\r", b"\t", b"\x0b", b"\x0c", b"\x1c", b"\x1f", b"\x85", b"\xa0", b"\r\r"]
    ends = [b"\r\n"] if plain else [b"\r\n", b"\r\n", b"\r\n", b"\n", b"\r\r\n", b"\r"]
    for _ in range(rnd.randint(1, 3)):
        body, end = pick([b"", b"x=1", b"password=1"]), pick(ends)
        head = pick([b"Host: a.test", b"Host:b.test", b"host: c.test"] + ([] if plain else [
            b"Host : d.test", b"Host:\r\n e.test", b"X: 1\rHost: f.test", b"Host:\x0bg.test", b"Host: a.test\r\nHost: h.test", b"X: 1"]))
        if rnd.random() < 0.5:
            head += pick(ends) + b"Content-Length: %d" % (len(body) if plain else max(0, len(body) + pick([0, 0, 0, -2, 1, 3])))
        else:
            inner = body + pick([b"", b"DELETE\r/in\rHTTP/1.1\r\n\r\n"])
            head += pick(ends) + b"Transfer-Encoding: chunked"
            body = _chunks(inner, rnd.randint(1, 6), pick([b"", b";a=b", b";" + b"x" * 5000, b" ", b";a\rb"]), pick([1, 18]))
        line = pick(blanks).join([pick([b"GET", b"POST", b"DELETE", b"get", b"FOO"]),
                                  pick([b"/a", b"//b/c", b"http://i.test/x", b"j.test:80", b"@k.test/", b"/a?u=http://z/"]), b"HTTP/1.1"])
        out += pick([b"", b"" if plain else b"zz"]) + line + end + head + end + (pick(ends) if not plain else end) + body
    return out


@pytest.mark.parametrize("plain", [False, True])
def test_what_real_parsers_read_is_judged(plain):
    """Every request, Host value and decoded body that http.server or h11 finds is among what the rules look at."""
    pytest.importorskip("h11")
    rnd, read = random.Random(7), 0
    for _ in range(600):
        data = _some_requests(rnd, plain)
        judged = [(r.method.upper(), r.target) for _t, r, _d in hostguard.stream_requests(data)]
        names = {v.strip() for _l, v in hostguard.stream_names(data)}
        parts = [data, *hostguard.decoded_parts(data)]
        for method, target, hosts, body in _PythonServer(data).seen + _h11_reads(data):
            read += 1
            m = method.upper()
            # (letters of a body in front of a method, or a method that a wrong length cut: the longer one is judged; http.server
            # reads // as /)
            assert any(t in (target, "/" + target) and (m.endswith(j) or j.endswith(m)) for j, t in judged), (method, target, data)
            assert {h.strip() for h in hosts} <= names, (hosts, data)
            assert any(body in p for p in parts), (body, data)
    assert read > 300


@pytest.mark.parametrize("blank", ["\r", "\r\r", "\t\r", "\x0b", "\x0c", "\x1c", "\x1f", "\x85", "\xa0"])
def test_a_bare_cr_between_the_words_hides_no_request(agent, sink, blank):
    line = blank.join(("DELETE", "/admin/1", "HTTP/1.1")).encode("latin-1") + b"\r\n\r\n"
    d = _describe(GET + line)
    assert d["cost"] == 2 and "DELETE /admin/1 HTTP/1.1" in json.dumps(d["summary"])
    url = blank.join(("GET", "http://evil.test/", "HTTP/1.1")).encode("latin-1")
    r = agent.post("/api/raw/send", json=_body(sink.port, GET + url + b"\r\n\r\n"))
    assert r.status_code == 403 and "evil.test" in r.text and not sink.got
    logins = b"".join(blank.join(("POST", "/login", "HTTP/1.1")).encode("latin-1") + b"\r\nContent-Length: 11\r\n\r\npassword=%02d" % i
                      for i in range(10))
    assert len([g for g in _describe(GET + logins)["guesses"] if g[0].endswith("/login")]) == 10


FORM = b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n"


@pytest.mark.parametrize("how", [{}, {"digits": 18}, {"digits": 300}, {"ext": b";" + b"a" * 4500, "step": 30}, {"ext": b";a\rb"}, {"ext": b";a\nb"},
                                 {"ext": b" \t"}])
def test_chunks_are_read_however_their_size_is_written(how):
    body = _chunks(b"password=1234&url=http://169.254.169.254/", **how)
    d = _describe(FORM + body)
    assert len(d["guesses"]) == 1 and "internal_address" in d["categories"]
    call = {"method": "POST", "url": "http://a.test/login", "body_base64": base64.b64encode(body).decode(),
            "headers": [["Host", "a.test"], ["Content-Type", "application/x-www-form-urlencoded"], ["Transfer-Encoding", "chunked"]]}
    d = agentpolicy.describe("send_request", "POST", "/api/repeater/send", "", json.dumps(call).encode())
    assert len(d["guesses"]) == 1 and "internal_address" in d["categories"]


@pytest.mark.parametrize("body, asks", [
    (b"5\r\nhello\r\nzz\r\n", True), (b"3\r\nhello\r\n0\r\n\r\n", True), (b"0x5\r\nhello\r\n0\r\n\r\n", True), (b"+5\r\nhello\r\n0\r\n\r\n", True),
    (b"5\r\nhello\r\n0\r\n\r\n", False), (b"0\r\n\r\nGET /x HTTP/1.1\r\nX: y", False), (b"5\r\nhel", False), (b"x=1", False), (b'{"a": 1}\r\n', False)])
def test_chunks_that_break_off_ask_a_person(body, asks):
    head = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n"
    assert ("password_guess" in _describe(head + body)["categories"]) is asks


def test_the_goal_check_knows_padded_chunks(agent_api, web, mcp):  # noqa: F811
    mcp(agent_api)
    web.page = lambda *a: FAKE
    wire = b"POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n" + _chunks(b"q=" + FAKE.encode(), 3, digits=18)
    out = mcp_server.send_raw(web.origin, data_base64=base64.b64encode(wire).decode())
    ok, why = _check(agent_api, web, out["writes"][0]["flow_id"])
    assert not ok and "your own request" in why


def test_what_grows_too_large_is_refused_early(agent, sink):
    twice = lambda b: gzip.compress(gzip.compress(b * (4 << 20)))         # noqa: E731
    wire = GET[:-2] + b"".join(b"\n\n" + twice(bytes([i + 1])) for i in range(40))
    assert len(wire) < agentpolicy.AGENT_MAX_RAW_BYTES
    tracemalloc.start()
    try:
        r = agent.post("/api/raw/send", json=_body(sink.port, wire))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert r.status_code == 400 and "once unpacked" in r.text and not sink.got and _used(agent) == 0
    assert peak < 60 << 20
    r = agent.post("/api/raw/send", json=_body(sink.port, GET[:-2] + b"".join(b"Host: 127.0.0.1:%d\r\n" % i for i in range(200)) + b"\r\n"))
    assert r.status_code == 400 and "names" in r.text


def test_the_bytes_are_not_judged_on_the_event_loop(agent, sink, monkeypatch):
    where = []
    for name in ("stream_names", "stream_requests"):
        real = getattr(hostguard, name)
        monkeypatch.setattr(hostguard, name, lambda *a, _real=real: (where.append(threading.current_thread().name), _real(*a))[1])
    assert agent.post("/api/raw/send", json=_body(sink.port, GET)).status_code == 200
    assert where and not [w for w in where if not w.startswith(("asyncio_", "AnyIO worker"))]         # (threads of a pool)


def test_an_approval_is_for_the_bytes_on_its_card(agent, sink):
    _set_policy(agent, approval={"raw": "ask", "unsafe_methods": "ask"})
    send = lambda *w: agent.post("/api/raw/send", json=_body(sink.port, *(w or (GET,))))          # noqa: E731
    agentpolicy.decide(send().json()["approval_id"], True)
    config.save(dict(config.load(), global_headers=[{"name": "Transfer-Encoding", "value": "chunked", "enabled": True}]))
    r = send()
    assert r.status_code == 428 and not sink.got
    assert "Transfer-Encoding: chunked" in json.dumps(agentpolicy.list_approvals("pending", True))
    config.save(dict(config.load(), global_headers=[]))
    assert send(GET[:9], GET[9:]).status_code == 428 and not sink.got         # the same bytes in two writes are another send
    assert send().status_code == 200 and sink.got == [GET]


@pytest.mark.parametrize("line, refused", [
    (b"GET @evil.test/ HTTP/1.1", True), (b"GET http:/evil.test/ HTTP/1.1", True), (b"GET http:\\\\evil.test/ HTTP/1.1", True),
    (b"GET http:evil.test/ HTTP/1.1", True), (b"GET evil.test:80 HTTP/1.1", True), (b"GET @evil.test/", True),
    (b"GET / HTTP/1.1\r\nHost\r\n : evil.test", True), (b"GET / HTTP/1.1\r\nHost\r\n: evil.test", True),
    (b"GET / HTTP/1.1\r\nX: a\x0bHost: evil.test", True), (b"GET / HTTP/1.1\r\nHost:\revil.test", True),
    (b"GET //evil.test/ HTTP/1.1", False), (b"GET /@evil.test/ HTTP/1.1", False), (b"GET /a:80 HTTP/1.1", False), (b"GET /?u=a@evil.test HTTP/1.1", False)])
def test_loose_forms_of_a_name(agent, sink, line, refused):
    r = agent.post("/api/raw/send", json=_body(sink.port, GET + line + b"\r\n\r\n", read_idle=0.05))
    assert (r.status_code == 403 and not sink.got) if refused else r.status_code == 200, r.text


def test_the_same_line_again_is_another_request():
    inner = b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" * 12
    head = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n"
    costs = [_describe(head + _chunks(inner, n))["cost"] for n in (16, 50, 1000)]
    assert min(costs) >= 13 and costs[-1] == 13             # (small chunks leave pieces of lines that count too)


@pytest.mark.parametrize("data, cost", [
    (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 37\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nX-Ignore: X", 2),
    (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-length: 4\r\nTransfer-Encoding: chunked\r\nTransfer-encoding: cow\r\n\r\n"
     b"2b\r\nGPOST / HTTP/1.1\r\nContent-Length: 15\r\n\r\nx=1\r\n0\r\n\r\n", 2),
    (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 200\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /post/comment HTTP/1.1\r\n"
     b"Cookie: session=abc\r\nContent-Length: 400\r\n\r\ncsrf=1&postId=5&comment=test", 2),
    (b"GET / HTTP/1.1\nHost: 127.0.0.1\nX: y\n\n", 1),
    (b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: a"/><script>alert(1)</script>\r\n\r\n', 1)])
def test_usual_smuggling_tests_go_out(agent, sink, data, cost):
    r = agent.post("/api/raw/send", json=_body(sink.port, data, read_idle=0.05))
    assert r.status_code == 200 and r.json()["requests_counted"] == cost and sink.got == [data], r.text


@pytest.mark.parametrize("headers, body", [
    ([["Content-Type", "application/json"]], '{"log": "DELETE /a HTTP/1.1 from a@b.test, GET http://other.test/", "n": "x\\ry"}'),
    ([["Content-Type", "text/plain"]], "one\rtwo\x0bGET /a\n5\r\nzz a.test:80"),
    ([["Content-Type", "multipart/form-data; boundary=b"]], '--b\r\nContent-Disposition: form-data; name="f"\r\n\r\nGET /a\r\n--b--\r\n')])
def test_ordinary_requests_stay_ordinary(headers, body):
    call = {"method": "POST", "url": "http://a.test/x", "headers": [["Host", "a.test"], *headers], "body_text": body}
    d = agentpolicy.describe("send_request", "POST", "/api/repeater/send", "", json.dumps(call).encode())
    assert d["cost"] == 1 and not {"password_guess", "internal_address", "unsafe_method"} & set(d["categories"])
    names = [v for _l, v in hostguard.message_names("POST", "/x", [("Host", "a.test"), ("Content-Length", str(len(body)))], body.encode())]
    assert names == ["a.test"]


@pytest.mark.parametrize("line", [
    "Cookie: s=TOPSECRET /x HTTP/1.1", "Cookie: tok=TOPSECRET\n/y HTTP/1.1", "Cookie: a=1; tok=TOPSECRET\rX: y HTTP/1.1", "Authorization: Bearer TOPSECRET /x HTTP/1.1",
    "Cookie: a=1;\r\n TOPSECRET /x HTTP/1.1", "password=TOPSECRET\x0b/x HTTP/1.1", '{"password":"TOPSECRET /x HTTP/1.1"}', "X-Api-Key: TOPSECRET\n\n/z"])
def test_a_secret_is_not_shown_as_a_method(line):
    d = _describe(b"GET / HTTP/1.1\r\nHost: a.test\r\n" + line.encode("latin-1") + b"\r\n\r\n", host="a.test")
    card = approvalview.view(d["shown"], d["count"], 20)
    assert "TOPSECRET" not in json.dumps([card, d["detail"], d["summary"]])
    call = {"method": "POST", "url": "http://a.test/", "headers": [["Host", "a.test"], ["Transfer-Encoding", "chunked"]], "body_text": line}
    d = agentpolicy.describe("send_request", "POST", "/api/repeater/send", "", json.dumps(call).encode())
    assert "TOPSECRET" not in json.dumps([d["detail"], d["summary"]])


def test_an_unknown_method_outside_a_secret_is_shown():
    d = _describe(GET + b"x=1PURGE /cache HTTP/1.1\r\n\r\nLOCK /b HTTP/1.1\r\n\r\n")
    text = approvalview.view(d["shown"], d["count"], 20)["requests"][0]["body"]["text"]
    assert "PURGE /cache" in text and "LOCK /b" in text and "PURGE /cache" in json.dumps(d["summary"])
