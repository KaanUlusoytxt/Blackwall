"""The smuggling proof: the engine's own harmless version of an attack found with send_raw.

The servers are simulated on a clock of their own (``Site``): a waiting time passes at once and always the same way, so no
test depends on how fast the machine is. ``test_real_sockets`` runs the same thing over TCP once."""
from __future__ import annotations

import re
import socket
import threading

import pytest

from blackwall import agentpolicy, config, db, project, proof, ratelimit
from blackwall.proof import smuggle_run, smuggling
from blackwall.proof.base import ProofError
from blackwall.web import agent_routes
from test_agent_policy_review import _set_policy, flow_cleanup  # noqa: F401
from test_mcp_raw import OPEN, Sink, _used, agent, mcp, sink  # noqa: F401

HOST = b"Host: 127.0.0.1\r\n"
HIDDEN = b"GET /admin HTTP/1.1\r\n" + HOST + b"Cookie: session=agent-secret\r\n\r\n"


def cl_te(te: bytes = b"Transfer-Encoding: chunked", inner: bytes = b"0\r\n\r\n", hidden: bytes = HIDDEN, behind: bytes = b"") -> bytes:
    body = inner + hidden
    return b"POST /contact HTTP/1.1\r\n" + HOST + b"Content-Length: %d\r\n" % len(body) + te + b"\r\n\r\n" + body + behind


def te_cl(ext: bytes = b"") -> bytes:
    size = b"%x" % len(HIDDEN) + ext + b"\r\n"
    return (b"POST /contact HTTP/1.1\r\n" + HOST + b"Content-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n" % len(size)
            + size + HIDDEN + b"\r\n0\r\n\r\n")


CL_0 = b"POST /contact HTTP/1.1\r\n" + HOST + b"Content-Length: %d\r\n\r\n" % len(HIDDEN) + HIDDEN


# -- simulated servers --------------------------------------------------------------------------------------------------
class Clock:
    now = 1000.0


def take(buf: bytes, reads: str):
    """(path, bytes used) of the first request in ``buf`` as a server that reads bodies by ``reads`` sees it: "te", "cl" or
    "none". None: not complete yet."""
    end = buf.find(b"\r\n\r\n")
    if end < 0:
        return None
    head = buf[:end].decode("latin-1")
    parts, at = head.split("\r\n")[0].split(" "), end + 4
    if len(parts) != 3:
        return "bad", len(buf)
    length = re.search(r"(?im)^content-length: *(\d+)", head)
    if reads == "te" and re.search(r"(?im)^transfer-encoding: *chunked", head):
        while True:
            le = buf.find(b"\r\n", at)
            if le < 0:
                return None
            size = int(buf[at:le].split(b";")[0], 16)
            at = le + 2 + size + 2
            if len(buf) < at:
                return None
            if not size:
                break
    elif length and reads != "none":
        at += int(length[1])
    return (parts[1], at) if len(buf) >= at else None


class Site:
    """``front`` / ``back``: how each reads a body; no ``back``: one server. ``pages``: path -> status, else ``missing``."""

    def __init__(self, front="cl", back="", keep=10.0, pages=None, missing=404, delay=None, stall=None, status=None, closes=False,
                 rejects=False, on_write=None):
        self.front, self.back, self.keep, self.missing = front, back, keep, missing
        self.pages = pages or {"/": 200, "/contact": 200, "/parts": 302}
        self.delay = delay or (lambda path, piped: 0.0)
        self.stall = stall or (lambda path: False)      # after this request it looks at what is left only when more bytes come
        self.status, self.closes, self.rejects, self.on_write = status, closes, rejects, on_write
        self.up, self.queue, self.used = b"", [], Clock.now
        self.writes: list[bytes] = []
        self.conns = 0

    def answer(self, path: str) -> bytes:
        code = self.status(path) if self.status and self.status(path) else 400 if path == "bad" else self.pages.get(path.split("?")[0], self.missing)
        body = b"<h1>%d</h1><p>the page of this answer</p>" % code
        return b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n" % (code, len(body)) + body

    def upstream(self, data: bytes) -> bytes:
        if Clock.now - self.used > self.keep:
            self.up, self.queue = b"", []
        self.used = Clock.now
        self.up += data
        while self.up and (r := take(self.up, self.back)):
            self.queue.append(self.answer(r[0]))
            self.up = self.up[r[1]:]
        return self.queue.pop(0) if self.queue else self.answer("bad")

    def connect(self, host, port, tls, timeout):
        self.conns += 1
        return Conn(self)


class Conn:
    def __init__(self, site: Site) -> None:
        self.site, self.buf, self.out, self.timeout, self.free = site, b"", [], 1.0, Clock.now

    def settimeout(self, t):
        self.timeout = t

    def close(self):
        pass

    def sendall(self, data: bytes) -> None:
        s = self.site
        if s.on_write:
            s.on_write(data)
        s.writes.append(data)
        self.buf += data
        piped = False
        while self.buf and (r := take(self.buf, s.front)):
            path, used = r
            data, self.buf = self.buf[:used], self.buf[used:]
            reject = s.rejects and b"Transfer-Encoding" in data
            answer = s.answer("bad") if reject else s.upstream(data) if s.back else s.answer(path)
            self.free = max(self.free, Clock.now) + 0.01 + s.delay(path, piped)
            self.out.append((self.free, answer))
            piped = True
            if s.closes or reject and s.rejects == "close":
                self.out.append((self.free, b""))
                return
            if s.stall(data):
                return

    def recv(self, n: int) -> bytes:
        if self.out and self.out[0][0] <= Clock.now + self.timeout:
            at, data = self.out.pop(0)
            Clock.now = max(Clock.now, at)
            return data
        Clock.now += self.timeout
        raise TimeoutError


@pytest.fixture(autouse=True)
def clock(monkeypatch, flow_cleanup):  # noqa: F811
    monkeypatch.setattr(smuggle_run, "_now", lambda: Clock.now)
    monkeypatch.setattr(smuggle_run, "_sleep", lambda s: setattr(Clock, "now", Clock.now + s))
    ratelimit.reset()


def _row(wire: bytes, i=1, **more) -> dict:
    return {"id": i, "source": "raw", "method": "POST", "scheme": "http", "host": "127.0.0.1", "port": 80, "path": "/contact",
            "url": "http://127.0.0.1/contact", "req_headers": "[]", "req_body": wire, "status_code": 200, "owner": None,
            "resp_body": b""} | more


FOLLOW = _row(b"", 2, source="repeater", method="GET", path="/parts", url="http://127.0.0.1/parts?a=1")


def _run(monkeypatch, site: Site, wire: bytes = None, follow=False, **kw) -> dict:
    monkeypatch.setattr(smuggle_run, "_open", site.connect)
    rows = {1: _row(wire or cl_te()), 2: FOLLOW}
    p = proof.normalize({"kind": "smuggling", "flow_id": 1} | ({"followup_flow_id": 2} if follow else {}))
    proof.check_proof_flows(p, rows, "http://127.0.0.1/contact", None, "HTTP request smuggling")
    return proof.run(p, rows, **kw)


PROVEN = [("cl", "te", cl_te(), "CL.TE"), ("te", "cl", te_cl(), "TE.CL"), ("cl", "none", CL_0, "CL.0"),
          ("cl", "te", cl_te(inner=b"3\r\nabc\r\n0\r\n\r\n", behind=b"GET / HTTP/1.1\r\n" + HOST + b"\r\n"), "CL.TE"),
          ("cl", "te", cl_te(hidden=b"G"), "CL.TE"), ("te", "cl", te_cl(b";x=1"), "TE.CL")]


@pytest.mark.parametrize("front, back, wire, form", PROVEN)
def test_two_servers_that_disagree_are_proven(monkeypatch, front, back, wire, form):
    site = Site(front, back)
    res = _run(monkeypatch, site, wire)
    assert res["passed"], res["reason"]
    assert res["ambiguity"] == form and res["recovered"] and res["shifted_on_new_connection"]
    assert "3 of 3 rounds" in res["reason"] and "Not shown: that a certain page can be reached" in res["reason"]
    sent = b"".join(site.writes)
    assert b"/admin" not in sent and b"agent-secret" not in sent and b"random-path" not in sent
    paths = re.findall(rb"GET /([0-9a-f]{18}) ", sent)
    assert len(paths) == len(set(paths)) > 9                      # a new one every time
    attacks = [w for w in site.writes if w.startswith(b"POST") and take(w, "te") != take(w, "cl")
               or form == "CL.0" and w.startswith(b"POST") and take(w, "none")[1] < take(w, "cl")[1]
               and int(re.search(rb"Length: (\d+)", w)[1])]
    assert len(attacks) == 3
    for w in attacks:                                             # each reading takes in whole requests, nothing is left over
        for reads in ("te", "cl", "none" if form == "CL.0" else "te"):
            rest = w
            while rest:
                path, used = take(rest, reads)
                assert path != "bad" and used
                rest = rest[used:]
    assert res["requests_sent"] <= proof.plan({"kind": "smuggling", "flow_id": 1}, {1: _row(wire)})["cost"]


def test_the_followup_flow_gives_only_its_path(monkeypatch):
    site = Site("cl", "te")
    res = _run(monkeypatch, site, follow=True)
    assert res["passed"] and res["statuses"] == {"unknown_path": 404, "followup": 302}
    assert b"GET /parts?a=1 HTTP/1.1" in b"".join(site.writes)


CANDIDATES = {
    "one server, chunked first": (dict(front="te"), "answered at once"),
    "one server, Content-Length first": (dict(front="cl"), "got its own answer"),
    "stalls every buffered request": (dict(front="te", stall=lambda d: True), "does not answer a second request that is already there"),
    "stalls after a chunked request only": (dict(front="te", stall=lambda d: b"Transfer-Encoding" in d), "does not answer a second"),
    "stalls after a request with a body": (dict(front="te", stall=lambda d: d.startswith(b"POST")), "does not answer a second"),
    "stalls after the ambiguous request only": (dict(front="te", stall=lambda d: b"chunked" in d and take(d, "te") != take(d, "cl")),
                                                "did not get exactly one whole answer"),
    "slow unknown paths": (dict(front="te", delay=lambda p, piped: 0.0 if p in ("/", "/contact") else 2.0), "answered at once"),
    "far too slow": (dict(front="te", delay=lambda p, piped: 5.0), "cannot be told from none"),
    "slow when it is not the first": (dict(front="te", delay=lambda p, piped: 4.0 if piped else 0.0), "does not answer a second"),
    "closes after the first answer": (dict(front="te", closes=True), "closed the connection"),
    "the front refuses it": (dict(front="cl", back="te", rejects=True), "nothing can be concluded|does not answer|exactly one|own answer"),
    "the front refuses it and closes": (dict(front="cl", back="te", rejects="close"), "does not answer a second"),
    "both read it the same way": (dict(front="cl", back="cl"), "got its own answer"),
    "both read chunked": (dict(front="te", back="te"), "answered at once"),
    "every path is 200": (dict(front="cl", back="te", missing=200), "cannot be told apart"),
    "every unknown path is refused": (dict(front="cl", back="te", missing=403), "block page"),
}


@pytest.mark.parametrize("name", CANDIDATES)
def test_these_stay_candidates(monkeypatch, name):
    kw, why = CANDIDATES[name]
    res = _run(monkeypatch, Site(**kw))
    assert not res["passed"] and re.search(why, res["reason"]), res["reason"]


@pytest.mark.parametrize("wire", [cl_te(), te_cl(), CL_0])
@pytest.mark.parametrize("front", ["te", "cl", "none"])
@pytest.mark.parametrize("stall", [None, lambda d: True, lambda d: d.startswith(b"POST"), lambda d: b"chunked" in d])
@pytest.mark.parametrize("late", [0.0, 0.5, 2.0, 7.0])
def test_one_server_is_never_proven(monkeypatch, wire, front, stall, late):
    for delay in (lambda p, piped: late, lambda p, piped: late if piped else 0.0,
                  lambda p, piped: 0.0 if p in ("/", "/contact") else late):
        res = _run(monkeypatch, Site(front, stall=stall, delay=delay), wire)
        assert not res["passed"], res["reason"]


def test_a_site_that_answers_at_random_is_not_proven(monkeypatch):
    for seed in range(200):
        n = iter(int(c) for c in f"{(seed * 2654435761) % 2**61:061b}" * 9)
        site = Site("cl", status=lambda path: next(n) and 404)
        assert not _run(monkeypatch, site)["passed"]


@pytest.mark.parametrize("behind", [1, 2, 3])
def test_the_agents_own_attack_may_still_be_felt(monkeypatch, behind):
    site = Site("cl", "te")
    for _ in range(behind):
        site.upstream(cl_te())
    assert _run(monkeypatch, site)["passed"]


def test_an_effect_that_is_not_stable_is_not_proven(monkeypatch):
    site = Site("cl", "te")
    seen = []

    def fixed_later(data):
        if data.startswith(b"POST") and b"chunked" in data and take(data, "te") != take(data, "cl"):
            seen.append(1)
            if len(seen) == 3:
                site.back = "cl"
    site.on_write = fixed_later
    res = _run(monkeypatch, site)
    assert not res["passed"] and "not stable" in res["reason"]


def test_no_further_attack_when_the_server_does_not_recover(monkeypatch):
    site = Site("cl", "te", keep=1e9)
    res = _run(monkeypatch, site)
    assert not res["passed"] and res["recovered"] is False and "NOT RECOVERED" in res["reason"]
    assert sum(take(w, "te") != take(w, "cl") for w in site.writes if w.startswith(b"POST")) == 1


def test_a_proof_says_so_when_the_server_does_not_recover_at_the_end(monkeypatch):
    site = Site("cl", "te")
    attacks = []

    def stuck(data):
        if data.startswith(b"POST") and take(data, "te") != take(data, "cl"):
            attacks.append(1)
            site.keep = 1e9 if len(attacks) == 3 else 10.0
    site.on_write = stuck
    res = _run(monkeypatch, site)
    assert res["passed"] and res["recovered"] is False and "NOT RECOVERED" in res["reason"]


def test_cancel_midway_sends_nothing_more(monkeypatch):
    site = Site("cl", "te")
    over = lambda: "the agent token has ended" if len(site.writes) >= 12 else ""     # noqa: E731
    res = _run(monkeypatch, site, stopped=over)
    assert not res["passed"] and "token has ended" in res["reason"] and len(site.writes) == 12


def test_the_time_cap_starts_no_attack_it_cannot_finish(monkeypatch):
    site = Site("cl", "te")
    res = _run(monkeypatch, site, total_cap=30.0)
    assert not res["passed"] and "time cap" in res["reason"]
    assert all(take(w, "te") == take(w, "cl") for w in site.writes)


def test_the_scope_is_asked_before_every_write(monkeypatch):
    site = Site("cl", "te")
    monkeypatch.setattr("blackwall.web.common._in_scope", lambda host: len(site.writes) < 9)
    res = _run(monkeypatch, site)
    assert not res["passed"] and "no longer in scope" in res["reason"] and len(site.writes) == 9


# -- what cannot be rebuilt ----------------------------------------------------------------------------------------------
def _post(*lines: bytes, body: bytes = b"0\r\n\r\n" + HIDDEN) -> bytes:
    return b"\r\n".join((b"POST /contact HTTP/1.1", *lines)) + b"\r\n\r\n" + body


H, TE = b"Host: 127.0.0.1", b"Transfer-Encoding: chunked"
FULL = b"Content-Length: %d" % (5 + len(HIDDEN))


@pytest.mark.parametrize("wire, why", [
    (_post(H, TE), "no Content-Length"),
    (_post(H, FULL, b"Content-Length: 5", TE), "more than one Content-Length"),
    (_post(H, b"Content-Length: +5", TE), "not written plainly"),
    (_post(FULL, TE), "exactly one plain Host"),
    (_post(H, H, FULL, TE), "exactly one plain Host"),
    (_post(H, FULL, TE, b"Connection: close"), "Connection: close"),
    (_post(H, FULL, TE, b"Expect: 100-continue"), "Expect"),
    (_post(H, b"Content-Length: 5", TE), "end at the same place"),
    (_post(H, b"Content-Length: 900", TE), "one write is one flow"),
    (_post(H, b"Content-Length: 7", TE, body=b"0\r\n\r\n\r\n"), "only empty lines"),
    (_post(H, b"Content-Length: 4", TE, body=b"3\r\nabc\r\n0\r\n\r\n"), "in the middle of the chunked body"),
    (_post(H, b"Content-Length: 4", TE, body=b"zz"), "not a complete chunked body"),
    (_post(H, b"Content-Length: 3", body=b"a=1"), "ordinary request with a body"),
    (_post(H, b"Content-Length: 0", body=b""), "no body"),
    (cl_te().replace(b"POST", b"HEAD", 1), "must begin with"),
    (b"\r\n" + cl_te(), "does not end with one plain empty line|must begin with"),
    (cl_te().replace(b"\r\n", b"\n"), "plain empty line"),
])
def test_what_is_not_certain_is_refused(wire, why):
    with pytest.raises(ProofError, match=why):
        smuggling.build({"flow_id": 1}, {1: _row(wire)})


@pytest.mark.parametrize("te", [b"Transfer-Encoding: xchunked", b"Transfer-Encoding : chunked", b"Transfer-Encoding: chunked\r\nTransfer-encoding: x",
                                b"X: X\nTransfer-Encoding: chunked", b"Transfer-Encoding:\r\n chunked", b"X: y\r\n Transfer-Encoding: chunked"])
def test_the_spelling_is_kept_and_the_control_has_none_of_it(te):
    a = smuggling.build({"flow_id": 1}, {1: _row(cl_te(te))})
    assert te in a.attack and te in a.agreeing
    assert b"ransfer-" not in a.control and b"chunked" not in a.control
    assert a.control.partition(b"\r\n\r\n")[2] == a.attack.partition(b"\r\n\r\n")[2]


def test_other_proofs_and_classes_stay_closed():
    rows = {1: _row(cl_te(), owner="me"), 2: dict(FOLLOW, owner="me")}

    def check(p, vuln="request smuggling", rows=rows):
        proof.check_proof_flows(proof.normalize(p), rows, "http://127.0.0.1/contact", "me", vuln)
    good = {"kind": "smuggling", "flow_id": 1, "followup_flow_id": 2}
    check(good)
    for vuln in ("xss", "sqli", "smuggling of goods", ""):
        with pytest.raises(ProofError, match="only for request smuggling"):
            check(good, vuln)
    with pytest.raises(ProofError, match="sent with send_raw"):
        check({"kind": "oast", "flow_id": 1, "oast_id": "a" * 33})
    with pytest.raises(ProofError, match="sent with send_raw"):
        check(good, rows={1: rows[1], 2: dict(rows[2], source="raw")})
    with pytest.raises(ProofError, match="not sent with send_raw"):
        check(good, rows={1: dict(rows[1], source="repeater"), 2: rows[2]})
    with pytest.raises(ProofError, match="not sent by this agent"):
        check(good, rows={1: dict(rows[1], owner="other"), 2: rows[2]})
    with pytest.raises(ProofError, match="another origin"):
        check(good, rows={1: rows[1], 2: dict(rows[2], port=81)})
    with pytest.raises(ProofError, match="plain GET"):
        check(good, rows={1: rows[1], 2: dict(rows[2], method="POST")})


# -- retest --------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("site, verdict, why", [
    (dict(front="cl", back="te"), "still_vulnerable", "passes again"),
    (dict(front="cl", back="cl"), "fixed", "in 3 of 3 attack rounds"),
    (dict(front="te", back="te"), "inconclusive", "answered at once"),
    (dict(front="cl", back="te", rejects="close"), "inconclusive", "does not answer"),
    (dict(front="cl", missing=200), "inconclusive", "cannot be told apart"),
])
def test_retest(monkeypatch, site, verdict, why):
    monkeypatch.setattr(smuggle_run, "_open", Site(**site).connect)
    p = proof.normalize({"kind": "smuggling", "flow_id": 1})
    res = proof.retest(p, {1: _row(cl_te())})
    assert res["verdict"] == verdict and why in res["reason"]
    assert res["responses"] and len(res["replay_flow_ids"]) >= len(res["responses"])


def test_retest_of_an_attack_that_is_answered_otherwise_now(monkeypatch):
    monkeypatch.setattr(smuggle_run, "_open", Site("cl", "cl").connect)
    res = proof.retest(proof.normalize({"kind": "smuggling", "flow_id": 1}), {1: _row(cl_te(), status_code=302)})
    assert res["verdict"] == "inconclusive" and "check it by hand" in res["reason"]


# -- through the API: approval, budget, History ----------------------------------------------------------------------------
ASK = {"raw": "ask", "unsafe_methods": "ask"}


@pytest.fixture
def attack(agent, sink, monkeypatch):  # noqa: F811
    """An agent that sent the attack with send_raw; ``record()`` records its finding, the engine's sends go to ``site``."""
    from blackwall import mcp_server
    wire = cl_te().replace(b"127.0.0.1", b"127.0.0.1:%d" % sink.port)
    sent = mcp_server.send_raw(sink.origin, data=wire.decode(), read_idle=0.2)
    site = Site("cl", "te")
    monkeypatch.setattr(smuggle_run, "_open", site.connect)
    fid = sent["writes"][0]["flow_id"]
    body = {"title": "t", "vuln_class": "request smuggling", "url": f"{sink.origin}/contact", "flow_ids": [fid], "evidence": "e",
            "confidence": "high", "proof": {"kind": "smuggling", "flow_id": fid}}

    def record(**more):
        r = agent.post("/api/agent/findings", json=body | more)
        assert r.status_code == 200, r.text
        return r.json()
    record.site, record.flow = site, fid
    return record


def test_an_agent_proves_it(agent, attack):  # noqa: F811
    before = _used(agent)
    got = attack()
    assert got["status"] == "proven", got
    res = got["proof_result"]
    assert _used(agent) - before < 60 and res["attempts"] == 1
    conn = db.connect()
    rows = [db.get_flow_raw(conn, i) for i in res["replay_flow_ids"]]
    conn.close()
    assert [bytes(r["req_body"]) for r in rows] == attack.site.writes
    assert {r["source"] for r in rows} == {"raw"} and all("smuggling proof" in r["note"] for r in rows)
    audit = [a for a in agentpolicy.audit_rows(50) if a["tool"] == "proof_replay"]
    assert audit[0]["requests"] == _used(agent) - before
    again = agent.post(f"/api/agent/findings/{got['id']}/retest", json={}).json()
    assert again["verdict"] == "still_vulnerable" and again["recorded"]


def _pending(api) -> list[dict]:
    return [a for a in agentpolicy.list_approvals("pending", details=True) if a["tool"] == "verify_finding"]


def test_one_approval_covers_one_verification(agent, attack):  # noqa: F811
    _set_policy(agent, approval=ASK)
    got = attack()
    assert got["status"] == "candidate" and "needs approval" in got["proof_result"]["reason"] and not attack.site.writes
    [card] = _pending(agent)
    assert set(card["categories"]) == {"raw", "unsafe_method"}
    assert "up to 3 times" in card["what"] and "RISK TO OTHER USERS" in card["what"] and "random-path-000000" in card["what"]
    d = card["request_details"]
    assert not d["truncated"] and len(d["requests"]) == 6
    first = d["requests"][0]
    assert first["times"] == 3 and first["raw"] and not first["body"]["truncated"]
    assert "GET /random-path-000000 HTTP/1.1" in first["body"]["text"] and "/admin" not in first["body"]["text"]
    agentpolicy.decide(card["id"], True)
    assert agent.post(f"/api/agent/findings/{got['id']}/verify").json()["status"] == "proven"
    n = len(attack.site.writes)
    again = agent.post(f"/api/agent/findings/{got['id']}/verify").json()          # used up: it asks again
    assert "needs approval" in again["proof_result"]["reason"] and again["status"] == "proven" and len(attack.site.writes) == n


def test_a_denied_approval_and_changed_bytes(agent, attack):  # noqa: F811
    _set_policy(agent, approval=ASK)
    got = attack()
    [card] = _pending(agent)
    agentpolicy.decide(card["id"], True)
    config.save(dict(config.load(), global_headers=[{"name": "X-Team", "value": "7", "enabled": True}]))
    try:
        r = agent.post(f"/api/agent/findings/{got['id']}/verify").json()          # other bytes than the approved ones
        assert "needs approval" in r["proof_result"]["reason"] and not attack.site.writes
        [card] = [a for a in _pending(agent) if a["id"] != card["id"]]
        assert "X-Team: 7" in card["request_details"]["requests"][0]["body"]["text"]
        agentpolicy.decide(card["id"], False)
        r = agent.post(f"/api/agent/findings/{got['id']}/verify").json()
        assert "denied" in r["proof_result"]["reason"] and not attack.site.writes
    finally:
        config.save(dict(config.load(), global_headers=[]))


@pytest.mark.parametrize("closed", [{"raw": "deny", "unsafe_methods": "allow"}, {"raw": "allow", "unsafe_methods": "deny"}])
def test_the_policy_can_refuse_it(agent, attack, closed):  # noqa: F811
    _set_policy(agent, approval=closed)
    got = attack()
    assert got["status"] == "candidate" and "Denied by agent policy" in got["proof_result"]["reason"] and not attack.site.writes


def test_too_small_a_budget_sends_nothing(agent, attack):  # noqa: F811
    _set_policy(agent, budget={"max_requests": 20}, approval=OPEN)
    try:
        got = attack()
        assert "max_requests" in got["proof_result"]["reason"] and not attack.site.writes
    finally:
        _set_policy(agent, budget={"max_requests": 0}, approval=OPEN)


def test_the_time_budget_ends_midway(agent, attack, monkeypatch):  # noqa: F811
    def late(_data):
        if len(attack.site.writes) == 9:                         # (this is the tenth)
            for run in agentpolicy.runs._runs.values():
                monkeypatch.setattr(run, "started", run.started - 3600)
    _set_policy(agent, budget={"max_duration_s": 1800}, approval=OPEN)
    attack.site.on_write = late
    got = attack()
    assert "time budget is over" in got["proof_result"]["reason"] and len(attack.site.writes) == 10
    monkeypatch.undo()
    _set_policy(agent, budget={"max_duration_s": 0}, approval=OPEN)


def test_what_was_not_sent_is_given_back(agent, attack):  # noqa: F811
    attack.site.missing = 200                                                     # ends after the direct requests
    before = _used(agent)
    assert "cannot be told apart" in attack()["proof_result"]["reason"]
    assert _used(agent) - before == len(attack.site.writes) == 6


def test_out_of_scope_and_foreign_names(agent, attack):  # noqa: F811
    got = attack()
    config.save(dict(config.load(), allowed_hosts=["localhost"]))
    n = len(attack.site.writes)
    r = agent.post(f"/api/agent/findings/{got['id']}/verify").json()
    assert "not in scope" in r["proof_result"]["reason"] and len(attack.site.writes) == n


def test_a_host_line_outside_the_scope_is_refused(agent, attack):  # noqa: F811
    conn = db.connect()
    conn.execute("UPDATE flows SET req_body=? WHERE id=?", (cl_te().replace(b"127.0.0.1", b"other.example"), attack.flow))
    conn.commit()
    conn.close()
    got = attack()
    assert got["status"] == "candidate" and "other.example" in got["proof_result"]["reason"] and not attack.site.writes


def test_it_keeps_to_the_rate_limit(agent, attack, monkeypatch):  # noqa: F811
    asked = []
    monkeypatch.setattr(ratelimit, "wait_sync", lambda host, tool: asked.append((host, tool)) or 0.0)
    attack()
    assert len(asked) >= len(attack.site.writes) and set(asked) == {("127.0.0.1", "agent-race")}


def test_a_long_one_goes_on_in_the_background(agent, attack, monkeypatch):  # noqa: F811
    go = threading.Event()
    attack.site.on_write = lambda data: go.wait(60)
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.05)
    got = attack()
    assert got["status"] == "verifying"
    ended = [t for t in threading.enumerate() if t.name == f"verify-{got['id']}"]
    go.set()
    for t in ended:
        t.join(60)
    assert proof.get(got["id"])["status"] == "proven"


def test_nothing_is_kept_when_another_project_is_opened(agent, attack, monkeypatch):  # noqa: F811
    monkeypatch.setattr(project, "changed", lambda *_a: len(attack.site.writes) >= 5)
    got = attack()
    assert got["id"] is None and len(attack.site.writes) == 5


# -- once over real sockets ------------------------------------------------------------------------------------------------
def test_real_sockets(monkeypatch):
    """The simulated CL.TE site behind a real listener. Quiet times are long against what a loaded machine needs."""
    monkeypatch.undo()
    monkeypatch.setattr(smuggle_run, "PAUSES", (0.0, 0.0))
    site, lock = Site("cl", "te", keep=1e9), threading.Lock()
    looked = []

    def serve(c):
        buf = b""
        with c:
            while data := c.recv(65536):
                buf += data
                while buf and (r := take(buf, "cl")):
                    with lock:
                        if r[0] not in ("/", "/contact"):
                            looked.append(1)
                            if site.queue:                 # the unknown path right after an attack: the back end reconnects
                                site.queue.clear()
                        c.sendall(site.upstream(buf[:r[1]]))
                    buf = buf[r[1]:]
    srv = socket.create_server(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    port = srv.getsockname()[1]
    row = _row(cl_te(), port=port, url=f"http://127.0.0.1:{port}/contact")
    res = proof.run(proof.normalize({"kind": "smuggling", "flow_id": 1}), {1: row})
    srv.close()
    assert res["passed"], res["reason"]
