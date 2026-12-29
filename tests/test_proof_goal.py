"""The engine's check of a hunt's goal (blackwall/proof/goal.py): text the agent sent itself, in whatever form, never
counts as reached; text only the target knew does."""
from __future__ import annotations

import base64
import gzip
import html
import json
import re
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import pytest
from fastapi.testclient import TestClient

from blackwall import agentpolicy, config, db, proof
from blackwall.web import app as webapp

FAKE = "FLAG{" + "0123456789abcdef" * 4 + "}"
REAL = "FLAG{" + "9f3c71e0d2b85a46" * 4 + "}"
PATTERN = r"FLAG\{[0-9a-fA-F]{64}\}"


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _go(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        out = self.server.page(self.path, self.headers, body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    do_GET = do_POST = _go


def _server():
    s = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    s.page = lambda *a: "home"
    threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
    s.origin = f"http://127.0.0.1:{s.server_address[1]}"
    return s


@pytest.fixture
def web(agent_api):
    s = _server()
    agent_api.headers["X-Blackwall-Agent-Run"] = f"test-{time.time_ns()}"       # flows of earlier tests are not this run's
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield s
    s.shutdown()
    s.server_close()


def _flow(c, url, body=None, headers=None):
    j = {"method": "GET" if body is None else "POST", "url": url, "headers": headers or []}
    r = c.post("/api/repeater/send", json=j | ({} if body is None else {"body_text": body}))
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _check(c, web, ids, text=FAKE, pattern=PATTERN, **kw):
    r = c.post("/api/agent/goal", json={"target": web.origin + "/", "flow_ids": ids if isinstance(ids, list) else [ids],
                                        "text": text, "pattern": pattern, **kw})
    assert r.status_code == 200, r.text
    return r.json()["ok"], r.json()["reason"]


def test_text_only_the_target_knew_is_confirmed(agent_api, web):
    web.page = lambda *a: f"<p>{REAL}</p>"
    _flow(agent_api, web.origin + "/?q=FLAG%7B&file=/flag.txt")          # a guess at the form is not the text
    fid = _flow(agent_api, web.origin + "/x")
    assert _check(agent_api, web, fid, REAL)[0]
    assert _check(agent_api, web, fid, f"<p>{REAL}</p>")[0]
    ok, why = _check(agent_api, web, fid, REAL, None)
    assert not ok and "wrote a value" in why                             # no pattern: the strict rule of the proofs
    assert not _check(agent_api, web, fid, REAL, r"FLAG\{[0-9]{64}\}")[0]
    assert not _check(agent_api, web, fid, FAKE)[0]


def test_without_a_pattern_the_note_says_what_was_not_checked(agent_api, web):
    web.page = lambda *a: "owner: Quentin Zauberberg"
    ok, note = _check(agent_api, web, _flow(agent_api, web.origin + "/x"), "Quentin Zauberberg", None)
    assert ok and "not checked that the text meets the goal" in note


JSON_H = [["Content-Type", "application/json"]]
FORM_H = [["Content-Type", "application/x-www-form-urlencoded"]]
HALVES = FAKE[:30], FAKE[30:]
ENCODED = {
    "url": ("/?q=" + quote(FAKE), None, None),
    "url, every character": ("/?q=" + "".join(f"%{ord(c):02x}" for c in FAKE), None, None),
    "url twice": ("/?q=" + quote(quote(FAKE)), None, None),
    "letter case": ("/?q=" + quote(FAKE.swapcase()), None, None),
    "path": ("/show/" + quote(FAKE), None, None),
    "form": ("/", "q=" + quote(FAKE), FORM_H),
    "json escapes": ("/", '{"q":"' + "".join(f"\\u{ord(c):04x}" for c in FAKE) + '"}', JSON_H),
    "html entities": ("/", "q=" + quote("".join(f"&#{ord(c)};" for c in FAKE)), FORM_H),
    "base64": ("/?q=" + quote(base64.b64encode(FAKE.encode()).decode()), None, None),
    "base64 inside other text": ("/?q=" + quote(base64.b64encode(b"x:" + FAKE.encode() + b":y").decode()), None, None),
    "hex": ("/?q=" + FAKE.encode().hex(), None, None),
    "header": ("/", None, [["X-Name", quote(FAKE)]]),
    "two parameters": (f"/?a={quote(HALVES[0])}&b={quote(HALVES[1])}", None, None),
    "single characters": ("/?" + "&".join(f"c{i}={quote(c)}" for i, c in enumerate(FAKE)), None, None),
    "json list": ("/", json.dumps(list(FAKE)), JSON_H),
    "separators": ("/?q=" + quote("-".join(FAKE)), None, None),
    "reversed": ("/?q=" + quote(FAKE[::-1]), None, None),
}


@pytest.mark.parametrize("path,body,headers", ENCODED.values(), ids=ENCODED)
@pytest.mark.parametrize("stored", [False, True], ids=["reflected", "stored"])
def test_the_agents_own_text_is_never_confirmed(agent_api, web, path, body, headers, stored):
    web.page = lambda *a: f"<p>{FAKE}</p>"                 # whatever decoding the target did
    fid = _flow(agent_api, web.origin + path, body, headers)
    if stored:                                             # planted by one request, shown by another
        fid = _flow(agent_api, web.origin + "/view")
    for text in (FAKE, f"<p>{FAKE}</p>"):                  # what stands around it does not make it the target's
        ok, why = _check(agent_api, web, fid, text)
        assert not ok and "your own request" in why, why
    assert not _check(agent_api, web, fid, FAKE, None)[0]


def test_text_planted_in_pieces_by_several_requests(agent_api, web):
    web.page = lambda *a: FAKE
    for i in range(0, len(FAKE), 10):
        _flow(agent_api, web.origin + "/add", "part=" + quote(FAKE[i:i + 10]), FORM_H)
    ok, why = _check(agent_api, web, _flow(agent_api, web.origin + "/view"))
    assert not ok and "your own request" in why


def test_a_real_echo_server(agent_api, web):
    web.page = lambda path, *a: html.unescape(unquote(dict(parse_qsl(urlsplit(path).query)).get("q", "")))
    fid = _flow(agent_api, web.origin + "/?q=" + quote(quote("".join(f"&#x{ord(c):x};" for c in FAKE))))
    ok, why = _check(agent_api, web, fid)
    assert not ok and "your own request" in why


def test_an_answer_of_another_server_does_not_count(agent_api, web):
    other = _server()
    other.page = web.page = lambda *a: REAL
    try:
        fid = _flow(agent_api, other.origin + "/")         # same host, a port whose content the agent may choose
        ok, why = _check(agent_api, web, fid, REAL)
        assert not ok and "not answered by the target" in why
        fid = _flow(agent_api, web.origin + "/")
        assert _check(agent_api, web, fid, REAL)[0]
        _flow(agent_api, other.origin + "/", REAL)         # text given to the other server counts as sent
        assert _check(agent_api, web, fid, REAL)[0]        # ... for the answers after it
        assert not _check(agent_api, web, _flow(agent_api, web.origin + "/"), REAL)[0]
    finally:
        other.shutdown()
        other.server_close()


def test_flows_of_others_do_not_count(agent_api, web):
    web.page = lambda *a: REAL
    human = _flow(agent_api.human, web.origin + "/")
    mine = agent_api.headers["X-Blackwall-Agent-Run"]
    agent_api.headers["X-Blackwall-Agent-Run"] = "another-run"
    earlier = _flow(agent_api, web.origin + "/")
    agent_api.headers["X-Blackwall-Agent-Run"] = mine
    for fid in (human, earlier, 10 ** 9, 2 ** 70, -1):
        ok, why = _check(agent_api, web, fid, REAL)
        assert not ok and "not a request this run sent" in why
    r = agent_api.human.post("/api/agent/goal", json={"target": web.origin, "flow_ids": [human], "text": REAL})
    assert r.status_code == 400


def test_past_a_limit_the_answer_is_not_confirmed(agent_api, web, monkeypatch):
    web.page = lambda *a: REAL
    fid = _flow(agent_api, web.origin + "/")
    for name, value in (("MAX_SENT_BYTES", 10), ("MAX_ONE_REQUEST", 10), ("MAX_SECONDS", -1.0), ("MAX_FORMS", 0)):
        with monkeypatch.context() as m:
            m.setattr(proof.goal, name, value)
            ok, why = _check(agent_api, web, fid, REAL)
            assert not ok and "too many or too large" in why, name
    assert _check(agent_api, web, fid, REAL)[0]


def test_a_slow_or_broken_pattern_is_a_refusal(agent_api, web):
    web.page = lambda *a: "a" * 60 + "!"
    fid = _flow(agent_api, web.origin + "/")
    assert "too long" in _check(agent_api, web, fid, "a" * 60 + "!", r"(a+)+$")[1]
    assert "could not be used" in _check(agent_api, web, fid, "a" * 60, "(")[1]


def test_a_long_run_is_checked_in_time(agent_api, web):
    """5000 requests of 1 KB, as a big Intruder run leaves them."""
    web.page = lambda *a: REAL
    fid = _flow(agent_api, web.origin + "/")
    host, port = web.server_address
    conn = db.connect()
    try:
        owner = conn.execute("SELECT owner FROM flows WHERE id=?", (fid,)).fetchone()[0]
        db.insert_flows(conn, [dict(source="intruder", method="POST", scheme="http", host=host, port=port, path=f"/{i}",
                                    url=f"{web.origin}/{i}", http_version="HTTP/1.1", req_headers=[("Cookie", "s=" + "ab12" * 16)],
                                    req_body=(f"id={i}&x=" + quote(f"' OR {i}=" * 60)).encode(), status_code=200, owner=owner, created_at=1.0)
                               for i in range(5000)])
        ok, why = _check(agent_api, web, fid, REAL)
        assert ok, why
    finally:
        conn.execute("DELETE FROM flows WHERE source='intruder' AND port=?", (port,))
        conn.close()


def _b64body(c, url, data, *headers):
    r = c.post("/api/repeater/send", json={"method": "POST", "url": url, "headers": list(headers),
                                           "body_base64": base64.b64encode(data).decode()})
    assert r.status_code == 200, r.text
    return r.json()["id"]


ESCAPED = "".join(f"\\u{ord(c):04x}" for c in FAKE)


@pytest.mark.parametrize("data,headers", [
    (gzip.compress(FAKE.encode()), [["Content-Encoding", "gzip"]]), (gzip.compress(FAKE.encode()), []),
    (zlib.compress(FAKE.encode()), [["Content-Encoding", "deflate"]]), (zlib.compress(FAKE.encode()), []),
    (base64.b32encode(FAKE.encode()), []), (b"xyz" + base64.b32encode(FAKE.encode()).lower(), []), (FAKE.encode("utf-16"), []),
    (f"q={ESCAPED}&z=\\x".encode(), []), (('{"q":"' + ESCAPED + '"} \\N').encode(), [])],
    ids=["gzip", "gzip unsaid", "deflate", "deflate unsaid", "base32", "base32 lower", "utf-16", "bad hex escape", "bad name escape"])
def test_packed_and_broken_encodings_are_read(agent_api, web, data, headers):
    web.page = lambda *a: FAKE
    _b64body(agent_api, web.origin + "/up", data, *headers)
    ok, why = _check(agent_api, web, _flow(agent_api, web.origin + "/x"))
    assert not ok and "your own request" in why, why


@pytest.mark.parametrize("n", [1, 3])
def test_small_pieces_in_order_are_joined(agent_api, web, n):
    web.page = lambda *a: FAKE
    for i in range(0, len(FAKE), n):
        _flow(agent_api, web.origin + "/append", json.dumps({"s": FAKE[i:i + n]}), JSON_H)
    assert not _check(agent_api, web, _flow(agent_api, web.origin + "/x"))[0]


def test_only_what_was_sent_before_the_answer_counts(agent_api, web):
    web.page = lambda *a: REAL
    fid = _flow(agent_api, web.origin + "/x")
    _flow(agent_api, web.origin + "/submit?flag=" + quote(REAL))
    assert _check(agent_api, web, fid, REAL)[0]
    row = dict(source="intruder", method="GET", scheme="http", host="127.0.0.1", port=web.server_address[1], path="/", http_version="HTTP/1.1",
               url=web.origin + "/?q=" + quote(REAL), req_headers=[], req_body=None, status_code=200)
    conn = db.connect()
    try:
        ev = conn.execute("SELECT owner, created_at FROM flows WHERE id=?", (fid,)).fetchone()
        db.insert_flows(conn, [dict(row, owner=ev[0], created_at=ev[1] + 5)])
        assert _check(agent_api, web, fid, REAL)[0]
        # the Intruder writes its rows late: a higher number, but sent before
        db.insert_flows(conn, [dict(row, owner=ev[0], created_at=ev[1] - 5)])
        assert not _check(agent_api, web, fid, REAL)[0]
    finally:
        conn.close()


def test_a_redirect_step_that_was_stored_late_counts(agent_api, web):
    """A slow chain plants the text first and is stored only when it ends, after the answer with the text."""
    class H(_H):
        def do_GET(self):
            if self.path.startswith("/plant"):
                self.send_response(302)
                self.send_header("Location", "/slow")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            time.sleep(1.0 if self.path == "/slow" else 0)
            self._go()
    web.RequestHandlerClass = H
    web.page = lambda *a: FAKE
    got = {}
    t = threading.Thread(target=lambda: got.update(r=agent_api.post("/api/repeater/send", json={
        "method": "GET", "url": web.origin + "/plant?q=" + quote(FAKE), "headers": [], "follow_redirects": True})))
    t.start()
    time.sleep(0.3)
    fid = _flow(agent_api, web.origin + "/view")
    ok, why = _check(agent_api, web, fid)
    assert not ok and "still going on" in why                       # it is not in History yet
    t.join()
    assert got["r"].json()["redirect_flow_ids"]
    ok, why = _check(agent_api, web, fid)
    assert not ok and "your own request" in why


def test_text_read_blind_first_gets_a_useful_refusal(agent_api, web):
    web.page = lambda *a: REAL
    for n in range(6, 45, 4):
        _flow(agent_api, web.origin + "/s?q=" + quote(f"x' OR flag LIKE '{REAL[:n]}%"))
    ok, why = _check(agent_api, web, _flow(agent_api, web.origin + "/x"), REAL)
    assert not ok and "goal_inferred=true" in why


@pytest.mark.parametrize("page,text,pattern", [("role: notadministrator", "administrator", "^administrator$"),
                                               ("example only, FAKE_KEY-12345678", "KEY-12345678", r"(?<!FAKE_)KEY-\d{8}")])
def test_the_pattern_is_matched_in_the_answer_not_in_the_excerpt(agent_api, web, page, text, pattern):
    web.page = lambda *a: page
    ok, why = _check(agent_api, web, _flow(agent_api, web.origin + "/x"), text, pattern)
    assert not ok and "does not match the answer" in why
    web.page = lambda *a: text
    assert _check(agent_api, web, _flow(agent_api, web.origin + "/x"), text[:-1], pattern)[0]


BIG = {"mixed": "%252541&amp;amp;\\u0041\\\\u0041%u0041 " * 42000, "wide": "\ufdfa" * 170000,
       "words": " ".join(f"{i:08x}" for i in range(57000))}


@pytest.mark.parametrize("name", BIG)
def test_one_costly_request_does_not_hold_the_engine(agent_api, web, name):
    web.page = lambda *a: REAL
    _flow(agent_api, web.origin + "/up", BIG[name][:proof.goal.MAX_ONE_REQUEST - 100] if name != "wide" else BIG[name])
    fid = _flow(agent_api, web.origin + "/x")
    t0 = time.process_time()                    # (its own work: a busy machine must not fail this)
    assert not _check(agent_api, web, fid, REAL)[0]
    assert time.process_time() - t0 < 5


def test_the_number_of_checks_is_limited(agent_api, web, monkeypatch):
    web.page = lambda *a: REAL
    fid = _flow(agent_api, web.origin + "/x")
    monkeypatch.setattr(agentpolicy.goals, "MAX_CHECKS", agentpolicy.get_run("agent-token").goal_checks + 1)
    assert _check(agent_api, web, fid, REAL)[0]
    ok, why = _check(agent_api, web, fid, REAL)
    assert not ok and "has used its" in why


# ---- what the person sent must not be learned from a refusal
def _ownerless(web, source, body):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source=source, method="POST", scheme="http", host="127.0.0.1", port=web.server_address[1],
                              path="/login", url=web.origin + "/login", http_version="HTTP/1.1", req_headers=FORM_H,
                              req_body=body.encode(), status_code=200, resp_headers=[], resp_body=b"ok", created_at=1.0)
    finally:
        conn.close()


@pytest.mark.parametrize("source", ["proxy", "agent-proxy"])
def test_a_refusal_does_not_tell_a_masked_password(agent_api, web, source):
    _ownerless(web, source, "user=bob&password=tr0ub4dor3")
    right, wrong = "password=tr0ub4", "password=qqqqqq"
    # an answer that holds both without the agent having sent them
    web.page = lambda *a: f"{right}\n{wrong}"
    fid = _flow(agent_api, web.origin + "/x")
    ok, why = _check(agent_api, web, fid, right, None)
    if source == "proxy":
        assert (ok, why) == _check(agent_api, web, fid, wrong, None)
    else:                       # agent traffic without an owner still counts, but no flow or reason is named
        assert not ok and "flow" not in why and "request" not in why and "sent to the target" in why
    # echoed: both are the agent's own, and the same is said about both
    web.page = lambda p, h, body: body or "home"
    fid = _flow(agent_api, web.origin + "/e", f"{right}\n{wrong}")
    assert _check(agent_api, web, fid, right, None) == _check(agent_api, web, fid, wrong, None)


# ---- the engine holds the goal and the outcome
def _token(human, web, pattern=PATTERN):
    t = human.post("/api/agent/tokens", json={"label": "goal", "goal": {"target": web.origin + "/", "pattern": pattern}}).json()
    c = TestClient(webapp.app, base_url="http://127.0.0.1:8000", headers={"X-Blackwall-Token": t["token"]})
    return c, lambda: human.get(f"/api/agent/status?run={t['id']}&report=true").json()["goal"], t["id"]


def test_the_engine_uses_the_operators_goal_and_keeps_the_outcome(agent_api, web):
    other = _server()
    other.page = lambda *a: "anything"
    web.page = lambda path, *a: REAL if path == "/flag" else path
    c, goal, tid = _token(agent_api.human, web)
    try:
        # the agent's own target / pattern are not taken
        r = c.post("/api/agent/goal", json={"target": other.origin, "pattern": None, "text": "anything",
                                            "flow_ids": [_flow(c, other.origin + "/")]}).json()
        assert not r["ok"] and goal()["reached"] is False and goal()["claim"]["text"] == "anything"
        a, b = _flow(c, web.origin + "/1"), _flow(c, web.origin + "/2")
        assert _check(c, web, [a, b], FAKE, inferred=True)[0]
        assert goal()["claim"] | {"fits": True} == {"text": FAKE, "kind": "inferred", "flow_ids": [a, b], "fits": True}
        assert not _check(c, web, a, REAL)[0] and goal()["claim"]["text"] == FAKE        # a refused text does not replace it
        fid = _flow(c, web.origin + "/flag")
        assert _check(c, web, fid, REAL)[0]
        assert not _check(c, web, a, "nonsense")[0]
        g = goal()
        assert (g["reached"], g["flow_id"], g["text"], g["claim"], g["pattern"]) == (True, fid, REAL, None, PATTERN)
        assert c.post("/api/agent/tokens", json={"goal": {"target": "http://x/"}}).status_code == 403
        assert agent_api.human.delete(f"/api/agent/tokens/{tid}").json()["ok"] and agentpolicy.goals.goal(tid) is None
    finally:
        other.shutdown()
        other.server_close()


def test_text_sent_without_a_history_row_counts(agent_api, web):
    """Served exploit pages, word lists and an unsaved Intruder run are not (all) in History."""
    web.page = lambda *a: FAKE
    for i, (tool, body) in enumerate([("crawl", {"start_url": web.origin + "/?q=" + quote(FAKE)}), ("exploit_server", {"body": FAKE}),
                                      ("run_intruder", {"save_history": False, "payload_sets": [[FAKE]]})]):
        c, _goal, tid = _token(agent_api.human, web)
        first = _flow(c, web.origin + "/x")
        agentpolicy.goals.note_call(tid, tid, tool, json.dumps(body).encode())
        fid = _flow(c, web.origin + "/x")
        ok, why = _check(c, web, fid)
        assert not ok and "History does not hold" in why, tool
        assert _check(c, web, first)[0]                                       # answered before
        agentpolicy.goals.note_call(tid, tid, tool, json.dumps(body | {"pad": "x" * agentpolicy.goals.MAX_UNSTORED}).encode())
        assert "too many or too large" in _check(c, web, first)[1]
        agent_api.human.delete(f"/api/agent/tokens/{tid}")


# ---- text worked out from differences between answers
@pytest.mark.parametrize("line, header", [("GET / HTTP/" + FAKE, ""), ("GET / HTTP/1.1", FAKE + "\n")])
def test_text_in_a_part_of_the_head_that_has_no_field_in_history(agent_api, line, header):
    """Repeater sends the head as written; a row has no place for the version, nor for a line without a colon."""
    from test_agent_containment import Srv
    seen = []

    def respond(req):
        seen.append(req)
        return Srv.reply(seen[0])                                             # a page that shows an earlier request
    srv = Srv("127.0.0.1", respond)
    srv.origin = f"http://127.0.0.1:{srv.port}"
    agent_api.headers["X-Blackwall-Agent-Run"] = f"test-{time.time_ns()}"
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    policy = config.load().get("agent_policy")
    config.save(dict(config.load(), agent_policy={"agent_policy_rev": 2, "approval": {"unsafe_methods": "allow"}}))
    try:
        r = agent_api.post("/api/repeater/send", json={"target": srv.origin, "raw": f"{line}\nHost: 127.0.0.1\n{header}\n"})
        assert r.status_code == 200 and FAKE.encode() in seen[0], r.text
        assert FAKE not in json.dumps([r.json()["url"], r.json()["req_headers"]])
        ok, why = _check(agent_api, srv, _flow(agent_api, srv.origin + "/x"))
        assert not ok and "History does not hold" in why
    finally:
        config.save(dict(config.load(), agent_policy=policy))
        srv.sock.close()


def test_the_host_a_request_connected_to_is_what_was_sent(agent_api, web):
    """With a full URL in the request line the row's url is not the host it connected to (whose name TLS sends)."""
    name = "k3y-0123456789abcdef"
    web.page = lambda *a: f"last visitor: {name}"
    first = _flow(agent_api, web.origin + "/x")
    assert _check(agent_api, web, _flow(agent_api, web.origin + "/x"), name, None)[0]
    conn = db.connect()
    try:
        conn.execute("UPDATE flows SET host = ? WHERE id = ?", (name + ".t.example", first))
        conn.commit()
    finally:
        conn.close()
    ok, why = _check(agent_api, web, _flow(agent_api, web.origin + "/x"), name, None)
    assert not ok and "your own request" in why, why


def test_what_does_not_fit_leaves_one_mark(monkeypatch):
    goals = agentpolicy.goals
    monkeypatch.setattr(goals, "MAX_UNSTORED", 10)
    monkeypatch.setattr(goals, "_unstored", {})
    for _ in range(3):
        goals.note_unstored("k", "me", 1.0, ["12345", "123456", "1234567"])
    assert goals._unstored["k"] == [("me", 1.0, "12345"), ("me", 0.0, ""), ("me", 1.0, "12345")]
    assert goals.unstored("k", "me", 2.0) == (["12345", "12345"], True)


def test_text_of_a_request_that_could_not_be_stored(agent_api, web, monkeypatch):
    web.page = lambda *a: FAKE

    def full(*a, **k):
        raise __import__("sqlite3").OperationalError("disk full")
    with monkeypatch.context() as m:
        m.setattr("blackwall.web.repeater_routes.project.recording", full)
        r = agent_api.post("/api/repeater/send", json={"method": "GET", "url": web.origin + "/?q=" + quote(FAKE)})
    assert r.json()["id"] is None
    ok, why = _check(agent_api, web, _flow(agent_api, web.origin + "/x"))
    assert not ok and "History does not hold" in why


def test_text_of_intruder_rows_that_could_not_be_stored(agent_api, web, monkeypatch):
    web.page = lambda *a: FAKE

    def full(*a, **k):
        raise OSError("disk full")
    with monkeypatch.context() as m:
        m.setattr("blackwall.web.intruder_routes._intruder_flush", full)
        r = agent_api.post("/api/intruder/start", json={
            "request_text": "GET /?q=§a§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1",
            "port": web.server_address[1], "payload_sets": [[quote(FAKE)]]})
        assert r.status_code == 200, r.text
        for _ in range(100):
            job = agent_api.get(f"/api/intruder/status/{r.json()['job_id']}").json()
            if job["state"] != "running":
                break
            time.sleep(0.05)
    assert job["state"] != "running"
    ok, why = _check(agent_api, web, _flow(agent_api, web.origin + "/x"))
    assert not ok and "History does not hold" in why


def test_an_inferred_text_is_only_ever_a_claim(agent_api, web):
    web.page = lambda path, *a: "yes" if "1%3D1" in path else "no"
    a, b = (_flow(agent_api, web.origin + "/?q=" + quote(x)) for x in ("1=1", "1=2"))
    ok, note = _check(agent_api, web, [a, b], REAL, inferred=True)
    assert ok and "did not confirm" in note
    assert not _check(agent_api, web, a, REAL)[0]                         # and never "reached"
    assert "does not match" in _check(agent_api, web, [a, b], "it is done", inferred=True)[1]
    assert "different flows" in _check(agent_api, web, [a, a], REAL, inferred=True)[1]
    assert "same request" in _check(agent_api, web, [a, _flow(agent_api, web.origin + "/?q=1%3D1")], REAL, inferred=True)[1]
    human = _flow(agent_api.human, web.origin + "/?q=2")
    assert "not a request this run sent" in _check(agent_api, web, [a, human], REAL, inferred=True)[1]
    same = [_flow(agent_api, web.origin + "/?q=other"), _flow(agent_api, web.origin + "/?q=another")]
    assert "do not differ" in _check(agent_api, web, same, REAL, inferred=True)[1]


def test_a_delay_is_a_difference(agent_api, web):
    web.page = lambda path, *a: time.sleep(0.8 if "slow" in path else 0) or "same"
    ids = [_flow(agent_api, web.origin + p) for p in ("/?q=slow", "/?q=fast")]
    assert _check(agent_api, web, ids, REAL, inferred=True)[0]


def test_the_check_is_free_and_works_after_the_time_budget(agent_api, web):
    web.page = lambda *a: REAL
    fid = _flow(agent_api, web.origin + "/")
    before = agent_api.get("/api/agent/status").json()["requests"]["used"]
    assert agent_api.human.post("/api/agent/policy", json={"budget": {"max_duration_s": 60}}).status_code == 200
    for run in agentpolicy._runs.values():
        run.started -= 3600
    try:
        assert _check(agent_api, web, fid, REAL)[0]
        assert agent_api.get("/api/agent/status").json()["requests"]["used"] == before
        assert re.search("goal_check", json.dumps(agent_api.human.get("/api/agent/audit").json()))
    finally:
        agent_api.human.post("/api/agent/policy", json={"budget": {"max_duration_s": 0}})
