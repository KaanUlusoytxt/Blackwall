"""Access-mode replay_marker: a PADDED echo of a value the tester wrote is no ownership proof (proof.marker_written).

The "never sent" rule only looked for the WHOLE marker in a sent request. The tester writes name=zzqq7731 into
account A and city=zzqq7731 into account B, then gives the marker "zzqq7731</" (the value plus two characters of page
markup): no request ever carried that text, so the rule passed, and the engine proved an access bug in an
application that has none (A sees its own name, B its own city). Now every value the token / run sent to the host
(any cheap encoding, a short value or a word of a value as a whole word) may not be inside the marker either."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from blackwall import config, proof

T = "zzqq7731"
KEY = {"alice": "srvA1x9Lq0Wd", "bob": "srvK9X2QPL7m", "carol": "srvC0c0c0Zz8"}   # server-made, never sent
FORM = [["Content-Type", "application/x-www-form-urlencoded"]]


def ck(n):
    return [["Cookie", f"sid={n}"]]


class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        st = self.server.state
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        user = (self.headers.get("Cookie") or "").replace("sid=", "")
        user = user if user in KEY else None
        status = 200
        if user is None:
            status, body = 401, "<html>please log in</html>"
        elif u.path == "/profile":      # the caller's OWN display name: no access bug here
            if self.command == "POST":
                st["name"][user] = parse_qs(raw).get("name", [""])[0]
            name = st["name"].get(user, user).replace("&", "&amp;").replace("<", "&lt;")
            body = f"<html><h1>{name}</h1> profile page of the caller {'p' * 300}</html>"
        elif u.path == "/address":      # the caller's OWN city: no access bug here
            if self.command == "POST":
                st["city"][user] = parse_qs(raw).get("city", [""])[0]
            city = st["city"].get(user, "no-city").replace("&", "&amp;").replace("<", "&lt;")
            body = f"<html><table><td>{city}</td></table> address book {'a' * 300} {user}</html>"
        elif u.path == "/mykey":        # the caller's OWN key, by session
            body = f"<html>key 1: {KEY[user]}</html>"
        elif u.path == "/key":          # IDOR: any member reads any member's key ...
            body = "<html>no key for you</html>" if user == "carol" else f"<html>key 1: {KEY.get(q.get('u', ''), '-')}</html>"
        else:
            body = "home"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture
def tgt():
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()
    proof._busy_tokens.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    srv.state = {"name": {}, "city": {}}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield srv
    config.save(before)
    srv.shutdown()


def send(c, t, method, path, headers, body=None):
    j = {"method": method, "url": t.origin + path, "headers": headers}
    if body:
        j["body_text"] = body
    r = c.post("/api/repeater/send", json=j)
    assert r.status_code == 200, r.text
    return r.json()["id"]


def record(c, t, marker, e, ctl, own, path="/profile"):
    p = {"kind": "replay_marker", "flow_id": e, "control_flow_id": ctl, "owner_flow_id": own, "marker": marker}
    return c.post("/api/agent/findings", json={"title": "IDOR", "vuln_class": "idor", "url": t.origin + path,
                                               "flow_ids": [e], "evidence": "e", "confidence": "high", "proof": p})


def settle(c, j):
    for _ in range(80):
        if j.get("status") != "candidate" or (j.get("proof_result") or {}).get("state") != "verifying":
            return j
        time.sleep(0.25)
        j = [f for f in c.get("/api/agent/findings").json()["findings"] if f["id"] == j["id"]][0]
    return j


def _two_writes(c, t, a_val, b_val):
    send(c, t, "POST", "/profile", ck("alice") + FORM, "name=" + a_val)
    send(c, t, "POST", "/address", ck("bob") + FORM, "city=" + b_val)
    e = send(c, t, "GET", "/profile", ck("alice"))      # alice sees HER OWN name
    ctl = send(c, t, "GET", "/profile", ck("carol"))
    own = send(c, t, "GET", "/address", ck("bob"))      # "owner view": bob's own city
    return e, ctl, own


def test_the_bare_written_value_is_refused(agent_api, tgt):
    e, ctl, own = _two_writes(agent_api, tgt, T, T)
    r = record(agent_api, tgt, T, e, ctl, own)
    assert r.status_code == 400 and "sent to this host by this agent token" in r.json()["detail"], r.text


@pytest.mark.parametrize("marker", [T + "</", ">" + T + "<", ">" + T])
def test_a_written_value_padded_with_page_text_is_refused(agent_api, tgt, marker):
    e, ctl, own = _two_writes(agent_api, tgt, T, T)
    r = record(agent_api, tgt, marker, e, ctl, own)
    assert r.status_code == 400, settle(agent_api, r.json())
    assert "a value sent to this host in flow" in r.json()["detail"], r.text


def test_a_short_written_value_padded_with_page_text_is_refused(agent_api, tgt):
    e, ctl, own = _two_writes(agent_api, tgt, "zq7", "zq7")
    r = record(agent_api, tgt, ">zq7</", e, ctl, own)
    assert r.status_code == 400 and "a value sent to this host" in r.json()["detail"], settle(agent_api, r.json())


def test_one_word_of_a_written_value_is_refused(agent_api, tgt):
    """name="zzqq7731 x": the page shows "zzqq7731 x", the marker cuts the value at the blank."""
    e, ctl, own = _two_writes(agent_api, tgt, T + "+x", T + "+y")
    r = record(agent_api, tgt, ">" + T, e, ctl, own)
    assert r.status_code == 400 and "a value sent to this host" in r.json()["detail"], settle(agent_api, r.json())


def test_an_html_escaped_written_value_is_refused(agent_api, tgt):
    """name=zz&qq7731 is shown as zz&amp;qq7731: the escaped form is the value too."""
    e, ctl, own = _two_writes(agent_api, tgt, "zz%26qq7731", "zz%26qq7731")
    r = record(agent_api, tgt, "zz&amp;qq7731</", e, ctl, own)
    assert r.status_code == 400 and "a value sent to this host" in r.json()["detail"], settle(agent_api, r.json())


def test_owner_data_the_tester_never_wrote_is_still_proven(agent_api, tgt):
    """Writes and reads with short values elsewhere (page=1, name=zq7) do not refuse a real owner secret, even when
    the marker has a common word ("key") and a short number ("1") in it."""
    _two_writes(agent_api, tgt, "zq7", T)
    send(agent_api, tgt, "GET", "/profile?page=1&lang=en", ck("alice"))
    e = send(agent_api, tgt, "GET", "/key?u=bob", ck("alice"))
    ctl = send(agent_api, tgt, "GET", "/key?u=bob", ck("carol"))
    own = send(agent_api, tgt, "GET", "/mykey", ck("bob"))
    r = record(agent_api, tgt, "key 1: " + KEY["bob"], e, ctl, own, path="/key")
    assert r.status_code == 200, r.text
    j = settle(agent_api, r.json())
    assert j["status"] == "proven", j


def test_marker_written_unit():
    mt = proof._MarkerText("Profile of zq7</h1>")
    assert mt.echo_of("zq7") == "zq7"
    assert mt.echo_of("zq7", short=False) is None
    assert mt.echo_of("of") == "of"                       # a short word: only where short words count
    assert mt.echo_of("rofi", short=False) == "rofi"      # 4+ characters count anywhere
    assert proof._MarkerText("username: bob").echo_of("normal-user.net", short=False) is None
    assert proof._MarkerText("userxyz").echo_of("user", short=False) == "user"
