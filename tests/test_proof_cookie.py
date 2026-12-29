"""differential and timing proofs whose ONE changed value is a cookie (``cookie:<name>``).

PortSwigger's "Blind SQL injection with conditional responses" puts the injection in ``Cookie: TrackingId=...``.
The four values are checked like a query / body value (the engine evaluates the literals, twin pairs, every value
starts with the original, 24 characters, no condition in the original) and the engine's own probes are written into
that cookie's value only: every other cookie and header stays byte for byte. Two places changed (two cookies, a
cookie and the query), another cookie name or order, or any other header changed: refused. Safe targets that read
the cookie loosely / count its tokens / filter tautologies stay candidates. A retest keeps each flow's own value of
the injected cookie (also with session_from_flow_id), so the payload is never lost (no false "fixed")."""
from __future__ import annotations

import json
import random
import re
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

import pytest

from blackwall import config, proof

WELCOME = "Welcome back! " + "w" * 600
FRAME = "<html>shop " + "s" * 2000 + "</html>"
LOGIN = "<html>please log in " + "l" * 300 + "</html>"


def _cookies(header: str) -> dict:
    out = {}
    for piece in header.split(";"):
        k, _, v = piece.partition("=")
        if k.strip():
            out[k.strip()] = unquote(v.strip())
    return out


class _CH(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        st = self.server.state
        raw_cookie = self.headers.get("Cookie") or ""
        self.server.seen.append((self.path, [(k, v) for k, v in self.headers.items()]))
        c = _cookies(raw_cookie)
        tid = c.get("TrackingId", "")
        path = self.path.split("?", 1)[0]
        if c.get("session") not in st["valid"]:
            body = LOGIN
        elif path == "/track":                  # REAL: SELECT ... WHERE id = '<TrackingId>' (until fixed)
            db = sqlite3.connect(":memory:")
            db.execute("CREATE TABLE tracking (id TEXT)")
            db.execute("INSERT INTO tracking VALUES ('abc')")
            try:
                if st["fixed"]:             # the fix: the id up to the first quote, a prepared statement
                    hit = db.execute("SELECT id FROM tracking WHERE id = ?", (tid.split("'")[0],)).fetchone()
                else:
                    hit = db.execute(f"SELECT id FROM tracking WHERE id = '{tid}'").fetchone()
            except sqlite3.Error:
                hit = None
            body = FRAME + (WELCOME if hit else "")
        elif path == "/loose":                  # SAFE: the leading letters / digits, a prepared statement
            m = re.match(r"[A-Za-z0-9]*", tid)
            body = FRAME + (WELCOME if m.group() == "abc" else "")
        elif path == "/tokens":                 # SAFE: reacts to how many DISTINCT terms the value holds
            body = FRAME + ("" if len(set(re.findall(r"\w+", tid))) < 4 else WELCOME)
        elif path == "/waf":                    # SAFE behind a tautology filter that answers 200
            body = "blocked" if re.search(r"\b(\d+)\s*=\s*\1\b", tid) else FRAME + WELCOME
        elif path == "/sleep":                  # REAL time-based (until fixed)
            m = re.search(r"SLEEP\((\d+)\)", tid)
            if m and not st["fixed"]:
                time.sleep(float(m.group(1)))
            body = FRAME
        else:
            body = "home"
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()
    proof._busy_tokens.clear()
    monkeypatch.setattr(proof.kinds, "_rng", random.Random(11))


@pytest.fixture
def tgt():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _CH)
    srv.state = {"fixed": False, "valid": {"s1", "s2"}}
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield srv
    config.save(before)
    srv.shutdown()


TRUES, FALSES = ["abc' AND 1=1--", "abc' AND 2=2--"], ["abc' AND 1=2--", "abc' AND 2=3--"]


def _flow(c, t, path, cookie, extra=None):
    hs = [["Cookie", cookie]] + (extra or [])
    r = c.post("/api/repeater/send", json={"method": "GET", "url": t.origin + path, "headers": hs})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _diff(o, t1, t2, f1, f2):
    return {"kind": "differential", "original_flow_id": o, "true_flow_ids": [t1, t2], "false_flow_ids": [f1, f2]}


def _post(c, t, path, ids, p):
    return c.post("/api/agent/findings", json={
        "title": "t", "vuln_class": "sqli", "url": t.origin + path, "flow_ids": [ids[0]], "evidence": "e",
        "confidence": "high", "proof": p})


def _record(c, t, path, vals=None, session="s1", fmt="TrackingId={v}; session={s}"):
    vals = vals or ["abc", *TRUES, *FALSES]
    ids = [_flow(c, t, path, fmt.format(v=v, s=session)) for v in vals]
    return _post(c, t, path, ids, _diff(*ids)), ids


def _proven(r):
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "proven", r.json()
    return r.json()


def _candidate(r):
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "candidate", r.json()
    return r.json()


# -- (1) a real boolean SQL injection in a cookie: proven, the engine's probes go into that cookie --------------
def test_boolean_sqli_in_a_cookie_is_proven_and_the_engine_probes_write_only_that_cookie(agent_api, tgt):
    r, ids = _record(agent_api, tgt, "/track")
    j = _proven(r)
    assert len(j["proof_result"]["replay_flow_ids"]) == 22            # 2 x 5 replays + 3 rounds of 4 engine probes
    seen = [(p, dict(h)) for p, h in tgt.seen if p == "/track"][-22:]
    probes = seen[-12:]
    for _p, h in probes:                    # each probe: TrackingId=<the payload with fresh literals>; session=s1
        m = re.fullmatch(r"TrackingId=abc' AND (\d+)(=|<)(\d+)--; session=s1", h["Cookie"])
        assert m, h["Cookie"]
        assert m.group(1) not in ("1", "2") and m.group(3) not in ("1", "2", "3")
    ref = {k: v for k, v in seen[1][1].items() if k != "Cookie"}           # the first true replay
    assert all({k: v for k, v in h.items() if k != "Cookie"} == ref for _p, h in probes)
    ops = [re.search(r"\d+(=|<)\d+", h["Cookie"]).group(1) for _p, h in probes]
    assert ops == ["=", "=", "<", "<"] * 3
    lits = [re.search(r"AND (\d+)", h["Cookie"]).group(1) for _p, h in probes]
    assert len(set(lits[0::4])) == 3                                  # each round with literals of its own


def test_the_engine_probe_rows_change_only_the_cookie_value_byte_for_byte(agent_api, tgt):
    extra = [["X-Trace", "k1"], ["Accept", "text/html"]]
    vals = ["abc", *TRUES, *FALSES]
    ids = [_flow(agent_api, tgt, "/track", f"pref=a%20b;  TrackingId={v} ;session=s1", extra) for v in vals]
    rows = proof.load_flows(ids)
    info = proof._diff_info(_diff(*ids), rows)
    assert info["pname"] == "cookie:TrackingId"
    t = rows[ids[1]]
    for row in proof._probe_rows(rows, info, random.Random(3)):
        assert row["url"] == t["url"] and (row["req_body"] or b"") == (t["req_body"] or b"")
        a, b = proof._headers_of(t), proof._headers_of(row)
        assert [x for x in a if x[0] != "Cookie"] == [x for x in b if x[0] != "Cookie"]
        ca, cb = dict(a)["Cookie"], dict(b)["Cookie"]
        assert ca.startswith("pref=a%20b;  TrackingId=abc' AND ") and ca.endswith("-- ;session=s1")
        assert cb.startswith("pref=a%20b;  TrackingId=abc' AND ") and cb.endswith("-- ;session=s1"), cb
        assert cb != ca
    assert _proven(_post(agent_api, tgt, "/track", ids, _diff(*ids)))


def test_a_url_encoded_cookie_value_is_read_decoded_once(agent_api, tgt):
    enc = lambda v: v.replace("'", "%27").replace(" ", "%20").replace("=", "%3D")       # noqa: E731
    r, _ids = _record(agent_api, tgt, "/track", ["abc", *map(enc, TRUES), *map(enc, FALSES)])
    _proven(r)


# -- (2) a time-based injection in a cookie --------------------------------------------------------------------
def test_time_based_injection_in_a_cookie_is_proven(agent_api, tgt):
    one = _flow(agent_api, tgt, "/sleep", "TrackingId=abc' AND SLEEP(1)--; session=s1")
    two = _flow(agent_api, tgt, "/sleep", "TrackingId=abc' AND SLEEP(2)--; session=s1")
    zero = _flow(agent_api, tgt, "/sleep", "TrackingId=abc; session=s1")
    p = {"kind": "timing", "flow_id": one, "double_flow_id": two, "baseline_flow_id": zero, "min_delay_s": 1.0}
    _proven(_post(agent_api, tgt, "/sleep", [one], p))
    bad = _flow(agent_api, tgt, "/sleep", "TrackingId=abc' AND SLEEP(2)--; session=s2")     # two cookies changed
    r = _post(agent_api, tgt, "/sleep", [one], dict(p, double_flow_id=bad))
    assert r.status_code == 400 and "2 parameters differ" in r.json()["detail"], r.text


# -- (3) the false paths stay closed in a cookie too -----------------------------------------------------------
def test_safe_cookie_readers_stay_candidates(agent_api, tgt):
    j = _candidate(_record(agent_api, tgt, "/loose")[0])              # reads the leading letters only: no difference
    assert "no difference" in j["proof_result"]["reason"]
    j = _candidate(_record(agent_api, tgt, "/tokens")[0])             # counts distinct terms: the order probe fails
    assert "not from whether the condition is true" in j["proof_result"]["reason"], j["proof_result"]["reason"]
    j = _candidate(_record(agent_api, tgt, "/waf")[0])                # blocks 1=1: the trues are not the original
    assert "does not match the original" in j["proof_result"]["reason"], j["proof_result"]["reason"]


def test_two_cookies_changed_are_refused(agent_api, tgt):
    o = _flow(agent_api, tgt, "/track", "TrackingId=abc; session=s1")
    rest = [_flow(agent_api, tgt, "/track", f"TrackingId={v}; session=s2") for v in (*TRUES, *FALSES)]
    r = _post(agent_api, tgt, "/track", [o], _diff(o, *rest))
    assert r.status_code == 400 and "2 parameters differ" in r.json()["detail"], r.text
    assert "not in two places" in r.json()["detail"]


def test_another_cookie_name_or_order_is_refused(agent_api, tgt):
    o = _flow(agent_api, tgt, "/track", "TrackingId=abc; session=s1")
    rest = [_flow(agent_api, tgt, "/track", f"session=s1; TrackingId={v}") for v in (*TRUES, *FALSES)]
    r = _post(agent_api, tgt, "/track", [o], _diff(o, *rest))
    assert r.status_code == 400 and "another order" in r.json()["detail"], r.text
    rest = [_flow(agent_api, tgt, "/track", f"TrackingId={v}; session=s1; x=1") for v in (*TRUES, *FALSES)]
    r = _post(agent_api, tgt, "/track", [o], _diff(o, *rest))
    assert r.status_code == 400 and "another order" in r.json()["detail"], r.text


def test_a_cookie_and_the_query_changed_together_are_refused(agent_api, tgt):
    o = _flow(agent_api, tgt, "/track?x=1", "TrackingId=abc; session=s1")
    rest = [_flow(agent_api, tgt, "/track?x=2", f"TrackingId={v}; session=s1") for v in (*TRUES, *FALSES)]
    r = _post(agent_api, tgt, "/track", [o], _diff(o, *rest))
    assert r.status_code == 400 and "2 parameters differ" in r.json()["detail"], r.text
    assert "query:x" in r.json()["detail"] and "cookie:TrackingId" in r.json()["detail"]


def test_a_value_that_does_not_start_with_the_original_is_refused(agent_api, tgt):
    r, _ids = _record(agent_api, tgt, "/track", ["xyz", *TRUES, *FALSES])
    assert r.status_code == 400 and "does not start with the original value" in r.json()["detail"], r.text


def test_the_other_proof_rules_apply_to_a_cookie(agent_api, tgt):
    r, _ids = _record(agent_api, tgt, "/track", ["abc", "abc' AND 1=1--", "abc' AND 1==1--", "abc' AND 2=1--", "abc' AND 2==1--"])
    assert r.status_code == 400 and "compare the same literals" in r.json()["detail"], r.text
    r, _ids = _record(agent_api, tgt, "/track", ["abc' AND 3=3--", *TRUES, *FALSES])
    assert r.status_code == 400 and "already holds a comparison" in r.json()["detail"], r.text
    pad = " " + "x" * 30
    r, _ids = _record(agent_api, tgt, "/track", ["abc", *TRUES, "abc' AND 1=2--" + pad, "abc' AND 2=3--" + pad])
    assert r.status_code == 400, r.text


def test_another_header_changed_is_refused_with_the_cookie_or_query_body_rule(agent_api, tgt):
    o = _flow(agent_api, tgt, "/track", "TrackingId=abc; session=s1", [["User-Agent", "abc"]])
    rest = [_flow(agent_api, tgt, "/track", "TrackingId=abc; session=s1", [["User-Agent", v]])
            for v in (*TRUES, *FALSES)]
    r = _post(agent_api, tgt, "/track", [o], _diff(o, *rest))
    assert r.status_code == 400, r.text
    assert "user-agent" in r.json()["detail"] and "must be in a cookie or in the query / body" in r.json()["detail"]


def test_an_access_proof_control_is_not_read_as_a_cookie_parameter():
    """one_param_variant reads cookies only when asked (differential / timing): a control that differs in its
    session cookie stays an identity variant for replay_marker."""
    def row(cookie):
        return {"method": "GET", "scheme": "http", "host": "h", "port": 80, "url": "http://h/x", "req_body": b"",
                "req_headers": json.dumps([["Cookie", cookie]])}
    a, b = row("sid=alice"), row("sid=bob")
    assert proof.one_param_variant(a, b)[0] is None
    assert proof.one_param_variant(a, b, cookies=True)[0] == ("cookie:sid", "alice", "bob")


# -- (4) retest ------------------------------------------------------------------------------------------------
def _retest(c, fid, expect=200, **body):
    r = c.post(f"/api/agent/findings/{fid}/retest", json=body)
    assert r.status_code == expect, r.text
    return r.json()


def test_retest_of_a_cookie_proof_still_vulnerable_then_fixed(agent_api, tgt):
    fid = _proven(_record(agent_api, tgt, "/track")[0])["id"]
    assert _retest(agent_api, fid)["verdict"] == "still_vulnerable"
    tgt.state["fixed"] = True
    r = _retest(agent_api, fid)
    assert r["verdict"] == "fixed", r["reason"]


def test_retest_with_a_fresh_session_keeps_the_injected_cookie(agent_api, tgt):
    fid = _proven(_record(agent_api, tgt, "/track")[0])["id"]
    tgt.state["valid"] = {"s2"}                                  # the proof's session expired
    r = _retest(agent_api, fid)
    assert r["verdict"] != "fixed", r
    fresh = _flow(agent_api, tgt, "/", "TrackingId=zzz; session=s2")
    n = len(tgt.seen)
    r = _retest(agent_api, fid, session_from_flow_id=fresh)
    assert r["verdict"] == "still_vulnerable", r                 # the payload went out with the fresh session
    sent = [dict(h)["Cookie"] for p, h in tgt.seen[n:] if p == "/track"]
    assert sent[:5] == [f"TrackingId={v}; session=s2" for v in ("abc", *TRUES, *FALSES)], sent
    tgt.state["fixed"] = True
    r = _retest(agent_api, fid, session_from_flow_id=fresh)
    assert r["verdict"] == "fixed", r


def test_retest_session_flow_with_only_the_injected_cookie_is_refused(agent_api, tgt):
    fid = _proven(_record(agent_api, tgt, "/track")[0])["id"]
    only = _flow(agent_api, tgt, "/", "TrackingId=zzz")
    r = agent_api.post(f"/api/agent/findings/{fid}/retest", json={"session_from_flow_id": only})
    assert r.status_code == 400 and "nothing to refresh" in r.json()["detail"], r.text


def test_a_retest_whose_payload_is_gone_is_never_fixed(agent_api, tgt):
    """If a session replacement had dropped the injected value, every variant would be the same request and the
    evidence would look gone. The retest refuses to judge such rows."""
    fid = _proven(_record(agent_api, tgt, "/track")[0])["id"]
    p = proof.normalize(proof.get(fid)["proof"])
    rows = proof.load_flows(proof.proof_flow_ids(p))
    o = rows[p["original_flow_id"]]
    flat = {i: dict(r, req_headers=o["req_headers"]) for i, r in rows.items()}
    tgt.state["fixed"] = True
    res = proof.retest(p, flat)
    assert res["verdict"] == "inconclusive" and "no longer carry its payload" in res["reason"], res
    assert res["requests_sent"] == 0


# -- the approval text of the engine's own probes: Content-Length of the body really sent ------------------------
def test_the_probe_lines_of_the_approval_text_show_the_probe_body_length(agent_api, tgt):
    ids = []
    for v in ("1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3"):
        body = "q=" + v.replace(" ", "+") + "&x=1"
        r = agent_api.post("/api/repeater/send", json={
            "method": "POST", "url": tgt.origin + "/form", "body_text": body,
            "headers": [["Content-Type", "application/x-www-form-urlencoded"], ["Content-Length", str(len(body))],
                        ["Cookie", "session=s1"]]})
        assert r.status_code == 200, r.text
        ids.append(r.json()["id"])
    p = proof.normalize(_diff(*ids))
    rows = proof.load_flows(ids)
    a, b = proof.plan(p, rows), proof.plan(p, rows)
    assert a["facts"] == b["facts"]                         # the approval fingerprint does not depend on the run
    built = [f for f in a["facts"] if "engine probe" in f["line"]]
    assert len(built) == 4 * proof.PROBE_ROUNDS
    for f in built:
        cl = [x for x in f["framing"] if x.lower().startswith("content-length")]
        assert cl == [f"Content-Length: {f['body']}"], (f["framing"], f["body"])
    assert any(f["body"] != rows[ids[1]]["req_body"].__len__() for f in built)   # the probe's body is another size


# -- every byte of the Cookie header outside the changed value stays -----------------------------------------------
def _r(cookie, query="1"):
    return {"method": "GET", "scheme": "http", "host": "h", "port": 80, "url": f"http://h/p?q={query}",
            "req_body": b"", "req_headers": json.dumps([["Cookie", cookie]])}


@pytest.mark.parametrize("cb", ["t=1; session =s1", "t=1;session= s1", "t=1; ; session=s1;", "t=1;\tsession\t=\ts1",
                                "t=1;  session=s1", 't=1; session="s1"'])
def test_cookie_header_formatting_counts_as_a_change(cb):
    a = _r("t=1; session=s1")
    ch, why = proof.one_param_variant(a, _r(cb, "2"), cookies=True)
    assert ch is None, (cb, ch)
    ch, why = proof.one_param_variant(a, _r(cb.replace("t=1", "t=2"), "1"), cookies=True)
    assert ch is None, (cb, ch)


def test_only_the_changed_value_may_differ_in_the_cookie_header():
    a = _r("t=1;  session=s1 ;x=2")
    assert proof.one_param_variant(a, _r("t=1;  session=s1' AND 1=1-- ;x=2"), cookies=True)[0] == \
        ("cookie:session", "s1", "s1' AND 1=1--")
    assert proof.one_param_variant(a, _r("t=1;  session=s1;x=2"), cookies=True)[0] is None


# -- a session token as the original value is not written into reasons or the approval text ----------------------
TOKEN = "SECRETSESSIONTOKEN9"


def _tok_rows(vals, other="lang=en"):
    return {i: dict(_r(f"{other}; session={v}"), id=i, source="repeater", owner=None, status_code=200,
                    resp_body=b"x", resp_headers="[]") for i, v in enumerate(vals, 1)}


@pytest.mark.parametrize("vals", [
    [TOKEN, f"{TOKEN}' AND 1=1--", f"{TOKEN}' AND 1==1--", f"{TOKEN}' AND 2=1--", f"{TOKEN}' AND 2==1--"],  # same lits
    [f"{TOKEN}' AND 3=3--", f"{TOKEN}' AND 1=1--", f"{TOKEN}' AND 2=2--", f"{TOKEN}' AND 1=2--", f"{TOKEN}' AND 2=3--"],
    [TOKEN, f"{TOKEN}' AND 1=1--", f"{TOKEN}' AND 1=1--", f"{TOKEN}' AND 1=2--", f"{TOKEN}' AND 2=3--"],   # repeated
    [TOKEN, f"{TOKEN}' OR 1=1--", f"{TOKEN}' AND 2=2--", f"{TOKEN}' AND 1=2--", f"{TOKEN}' AND 2=3--"],     # outside
])
def test_reasons_do_not_show_the_original_cookie_value(vals):
    rows = _tok_rows(vals)
    with pytest.raises(proof.ProofError) as e:
        proof._check_one_param(_diff(1, 2, 3, 4, 5), rows)
    assert TOKEN not in str(e.value) and "…" in str(e.value), str(e.value)


def test_timing_reason_and_approval_text_do_not_show_the_original_cookie_value():
    rows = _tok_rows([f"{TOKEN}' AND SLEEP(3)--", f"{TOKEN}' AND SLEEP(2)--", TOKEN])
    p = {"kind": "timing", "flow_id": 1, "double_flow_id": 2, "baseline_flow_id": 3, "min_delay_s": 1.0}
    with pytest.raises(proof.ProofError) as e:
        proof._check_one_param(p, rows)
    assert TOKEN not in str(e.value) and "…' AND SLEEP(3)--" in str(e.value), str(e.value)


def test_the_probe_line_of_the_approval_text_names_the_cookie_with_placeholders(agent_api, tgt):
    vals = [TOKEN, f"{TOKEN}' AND 1=1--", f"{TOKEN}' AND 2=2--", f"{TOKEN}' AND 1=2--", f"{TOKEN}' AND 2=3--"]
    ids = [_flow(agent_api, tgt, "/track", f"TrackingId=abc; session={v}") for v in vals]
    p = proof.normalize(_diff(*ids))
    rows = proof.load_flows(ids)
    pl = proof.plan(p, rows)
    built = [f["line"] for f in pl["facts"] if "engine probe" in f["line"]]
    assert built and all("cookie:session = …' AND " in ln for ln in built), built
    assert any("NNNNNN=NNNNNN" in ln for ln in built) and any("MMMMMM<NNNNNN" in ln for ln in built), built
    # "raw" is the request itself, "found" what was read in it: for the human's masked view and the policy only
    txt = json.dumps([{k: v for k, v in f.items() if k not in ("raw", "found")} for f in pl["facts"]]) + json.dumps(proof.approval_notes(p, rows))
    assert TOKEN not in txt and "TrackingId=abc" not in txt
    assert pl["cost"] == 10 + 4 * proof.PROBE_ROUNDS == 22
    # the human's view: the cookie is masked in every row, so each row says which request it is
    from blackwall import approvalview
    d = approvalview.view(pl["facts"], len(pl["facts"]), pl["cost"])
    notes = ["; ".join(q["notes"]) for q in d["requests"]]
    assert len(set(notes)) == len(notes) == 9 and sum(q["times"] for q in d["requests"]) == 22, notes
    assert sum(n.startswith("History flow ") for n in notes) == 5
    assert sum("engine probe" in n and "picked at random when sent" in n for n in notes) == 4, notes
    assert TOKEN not in json.dumps(d) and "TrackingId=abc" not in json.dumps(d)


def test_a_failed_probe_reason_does_not_show_the_original_cookie_value(agent_api, tgt):
    tgt.state["valid"] = {TOKEN, "s1"}
    vals = [TOKEN, f"{TOKEN}' AND 1=1--", f"{TOKEN}' AND 2=2--", f"{TOKEN}' AND 1=2--", f"{TOKEN}' AND 2=3--"]
    # the payload is in the session cookie the page gates on: the trues are not valid sessions (a login page), the
    # proof fails, and its reason must not carry the token
    ids = [_flow(agent_api, tgt, "/track", f"TrackingId=abc; session={v}") for v in vals]
    r = _post(agent_api, tgt, "/track", ids, _diff(*ids))
    assert r.status_code == 200, r.text
    assert TOKEN not in json.dumps(r.json()["proof_result"]), r.json()["proof_result"]


# -- with_session: a session flow whose Cookie header cannot be split plainly is refused ---------------------------
def test_with_session_refuses_a_quoted_or_odd_session_cookie(agent_api, tgt):
    fid = _proven(_record(agent_api, tgt, "/track")[0])["id"]
    for ck in ['TrackingId="z;z"; session=s2', "session=s2; TrackingId", "session=s2; x=1; x=2"]:
        sess = _flow(agent_api, tgt, "/", ck)
        r = agent_api.post(f"/api/agent/findings/{fid}/retest", json={"session_from_flow_id": sess})
        assert r.status_code == 400 and "plain name=value pairs" in r.json()["detail"], (ck, r.text)
