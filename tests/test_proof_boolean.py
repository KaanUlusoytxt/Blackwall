"""Differential proofs are BOOLEAN injection proofs (proof._check_boolean).

The true and false values must be one payload in which a comparison of two literals flips from evidently true to
evidently false; the rest of the value is identical in all four. Before this rule, any pair of values whose pages
differed was "proven": two different file names (another file, another page), an existing / a missing id, an empty /
a filled value, or a payload padded until the page grew. Each refusal below was proven by the old engine."""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from blackwall import config, proof


def _false_cond(v: str) -> bool:
    """The target's own (independent) reading of a condition in its input: any literal comparison that is false."""
    v = unquote(unquote(v))
    for a, b in re.findall(r"'(\w*)'\s*=\s*'(\w*)", v) + re.findall(r'"(\w*)"\s*=\s*"(\w*)', v):
        if a != b:
            return True
    for a, op, b in re.findall(r"(?<!['\w])(\d+)\s*(=|<|>)\s*(\d+)", v):
        if not {"=": a == b, "<": int(a) < int(b), ">": int(a) > int(b)}[op]:
            return True
    return False


class _BH(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ctype = "text/html"
        if u.path == "/item":                           # numeric SQLi: WHERE id = <input>
            v = q.get("id", "")
            n = re.match(r"\d*", unquote(unquote(v))).group()
            body = "no results" if _false_cond(v) else ("item: " + "r" * 600 if n in ("1", "2", "3") else "not found")
        elif u.path == "/user":                         # quoted SQLi: WHERE name = '<input>'
            v = q.get("name", "")
            body = "no user" if _false_cond(v) or not v.startswith("bob") else "user bob: " + "u" * 600
        elif u.path == "/greet":                        # SSTI: {% if <input> %} shows the block
            v = q.get("name", "")
            m = re.fullmatch(r"1 and (\d+)\*(\d+)==(\d+)", v)
            truthy = int(m[1]) * int(m[2]) == int(m[3]) if m else bool(v.strip())
            body = "Hello" + ("<div>" + "w" * 800 + "</div>" if truthy else "")
        elif u.path == "/page":                         # a template include: another file is another page
            body = ("<h1>uploaded</h1>" + "RCE-OK " * 800) if "bwrce" in q.get("file", "") else "<h1>error</h1>"
        elif u.path == "/pad":                          # a big payload makes a big page, whatever it says
            v = q.get("q", "")
            body = ("row\n" * 200 if v.count("P") >= 20 else "") + "end"
        elif u.path == "/api/search":                   # JSON body
            v = json.loads(raw or b"{}").get("q", "")
            ctype, body = "application/json", json.dumps({"results": [] if _false_cond(v) else ["r" * 600]})
        else:
            body = "home"
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture(autouse=True)
def _clean():
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()
    proof._busy_tokens.clear()


@pytest.fixture
def tgt():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _BH)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield srv
    config.save(before)
    srv.shutdown()


def _flow(c, t, path, method="GET", headers=None, body=None):
    j = {"method": method, "url": t.origin + path}
    if headers:
        j["headers"] = headers
    if body is not None:
        j["body_text"] = body
    r = c.post("/api/repeater/send", json=j)
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _q(path, name, values):
    from urllib.parse import quote
    return [f"{path}?{name}=" + quote(v, safe="") for v in values]


def _post(c, t, path, ids, vuln_class="sqli"):
    o, t1, t2, f1, f2 = ids
    return c.post("/api/agent/findings", json={
        "title": "t", "vuln_class": vuln_class, "url": t.origin + path, "flow_ids": [o], "evidence": "e",
        "confidence": "high", "proof": {"kind": "differential", "original_flow_id": o, "true_flow_ids": [t1, t2],
                                        "false_flow_ids": [f1, f2]}})


def _five(c, t, path, name, values):
    return [_flow(c, t, p) for p in _q(path, name, values)]


# -- refused: "another value, another page" is no boolean -------------------------------------------------------------
REFUSED = {
    "two file names (another file is another page)": (
        "/page", "file", ["../images/bwrce.html", "./../images/bwrce.html", "../images/./bwrce.html",
                          "not_implemented.html", "./not_implemented.html"]),
    "an existing / a missing id": ("/item", "id", ["1", "2", "3", "98", "99"]),
    "a filled / an empty value": ("/greet", "name", ["bob", "amy", "joe", "", " "]),
    "a payload padded until the page grows": (
        "/pad", "q", ["P" * 25, "a' AND '" + "P" * 30 + "'='" + "P" * 30 + "'",
                      "a' AND '" + "P" * 29 + "Q'='" + "P" * 29 + "Q'", "a' AND 'P'='Q'", "a' AND 'P'='R'"]),
}


@pytest.mark.parametrize("case", list(REFUSED))
def test_a_differential_without_a_flipped_condition_is_refused(agent_api, tgt, case):
    path, name, values = REFUSED[case]
    ids = _five(agent_api, tgt, path, name, values)
    r = _post(agent_api, tgt, path, ids)
    assert r.status_code == 400, (case, r.text)
    detail = r.json()["detail"]
    # the reason says what is missing and that such a finding is a candidate for a human to confirm
    assert "BOOLEAN injection" in detail and "without a proof" in detail and "human confirms" in detail, detail
    if case.startswith("a payload padded"):
        assert f"at most {proof.DIFF_MAX_SPAN}" in detail, detail
    # a stored proof like this one is not proven by a replay either
    assert not proof.run(_diff(ids), proof.load_flows(ids))["passed"], case


def _diff(ids):
    o, t1, t2, f1, f2 = ids
    return {"kind": "differential", "original_flow_id": o, "true_flow_ids": [t1, t2], "false_flow_ids": [f1, f2]}


def test_a_stored_proof_of_the_old_kind_is_refused_on_verify(agent_api, tgt):
    """A differential proven before the rule (two file names) becomes a candidate with the reason when it is verified
    again; its status does not change until then."""
    path, name, values = REFUSED["two file names (another file is another page)"]
    ids = _five(agent_api, tgt, path, name, values)
    f = {"title": "t", "vuln_class": "ssti", "url": tgt.origin + path, "flow_ids": [ids[0]], "evidence": "e",
         "confidence": "high", "host": "127.0.0.1", "proof": _diff(ids)}
    fid = proof.insert("agent-token", "main:test-run", f, "proven", {"passed": True, "reason": "old", "replay_flow_ids": []})
    assert proof.get(fid)["status"] == "proven"
    r = agent_api.post(f"/api/agent/findings/{fid}/verify")
    assert r.status_code == 200 and r.json()["status"] == "candidate"
    assert "BOOLEAN injection" in r.json()["proof_result"]["reason"]


# -- accepted: real boolean injections, in every common shape --------------------------------------------------------
def test_numeric_sqli_is_proven(agent_api, tgt):
    ids = _five(agent_api, tgt, "/item", "id", ["1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3"])
    r = _post(agent_api, tgt, "/item", ids)
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


@pytest.mark.parametrize("vals", [
    ["bob", "bob' AND 'a'='a", "bob' AND 'b'='b", "bob' AND 'a'='b", "bob' AND 'b'='c"],     # the app closes the quote
    ["bob", "bob' AND 'a'='a'-- ", "bob' AND 'b'='b'-- ", "bob' AND 'a'='b'-- ", "bob' AND 'b'='c'-- "],
    ["bob", "bob'/**/AND/**/'a'='a'#", "bob'/**/AND/**/'b'='b'#", "bob'/**/AND/**/'a'='c'#", "bob'/**/AND/**/'b'='d'#"],
])
def test_quoted_and_commented_sqli_is_proven(agent_api, tgt, vals):
    ids = _five(agent_api, tgt, "/user", "name", vals)
    r = _post(agent_api, tgt, "/user", ids)
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


def test_ssti_boolean_is_proven(agent_api, tgt):
    # the condition added to the original (each value starts with it): {% if 1 and 7*7==49 %}
    ids = _five(agent_api, tgt, "/greet", "name", ["1", "1 and 7*7==49", "1 and 3*3==9", "1 and 7*7==50", "1 and 3*3==10"])
    r = _post(agent_api, tgt, "/greet", ids, "ssti")
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


def test_double_url_encoded_sqli_is_proven(agent_api, tgt):
    from urllib.parse import quote
    vals = ["1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3"]
    ids = [_flow(agent_api, tgt, "/item?id=" + quote(quote(v, safe=""), safe="")) for v in vals]
    r = _post(agent_api, tgt, "/item", ids)
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


def test_json_body_sqli_is_proven(agent_api, tgt):
    js = [["Content-Type", "application/json"]]
    vals = ["a", "a' AND 1=1-- ", "a' AND 2=2-- ", "a' AND 1=2-- ", "a' AND 2=3-- "]
    ids = [_flow(agent_api, tgt, "/api/search", "POST", js, json.dumps({"q": v, "page": 1})) for v in vals]
    r = _post(agent_api, tgt, "/api/search", ids)
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


# -- the static rule on its own: many payload families, both ways ----------------------------------------------------
def _rows(values, kind="query"):
    rows = {}
    for i, v in enumerate(values, 1):
        if kind == "query":
            from urllib.parse import quote
            rows[i] = {"url": "http://h/x?p=" + quote(v, safe=""), "req_headers": "[]", "req_body": None}
        elif kind == "json":
            rows[i] = {"url": "http://h/x", "req_headers": json.dumps([["Content-Type", "application/json"]]),
                       "req_body": json.dumps({"p": v}).encode()}
        else:                                                   # an opaque XML body
            rows[i] = {"url": "http://h/x", "req_headers": json.dumps([["Content-Type", "text/xml"]]),
                       "req_body": f"<q><user>{v}</user></q>".encode()}
    return rows


def _check(values, kind="query"):
    name = {"query": "query:p", "json": "body:p", "xml": "body"}[kind]
    proof._check_boolean({"true_flow_ids": [1, 2], "false_flow_ids": [3, 4]}, _rows(values, kind), name)


ACCEPTED = [
    ["1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3"],                               # SQLi numeric
    ["x' OR 'a'='a", "x' OR 'b'='b", "x' OR 'a'='b", "x' OR 'b'='c"],                   # SQLi / XPath, open quote
    ["1 AND 1=1", "1 AND 2=2", "1 AND 1<>1", "1 AND 2!=2"],                             # the operator flips
    ["1 AND 5>3", "1 AND 9>=9", "1 AND 3>5", "1 AND 2<=1"],
    ["{{7*7==49}}", "{{3*3==9}}", "{{7*7==50}}", "{{3*3==10}}"],                        # SSTI
    ["${7*7==49}", "${2+2==4}", "${7*7==50}", "${2+2==5}"],
    ["' || 1==1 || '", "' || 2==2 || '", "' || 1==2 || '", "' || 2==3 || '"],           # NoSQLi ($where JS)
    ["' && this.a=='x' || '1'=='1", "' && this.a=='x' || '2'=='2",
     "' && this.a=='x' || '1'=='2", "' && this.a=='x' || '2'=='3"],
    ["' or 1=1 or 'a'='b", "' or 2=2 or 'a'='b", "' or 1=2 or 'a'='b", "' or 2=3 or 'a'='b"],  # XPath
    ["a%27%20AND%201%3D1", "a%27%20AND%202%3D2", "a%27%20AND%201%3D2", "a%27%20AND%202%3D3"],   # double-encoded
]


@pytest.mark.parametrize("vals", ACCEPTED)
def test_boolean_payload_families_pass_the_static_rule(vals):
    _check(vals)


@pytest.mark.parametrize("kind", ["json", "xml"])
def test_bodies_pass_the_static_rule(kind):
    _check(["bob' and '1'='1", "bob' and '2'='2", "bob' and '1'='2", "bob' and '2'='3"], kind)
    if kind == "xml":                                           # XML entities are decoded first
        _check(["bob&apos; or &apos;1&apos;=&apos;1", "bob&apos; or &apos;2&apos;=&apos;2",
                "bob&apos; or &apos;1&apos;=&apos;2", "bob&apos; or &apos;2&apos;=&apos;3"], kind)


REJECTED = [
    (["home.html", "./home.html", "admin.html", "./admin.html"], "outside"),             # other files
    (["2", "3", "98", "99"], "outside"),                                                 # existing / missing id
    (["bob", "amy", "", " "], "outside"),                                                # filled / empty
    (["true", "TRUE", "false", "FALSE"], "outside"),                                     # a flag, not a condition
    (["x' OR 1=1", "x' OR 2=2", "x' AND 1=2", "x' AND 2=3"], "outside"),                 # OR vs AND: two changes
    (["x' AND 'a'='a", "x' AND 'b'='b", "x' AND 'a'='A", "x' AND 'b'='B"], "outside"),  # case: collation-dependent
    (["x AND 1='1'", "x AND 2='2'", "x AND 1='2'", "x AND 2='3'"], "outside"),            # number vs string
    (["x' AND 1=2", "x' AND 2=3", "x' AND 1=1", "x' AND 2=2"], "evidently"),             # labels swapped
    # constant conditions have no literals for the engine's own probe (decision: no proof, a candidate)
    (["x' or true() and 'a'='a", "x' or true() and 'b'='b", "x' or false() and 'a'='a", "x' or false() and 'b'='b"],
     "constant"),
    (["*)(&)(uid=a", "*)(&)(uid=b", "*)(|)(uid=a", "*)(|)(uid=b"], "constant"),           # LDAP absolute true / false
    (["x' AND 1=1 -- " + "P" * 40, "x' AND 2=2 -- " + "P" * 40, "x' AND 1=2 -- ", "x' AND 2=3 -- "], "outside"),
    (["x' AND '" + "P" * 30 + "'='" + "P" * 30 + "'", "x' AND '" + "P" * 29 + "Q'='" + "P" * 29 + "Q'",
      "x' AND 'P'='Q'", "x' AND 'P'='R'"], "at most"),                                    # padded inside the condition
]


@pytest.mark.parametrize("vals,why", REJECTED)
def test_non_boolean_pairs_fail_the_static_rule(vals, why):
    with pytest.raises(proof.ProofError) as e:
        _check(vals)
    assert why in str(e.value) and ("BOOLEAN" in str(e.value) or why == "constant"), str(e.value)
