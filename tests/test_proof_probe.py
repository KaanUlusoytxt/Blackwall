"""A differential is proven only when the page follows the TRUTH of the condition, not its characters.

Each target below is SAFE: it reads the literal characters of the payload as data (a number parsed loosely, a
full-text search over the tokens, a filter that blocks "3=3"). With the agent's own literals their pages split into
"true" and "false" all the same, and the old engine proved them. Now (1) the original value may hold no condition,
(2) the two trues (and the two falses) need their own literal pairs, (3) exactly one comparison flips true -> false,
and (4) the engine sends the payload once more with literals of its own (N=N and N=M), which must answer like the
trues and the falses."""
from __future__ import annotations

import json
import random
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from blackwall import agentpolicy, config, proof


class _PH(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        self.server.seen.append(q)
        if u.path == "/product":                    # SAFE: intval($_GET['id']) + a prepared statement
            m = re.match(r"\s*(\d+)", q.get("id", ""))
            n = int(m.group(1)) if m else None
            body = {1: "product one " + "a" * 600, 2: "product two " + "b" * 900}.get(n, "not found")
        elif u.path == "/search":                   # SAFE: full-text search, the tokens OR-ed
            toks = set(re.findall(r"\w+", q.get("q", "")))
            docs = {"1": "doc about 1 " + "x" * 300, "2": "doc about 2 " + "y" * 300, "shoes": "shoes " + "z" * 300}
            hits = [d for t, d in docs.items() if t in toks]
            body = "results: " + "".join(hits) if hits else "0 results"
        elif u.path == "/waf":                      # SAFE, behind a tautology filter that answers 200
            v = q.get("id", "")
            body = "request blocked" if re.search(r"\b(\d+)\s*=\s*\1\b", v) else "item page " + "i" * 700
        elif u.path == "/waf2":                     # SAFE (intval) behind a filter: tautologies, <script>, union
            v = q.get("id", "")
            blocked = re.search(r"\b(\d+)\s*=\s*\1\b", v) or "<script" in v.lower() or "union" in v.lower()
            body = "request blocked" if blocked else "item page " + "i" * 700
        elif u.path == "/terms":                    # SAFE search API: lists the DISTINCT terms, finds nothing
            toks = sorted(set(re.findall(r"\w+", q.get("q", ""))))
            body = json.dumps({"terms": ["x" * 6 for _ in toks], "results": []})
        elif u.path == "/item":                     # REAL numeric SQLi: WHERE id = <input>
            v = q.get("id", "")
            false = any(not {"=": a == b, "<": int(a) < int(b), ">": int(a) > int(b)}[op]
                        for a, op, b in re.findall(r"(\d+)\s*(=|<|>)\s*(\d+)", v))
            body = "no results" if false else ("item: " + "r" * 600 if re.match(r"1\b", v) else "not found")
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
    monkeypatch.setattr(proof.kinds, "_rng", random.Random(7))   # the engine's literals, fixed for the test


@pytest.fixture
def tgt():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _PH)
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield srv
    config.save(before)
    srv.shutdown()


def _flow(c, t, path):
    r = c.post("/api/repeater/send", json={"method": "GET", "url": t.origin + path})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _record(c, t, path, name, vals):
    ids = [_flow(c, t, f"{path}?{name}=" + quote(v, safe="")) for v in vals]
    o, t1, t2, f1, f2 = ids
    return c.post("/api/agent/findings", json={
        "title": "t", "vuln_class": "sqli", "url": t.origin + path, "flow_ids": [o], "evidence": "e",
        "confidence": "high", "proof": {"kind": "differential", "original_flow_id": o, "true_flow_ids": [t1, t2],
                                        "false_flow_ids": [f1, f2]}}), ids


def _not_proven_by_the_probe(r):
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["status"] == "candidate", j
    assert "not from whether the condition is true" in j["proof_result"]["reason"], j["proof_result"]["reason"]


# -- (a) a number parsed loosely: "1=1" reads 1, "0=1" reads 0 -----------------------------------------------------
def test_a_loosely_parsed_number_is_not_proven(agent_api, tgt):
    """The falses must start with the original value: "0=1" is another number, not the original with a condition."""
    r, _ids = _record(agent_api, tgt, "/product", "id", ["1", "1=1", "1>=0", "0=1", "0>=9"])
    assert r.status_code == 400 and "does not start with the original value" in r.json()["detail"], r.text


def test_the_same_literals_twice_are_refused(agent_api, tgt):
    r, _ids = _record(agent_api, tgt, "/product", "id", ["1", "1=1", "1==1", "2=1", "2==1"])
    assert r.status_code == 400 and "compare the same literals" in r.json()["detail"], r.text


# -- (b) a full-text search: the tokens of the payload, not its truth, pick the results -----------------------------
@pytest.mark.parametrize("vals", [
    ["zzz", "zzz 9=9", "zzz 8=8", "zzz 1=2", "zzz 2=1"],
    ["shoes", "shoes' AND 9=9-- ", "shoes' AND 8=8-- ", "shoes' AND 9=1-- ", "shoes' AND 8=2-- "],    # in context
])
def test_a_full_text_search_is_not_proven(agent_api, tgt, vals):
    r, _ids = _record(agent_api, tgt, "/search", "q", vals)
    _not_proven_by_the_probe(r)


# -- (c) a tautology filter: the original itself holds a condition ------------------------------------------------
def test_an_original_value_with_a_condition_is_refused(agent_api, tgt):
    r, _ids = _record(agent_api, tgt, "/waf", "id", ["1 OR 3=3", "1 OR 1=1", "1 OR 2=2", "1 OR 1=2", "1 OR 2=3"])
    assert r.status_code == 400 and "original value of id" in r.json()["detail"], r.text


# -- (Y2) an original that has nothing to do with the payload (blocked for another reason) -----------------------
@pytest.mark.parametrize("orig", ["<script>", "5 union"])
def test_an_unrelated_original_is_refused(agent_api, tgt, orig):
    """Before: the filter blocked the original for another reason and the tautologies too, so trues ~ original."""
    r, _ids = _record(agent_api, tgt, "/waf2", "id", [orig, "5 OR 1=1", "5 OR 2=2", "5 OR 1=2", "5 OR 2=3"])
    assert r.status_code == 400 and "does not start with the original value" in r.json()["detail"], r.text


# -- (Y3) a page that answers the NUMBER of distinct terms: N=N (1 term) / N=M (2 terms) -------------------------
def test_a_page_that_counts_distinct_terms_is_not_proven(agent_api, tgt):
    """The first probe pair (N=N / N=M) passes such a page; the second (the same N and M: N<M / M<N) carries the
    same terms in both and shows the page does not follow the truth."""
    vals = ["555555 OR 111111", "555555 OR 111111=111111", "555555 OR 1111112=1111112",
            "555555 OR 111111=222222", "555555 OR 1111112=333333"]
    r, _ids = _record(agent_api, tgt, "/terms", "q", vals)
    _not_proven_by_the_probe(r)
    assert "engine probe 2" in r.json()["proof_result"]["reason"], r.text     # the first pair passed it


# -- a real boolean injection is still proven, with the engine's own literals on the wire ----------------------------
def test_real_sqli_is_proven_with_the_engines_own_probe(agent_api, tgt):
    r, ids = _record(agent_api, tgt, "/item", "id", ["1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3"])
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text
    res = r.json()["proof_result"]
    assert "fresh literals" in res["reason"] and len(res["replay_flow_ids"]) == 22      # 5 x 2 + 3 rounds of four probes
    # the probes are the true payload with six-digit literals the test's seeded source picked: N=N, then N=M, then
    # the same two fresh numbers in both orders: N<M, M<N (round 1 of 3; each round has literals of its own)
    rng = random.Random(7)
    n = rng.randint(100000, 999999)
    rounds = [q["id"] for q in tgt.seen[-12:]]
    assert len({re.search(r"AND (\d+)", v).group(1) for v in rounds[0::4]}) == 3, rounds
    sent = rounds[:4]
    assert sent[0] == f"1 AND {n}={n}", sent
    a, b = re.fullmatch(r"1 AND (\d{6})=(\d{6})", sent[1]).groups()
    assert a != b, sent
    x, y = re.fullmatch(r"1 AND (\d{6})<(\d{6})", sent[2]).groups()
    assert int(x) < int(y) and sent[3] == f"1 AND {y}<{x}", sent


# -- exactly one comparison flips, true -> false (K-a) -----------------------------------------------------------------
def _rows(values):
    return {i: {"url": "http://h/x?p=" + quote(v, safe=""), "req_headers": "[]", "req_body": None}
            for i, v in enumerate(values, 1)}


@pytest.mark.parametrize("vals", [
    ["1=1 1=2", "2=2 1=2", "1=2 1=1", "2=3 1=1"],          # one flips true -> false, another false -> true
    ["1=1 1=1", "2=2 2=2", "1=2 1=2", "2=3 2=3"],          # two flip at once
])
def test_only_one_comparison_may_change(vals):
    with pytest.raises(proof.ProofError) as e:
        proof._check_boolean({"true_flow_ids": [1, 2], "false_flow_ids": [3, 4]}, _rows(vals), "query:p")
    assert "more than one comparison" in str(e.value), str(e.value)


# -- the approval text lists the engine's own requests on lines of their own (K-c) -----------------------------------
def test_the_probes_appear_in_the_approval_text(agent_api, tgt, monkeypatch):
    seen = []
    real = agentpolicy._decide

    def spy(run, tool, d, fp):
        seen.append(d)
        return real(run, tool, d, fp)
    monkeypatch.setattr(agentpolicy.charging, "_decide", spy)
    r, ids = _record(agent_api, tgt, "/item", "id", ["1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3"])
    assert r.json()["status"] == "proven", r.text
    d = next(x for x in seen if any("will send these" in ln for ln in x.get("detail") or ()))
    text = "\n".join(d["detail"])
    assert d["cost"] == 22 and "these 22 request(s)" in text, text
    probe = [ln for ln in d["detail"] if "engine probe" in ln]
    assert len(probe) == 4 and all("[3x]" in ln for ln in probe) and all(w in ln for w, ln in zip(("TRUE", "FALSE") * 2, probe)), text
    assert "NNNNNN%3DNNNNNN" in probe[0] and "NNNNNN%3DMMMMMM" in probe[1], text
    assert "NNNNNN%3CMMMMMM" in probe[2] and "MMMMMM%3CNNNNNN" in probe[3], text
    assert any("fresh random" in ln for ln in d["detail"]), text
