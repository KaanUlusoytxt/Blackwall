"""timing: the double delay must really be longer than the single one, and the three flows answer the same status;
differential: the engine's own probes run PROBE_ROUNDS times with fresh literals. Safe targets (a fixed penalty for
an unusual value, an A/B bucket by a hash of the value) stay candidates, and a retest never reads them as "fixed".
Unit level: stored rows and a fake sender, so the timings are exact."""
from __future__ import annotations

import hashlib
import json
import random
import re

import pytest

from blackwall import proof

A = "<html>" + "a" * 3000 + "</html>"
B = "<html>" + "b" * 2000 + "</html>"


def _row(i, cookie="session=s1", query="", body=A, status=200):
    return {"id": i, "method": "GET", "scheme": "http", "host": "127.0.0.1", "port": 9,
            "url": "http://127.0.0.1:9/p" + (f"?q={query}" if query else ""), "req_body": b"",
            "req_headers": json.dumps([["Cookie", cookie]]), "source": "repeater", "owner": None,
            "status_code": status, "resp_body": body.encode(), "resp_headers": "[]"}


def _value(r, name="TrackingId"):
    q = re.search(r"[?&]q=([^&]*)", str(r["url"]))
    if q:
        return q.group(1)
    ck = dict(proof._headers_of(r)).get("Cookie", "")
    return next((v.strip() for k, _, v in (p.partition("=") for p in ck.split(";")) if k.strip() == name), "")


def _send(page):
    def send(r, timeout):
        st, body, ms = page(r)
        return {"status_code": st, "resp_body": {"text": body}, "duration_ms": ms, "resp_headers": []}
    return send


def _timing_rows(where):
    vals = ("abc' AND SLEEP(1)--", "abc' AND SLEEP(2)--", "abc")
    if where == "cookie":
        rows = {i: _row(i, f"TrackingId={v}; session=s1") for i, v in enumerate(vals, 1)}
    else:
        rows = {i: _row(i, query=v.replace(" ", "%20").replace("'", "%27")) for i, v in enumerate(vals, 1)}
    p = proof.normalize({"kind": "timing", "flow_id": 1, "double_flow_id": 2, "baseline_flow_id": 3, "min_delay_s": 1})
    proof._check_one_param(p, rows)
    return p, rows


def _sleep(r):
    m = re.search(r"SLEEP\((\d)\)", _value(r).replace("%28", "(").replace("%29", ")"))
    return int(m.group(1)) if m else 0


# -- timing ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("where", ["cookie", "query"])
def test_a_fixed_penalty_for_any_unusual_value_is_not_a_time_based_injection(where):
    p, rows = _timing_rows(where)
    tarpit = lambda r: (200, A, 60 if _value(r) == "abc" else 1700 + random.randint(0, 80))     # noqa: E731
    res = proof.run(p, rows, send=_send(tarpit))
    assert res["passed"] is False and "does not grow with the requested time" in res["reason"], res
    real = lambda r: (200, A, 30 + 1000 * _sleep(r))                                            # noqa: E731
    assert proof.run(p, rows, send=_send(real))["passed"] is True


def test_a_retest_against_a_fixed_penalty_is_never_fixed():
    p, rows = _timing_rows("cookie")
    tarpit = lambda r: (200, A, 60 if _value(r) == "abc" else 1750)       # noqa: E731
    res = proof.retest(p, rows, send=_send(tarpit))
    assert res["verdict"] == "inconclusive" and "does not grow" in res["reason"], res
    gone = lambda r: (200, A, 40)                                        # the real fix: nothing is slow any more
    assert proof.retest(p, rows, send=_send(gone))["verdict"] == "fixed"


def test_timing_flows_must_answer_the_same_status():
    p, rows = _timing_rows("query")
    slow_error = lambda r: ((500, "error", 30 + 1000 * _sleep(r)) if _sleep(r) else (200, A, 30))   # noqa: E731
    res = proof.run(p, rows, send=_send(slow_error))
    assert res["passed"] is False and "different status codes" in res["reason"], res
    assert proof.retest(p, rows, send=_send(slow_error))["verdict"] != "fixed"


# -- differential: the probes, PROBE_ROUNDS times ----------------------------------------------------------------
def _bucket(v: str) -> int:
    return hashlib.sha1(v.encode()).digest()[0] & 1


def test_an_ab_bucket_by_a_hash_of_the_value_is_not_proven():
    """SAFE: the page is A or B by a hash of the visitor cookie. Values picked so the agent's four split the right
    way; each probe pair then agrees by chance 1 in 4. One round was proven ~6 % of the time; three rounds: never
    in these seeded runs."""
    ob = _bucket("abc")
    val = lambda a, b: f"abc' AND {a}={b}--"                 # noqa: E731
    ts = [(a, a) for a in range(1, 400) if _bucket(val(a, a)) == ob][:2]
    fs = [(a, a + 1) for a in range(1, 400) if _bucket(val(a, a + 1)) != ob][:2]
    vals = ["abc", *(val(*x) for x in ts), *(val(*x) for x in fs)]
    rows = {i: _row(i, f"visitor={v}; session=s1") for i, v in enumerate(vals, 1)}
    p = proof.normalize({"kind": "differential", "original_flow_id": 1, "true_flow_ids": [2, 3],
                         "false_flow_ids": [4, 5]})
    proof._check_one_param(p, rows)
    page = lambda r: (200, A if _bucket(_value(r, "visitor")) == ob else B, 10)     # noqa: E731
    saved = proof.kinds._rng
    try:
        proven = 0
        for seed in range(200):
            proof.kinds._rng = random.Random(seed)
            proven += bool(proof.run(p, rows, send=_send(page))["passed"])
    finally:
        proof.kinds._rng = saved
    assert proven == 0, proven
