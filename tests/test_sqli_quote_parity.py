"""Conditional-error SQL injection: a generic 500 on an odd number of quotes (no SQL text)."""
from __future__ import annotations

import asyncio
from urllib.parse import parse_qs, unquote, urlsplit

from blackwall import active

OK = "<html><body>Product page</body></html>"
ERR = "<html><body>Internal Server Error</body></html>"


def _value(url: str, headers: list, kind: str) -> str:
    if kind == "cookie":
        ck = next(v for k, v in headers if k.lower() == "cookie")
        return unquote(dict(p.strip().partition("=")[::2] for p in ck.split(";"))["TrackingId"])
    return parse_qs(urlsplit(url).query).get("id", [""])[0]


def _run(app, kind: str = "query", base_status: int | None = None):
    """Runs check_sqli against ``app(value) -> status``; returns (reports, requests sent)."""
    if kind == "cookie":
        base = active.Base("GET", "http://t.test/p", [("Host", "t.test"), ("Cookie", "TrackingId=abc; s=1")], b"")
    else:
        base = active.Base("GET", "http://t.test/p?id=1", [("Host", "t.test")], b"")
    ip = next(p for p in active.insertion_points(base, (kind,)) if p.name in ("id", "TrackingId"))
    sent: list[str] = []
    found: list[tuple] = []

    async def send(url, headers, body):
        v = _value(url, headers, kind)
        sent.append(v)
        st = app(v)
        return active.Resp(st, OK if st < 500 else ERR, [], 0.01)

    st0 = base_status if base_status is not None else app(ip.value)
    baseline = active.Resp(st0, OK if st0 < 500 else ERR, [], 0.01)
    c = active.Ctx(base, send, lambda *a, **k: found.append(a), lambda label: None, baseline, stable=False)
    asyncio.run(active.check_sqli(c, ip))
    return found, sent


def parity(v: str) -> int:
    return 500 if v.count("'") % 2 else 200


def test_parity_app_gives_one_tentative_finding():
    found, _ = _run(parity)
    assert len(found) == 1
    itype, ip, payload, evidence, r, conf = found[0]
    assert (itype, payload, conf) == ("sqli", "1'", "tentative")
    assert "candidate" in evidence and "confirm manually" in evidence and "no SQL error text" in evidence


def test_parity_in_cookie_value():
    found, _ = _run(parity, kind="cookie")
    assert len(found) == 1 and found[0][1].kind == "cookie" and found[0][5] == "tentative"


def test_any_non_numeric_suffix_500_is_not_sqli():
    def intparse(v: str) -> int:   # int(id): ' → 500, '' → 500 too
        return 200 if v.lstrip("-").isdigit() else 500
    assert _run(intparse)[0] == []

    def strict_suffix(v: str) -> int:  # even quotes OK but letters also 500
        return 500 if v.count("'") % 2 or any(ch.isalpha() for ch in v) else 200
    assert _run(strict_suffix)[0] == []


def test_flaky_server_is_not_a_finding():
    calls = {"n": 0}

    def flaky(v: str) -> int:      # the first quote gives 500, every later answer is 200
        calls["n"] += 1
        return 500 if calls["n"] == 2 else 200
    found, sent = _run(flaky)
    assert found == []


def test_baseline_already_500_is_not_a_finding():
    assert _run(parity, base_status=500)[0] == []


def test_normal_app_costs_no_extra_requests():
    found, sent = _run(lambda v: 200)
    assert found == []
    assert sent == ["1'", '1"', "1\\"]   # only the error-text probes, as before
