"""Built-in body patterns stay linear on hostile bodies, and user / agent supplied patterns
(Match & Replace, authz enforce / CSRF regexes) run time limited.

``re`` holds the GIL, so one slow match stalls the whole process (API, UI, agent tools).
The time bounds below are generous on purpose: the old patterns took tens of seconds on
the same inputs, the new ones a few milliseconds.
"""
from __future__ import annotations

import asyncio
import logging
import time

import pytest

from blackwall import active, authz, db, matchreplace, passive, payloads, target

BIG = 2_000_000          # target.MAX_PARSE
SAMPLE = 500_000         # passive.check_flow looks at this much of a body
LIMIT = 2.0              # seconds; every case below runs in well under 0.1 s
EVIL = r"^(a+)+$"
EVIL_TEXT = "a" * 40 + "!"


def _timed(fn, *a):
    t = time.process_time()
    out = fn(*a)
    return out, time.process_time() - t


def _flow(body: str, scheme: str = "http", url: str = "http://t.example/x", status: int = 200) -> dict:
    return {"id": 1, "url": url, "scheme": scheme, "host": "t.example", "path": "/x", "method": "GET",
            "req_headers": [], "req_body": None, "status_code": status, "source": "proxy",
            "resp_headers": [["Content-Type", "text/html"]], "resp_text": body}


def _types(issues) -> set[str]:
    return {i["type"] for i in issues}


# -- target.parse_response --------------------------------------------------------------------------------
@pytest.mark.parametrize("ctype,url,body", [
    ("application/json", "http://x/a", "A" * BIG + "@"),                 # hex/base64url-like run, '@' at the end
    ("application/json", "http://x/a", "a." * (BIG // 2) + "@"),
    ("application/json", "http://x/a", "@" * BIG),
    ("application/json", "http://x/a", "a@" * (BIG // 2)),
    ("application/json", "http://x/a", ("x@" + "a." * 126 + "-") * (BIG // 255)),
    ("text/html", "http://x/a", "<html><p>" + "A" * BIG + "@"),
    ("application/javascript", "http://x/a.js", "/* " * (BIG // 3)),    # unclosed block comments
])
def test_parse_response_worst_case_is_fast(ctype, url, body):
    _, dt = _timed(target.parse_response, url, ctype, body)
    assert dt < LIMIT, f"{dt:.2f}s"


def test_parse_response_still_finds_emails_and_comments():
    html = ('<html><body>Mail <a href="mailto:Jane.Doe+x@mail.example.com">us</a>, ops-team@corp.io; '
            "x@y (no tld), (bob_99@sub.domain.org)</body></html>")
    assert target.parse_response("http://t/", "text/html", html)["emails"] == \
        ["Jane.Doe+x@mail.example.com", "bob_99@sub.domain.org", "ops-team@corp.io"]
    js = "var a=1; /* TODO: remove admin@corp.io */ x = '/api/v1/users'; /* two\nlines */ /* unclosed"
    out = target.parse_response("http://t/app.js", "application/javascript", js)
    assert out["comments"] == ["TODO: remove admin@corp.io", "two\nlines"]
    assert out["emails"] == ["admin@corp.io"]
    assert ("http://t/api/v1/users", "js-path") in out["links"]
    assert target.parse_response("http://t/", "application/json", '{"k":"' + "f" * 5000 + '"}')["emails"] == []


def test_analyze_new_saves_progress_per_flow(monkeypatch):
    db.init_db()
    conn = db.connect()
    try:
        conn.execute("DELETE FROM flows")
        target.init(conn)
        conn.execute("DELETE FROM target_meta WHERE key='analyzed_upto'")
        ids = [db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="pg.example", port=80,
                              path=f"/{i}", url=f"http://pg.example/{i}", http_version="HTTP/1.1", req_headers=[],
                              req_body=None, status_code=200, resp_headers=[("Content-Type", "text/html")],
                              resp_body=f'<a href="/link{i}">x</a>'.encode()) for i in range(3)]
        real = target.parse_response

        def parse(url, ctype, text):
            if url.endswith("/1"):
                raise RuntimeError("poisoned flow")
            return real(url, ctype, text)
        monkeypatch.setattr(target, "parse_response", parse)
        with pytest.raises(RuntimeError):
            target.analyze_new(conn)
        upto = conn.execute("SELECT value FROM target_meta WHERE key='analyzed_upto'").fetchone()["value"]
        assert int(upto) == ids[1]          # flow 0 done, the bad flow is not retried next time
        assert target.analyze_new(conn) == 1
        found = {r["path"] for r in conn.execute("SELECT path FROM discovered WHERE host='pg.example'")}
        assert found == {"/link0", "/link2"}
        conn.execute("DELETE FROM flows")
    finally:
        conn.close()


# -- passive.check_flow -----------------------------------------------------------------------------------
@pytest.mark.parametrize("body,scheme", [
    ("a." * (SAMPLE // 2) + "@", "http"),
    ("A" * SAMPLE + "@", "http"),
    ("@" * SAMPLE, "http"),
    (".a@" * (SAMPLE // 3), "http"),
    ("<!--" * (SAMPLE // 4), "http"),                                    # unclosed comments
    ("<form>" * (SAMPLE // 6), "http"),                                  # unclosed forms
    ("<form " * (SAMPLE // 6), "http"),                                  # form tags without '>'
    ("<form>type=password" + "<input" * (SAMPLE // 6) + "</form>", "http"),
    ("<script" * (SAMPLE // 7), "https"),                                # mixed-content scan
    ("<script src=" * (SAMPLE // 12), "https"),
    ("node_modules/" * (SAMPLE // 13), "http"),                          # stack-trace pattern
])
def test_check_flow_worst_case_is_fast(body, scheme):
    _, dt = _timed(passive.check_flow, _flow(body, scheme))
    assert dt < LIMIT, f"{dt:.2f}s"


def test_check_flow_jwt_in_long_url_is_fast():
    _, dt = _timed(passive.check_flow, _flow("x", url="http://t.example/x?" + "eyJ" * (SAMPLE // 3)))
    assert dt < LIMIT, f"{dt:.2f}s"


def test_check_flow_still_finds_real_issues():
    page = ("<html><!-- TODO: remove debug account --><p>Contact .admin@example.com or sales@shop.co.uk</p>"
            '<form action="/login" method="post"><input name=u><input type="password" name=p></form>'
            "<form><input type=text></form>"
            "<pre>at handler (/srv/app/node_modules/express/lib/router/layer.js:95:5)</pre></html>")
    issues = passive.check_flow(_flow(page))
    t = _types(issues)
    assert {"interesting-comment", "email-disclosure", "cleartext-password", "password-autocomplete",
            "stack-trace"} <= t
    emails = [i["evidence"] for i in issues if i["type"] == "email-disclosure"]      # one issue per address
    assert emails == ["admin@example.com", "sales@shop.co.uk"]
    pw = next(i for i in issues if i["type"] == "password-autocomplete")
    assert pw["evidence"] == '<input type="password" name=p>'
    off = page.replace('type="password"', 'type="password" autocomplete="off"')
    assert "password-autocomplete" not in _types(passive.check_flow(_flow(off)))
    mixed = '<html><link rel=stylesheet href="https://ok/a.css"><script async src="http://cdn.example/x.js"></script>'
    m = [i for i in passive.check_flow(_flow(mixed, "https")) if i["type"] == "mixed-content"]
    assert m and m[0]["evidence"] == '<script async src="http://cdn.example/x.js'
    jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
    assert "jwt-none" in _types(passive.check_flow(_flow("x", url=f"http://t.example/x?token={jwt}")))


# -- Match & Replace: time-limited user patterns ----------------------------------------------------------
def _rules(*rs):
    return matchreplace.normalize_rules([{"type": t, "match": m, "replace": r, "regex": True} for t, m, r in rs])


def test_matchreplace_timeout_skips_only_that_rule(caplog):
    rules = _rules(("req_header", EVIL, "X"), ("req_header", r"^X-Test: (\w+)$", "X-Test: $1-ok"),
                   ("req_body", EVIL, "X"))
    body = EVIL_TEXT.encode()
    with caplog.at_level(logging.WARNING, logger="blackwall.matchreplace"):
        start, headers, new_body, changed = matchreplace.apply(
            rules, "req", "GET / HTTP/1.1", [("X-Test", "v"), ("Slow", EVIL_TEXT)], body)
    assert changed and headers == [("X-Test", "v-ok"), ("Slow", EVIL_TEXT)]
    assert new_body is body                       # the timed-out body rule left the body alone
    msgs = [r.getMessage() for r in caplog.records]
    assert any("not applied" in m and EVIL in m for m in msgs), msgs


def test_matchreplace_regex_still_works_and_long_text_is_not_truncated(monkeypatch, caplog):
    rules = _rules(("resp_body", r"sec(r)et", r"[\1]"))
    assert matchreplace.apply(rules, "resp", "HTTP/1.1 200 OK", [], b"a secret b")[2] == b"a [r] b"
    monkeypatch.setattr(payloads, "REGEX_MAX_TEXT", 100)
    monkeypatch.setattr(matchreplace, "REGEX_MAX_TEXT", 100)
    big = b"secret" + b"x" * 200
    with caplog.at_level(logging.WARNING, logger="blackwall.matchreplace"):
        _, _, out, changed = matchreplace.apply(rules, "resp", "HTTP/1.1 200 OK", [], big)
    assert out is big and not changed             # not applied, rather than cut at the limit
    assert any("longer than" in r.getMessage() for r in caplog.records)


# -- authz: enforce / CSRF patterns ---------------------------------------------------------------------
def test_timed_regex():
    rx = authz.TimedRegex(EVIL)
    assert rx.search(EVIL_TEXT) is None and rx.timeouts == 1
    assert authz.TimedRegex(r"(?i)denied").search("Access DENIED") and rx.pattern == EVIL
    with pytest.raises(Exception):
        authz.TimedRegex("(")
    csrf = authz.csrf_regex(["^a+(a+)+$", "x-token"])
    assert csrf.search("X-Token") and not csrf.search("Accept")
    assert csrf.search("a" * 40 + "!")              # timed out: counted as a CSRF name (stripped, never leaked)
    assert csrf.timeouts == 1
    assert authz.csrf_regex().search("X-CSRF-Token")


def test_authz_enforce_regex_timeout_is_visible():
    page = EVIL_TEXT + " account page with private data for the user"

    async def send(url, headers, body):
        return active.Resp(200, page, [("Content-Type", "text/html")], 0.0)

    job = {"enforce_regex": EVIL, "low_headers": [("Cookie", "s=low")], "unauth": False, "log": []}
    base = active.Base("GET", "http://t.example/account", [("Cookie", "s=high")], b"")
    reported = []
    row = asyncio.run(authz.test_request(job, base, send, lambda *a, **k: reported.append(a)))
    # the "denied" pattern never ran, so "bypassed" is not claimed and no finding is reported
    assert row["low"]["verdict"] == "unknown" and "timed out" in row["low"]["reason"]
    assert reported == []
    assert "enforce_regex timed out" in row["regex_timeout"]
    assert job["log"] and "enforce_regex timed out" in job["log"][-1]
