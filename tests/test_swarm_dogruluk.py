"""Correctness fixes: echo-proof differential, XSS only in markup, small boolean differences, authz near-misses.

Every case runs against a fake ``send``: no network.
"""
import asyncio
import html
import json
import random
import re
import string
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from blackwall import active, authz, proof


# -- proof: differential --------------------------------------------------------------------
def _diff_run(page, orig, trues, falses):
    rows = {}

    def mk(i, q):
        rows[i] = {"id": i, "method": "GET", "scheme": "http", "host": "127.0.0.1", "port": 80,
                   "url": "http://127.0.0.1/s?q=" + quote(q), "req_headers": "[]", "req_body": b""}
        return i
    o = mk(1, orig)
    ts = [mk(2 + n, v) for n, v in enumerate(trues)]
    fs = [mk(4 + n, v) for n, v in enumerate(falses)]

    def send(row, timeout):
        q = parse_qs(urlsplit(row["url"]).query)["q"][0]
        return {"status_code": 200, "resp_body": {"text": page(q), "base64": None},
                "resp_headers": [["Content-Type", "text/html"]], "duration_ms": 5, "id": None}
    return proof.run({"kind": "differential", "original_flow_id": o, "true_flow_ids": ts, "false_flow_ids": fs},
                     rows, send)


PAD = "<p>static page body</p>" * 60
TRUES, FALSES = ["a' AND 1=1", "a' AND 2=2"], ["a' AND 1=2", "a' AND 2=3"]


def test_html_escaped_echo_is_not_a_boolean_proof():
    for esc in (html.escape, lambda v: html.escape(v, quote=False), lambda v: html.escape(v).replace("&#x27;", "&#39;"),
                lambda v: json.dumps(v)[1:-1], lambda v: quote(v, safe="")):
        r = _diff_run(lambda q: "<html>You searched: " + esc(q) + PAD + "</html>", "a", TRUES, FALSES)
        assert not r["passed"] and "no difference" in r["reason"], r


def test_an_echo_that_only_makes_the_false_side_longer_is_not_proof():
    long_f = ["a' AND 1=2 AND 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'='y",
              "a' AND 2=3 AND 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'='y"]
    page = lambda q: "<html>You searched: " + html.escape(q) + "<p>body</p>" * 100 + "</html>"  # noqa: E731
    r = _diff_run(page, "a", TRUES, long_f)
    assert not r["passed"], r


def _false(q):
    """The target evaluates the AND conditions (= and the < / > of the engine's second probe)."""
    ops = {"=": lambda a, b: a == b, "<": lambda a, b: int(a) < int(b), ">": lambda a, b: int(a) > int(b)}
    return any(not ops[op](a, b) for a, op, b in re.findall(r"AND (\d+)\s*(=|<|>)\s*(\d+)", q))


def _vuln(q):
    """A real boolean bug that also echoes the (escaped) value: a false AND drops a small line."""
    line = "<div>Sorry, no access.</div>" if _false(q) else "<div>Welcome back, dear!</div>"
    return "<html>You searched: " + html.escape(q) + line + PAD + "</html>"


def test_real_boolean_with_an_escaped_echo_is_still_proven_by_content():
    r = _diff_run(_vuln, "a", TRUES, FALSES)
    assert r["passed"] and "content" in r["reason"], r


def test_real_boolean_with_a_length_gap_is_still_proven():
    def page(q):
        return "<html>" + html.escape(q) + ("no results" if _false(q) else PAD) + "</html>"
    r = _diff_run(page, "a", TRUES, FALSES)
    assert r["passed"] and "length" in r["reason"], r


def test_proof_markup_rule_is_shared_with_the_scanner():
    assert proof._is_html({"resp_headers": [["Content-Type", "application/xhtml+xml; charset=utf-8"]]})
    assert not proof._is_html({"resp_headers": [["Content-Type", "application/json"]]})
    assert not proof._is_html({"resp_headers": []})
    assert active.html_type("image/svg+xml") and not active.html_type("text/plain")


# -- active: fake target ---------------------------------------------------------------------
def _ctx(handler, url="http://t.example/p?q=x"):
    """A scan context like scan_request builds it, against ``handler(params) -> (status, ctype, text)``."""
    async def send(u, headers, body):
        params = {k: v[0] for k, v in parse_qs(urlsplit(u).query, keep_blank_values=True).items()}
        st, ct, text = handler(params)
        return active.Resp(st, text, [("Content-Type", ct)] if ct else [], 0.01)
    base = active.Base(method="GET", url=url, headers=[], body=b"")
    hits = []

    def report(itype, ip, payload, evidence, r, confidence="firm"):
        hits.append((itype, confidence, payload, evidence))
    b1, b2 = asyncio.run(send(url, [], b"")), asyncio.run(send(url, [], b""))
    c = active.Ctx(base=base, send=send, report=report, oast_new=lambda n: None, baseline=b1, baseline2=b2,
                   stable=active.similar(b1, b2))
    ip = active.insertion_points(base, ("query",))[0]
    return c, ip, hits


def _rand(n=32):
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


# -- active: XSS only where markup runs -------------------------------------------------------
def _xss_hits(ctype):
    c, ip, hits = _ctx(lambda p: (200, ctype, "<p>you searched: " + p.get("q", "") + "</p>"))
    asyncio.run(active.check_xss(c, ip))
    return [h for h in hits if h[0] == "xss"]


def test_xss_echo_in_json_or_plain_text_is_no_finding():
    for ct in ("application/json", "text/plain; charset=utf-8", "image/png"):
        assert _xss_hits(ct) == [], ct


def test_xss_in_markup_is_still_found():
    for ct in ("text/html; charset=utf-8", "application/xhtml+xml", "image/svg+xml", ""):   # "": browser may sniff
        h = _xss_hits(ct)
        assert h and h[0][1] == "firm", ct


# -- active: boolean SQLi / NoSQLi with a small difference --------------------------------------
LOREM = "<div class=blog>" + "lorem ipsum dolor sit amet " * 200 + "</div>"


def _sqli_page(extra=lambda: "", pad=LOREM, at_end=False):
    def h(p):
        tid = p.get("q", "")
        m = re.fullmatch(r"x(?:' AND '(\w+)'='(\w+))?", tid)
        ok = tid == "x" or bool(m and m.group(1) == m.group(2))
        banner = "<div>Welcome back!</div>" if ok else ""
        body = pad + banner if at_end else banner + pad
        return 200, "text/html", "<html><body>" + extra() + body + "</body></html>"
    return h


def _sqli(handler):
    c, ip, hits = _ctx(handler)
    asyncio.run(active.check_sqli(c, ip))
    return [h for h in hits if h[0] == "sqli"]


def test_boolean_sqli_small_banner_on_a_large_page_is_found():
    h = _sqli(_sqli_page())
    assert h and h[0][1] == "firm" and "boolean-based" in h[0][3]


def test_boolean_sqli_difference_past_8000_characters_is_found():
    h = _sqli(_sqli_page(pad="<p>" + "y " * 6000 + "</p>", at_end=True))
    assert h and "boolean-based" in h[0][3]


def test_boolean_sqli_on_a_page_with_csrf_token_and_time_is_found():
    extra = lambda: f"<input name=csrf value={_rand()}><span>{random.randint(10**9, 10**10)}</span>"  # noqa: E731
    h = _sqli(_sqli_page(extra))
    assert h and "boolean-based" in h[0][3]


def test_boolean_sqli_is_found_when_a_csrf_token_has_no_digit():
    """A random alphanumeric token without any digit (about 1 in 280 for 32 characters) is still a token: before,
    one such response made the baselines differ after masking and the small banner difference was missed."""
    n = iter(range(10**6))
    letters = lambda: "".join(random.choice(string.ascii_letters) for _ in range(31)) + "Ab"  # noqa: E731
    extra = lambda: f"<input name=csrf value={letters() if next(n) == 0 else _rand()}>"  # noqa: E731
    h = _sqli(_sqli_page(extra))
    assert h and "boolean-based" in h[0][3]
    tok = "pIPEnLCGiFJfWOQgUQudDfZFUWdGvIkg"
    assert active.mask_dynamic(f"value={tok}>") == "value=\x00>"
    assert active.mask_dynamic("<p>internationalization</p>") == "<p>internationalization</p>"   # a long word stays


def test_no_sqli_on_a_dynamic_page_without_the_bug():
    extra = lambda: f"<input name=csrf value={_rand()}><span>{random.randint(10**9, 10**10)}</span>"  # noqa: E731
    page = lambda p: (200, "text/html", "<html>" + extra() + "you searched: " + html.escape(p.get("q", ""))  # noqa: E731
                      + LOREM + "</html>")
    assert _sqli(page) == []


def test_no_sqli_on_a_page_with_random_unmasked_noise():
    words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]
    page = lambda p: (200, "text/html", "<html><p>tip: " + random.choice(words) + "</p>" + LOREM + "</html>")  # noqa: E731
    for _ in range(5):
        assert _sqli(page) == []


TIPS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]


@pytest.fixture
def seeded():
    state = random.getstate()
    random.seed(20261222)
    yield
    random.setstate(state)


def _hits(check, page, n, url="http://t.example/p?q=x"):
    """How many of ``n`` scans of ``page(value) -> html`` report something."""
    hits = 0
    for _ in range(n):
        c, ip, got = _ctx(lambda p: (200, "text/html", page(p.get("q", ""))), url)
        asyncio.run(check(c, ip))
        hits += bool(got)
    return hits


SHORT = "<div>" + "lorem ipsum dolor sit amet " * 12 + "</div>"


@pytest.mark.parametrize("words", [2, 6])
@pytest.mark.parametrize("value", ["x", "7"])
def test_a_page_that_changes_by_chance_is_no_boolean_injection(seeded, words, value):
    """Two equal baselines made such a page look stable: with one of k words picked at random, all the answers of a
    boolean check then fell into place in (k - 1) / k**5 of the scans (1 in 32 for two words, 1 in 1555 for six)."""
    page = lambda q: "<html><p>tip: " + random.choice(TIPS[:words]) + "</p>" + SHORT + "</html>"  # noqa: E731
    n = 300 if words == 2 else 3000
    assert _hits(active.check_sqli, page, n, f"http://t.example/p?q={value}") == 0


def test_a_page_that_changes_by_chance_is_no_boolean_nosqli(seeded):
    page = lambda q: "<html><p>tip: " + random.choice(TIPS[:2]) + "</p>" + SHORT + "</html>"  # noqa: E731
    assert _hits(active.check_nosqli, page, 300) == 0


def test_a_page_that_takes_turns_is_no_boolean_injection():
    """Two servers behind a balancer: true and false conditions were sent in turns too."""
    turn = iter(range(10**6))
    def page(q):
        n = next(turn)
        return f"<html><p>{'alpha' if n < 2 or n % 2 else 'bravo'}</p>" + SHORT + "</html>"
    assert _hits(active.check_sqli, page, 1) == 0


def _true(q):
    m = re.fullmatch(r"x(?:' (?:AND|&&) '(\w+)'==?'(\w+))?", q)
    return bool(m) and m.group(1) == m.group(2)


ROWS = "<ul>" + "".join(f"<li>product {i} on sale</li>" for i in range(40)) + "</ul>"


@pytest.mark.parametrize("check", [active.check_sqli, active.check_nosqli])
def test_a_real_boolean_injection_on_a_changing_page_is_kept(seeded, monkeypatch, check):
    """Every hit of the first round on a vulnerable page survives the repeats, however the page changes. An answer
    with another tip is neither page of the hit, so few answers may count: the hit is then tentative."""
    first = []
    repeats = active._bool_repeats

    async def spy(*a):
        got = await repeats(*a)
        first.append(got)
        return got
    monkeypatch.setattr(active, "_bool_repeats", spy)
    tip = lambda k: random.choice(TIPS[:k])  # noqa: E731
    pages = [
        lambda q: f"<html><p>tip: {tip(2)}</p>" + (ROWS if _true(q) else "") + SHORT + "</html>",
        lambda q: f"<html><p>tip: {tip(6)}</p>" + (ROWS if _true(q) else "") + SHORT + "</html>",
        lambda q: f"<html><p>tip: {tip(2)}</p>" + ("<b>Welcome back</b>" if _true(q) else "") + SHORT + "</html>",
        lambda q: f"<html><p>{'Welcome' if _true(q) else 'Denied'} {tip(2)}</p>" + SHORT + "</html>",
        lambda q: f"<html><p>tip: {tip(2)}</p>" + "<i>row</i>" * (3 if _true(q) else 2) + SHORT + "</html>",
    ]
    for page in pages:
        first.clear()
        _hits(check, page, 60)
        assert first and None not in first, (pages.index(page), first)


def test_a_boolean_hit_that_cannot_be_repeated_is_a_candidate():
    """The rate limit starts right after the first round: the hit is kept, but says it was not repeated."""
    n = iter(range(10**6))
    vuln = _sqli_page()
    h = _sqli(lambda p: vuln(p) if next(n) < 9 else (429, "text/html", "slow down"))
    assert h and h[0][1] == "tentative" and "some repeats gave an unclear or a contrary answer" in h[0][3]


def _answers(check, at, stray, page=None):
    """The confidences ``check`` reports on a stable vulnerable page whose request ``n`` gets ``stray`` when ``at(n)``."""
    n = iter(range(1, 10**6))
    page = page or (lambda q: "<html>" + ("<b>Welcome back</b>" if _true(q) else "") + SHORT + "</html>")
    c, ip, got = _ctx(lambda p: stray if at(next(n)) else (200, "text/html", page(p.get("q", ""))))
    asyncio.run(check(c, ip))
    return [h[1] for h in got]


@pytest.mark.parametrize("check", [active.check_sqli, active.check_nosqli])
@pytest.mark.parametrize("stray", [(403, "text/html", "<h1>blocked</h1>"), (302, "text/html", ""),
                                   (200, "text/html", "<h1>blocked</h1>")])
def test_a_block_or_a_login_redirect_during_the_repeats_keeps_the_hit(check, stray):
    first = 9 if check is active.check_sqli else 12                  # requests before the first repeat
    assert _answers(check, lambda n: n > first, stray) == ["tentative"]
    assert _answers(check, lambda n: n > first + 5, stray) == ["tentative"]
    assert _answers(check, lambda n: n > first + 12, stray) == ["firm"]


def test_one_stray_500_during_the_repeats_does_not_matter():
    text_when_false = lambda q: "<html>" + ("" if _true(q) else "<b>No results</b>") + SHORT + "</html>"  # noqa: E731
    for page in (None, text_when_false):
        for i in range(10, 26):
            assert _answers(active.check_sqli, lambda n: n == i, (500, "text/html", "oops"), page) == ["firm"], i


@pytest.mark.parametrize("check", [active.check_sqli, active.check_nosqli])
def test_a_stray_500_on_a_page_that_answers_500_when_false_keeps_the_hit(check):
    """The stray answer looks exactly like a false condition: one or two of 16 do not drop the hit."""
    first = 9 if check is active.check_sqli else 12
    fail = (500, "text/html", "oops")

    def confidences(strays):
        n = iter(range(1, 10**6))
        def page(p):
            i = next(n)
            return fail if i - first in strays or i > first - 4 and not _true(p.get("q", "")) \
                else (200, "text/html", "<html>" + SHORT + "</html>")
        c, ip, got = _ctx(page)
        asyncio.run(check(c, ip))
        return [h[1] for h in got]
    trues = [i for i, cond in enumerate(active._REPEAT_ORDER, 1) if cond]
    for i in range(1, 17):
        assert confidences({i}) == (["tentative"] if i in trues else ["firm"]), i
    assert confidences(set(trues[:2])) == ["tentative"]
    assert confidences(set(trues[:4])) == []            # the page fails by itself


def test_no_sqli_on_an_escaped_echo_page():
    page = lambda p: (200, "text/html", "<html>you searched: " + html.escape(p.get("q", "")) + LOREM + "</html>")  # noqa: E731
    assert _sqli(page) == []


def test_boolean_nosqli_small_banner_is_found():
    def h(p):
        q = p.get("q", "")
        m = re.fullmatch(r"x(?:' && '(\w+)'=='(\w+))?", q)
        ok = q == "x" or bool(m and m.group(1) == m.group(2))
        return 200, "text/html", "<html>" + ("<div>Welcome back!</div>" if ok else "") + LOREM + "</html>"
    c, ip, hits = _ctx(h)
    asyncio.run(active.check_nosqli(c, ip))
    assert hits and hits[0][0] == "nosqli" and "boolean JS (&&)" in hits[0][3]


def test_similar_is_unchanged_for_other_checks():
    a = active.Resp(200, "<html><div>Welcome back!</div>" + LOREM + "</html>", [], 0.0)
    b = active.Resp(200, "<html>" + LOREM + "</html>", [], 0.0)
    assert active.similar(a, b)            # the loose comparison other checks rely on


# -- authz: nearly the same is not a bypass ------------------------------------------------------
HEAD = "<html><body><h1>Account</h1>" + "<p>Site navigation and footer text. </p>" * 120
ADMIN = ("<table><tr><td>carlos</td><td><a href='/admin/delete?username=carlos'>Delete</a></td></tr>"
         "<tr><td>wiener</td><td><a href='/admin/delete?username=wiener'>Delete</a></td></tr></table>")


def _resp(text):
    return active.Resp(200, text, [("Content-Type", "text/html")], 0.0)


def test_authz_missing_admin_block_is_not_bypassed():
    v, why = authz.judge(_resp(HEAD + ADMIN + "</body></html>"), _resp(HEAD + "</body></html>"), None)
    assert v == "unknown" and "missing" in why


def test_authz_same_page_is_still_bypassed():
    page = HEAD + ADMIN + "</body></html>"
    assert authz.judge(_resp(page), _resp(page), None)[0] == "bypassed"
    # only dynamic values differ (CSRF token, timestamp): still the same page
    dyn = lambda: (f"<input name=csrf value={_rand()}><span>generated {random.randint(10**9, 10**10)}</span>"  # noqa: E731
                   + page)
    assert authz.judge(_resp(dyn()), _resp(dyn()), None)[0] == "bypassed"
