"""Active scanner: LDAP and XPath injection.

The vulnerable targets really evaluate what they are sent: LDAP filters with ldap3's own parser and mock directory
(ldap3 comes with mitmproxy), XPath predicates with the small evaluator below, SQL with sqlite. Most cases run the
whole scan of one request against a fake ``send``; two go through the API and a local HTTP server.
"""
import asyncio
import difflib
import fnmatch
import html
import json
import random
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest
from ldap3 import MOCK_SYNC, OFFLINE_SLAPD_2_4, Connection, Server
from ldap3.core.exceptions import LDAPException

from blackwall import active, h1report, passive
from test_scanner_active import _issues, _scan
from test_scanner_nosql_sspp_csti import _req

USERS = [("alice", "s3cret", "Alice Reed", "1001"), ("bob", "hunter2", "Bob Stone", "1002"),
         ("carol", "x1y2", "Carol Vane", "1003")]
FILL = "<div>" + "lorem ipsum dolor sit amet " * 12 + "</div>"
ALL = ["sqli", "nosqli", "ldapi", "xpathi"]


# -- targets that evaluate --------------------------------------------------------------------------
@pytest.fixture(scope="module")
def ldap():
    c = Connection(Server("mock", get_info=OFFLINE_SLAPD_2_4), client_strategy=MOCK_SYNC, user="cn=a,o=t", password="p")
    c.strategy.add_entry("cn=a,o=t", {"objectClass": ["person"], "cn": "a", "sn": "a", "userPassword": "p"})
    for uid, pw, cn, _ in USERS:
        c.strategy.add_entry(f"uid={uid},o=t", {"objectClass": ["inetOrgPerson"], "uid": uid, "userPassword": pw,
                                                "cn": cn, "sn": cn.split()[1]})
    c.bind()

    def search(flt):
        c.search("o=t", flt, attributes=["uid"])
        return sorted(e.entry_dn.split(",")[0][4:] for e in c.entries if e.entry_dn.startswith("uid="))
    return search


class XPathError(Exception):
    pass


_XTOK = re.compile(r"""\s*('[^']*'|"[^"]*"|\d+|[A-Za-z_][\w-]*|[(),=])""")


def xpath(pred, row):
    """The XPath 1.0 predicate ``pred`` on ``row``: or, and, =, literals, numbers, child names and four functions.
    Keywords are lower case and a quote inside a literal is an error, as in XPath 1.0."""
    toks, i = [], 0
    while pred[i:].strip():
        m = _XTOK.match(pred, i)
        if not m:
            raise XPathError("Invalid expression")
        toks.append(m.group(1))
        i = m.end()

    def take(want=None):
        if not toks or want and toks[0] != want:
            raise XPathError("Invalid predicate")
        return toks.pop(0)

    def text(v):
        return str(v).lower() if isinstance(v, bool) else str(v)

    def primary():
        t = take()
        if t == "(":
            v = either()
            take(")")
            return v
        if t[0] in "'\"":
            return t[1:-1]
        if t.isdigit():
            return int(t)
        if toks and toks[0] == "(":
            take("(")
            args = [either()]
            while toks and toks[0] == ",":
                take(",")
                args.append(either())
            take(")")
            fn = {("contains", 2): lambda a, b: text(b) in text(a), ("string-length", 1): lambda a: len(text(a)),
                  ("starts-with", 2): lambda a, b: text(a).startswith(text(b)), ("not", 1): lambda a: not a}
            if (t, len(args)) not in fn:
                raise XPathError("Unregistered function")
            return fn[t, len(args)](*args)
        if not re.match(r"[A-Za-z_]", t):
            raise XPathError("Invalid expression")
        return row.get(t, "")

    def equal():
        v = primary()
        while toks and toks[0] == "=":
            take()
            w = primary()
            v = text(v) == text(w)
        return v

    def both():
        v = equal()
        while toks and toks[0] == "and":
            take()
            w = equal()
            v = bool(v) and bool(w)
        return v

    def either():
        v = both()
        while toks and toks[0] == "or":
            take()
            w = both()
            v = bool(v) or bool(w)
        return v
    out = either()
    if toks:
        raise XPathError("Invalid expression")
    return bool(out)


def xsearch(pred):
    return [u[0] for u in USERS if xpath(pred, dict(zip(("name", "pass", "full", "id"), u)))]


def test_the_test_evaluator_agrees_with_libxml2():
    etree = pytest.importorskip("lxml.etree")
    doc = etree.XML("<d>" + "".join(f"<u><name>{a}</name><pass>{b}</pass><full>{c}</full><id>{d}</id></u>"
                                    for a, b, c, d in USERS) + "</d>")
    for t in (True, False):
        for n in (0, 1):
            cond = active._xpath_condition(t, n)
            for p in (f"name='alice' and {cond} and 'a'='a'", f"name='x' or {cond} or 'a'='b'", f"id=1001 and {cond}",
                      f"contains(full,'zz') or {cond} or contains('a','b')", "name='alice''", "name='a' AND 1=1"):
                try:
                    want = [x.findtext("name") for x in doc.xpath(f"//u[{p}]")]
                except etree.XPathError:
                    want = "error"
                try:
                    got = xsearch(p)
                except XPathError:
                    got = "error"
                assert got == want, p


# -- the harness ---------------------------------------------------------------------------------
def scan(page, url="http://t.example/p?q=alice", checks=ALL):
    """One whole scan of ``url``; ``page(params) -> (status, text)``. (reports, values sent)"""
    sent, hits = [], []
    names = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]

    async def send(u, headers, body):
        # q[$ne]=x is no q: the page then sees an empty one
        params = dict.fromkeys(names, "") | dict(parse_qsl(urlsplit(u).query, keep_blank_values=True))
        sent.append(params)
        st, text = page(params)
        return active.Resp(st, text, [("Content-Type", "text/html")], 0.01)

    def report(itype, ip, payload, evidence, r, confidence="firm"):
        hits.append((itype, confidence, payload, evidence))
    job = {"log": [], "sleep_s": 5, "time_checks": False, "insertion_points": ["query"], "checks": checks,
           "concurrency": 1, "state": "running", "points_total": 0, "points_done": 0}
    asyncio.run(active.scan_request(job, active.Base("GET", url, [], b""), send, report, lambda n: None))
    assert job["points_done"] == job["points_total"] and not [x for x in job["log"] if "Error" in x], job["log"]
    return hits, sent


def listing(rows, q=""):
    return 200, f"<h1>Results for {html.escape(q)}</h1><ul>" + "".join(f"<li>{r}</li>" for r in rows) + "</ul>" + FILL


def ldap_page(search, flt, on_error):
    def page(p):
        try:
            return listing(search(flt.format(**p)), p["q"])
        except LDAPException as exc:
            return on_error(exc)
    return page


SILENT = lambda exc: listing([])  # noqa: E731
GENERIC = lambda exc: (500, "<h1>Something went wrong</h1>")  # noqa: E731
LOUD = lambda exc: (500, f"<pre>{type(exc).__module__}.{type(exc).__name__}: {html.escape(str(exc))}</pre>")  # noqa: E731


@pytest.fixture(autouse=True)
def seeded():
    state = random.getstate()
    random.seed(20261223)
    yield
    random.setstate(state)


# -- catalog -------------------------------------------------------------------------------------
def test_types_are_registered_everywhere():
    for t, cwe in (("ldapi", 90), ("xpathi", 643)):
        assert t in passive.CATALOG and t in active.CHECKS and t in active.CHECK_FUNCS
        assert h1report.CWE[t][0] == cwe and h1report._IMPACT_KEY[t] in h1report.IMPACT
        assert passive.CATALOG[t]["sev"] == "high" and all(len(passive.CATALOG[t][k]) == 2 for k in ("name", "desc", "fix"))


# -- LDAP: found -----------------------------------------------------------------------------------
@pytest.mark.parametrize("flt", ["(uid={q})", "(&(objectClass=inetOrgPerson)(uid={q}))", "(|(uid={q})(cn={q}))",
                                 "(cn=*{q}*)", "(&(objectClass=person)(|(uid={q})(sn={q})))"])
def test_ldap_error_text(ldap, flt):
    hits, _ = scan(ldap_page(ldap, flt, LOUD))
    assert [h[:2] for h in hits] == [("ldapi", "firm")] and "error-based" in hits[0][3]


@pytest.mark.parametrize("on_error", [SILENT, GENERIC])
@pytest.mark.parametrize("flt,q", [
    ("(uid={q})", "alice"), ("(&(objectClass=inetOrgPerson)(uid={q}))", "alice"), ("(|(uid={q})(sn={q}))", "alice"),
    ("(cn=*{q}*)", "alice"), ("(uid={q})", "bob"), ("(uid={q})", "ab"), ("(cn={q})", "Alice Reed"),                                       # the value finds something
    ("(uid={q})", "nobody"), ("(&(objectClass=inetOrgPerson)(uid={q}))", "nobody"),              # it finds nothing
    ("(|(uid={q})(sn={q}))", "nobody"), ("(uid={q})", ""), ("(cn=*{q}*)", "nobody")])
def test_ldap_boolean(ldap, flt, q, on_error):
    hits, _ = scan(ldap_page(ldap, flt, on_error), f"http://t.example/p?q={q}")
    assert [h[:2] for h in hits] == [("ldapi", "firm")] and "boolean-based" in hits[0][3], hits


def test_ldap_login_bypass(ldap):
    def page(p):
        try:
            who = ldap(f"(&(uid={p['user']})(userPassword={p['q']}))")
        except LDAPException:
            who = []
        return (200, f"Welcome {who[0]}" + FILL) if who else (200, "Login failed" + FILL)
    hits, _ = scan(page, "http://t.example/p?user=alice&q=wrong")
    assert ("ldapi", "firm") in [h[:2] for h in hits] and {h[0] for h in hits} == {"ldapi"}


# -- LDAP: not found ------------------------------------------------------------------------------
def _escape(v):
    return re.sub(r"[\\*()\0]", lambda m: f"\\{ord(m.group()):02x}", v)


@pytest.mark.parametrize("q", ["alice", "nobody", "", "7"])
@pytest.mark.parametrize("flt", ["(uid={q})", "(|(uid={q})(sn={q}))", "(cn=*{q}*)"])
def test_an_escaped_ldap_filter_is_clean(ldap, flt, q):
    inner = ldap_page(ldap, flt, SILENT)
    page = lambda p: inner({"q": _escape(p["q"])})  # noqa: E731
    assert scan(page, f"http://t.example/p?q={q}")[0] == []


@pytest.mark.parametrize("q", ["alice", "nobody"])
def test_a_filter_that_only_lets_the_backslash_through_is_no_injection(ldap, q):
    """Hex escapes are decoded, but nothing gets out of the value: (, ) and * are escaped."""
    inner = ldap_page(ldap, "(uid={q})", SILENT)
    page = lambda p: inner({"q": re.sub(r"[*()]", lambda m: f"\\{ord(m.group()):02x}", p["q"])})  # noqa: E731
    assert scan(page, f"http://t.example/p?q={q}")[0] == []


# -- XPath: found ---------------------------------------------------------------------------------
def xpath_page(pred, on_error):
    def page(p):
        try:
            return listing(xsearch(pred.format(**p)), p["q"])
        except XPathError as exc:
            return on_error(exc)
    return page


XPATHS = [("name='{q}'", "alice"), ("name='{q}'", "nobody"), ("name='{q}' and pass='nope'", "alice"),
          ("name='alice' and pass='{q}'", "wrong"), ("name='{q}' and pass='nope'", "1001"),
          ('contains(full,"{q}")', "Reed"), ('contains(full,"{q}")', "nobody"), ("starts-with(name,'{q}')", "al"),
          ('(name="{q}") and pass=\'nope\'', "alice"), ("contains(full,'{q}')", "Reed"), ("contains(full,'{q}')", "nobody"),
          ('name="{q}"', "alice"), ('name="{q}"', "nobody"), ("id={q}", "1001"), ("id={q}", "9")]


@pytest.mark.parametrize("on_error", [SILENT, GENERIC])
@pytest.mark.parametrize("pred,q", XPATHS)
def test_xpath_boolean(pred, q, on_error):
    hits, _ = scan(xpath_page(pred, on_error), f"http://t.example/p?q={q}")
    assert [h[:2] for h in hits] == [("xpathi", "firm")] and "boolean-based" in hits[0][3], hits


@pytest.mark.parametrize("pred,q", [("name='{q}'", "alice"), ('name="{q}"', "alice"), ("contains(full,'{q}')", "Reed"),
                                    ("contains(full,'{q}')", "Bob"), ('contains(full,"{q}")', "Reed"), ("id={q}", "1001"),
                                    ("starts-with(name,'{q}')", "al"), ('name="alice" and pass="{q}"', "s3cret")])
@pytest.mark.parametrize("show", [lambda r: "Found" if r else "No such user", lambda r: r[0] if r else "none"])
def test_xpath_boolean_when_the_page_shows_only_a_match(pred, q, show):
    """The value finds something: "or" changes nothing there, "and" in the right form does."""
    def page(p):
        try:
            return 200, show(xsearch(pred.format(**p))) + FILL
        except XPathError:
            return 200, show([]) + FILL
    hits, _ = scan(page, f"http://t.example/p?q={q}")
    assert [h[:2] for h in hits] == [("xpathi", "firm")], hits


@pytest.mark.parametrize("text", [
    "Nokogiri::XML::XPath::SyntaxError: ERROR: Invalid expression: //u[name='a'']",
    "javax.xml.transform.TransformerException: misquoted literal... expected single quote!",
    "javax.xml.xpath.XPathExpressionException: javax.xml.transform.TransformerException: misquoted literal",
    "Warning: SimpleXMLElement::xpath(): Invalid expression in /var/www/a.php on line 3",
    "Warning: DOMXPath::query(): Invalid predicate", "lxml.etree.XPathEvalError: Invalid predicate",
    "System.Xml.XPath.XPathException: This is an unclosed string.", "SyntaxError: invalid predicate"])
def test_xpath_error_text(text):
    hits, _ = scan(xpath_page("name='{q}'", lambda exc: (500, f"<pre>{text}</pre>")))
    assert [h[:2] for h in hits] == [("xpathi", "firm")] and "error-based" in hits[0][3], hits


def test_xpath_with_a_doubled_quote_as_escape_is_not_a_sql_candidate_too():
    """XPath 2.0 reads '' as a quote, as SQL does: quote parity alone cannot tell them apart."""
    page = xpath_page("name='{q}'", GENERIC)
    two = lambda p: page({"q": p["q"].replace("''", "")})  # noqa: E731
    assert {h[0] for h in scan(two, checks=["sqli"])[0]} == {"sqli"}
    assert {h[0] for h in scan(two)[0]} == {"xpathi"}


def test_an_unnamed_xpath_error_is_not_a_sql_candidate():
    page = lambda p: (500, "Error: XPath parse error") if p["q"].count("'") % 2 else listing(["one"])  # noqa: E731
    assert scan(page)[0] == []


@pytest.mark.parametrize("menu", ["XPath tutorial | SQL tutorial", "javax.xml.xpath.XPathExpressionException explained"])
def test_a_page_that_always_names_xpath_keeps_its_sql_and_nosql_candidates(menu):
    def page(text):
        return lambda p: (500, menu + text) if p["q"].count("'") % 2 else listing(["one", menu])
    assert [h[:2] for h in scan(page("oops"), checks=["sqli"])[0]] == [("sqli", "tentative")]
    assert ("nosqli", "tentative") in [h[:2] for h in scan(page("SyntaxError: unterminated string literal"), checks=["nosqli"])[0]]
    assert scan(page("lxml.etree.XPathEvalError: Invalid predicate"), checks=["sqli"])[0] == []


@pytest.mark.parametrize("text,proof", [
    ("ldap.FILTER_ERROR: {'result': -7, 'desc': 'Bad search filter', 'ctrls': []}", True),
    ("{&#x27;result&#x27;: -7, &#x27;desc&#x27;: &#x27;Bad search filter&#x27;}", True),
    ("Warning: ldap_search(): Search: Bad search filter in /var/www/a.php", True),
    ("ldap_search_ext: Bad search filter (-7)", True),
    ('LDAP Result Code 201 "Filter Compile Error": ldap: finished compiling filter with extra at end', True),
    ("The (&(uid=a() search filter is invalid.", True),
    ("System.DirectoryServices.Protocols.LdapException: The search filter is invalid.", True),
    ("javax.naming.directory.InvalidSearchFilterException: Unbalanced parenthesis", True),
    ("Bad search filter", False), ("Your search filter is invalid: brackets are not allowed.", False),
    ("The search filter is invalid", False), ('{"error":{"code":"FILTER_ERROR","message":"unexpected token"}}', False)])
def test_only_a_text_that_names_the_ldap_library_is_proof(text, proof):
    page = lambda p: (400, f"<p>{text}</p>") if re.search(r"[()\\]", p["q"]) else listing(["one"])  # noqa: E731
    for q in ("alice", "nobody", "7", ""):
        assert [h[:2] for h in scan(page, f"http://t.example/p?q={q}")[0]] == ([("ldapi", "firm")] if proof else [])


# -- neither -------------------------------------------------------------------------------------
def _sql(where, on_error):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE u (name, pass, full, id INTEGER)")
    db.executemany("INSERT INTO u VALUES (?,?,?,?)", USERS)

    def page(p):
        try:
            return listing([r[0] for r in db.execute("SELECT name FROM u WHERE " + where.format(**p))], p["q"])
        except (sqlite3.Error, sqlite3.Warning) as exc:
            return on_error(exc)
    return page


@pytest.mark.parametrize("on_error", [SILENT, GENERIC, LOUD])
@pytest.mark.parametrize("where,q", [("name='{q}'", "alice"), ("name='{q}'", "nobody"), ("full LIKE '%{q}%'", "Reed"),
                                     ("(name='{q}')", "alice"), ("id={q}", "1001"), ("id={q}", "9")])
def test_sql_injection_is_only_sql_injection(where, q, on_error):
    hits, _ = scan(_sql(where, on_error), f"http://t.example/p?q={q}")
    assert {h[0] for h in hits} <= {"sqli"}
    assert hits or q in ("nobody", "9") or "LIKE" in where


def test_the_mysql_xpath_error_is_sql_injection():
    text = "SQLSTATE[HY000]: General error: 1105 XPATH syntax error: '~5.7'"
    hits, _ = scan(lambda p: (500, text) if "'" in p["q"] else listing([]))
    assert {h[0] for h in hits} == {"sqli"}
    assert not active.XPATH_ERRORS.search("XPATH syntax error: '~5.7'")


def _glob(p):
    pat = p["q"].lower() if "*" in p["q"] else f"*{p['q'].lower()}*"
    return listing([r for r in ("alice 65", "bob 45", "eve 65 45") if fnmatch.fnmatchcase(r, pat)], p["q"])


def _glob_backslash(p):
    return _glob({"q": p["q"].replace("\\", "")})


def _words(p):
    items = ["set of 3", "set of 4", "set of 5 a", "b 6", "string", "length 2", "cn", "and"]
    ws = re.findall(r"\w+", p["q"].lower())
    return listing([i for i in items if set(ws) & set(i.split())], p["q"])


def _waf(rx, status=403):
    return lambda p: (status, "<h1>Request blocked</h1>") if re.search(rx, p["q"]) else listing(["one", "two"], p["q"])


def _max(n, status, ok=lambda p: (200, "<p>Login failed</p>" + FILL)):
    return lambda p: (status, f"<p>Too long (max {n})</p>" + FILL) if len(p["q"]) > n else ok(p)


def _score(n):
    """A WAF that counts: more than ``n`` special characters are blocked."""
    return lambda p: (403, "blocked") if len(re.findall(r"[\\*'\"()&|=;<>]", p["q"])) > n else listing(["one"])


def _regex_search(p):
    """* is .* and \\NN an octal escape, as in a JS or PCRE regex."""
    rx = re.sub(r"\\([0-7]{2})", lambda m: re.escape(chr(int(m[1], 8))), p["q"].replace("*", ".*"))
    try:
        return listing([r for r in ("shoes 15% off", "hat", "bag") if p["q"] and re.search(rx, r)])
    except re.error:
        return listing([])


PAGES = {
    **{f"at most {n} characters, {st}": _max(n, st) for n in (4, 8, 12, 16, 20, 24, 30, 50) for st in (200, 400)},
    **{f"at most {n} characters, search": _max(n, 200, lambda p: PAGES["exact search"](p)) for n in (4, 8, 12, 16, 20, 24)},
    **{f"WAF: more than {n} special characters": _score(n) for n in range(11)},
    "password strength": lambda p: (200, "weak" if len(p["q"]) < 18 else "strong"),
    "wildcard search as a regex": _regex_search,
    "ignores the value": lambda p: listing(["one"]),
    "reflects": lambda p: listing([], p["q"]),
    "reflects raw": lambda p: (200, f"<p>{p['q']}</p><input value=\"{p['q']}\">" + FILL),
    "500 on a quote": lambda p: (500, "oops") if re.search("['\"]", p["q"]) else listing(["one"], p["q"]),
    "500 on odd quotes": lambda p: (500, "oops") if p["q"].count("'") % 2 else listing(["one"], p["q"]),
    "500 on any odd character": lambda p: (500, "oops") if re.search(r"\W", p["q"]) else listing(["one"], p["q"]),
    "plain search": lambda p: listing([u[0] for u in USERS if p["q"].lower() in " ".join(u).lower()], p["q"]),
    "exact search": lambda p: listing([u[0] for u in USERS if p["q"] == u[0]], p["q"]),
    "word search": _words, "wildcard search": _glob, "wildcard search, backslash dropped": _glob_backslash,
    "regex error": lambda p: (500, "re.error: unbalanced parenthesis at position 5") if "(" in p["q"] else listing([]),
    "WAF: quotes": _waf("['\"]"), "WAF: parentheses": _waf(r"[()]"), "WAF: |": _waf(r"\|"), "WAF: &": _waf("&"),
    "WAF: star": _waf(r"\*"), "WAF: backslash": _waf(r"\\"), "WAF: or": _waf(r"\bor\b"), "WAF: (|": _waf(r"\(\|", 200),
    "WAF: LDAP": _waf(r"\)\s*\([&|!]"), "WAF: =3": _waf(r"=\s*3"), "WAF: hex": _waf(r"\\[0-9a-f]{2}"),
    "LDAP documentation": lambda p: (200, "InvalidSearchFilterException, XPathExpressionException: see the manual" + FILL),
}


@pytest.mark.parametrize("name", PAGES)
@pytest.mark.parametrize("q", ["alice", "nobody", "7", ""])
def test_other_pages_are_clean(name, q):
    for seed in range(5):
        random.seed(seed)
        hits, _ = scan(PAGES[name], f"http://t.example/p?q={q}", ["ldapi", "xpathi"])
        assert hits == [], (seed, hits)


@pytest.mark.parametrize("words", [2, 6])
def test_a_page_that_changes_by_chance_is_clean(words):
    tips = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"][:words]
    page = lambda p: (200, f"<p>tip: {random.choice(tips)}</p>" + FILL)  # noqa: E731
    assert not any(scan(page, f"http://t.example/p?q={q}", ["ldapi", "xpathi"])[0] for q in ("x", "7", "") for _ in range(200))


def test_a_page_with_random_content_or_random_errors_is_clean():
    noise = lambda p: (200, "".join(random.choice("abcdefgh <>") for _ in range(400)))  # noqa: E731
    flaky = lambda p: (500, "oops") if random.random() < 0.3 else listing(["one"])  # noqa: E731
    texts = lambda p: (500, "Bad search filter XPathException") if random.random() < 0.3 else listing(["one"])  # noqa: E731
    for page, most in ((noise, 0), (flaky, 0), (texts, 3)):
        # the last page shows both libraries' error texts at random: eight answers in a row have to fit
        assert sum(bool(scan(page, checks=["ldapi", "xpathi"])[0]) for _ in range(200)) <= most


@pytest.mark.parametrize("weights", [(1, 1), (1, 1, 1), (9, 1)])
@pytest.mark.parametrize("q", ["bob", "1001", "7", ""])
def test_a_page_that_picks_its_text_once_per_value_is_clean(q, weights):
    """A cache in front of a random page: the same request always gets the same answer, only new values tell."""
    for seed in range(400):
        rnd, seen = random.Random(seed), {}

        def page(p):
            if p["q"] not in seen:
                seen[p["q"]] = rnd.choices("abc"[:len(weights)], weights)[0]
            return 200, f"<p>tip: {seen[p['q']]}</p>" + FILL
        assert scan(page, f"http://t.example/p?q={q}", ["ldapi", "xpathi"])[0] == [], seed


def test_a_page_that_takes_turns_is_clean():
    n = iter(range(10**6))
    page = lambda p: (200, ("alpha" if (i := next(n)) < 2 or i % 2 else "bravo") + FILL)  # noqa: E731
    assert scan(page, checks=["ldapi", "xpathi"])[0] == []


@pytest.mark.parametrize("q", ["alice", "bob", "7", "al"])
def test_a_page_that_stores_the_value_is_clean_in_every_scan(q):
    """A sign-up form: a name of an earlier scan is taken, a new one is not."""
    known = {q}

    def page(p):
        new = p["q"] not in known
        known.add(p["q"])
        return 200, ("Account created" if new else "That user name is taken") + FILL
    for _ in range(4):
        assert scan(page, f"http://t.example/p?q={q}", ["ldapi", "xpathi"])[0] == []


@pytest.mark.parametrize("v", ["alice", "bob", "test", "Alice Reed", "1001", "a b", "\u015fi\u00e7", "ab" * 50])
def test_both_spellings_of_a_value_hold_the_same_words(v):
    pairs = active._spellings(v)
    assert len(pairs) > 1 and pairs == active._spellings(v)
    cuts = []
    for t, f, plain in pairs:
        a, b = re.findall(r"\w+", t), re.findall(r"\w+", f)
        assert t != f and sorted(a) == sorted(b) and len(t) == len(f) and t.index("*") == f.index("*")
        assert re.findall(r"(?:\w+)?\*(?:\\\w+)?", t) == re.findall(r"(?:\w+)?\*(?:\\\w+)?", f)
        assert bytes.fromhex(re.sub(r"\W", "", t)).decode() == v and bytes.fromhex(re.sub(r"\W", "", f)).decode() == plain
        cuts.append({n for n in range(len(a)) if sorted(a[:n]) != sorted(b[:n])})
    assert not cuts[0] & cuts[1]                  # the first n words are the same for one of the two at least


@pytest.mark.parametrize("v", ["", "7", "al", "aaaa", "aA", "a\ud83db"])
def test_a_value_too_short_or_uniform_has_no_two_spellings(v):
    assert len(active._spellings(v)) < 2


# -- searches for words, the nearest name, patterns --------------------------------------------------------
def _fts(items, query):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE VIRTUAL TABLE f USING fts5(n)")
    db.executemany("INSERT INTO f VALUES (?)", [(i,) for i in items])

    def page(p):
        words = re.findall(r"\w+\*?", p["q"])
        return listing([r[0] for r in db.execute("SELECT n FROM f WHERE f MATCH ?", (query(words) or '""',))])
    return page


def _any_word(words):
    return " OR ".join(f'"{w.rstrip("*")}"' for w in words)


FTS = {"any word": _any_word, "first word": lambda ws: _any_word(ws[:1]), "first three words": lambda ws: _any_word(ws[:3]),
       "last word": lambda ws: _any_word(ws[-1:]), "every word": lambda ws: _any_word(ws).replace(" OR ", " "),
       "word starts": lambda ws: " OR ".join(f'"{w.rstrip("*")}"' + "*" * w.endswith("*") for w in ws)}


@pytest.mark.parametrize("query", FTS)
@pytest.mark.parametrize("q", ["alice", "bob", "test", "red", "7", "Alice Reed", ""])
def test_a_word_search_over_numbers_is_clean(query, q):
    """A hex escape is a two-digit number to a word search: \\61\\6c is "61" and "6c"."""
    rows = [["Oak desk 77 cm", "Floor lamp"], ["Annual report, 62 pages", "Meeting notes"], ["Class of 67", "Summer of 76"],
            *([f"item {n} cm", "Wool rug"] for n in range(20, 100, 3)), [f"item {n}" for n in range(30, 80, 2)]]
    for items in rows:
        assert scan(_fts(items, FTS[query]), f"http://t.example/p?q={q}", ["ldapi", "xpathi", "nosqli"])[0] == [], items


@pytest.mark.parametrize("least", [0, 0.3])
@pytest.mark.parametrize("clean", [r"\W", "$^"])
def test_a_page_that_shows_the_nearest_name_is_clean(least, clean):
    words = "oak desk lamp rug report map city summer shoes red blue alice bob test".split()
    for seed in range(40):
        rnd = random.Random(seed)
        items = [f"{rnd.choice(words)} {rnd.choice(words)} {rnd.randrange(10, 10 ** rnd.randrange(2, 9))}"
                 for _ in range(rnd.choice((2, 3, 5)))]

        def page(p):
            def near(i):
                return difflib.SequenceMatcher(None, re.sub(clean, "", p["q"].lower()), re.sub(clean, "", i)).ratio()
            best = max(items, key=near)
            return listing([best] if near(best) >= least else [])
        for q in ("alice", "test", "red", "7"):
            assert scan(page, f"http://t.example/p?q={q}", ["ldapi", "xpathi"])[0] == [], (seed, q)


@pytest.mark.parametrize("n", [3, 4])
@pytest.mark.parametrize("hexed", ["74657374", "626f62"])
def test_a_search_for_any_few_characters_in_a_row_is_clean(n, hexed):
    """Without the punctuation \\74*\\65\\73\\74 is the number 74657374, and a part of it is in some article number."""
    def grams(s):
        s = re.sub(r"\W", "", s.lower())
        return {s[i:i + n] for i in range(len(s) - n + 1)}
    q = bytes.fromhex(hexed).decode()
    for i in range(len(hexed) - n + 1):
        for j in range(i, len(hexed) - n + 1):
            items = [f"{q} lamp", f"desk {hexed[i:i + n]}", f"rug {hexed[j:j + n]}"]
            page = lambda p: (200, ("Found" if any(grams(p["q"]) & grams(x) for x in items) else "Nothing") + FILL)  # noqa: E731, B023
            assert scan(page, f"http://t.example/p?q={q}", ["ldapi", "xpathi"])[0] == [], items


def _operators(default):
    """A search with & | ! and field=value of its own, read from left to right; parentheses are skipped."""
    items = ["oak desk", "floor lamp", "red shoes", "alice bob", "blue shoes"]

    def page(p):
        every, found, op, neg = set(items), None, default, False
        for t in re.findall(r"[|&!]|[^\s()|&!]+", p["q"].lower()):
            if t == "!":
                neg = True
            elif t in "|&":
                op = t
            else:
                word = t.split("=")[-1]
                hit = every if word == "*" else {i for i in items if word and word in i}
                hit = every - hit if neg else hit
                found = hit if found is None else found | hit if op == "|" else found & hit
                op, neg = default, False
        return listing(sorted(found or ()))
    return page


@pytest.mark.parametrize("default", ["|", "&"])
@pytest.mark.parametrize("q", ["alice", "shoes", "nobody", "7", ""])
def test_a_search_with_operators_of_its_own_is_clean(default, q):
    for seed in range(5):
        random.seed(seed)
        assert scan(_operators(default), f"http://t.example/p?q={q}", ["ldapi", "xpathi"])[0] == []


def test_half_an_emoji_does_not_stop_the_other_checks():
    """{"q": "a\\ud83db"} is valid JSON; the value has no UTF-8 bytes."""
    hits, body = [], b'{"q": "a\\ud83db"}'

    async def send(u, headers, body):
        odd = str(json.loads(body)["q"]).count("'") % 2
        text = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server" if odd else "ok"
        return active.Resp(500 if odd else 200, text, [("Content-Type", "text/html")], 0.01)
    job = {"log": [], "sleep_s": 5, "time_checks": False, "insertion_points": ["body"], "checks": ALL, "concurrency": 1,
           "state": "running", "points_total": 0, "points_done": 0}
    base = active.Base("POST", "http://t.example/p", [("Content-Type", "application/json")], body)
    asyncio.run(active.scan_request(job, base, send, lambda itype, *a, **k: hits.append(itype), lambda n: None))
    assert "sqli" in hits and not [x for x in job["log"] if "Error" in x], job["log"]


# -- cost ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("check,q,ignored,searched", [("ldapi", "alice", 6, 11), ("ldapi", "", 5, 10), ("xpathi", "alice", 7, 14),
                                                      ("xpathi", "1001", 8, 16)])
def test_request_count_without_a_hit(check, q, ignored, searched):
    url = f"http://t.example/p?q={q}"
    assert len(scan(PAGES["ignores the value"], url, [check])[1]) - 2 == ignored
    for name in PAGES:
        assert len(scan(PAGES[name], url, [check])[1]) - 2 <= searched, name


def test_a_block_during_the_repeats_makes_it_a_candidate():
    n = iter(range(10**6))
    vuln = xpath_page("name='{q}'", SILENT)
    hits, _ = scan(lambda p: vuln(p) if next(n) < 9 else (403, "blocked"), checks=["xpathi"])
    assert [h[:2] for h in hits] == [("xpathi", "tentative")] and "confirm manually" in hits[0][3]


@pytest.mark.parametrize("q,limit", [("alice", 16), ("bob", 16), ("carol", 20), ("nobody", 20), ("", 16)])
def test_a_lone_filter_behind_a_length_limit_is_found(ldap, q, limit):
    """Pairs and controls are equally long: 16 characters are enough for a value of five."""
    inner = ldap_page(ldap, "(uid={q})", SILENT)
    page = lambda p: (400, "too long") if len(p["q"]) > limit else inner(p)  # noqa: E731
    assert [h[:2] for h in scan(page, f"http://t.example/p?q={q}", ["ldapi"])[0]] == [("ldapi", "firm")]


@pytest.mark.parametrize("q,control", [("alice", r"\\69\\63[a-z]{3}$"), ("nobody", r"^\*(45|65)\*$"), ("", r"^\*(45|65)\*$")])
def test_a_lost_answer_to_a_control_does_not_drop_the_hit(ldap, q, control):
    """One 502: asked again, still firm. The same control lost twice: a candidate. More lost, or a third page twice (the
    page's own answer to that value): no finding."""
    inner = ldap_page(ldap, "(uid={q})", SILENT)

    def run(times, answer):
        left = [times]

        def page(p):
            if left[0] and re.search(control, p["q"]):
                left[0] -= 1
                return answer
            return inner(p)
        hits = [h[:2] for h in scan(page, f"http://t.example/p?q={q}", ["ldapi"])[0]]
        assert not left[0]
        return hits
    assert run(1, (502, "Bad gateway")) == [("ldapi", "firm")]
    assert run(2, (502, "Bad gateway")) == [("ldapi", "tentative")]
    assert run(4, (502, "Bad gateway")) == []
    assert run(2, (200, "Did you mean something else?")) == []


def test_long_and_odd_values_do_not_break_the_checks(ldap):
    page = ldap_page(ldap, "(uid={q})", SILENT)
    for q in ("%FF%FE", "%C5%9F%C3%A7", "a" * 5000, "%5C" * 50, "%2A", "%7B%7D%7B0%7D"):
        assert not [h for h in scan(PAGES["reflects"], f"http://t.example/p?q={q}")[0]]
        if q != "%FF%FE":                          # the mock directory takes only UTF-8
            scan(page, f"http://t.example/p?q={q}")


# -- through the API ------------------------------------------------------------------------------
@pytest.fixture
def lab(ldap):
    lock = threading.Lock()                       # the mock directory is one connection
    pages = {"/ldap": ldap_page(ldap, "(&(objectClass=inetOrgPerson)(uid={q}))", SILENT),
             "/xpath": xpath_page("name='{q}'", SILENT), "/plain": PAGES["plain search"]}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            sp = urlsplit(self.path)
            with lock:
                st, text = pages[sp.path]({"q": ""} | dict(parse_qsl(sp.query, keep_blank_values=True)))
            data = text.encode()
            self.send_response(st)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("path,itype", [("/ldap", "ldapi"), ("/xpath", "xpathi"), ("/plain", None)])
def test_a_scan_over_http_reports_one_type(api, lab, scan_scope, path, itype):
    fid = _req(api, lab, "GET", path + "?q=alice")
    job = _scan(api, fid, ALL)
    here = f":{lab.server_address[1]}{path}"
    got = [i["type"] for t in ALL for i in _issues(api, t) if here in i["url"]]
    assert got == ([itype] if itype else []), job["log"]
