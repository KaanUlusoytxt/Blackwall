"""NoSQL operator injection: a page that changes by itself is no finding, and measuring that costs no extra login.

Every case runs against a fake ``send``: no network.
"""
import asyncio
import json
import random
import re

import pytest

from blackwall import active

FILL = "<div>" + "lorem ipsum dolor sit amet " * 12 + "</div>"
FAIL, FRONT = "<p>Login failed</p>" + FILL, "<h1>Autumn sale</h1><p>All shoes half price</p>" + FILL


@pytest.fixture
def seeded():
    state = random.getstate()
    random.seed(20261223)
    yield
    random.setstate(state)


def _scan(page, body='{"user": "admin", "pass": "wrong"}', name="pass"):
    """check_nosqli on one JSON field; ``page(fields) -> (status, headers, text)``. (reports, fields of every request)"""
    sent, hits = [], []

    async def send(url, headers, raw):
        d = json.loads(raw)
        sent.append(d)
        st, hd, text = page(d)
        return active.Resp(st, text, [("Content-Type", "text/html"), *hd], 0.01, *([] if st else ["ReadTimeout"]))
    base = active.Base("POST", "http://t.example/login", [("Content-Type", "application/json")], body.encode())
    b1, b2 = asyncio.run(send(base.url, [], base.body)), asyncio.run(send(base.url, [], base.body))
    c = active.Ctx(base=base, send=send, oast_new=lambda n: None, baseline=b1, baseline2=b2,
                   stable=active.similar(b1, b2),
                   report=lambda t, ip, payload, ev, r, conf="firm": hits.append((t, conf, payload, ev)))
    ip = next(p for p in active.insertion_points(base, ("body",)) if p.name == name)
    asyncio.run(active.check_nosqli(c, ip))
    return hits, sent


def _matches(v, stored):
    if not isinstance(v, dict):
        return v == stored
    ops = {"$ne": lambda a: a != stored, "$eq": lambda a: a == stored, "$nin": lambda a: stored not in a,
           "$regex": lambda a: isinstance(stored, str) and re.search(a, stored) is not None}
    return all(op in ops and ops[op](arg) for op, arg in v.items())          # several operators: all must hold


def _login(d, stored="s3cret"):
    return _matches(d["user"], "admin") and _matches(d["pass"], stored)


OK = (302, [("Location", "/account"), ("Set-Cookie", "session=abc")], "")


# -- the false alarms ----------------------------------------------------------------------------
@pytest.mark.parametrize("chance", [0.5, 0.2, 0.1])
@pytest.mark.parametrize("other", [(200, [], FRONT), (302, [("Location", "/busy")], ""),
                                   (200, [("Set-Cookie", "lb=2")], "<p>Hello</p>" + FILL * 2)])
def test_a_page_that_changes_by_chance_is_no_operator_injection(seeded, chance, other):
    page = lambda d: other if random.random() < chance else (200, [], FAIL)  # noqa: E731
    assert sum(bool(_scan(page)[0]) for _ in range(400)) <= 2          # was 29 to 99 of 400


def test_a_page_with_new_content_every_time_is_no_operator_injection(seeded):
    def page(d):
        return 200, [], "".join(random.choice("abcdefgh <>") for _ in range(400))
    assert not any(_scan(page)[0] for _ in range(100))


@pytest.mark.parametrize("shift", [0, 1])
def test_a_page_that_takes_turns_is_no_operator_injection(shift):
    n = iter(range(10**6))

    def page(d):
        i = next(n)
        return (200, [], FAIL) if i < 2 or (i + shift) % 2 else (200, [], FRONT)
    assert _scan(page)[0] == []


@pytest.mark.parametrize("answer", [(200, [], "<h1>Blocked</h1>"), (302, [("Location", "/blocked")], "")])
def test_a_filter_on_the_operator_names_is_no_operator_injection(answer):
    """$ne, $regex and $nin get a page of the filter's own, $eq passes."""
    def page(d):
        return answer if re.search(r"\$(ne|gt|lt|regex|nin|where)", json.dumps(d)) else (401, [], FAIL)
    assert _scan(page)[0] == []


# -- the real ones -------------------------------------------------------------------------------
def test_a_real_bypass_is_firm_and_logs_in_no_more_often_than_before():
    hits, sent = _scan(lambda d: OK if _login(d) else (401, [], FAIL))
    assert [h[:2] for h in hits] == [("nosqli", "firm")] and "$ne" in hits[0][2]
    assert sum(_login(d) for d in sent) == 2                             # $ne and $regex, as before


def test_an_error_redirect_does_not_hide_a_bypass_that_redirects_too():
    def page(d):
        if isinstance(d["pass"], str) and re.search(r"\W", d["pass"]):
            return 302, [("Location", "/error")], ""
        return OK if _login(d) else (401, [], FAIL)
    assert [h[:2] for h in _scan(page)[0]] == [("nosqli", "firm")]


@pytest.mark.parametrize("stored,blocked", [("s3cret", "$regex"), (4711, None)])
def test_a_bypass_that_regex_does_not_show_is_confirmed_with_nin(stored, blocked):
    """$regex is filtered, or the field holds a number: $nin takes its place, still two logins."""
    def page(d):
        if blocked and blocked in json.dumps(d):
            return 403, [], "blocked"
        return OK if _login(d, stored) else (401, [], FAIL)
    hits, sent = _scan(page)
    assert [h[:2] for h in hits] == [("nosqli", "firm")] and "$nin" in hits[0][3]
    assert sum(_login(d, stored) and not (blocked and blocked in json.dumps(d)) for d in sent) == 2


@pytest.mark.parametrize("limit,sure", [(14, "tentative"), (15, "tentative"), (18, "tentative"), (20, "tentative"),
                                        (21, "firm"), (30, "firm")])
def test_a_rate_limit_makes_a_bypass_a_candidate_but_does_not_hide_it(limit, sure):
    """The limit counts every request, $regex included. $ne is request 13."""
    n = iter(range(1, 10**6))

    def page(d):
        if next(n) > limit:
            return 429, [], "slow down"
        return OK if _login(d) else (401, [], FAIL)
    hits, _ = _scan(page)
    assert [h[:2] for h in hits] == [("nosqli", sure)] and ("confirm manually" in hits[0][3]) == (sure == "tentative")


def test_an_account_lock_makes_a_bypass_a_candidate():
    fails = []

    def page(d):
        if len(fails) >= 15:
            return 423, [], "account locked"
        if _login(d):
            return OK
        fails.append(d)
        return 401, [], FAIL
    assert [h[:2] for h in _scan(page)[0]] == [("nosqli", "tentative")]


@pytest.mark.parametrize("second", [409, 500, None])
def test_a_second_login_without_a_clear_answer_is_not_followed_by_a_third(second):
    logins = []

    def page(d):
        if not _login(d):
            return 401, [], FAIL
        logins.append(d)
        return OK if len(logins) == 1 else (second, [], "")          # None: the answer is lost
    hits, _ = _scan(page)
    assert [h[:2] for h in hits] == [("nosqli", "tentative")] and len(logins) == 2


def test_two_operators_in_one_form_field():
    base = active.Base("POST", "http://t.example/", [("Content-Type", "application/x-www-form-urlencoded")], b"u=a&p=b&z=1")
    ip = next(p for p in active.insertion_points(base, ("body",)) if p.name == "p")
    assert active._op_request(base, ip, "$ne", "x", **{"$eq": "y"})[2] == b"u=a&p[$ne]=x&p[$eq]=y&z=1"
