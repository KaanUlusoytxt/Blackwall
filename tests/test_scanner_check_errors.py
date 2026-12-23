"""An error in one scanner check is logged and hides the insertion point from no other check; a cancel or a spent
budget is no such error and ends the scan."""
import asyncio

import pytest

from blackwall import active, agentpolicy, httpsend, plugins


def _run(monkeypatch, checks, page=lambda: "ok", funcs=None, **more):
    ran, hits = [], []

    def recorder(name, exc):
        async def check(c, ip):
            ran.append((name, ip.name))
            if exc:
                raise exc
        return check
    for name, exc in (funcs or {}).items():
        table = active.TIME_CHECK_FUNCS if name.startswith("time:") else active.CHECK_FUNCS
        monkeypatch.setitem(table, name.removeprefix("time:"), recorder(name, exc))

    async def send(url, headers, body):
        return active.Resp(200, page(), [("Content-Type", "text/html")], 0.01)
    base = active.Base("GET", "http://t.example/p?a=1&b=2", [], b"")
    job = {"state": "running", "log": [], "checks": checks, "insertion_points": ["query"], "headers": [], "points": None,
           "sleep_s": 5, "time_checks": False, "concurrency": 1, "points_total": 0, "points_done": 0, "plugins": [], **more}
    scan = active.scan_request(job, base, send, lambda itype, *a, **k: hits.append(itype), lambda note: None)
    return job, ran, hits, scan


def test_the_next_checks_run_after_an_error(monkeypatch):
    job, ran, _hits, scan = _run(monkeypatch, ["xss", "ssti", "sqli"], time_checks=True, funcs={
        "xss": ValueError("page"), "ssti": RecursionError("deep"), "sqli": None, "time:sqli": KeyError("t")})
    asyncio.run(scan)
    assert ran == [(n, p) for p in "ab" for n in ("xss", "ssti", "sqli")] + [("time:sqli", "a"), ("time:sqli", "b")]
    assert [x for x in job["log"] if "(xss)" in x] == ["query:a (xss): ValueError: page", "query:b (xss): ValueError: page"]
    assert sum("(ssti): RecursionError" in x for x in job["log"]) == 2 and sum("sqli timing" in x for x in job["log"]) == 2
    assert job["points_done"] == job["points_total"] == 2


@pytest.mark.parametrize("exc", [agentpolicy.BudgetExceeded("spent"), httpsend.SendCancelled("stop"),
                                 asyncio.CancelledError()])
def test_cancel_and_budget_end_the_scan(monkeypatch, exc):
    _job, ran, _hits, scan = _run(monkeypatch, ["xss", "sqli"], time_checks=True,
                                  funcs={"xss": exc, "sqli": None, "time:sqli": None})
    with pytest.raises(type(exc)):
        asyncio.run(scan)
    assert ran == [("xss", "a"), ("xss", "b")]                   # no other check, no timing


def test_a_plugin_does_not_swallow_a_spent_budget(monkeypatch):
    class P:
        async def active_check(self, point):
            raise agentpolicy.BudgetExceeded("spent")
    monkeypatch.setattr(plugins, "active_plugins", lambda: [P()])
    scan = _run(monkeypatch, [])[3]
    with pytest.raises(agentpolicy.BudgetExceeded):
        asyncio.run(scan)


def test_a_huge_character_reference_hides_nothing(monkeypatch):
    # the reader and the file check raised ValueError on it, and all that came after them was left out
    page = f"<script type='&#{'1' * 5000};'></script><p>root&#58;x:0:0:</p>"
    answers = iter(["<p>ok</p>"] * 2)                            # the two baselines
    job, _ran, hits, scan = _run(monkeypatch, ["xss", "traversal"], page=lambda: next(answers, page))
    asyncio.run(scan)
    assert hits == ["path-traversal"] * 2 and not any("Error" in x for x in job["log"]), job["log"]


def test_a_huge_character_reference_does_not_hide_links_from_the_crawler():
    from blackwall import target
    page = '<a href="/one">1</a><i title="&#' + "1" * 5000 + ';">x</i> &#' + "2" * 5000 + '; <a href="/two">2</a>'
    out = target.parse_response("http://h.test/", "text/html", page)
    assert [u for u, _ in out["links"]] == ["http://h.test/one", "http://h.test/two"]
