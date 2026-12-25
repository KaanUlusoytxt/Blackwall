"""Regressions of the third bug hunt, engine: CRLF and XXE checks, Param Miner, redirects with a fragment, and the reason
a marker on a page that is not UTF-8 is refused."""
from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import pytest

from blackwall import active, mcp_server, paramminer, target
from test_field_gaps import engine, sender  # noqa: F401
from test_hunt2_mcp import _redirect
from test_hunt2_proof import _H, _clean_findings, _flow, _no_backlog, _post, _record, _retest, web  # noqa: F401
from test_hunt2_scan import _job
from test_hunt2_target import _no_leftover_rows, serve  # noqa: F401

pytestmark = pytest.mark.usefixtures("changes_allowed")
HTML = [("Content-Type", "text/html")]
PAGE = "<p>" + "page " * 60 + "</p>"


# -- active scanner -----------------------------------------------------------------------------
def _scan(page, checks, base, kinds):
    job, hits = _job(checks, kinds), []

    async def send(url, headers, body, cleanup=False):
        return page(url, body)
    asyncio.run(active.scan_request(job, base, send, lambda t, ip, p, ev, r, confidence="firm": hits.append((t, confidence)),
                                    lambda note: None))
    return hits, job["log"]


def _lang(before, after, clean=lambda v: v):
    def page(url, body):
        value = clean(unquote(urlsplit(url).query.partition("=")[2]))
        lines = f"{before}{value}{after}".replace("\r\n", "\n").split("\n")
        headers = [(k, v.strip()) for k, _, v in (ln.partition(":") for ln in lines)]
        return active.Resp(200, "ok", HTML + headers, 0.01)
    return page


@pytest.mark.parametrize("before,after", [("Set-Cookie: lang=", "; Path=/"), ("Location: /", ""), ("X-Lang: ", " (default)")])
def test_crlf_is_found_wherever_the_value_stands_in_the_header(before, after):
    base = active.Base("GET", "http://t.test/p?lang=en", [], b"")
    assert _scan(_lang(before, after), ["crlf"], base, ("query",))[0] == [("crlf", "firm")]


@pytest.mark.parametrize("clean", [quote, lambda v: re.sub(r"[\r\n]", "", v), lambda v: re.sub(r"[\r\n]+", " ", v)])
def test_a_value_echoed_inside_another_header_is_no_crlf(clean):
    base = active.Base("GET", "http://t.test/p?lang=en", [], b"")
    assert _scan(_lang("Set-Cookie: lang=", "; Path=/", clean), ["crlf"], base, ("query",))[0] == []


@pytest.mark.parametrize("n,says", [(6, False), (9, True)])
def test_xxe_says_how_many_elements_it_tested(n, says):
    xml = "<r>" + "".join(f"<f{i}>v</f{i}>" for i in range(n)) + "</r>"
    base = active.Base("POST", "http://t.test/x", [("Content-Type", "text/xml")], xml.encode())
    log = _scan(lambda u, b: active.Resp(200, "ok", HTML, 0.01), ["xxe"], base, ("body",))[1]
    assert any("only 6 of 9 XML elements" in line for line in log) is says


# -- Param Miner --------------------------------------------------------------------------------
class _Mine:
    """Runs the miner on ``page(params) -> (body, headers) | None`` (None: the connection is dropped)."""

    def __init__(self, monkeypatch, page, names, *, headers=False, cancel_at=0, **kw):
        monkeypatch.setattr(target, "load_wordlist", lambda kind: list(names))
        self.job = {"state": "running", "log": [], "done": 0, "total": 0, "params": not headers, "headers": headers,
                    "batch": 30, "extra_params": [], **kw}
        self.found, self.sent = [], 0

        async def send(url, hs, body):
            if self.job["state"] != "running":
                return active.Resp(None, "", [], 0.0, active.CANCELLED)
            self.sent += 1
            if self.sent == cancel_at:
                self.job["state"] = "cancelled"
            got = page(dict(hs) if headers else dict(parse_qsl(urlsplit(url).query)))
            if got is None:
                return active.Resp(None, "", [], 0.0, "RemoteProtocolError: closed")
            return active.Resp(200, got[0], HTML + got[1], 0.01)

        def report(itype, point, payload, evidence, r, confidence="firm"):
            self.found.append((itype, point, confidence))
        asyncio.run(paramminer.mine(self.job, active.Base("GET", "http://t.test/p?id=1", [], b""), send, report))

    @property
    def log(self):
        return "\n".join(self.job["log"])


NAMES = [f"name{i}" for i in range(90)]


def test_one_name_that_drops_the_connection_does_not_hide_its_neighbours(monkeypatch):
    m = _Mine(monkeypatch, lambda q: None if "name4" in q else (PAGE + q.get("name9", ""), []), NAMES)
    assert sorted(m.found) == [("hidden-param", "query:name4", "tentative"), ("hidden-param", "query:name9", "firm")]
    assert "query:name4 got no answer, twice" in m.log and "NOT tested" not in m.log and "is not known" not in m.log
    assert m.sent < 40 and m.job["done"] == m.job["total"] == 90


def test_a_connection_dropped_once_is_no_finding(monkeypatch):
    drops = []

    def page(q):
        if "name4" in q and len(drops) < 6:           # the batch, four halves and the first single request
            return drops.append(1)
        return PAGE + q.get("name4", ""), []
    m = _Mine(monkeypatch, page, NAMES)
    assert m.found == [("hidden-param", "query:name4", "firm")]
    assert "query:name4 got no answer at first" in m.log


def test_the_search_behind_lost_answers_is_bounded_and_counts_what_it_left(monkeypatch):
    names = [f"name{i}" for i in range(600)]
    m = _Mine(monkeypatch, lambda q: None if any(n.startswith("name") for n in q) else (PAGE, []), names)
    assert m.sent < paramminer.LOST_EXTRA + 60
    left = int(re.search(r"(\d+) of 600 parameter names were NOT tested", m.log)[1])
    assert left + len(m.found) == 600 and {f[2] for f in m.found} == {"tentative"}


@pytest.mark.parametrize("at", range(4, 16))
def test_a_cancelled_run_sends_nothing_more_and_reports_nothing(monkeypatch, at):
    m = _Mine(monkeypatch, lambda q: None if "name4" in q else (PAGE, []), NAMES[:30], cancel_at=at)
    assert m.sent == at and m.found == []


def test_a_target_that_is_gone_ends_the_run(monkeypatch):
    calls = []

    def page(q):
        calls.append(1)
        return (PAGE, []) if len(calls) < 5 else None
    m = _Mine(monkeypatch, page, NAMES)
    assert m.found == [] and "stopped at" in m.log and m.sent < 10


def test_a_header_that_drops_the_connection_is_named(monkeypatch):
    m = _Mine(monkeypatch, lambda h: None if "X-Bad" in h else (PAGE, []), ["X-One", "X-Bad", "X-Two"], headers=True)
    assert m.found == [("hidden-header", "header:X-Bad", "tentative")] and "header:X-Bad got no answer, twice" in m.log


@pytest.mark.parametrize("header", ["Set-Cookie", "Location", "X-Debug"])
def test_a_parameter_reflected_in_a_response_header_is_found(monkeypatch, header):
    m = _Mine(monkeypatch, lambda q: (PAGE, [(header, f"/{q['name7']}; x")] if "name7" in q else []), NAMES)
    assert m.found == [("hidden-param", "query:name7", "firm")]


@pytest.mark.parametrize("header", [
    lambda q: "&".join(f"{k}={v}" for k, v in q.items()),
    lambda q: "/login?next=" + quote("&".join(f"{k}={v}" for k, v in q.items()), safe=""),
    lambda q: ("&".join(f"{k}={v}" for k, v in q.items()))[:120],              # cut: the control name comes first
    lambda q: json.dumps(dict(sorted(q.items())))])
def test_a_page_that_puts_every_parameter_in_a_header_is_clean(monkeypatch, header):
    m = _Mine(monkeypatch, lambda q: (PAGE, [("Set-Cookie", "last=" + header(q))]), NAMES)
    assert m.found == [] and paramminer.ECHO_NOTE in m.log


def test_the_paramminer_endpoint_keeps_the_tentative_mark(api, web):  # noqa: F811
    import time
    name = target.load_wordlist("params")[3]

    def page(method, path, headers, body):
        if name in dict(parse_qsl(urlsplit(path).query)):
            raise ConnectionResetError              # the server closes without an answer
        return PAGE
    web.page, web.handle_error = page, lambda *a: None
    jid = api.post("/api/paramminer", json={"flow_id": _flow(api, web, "/p"), "headers": False}).json()["job_id"]
    for _ in range(400):
        job = api.get(f"/api/tools/job/{jid}").json()
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert [(f["point"], f.get("confidence")) for f in job["found"]] == [(f"query:{name}", "tentative")]


# -- fragments ----------------------------------------------------------------------------------
def test_send_request_does_not_send_the_fragment_of_a_redirect(sender, wire):  # noqa: F811
    wire.responses[b"/start"] = _redirect("/home?a=1#top")
    out = mcp_server.send_request(wire.origin + "/start", follow_redirects=True)
    assert [r.split(b"\r\n")[0] for r in wire.requests] == [b"GET /start HTTP/1.1", b"GET /home?a=1 HTTP/1.1"]
    assert out["redirects"] == [wire.origin + "/home?a=1"]


def test_the_crawler_does_not_send_the_fragment_of_its_start_page(api, serve, scan_scope):  # noqa: F811
    import time
    srv = serve(lambda m, p, b: (200, {"Content-Type": "text/html"}, '<a href="/app">x</a><a href="/b#c">y</a>'))
    jid = api.post("/api/target/crawl", json={"start_url": srv.origin + "/app#/home", "robots": False}).json()["job_id"]
    for _ in range(200):
        if api.get(f"/api/target/job/{jid}").json()["state"] != "running":
            break
        time.sleep(0.05)
    assert sorted(p for _m, p, _b in srv.sent) == ["/app", "/b"]


# -- a marker on a page in another charset --------------------------------------------------------
class _T(str):
    def encode(self, *a):
        return str.encode(self, "windows-1254")


NAME = "Şükrü Çağlayan 34"


def _site(web, enc, own="Ali Demir 77"):  # noqa: F811
    people = {"aaa111": own, "bbb222": NAME + " KEY-77812", "ccc333": "Can Ova 12"}

    def page(method, path, headers, body):
        who = re.search(r"sid=(\w+)", headers.get("Cookie") or "")
        if not who:
            return enc("<meta charset=windows-1254><p>please log in first</p>")
        if path == "/me":
            return enc(f"<meta charset=windows-1254><h1>Profile</h1><p>{people[who[1]]}</p>")
        return enc("<meta charset=windows-1254><h1>User</h1><p>"
                   + (people["bbb222"] if who[1] != "ccc333" else "not allowed") + "</p>")
    web.page = page


def _proof(api, web, marker):  # noqa: F811
    def flow(path, sid):
        return _flow(api, web, path, headers=[["Cookie", f"sid={sid}"]])
    return {"kind": "replay_marker", "flow_id": flow("/u/2", "aaa111"), "control_flow_id": flow("/u/2", "ccc333"),
            "owner_flow_id": flow("/me", "bbb222"), "marker": marker}


def test_a_marker_in_another_charset_is_refused_with_the_true_reason(api, web):  # noqa: F811
    _site(web, _T)
    r = _post(api, web, "/u/2", _proof(api, web, NAME), "idor")
    assert r.status_code == 400
    assert "windows-1254" in r.json()["detail"] and "ASCII" in r.json()["detail"]
    assert "does not contain" not in r.json()["detail"]
    assert _record(api, web, "/u/2", _proof(api, web, "KEY-77812"), "idor")["status"] == "proven"
    # not on the page at all: the plain reason
    r = _post(api, web, "/u/2", _proof(api, web, "Ömer Şahin 99"), "idor")
    assert "does not contain the marker" in r.json()["detail"]


def test_a_page_that_changed_its_charset_is_not_fixed(api, web):  # noqa: F811
    _site(web, str)
    f = _record(api, web, "/u/2", _proof(api, web, NAME), "idor")
    assert f["status"] == "proven"
    _site(web, _T)
    got = _retest(api, f["id"])
    assert got["verdict"] == "inconclusive" and "windows-1254" in got["reason"]
