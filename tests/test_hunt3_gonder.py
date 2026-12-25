"""Third hunt, the senders: what Intruder, Raw and Race say about a request must be what went out and came back."""
from __future__ import annotations

import base64
import json
import socket
import time
from types import SimpleNamespace

import pytest
import test_hunt_ui
from test_agent_silent_group5 import mcp_agent  # noqa: F401
from test_hunt_send import _attack, _wait, cfg  # noqa: F401

from blackwall import agentpolicy, db, mcp_server, payloads, raw
from blackwall.web import raw_routes
from blackwall.web.intruder_routes import IntruderStart

_DOM = test_hunt_ui._DOM.replace("  insertRow()", """  insertBefore(c, at) { c.remove(); c.parent = this; const i = at ? this.children.indexOf(at) : -1;
    if (i < 0) this.children.push(c); else this.children.splice(i, 0, c); return c; }
  get cells() { return this.children; }
  insertRow()""").replace("is(s) { return", 'is(s) { if (/^\\w+\\./.test(s)) { const [a, b] = s.split("."); return this.tag === a && this.classList.contains(b); } return')


@pytest.fixture
def page(monkeypatch):
    monkeypatch.setattr(test_hunt_ui, "_DOM", _DOM)
    return test_hunt_ui._page


@pytest.fixture
def silent():
    """A target that takes the connection and never answers."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    yield SimpleNamespace(port=s.getsockname()[1])
    s.close()


def _flows(source="intruder"):
    conn = db.connect()
    try:
        rows = conn.execute("SELECT * FROM flows WHERE source=? ORDER BY id", (source,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _raw(port, **kw):
    return {"host": "127.0.0.1", "port": port, "request1": "GET /r HTTP/1.1\nHost: h\n\n", "read_idle": 0.2, "repeat": 2, **kw}


def _raw_job(api, port, **kw):
    r = api.post("/api/raw/send", json=_raw(port, **kw))
    assert r.status_code == 200, r.text
    end = time.monotonic() + 20
    while time.monotonic() < end:
        j = api.get(f"/api/raw/jobs/{r.json()['job_id']}?full=true").json()
        if j["state"] != "running":
            return j
        time.sleep(0.02)
    raise AssertionError("the raw job did not end")


def _answer(body: bytes, head: bytes = b"HTTP/1.1 200 OK") -> bytes:
    return head + b"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body


# -- gonder-0, 5: the result table
_ROWS = """const row = (i, extra = {}) => ({ index: i, payloads: ["p" + i], status: 200, length: 2, duration_ms: 1, error: null, grep: [], extract: [], ...extra });
  const body = $("#intr-tbody"), sel = () => body.children.filter((r) => r.classList.contains("sel")).map((r) => r.dataset.key);
"""


def test_the_grep_columns_stay_in_front_of_the_extract_columns(page):
    out = page("""const head = $("#intr-table thead tr"), names = () => head.children.map((h) => h.title ?? h.getAttribute("title"));
      const go = (g, x) => { ensureGrepUI(g); ensureExtractUI(x); return names(); };
      done([go(["alpha"], ["tok"]), go(["beta", "c"], ["tok"]), go([], ["tok"]), go(["d"], ["tok", "u"])]);""")
    assert out == [["alpha", "tok"], ["beta", "c", "tok"], ["tok"], ["d", "tok", "u"]]


def test_a_click_and_a_poll_keep_the_drawn_result_rows(page):
    out = page(_ROWS + """intr.jobId = "j"; intr.results = [row(0), row(1)]; renderIntrTable();
      const [a, b] = body.children; await showIntrDetail(1); const click = [body.children[0] === a, body.children[1] === b, sel()];
      intr.results = [row(0), row(1), row(2)]; renderIntrTable();
      const poll = [body.children[0] === a, body.children[1] === b, body.children.length, sel()];
      intr.results = [row(0, { status: 500 }), row(1)]; await showIntrDetail(0); renderIntrTable();
      done([click, poll, body.children[0] === a, body.children[1] === b, sel()]);""")
    assert out == [[True, True, ["r:1"]], [True, True, 3, ["r:1"]], False, True, ["r:0"]]


def test_a_long_result_table_is_drawn_in_parts(page):
    out = page(_ROWS + """intr.results = [...Array(2500).keys()].map((i) => row(i)); renderIntrTable();
      const n = () => body.children.length, last = () => body.children[n() - 1];
      const first = [n(), last().textContent]; last().querySelector("button").click(); const second = n(); last().querySelector("button").click();
      const all = [n(), last().dataset.key]; intr.shown = INTR_ROWS; intr.sort = { key: "index", dir: -1 }; renderIntrTable();
      done([first, second, all, body.children[0].dataset.key]);""")
    assert out == [[1001, "Show 1000 more (1500 not shown)"], 2001, [2500, "r:2499"], "r:2499"]


# -- gonder-1: the stop and check regex of a repeated raw request
SLOW = r"(\w+\s?)+solved"


def test_a_slow_stop_regex_is_cut_and_said(api, wire):
    wire.responses[b"/r"] = _answer(b"a" * 27)
    began = time.monotonic()
    for negate in (False, True):
        j = _raw_job(api, wire.port, stop_regex=SLOW, stop_negate=negate, timeout=5)
        assert (j["state"], j["matches"], j["stop_unsure"], j["round"]) == ("done", 0, 2, 2)        # negated: no answer is no "no match"
        assert all("time limit" in r["stop_note"] for r in j["rows"])
    assert time.monotonic() - began < 15


def test_a_slow_check_regex_is_an_error_not_a_no(api, wire):
    wire.responses[b"/r"] = _answer(b"a" * 27)
    j = _raw_job(api, wire.port, stop_regex="200 OK", check_url=wire.origin + "/r", check_regex=SLOW + "2")
    assert j["check_matched"] is None and "time limit" in j["check_error"] and j["stopped"] == "matched"


def test_the_stop_regex_matches_as_before(api, wire):
    wire.responses[b"/r"] = _answer(b"x" * 1_500_000 + b"So\nLVED")
    for kw, hit in (({"stop_regex": "(?s)so.lved"}, False), ({"stop_regex": "(?s)so.lved", "stop_ignore_case": True}, True),
                    ({"stop_regex": "nowhere", "stop_negate": True}, True)):
        j = _raw_job(api, wire.port, **kw)
        assert (j["stopped"] == "matched", j["stop_unsure"]) == (hit, 0), kw
    j = _raw_job(api, wire.port, stop_regex="(?s)so.lved", stop_ignore_case=True)
    assert base64.b64decode(j["match_results"][0]["responses_base64"][0]).endswith(b"So\nLVED")
    assert api.post("/api/raw/send", json=_raw(wire.port, stop_regex="(")).status_code == 400


def test_a_response_too_long_to_search_is_no_no_match(monkeypatch):
    monkeypatch.setattr(raw_routes, "RAW_MAX_SEARCH", 4)
    assert raw_routes._regex_span("a", "xaxxxx") == ((1, 2), None)
    span, why = raw_routes._regex_span("b", "xxxxxb")
    assert span is None and "not searched" in why
    assert raw_routes._regex_span("b", "xxxx") == (None, None)
    assert payloads.regex_span("b+", "abbc") == ((1, 3), False)


# -- gonder-7: the round table says why there was no answer
def test_the_round_table_says_why_a_round_got_no_answer(api, silent, page):
    j = _raw_job(api, silent.port, timeout=0.2)
    assert j["rows"][0]["responses"][0]["error"] == raw.NO_RESPONSE
    j["rows"][1]["stop_note"] = "stop regex: slow"
    out = page("renderRawJob(%s); done($(\"#raw-results\").children[0].children.slice(1).map((r) => [r.children[2].textContent, r.children[6].textContent]));" % json.dumps(j))
    assert out == [[raw.NO_RESPONSE, ""], [raw.NO_RESPONSE, "?"]]


# -- gonder-2: HTTP/2
@pytest.mark.parametrize("line, why", [("Host: b", "more than one Host"), ("Transfer-Encoding: chunked", "Transfer-Encoding"),
                                       ("nocolon", "nocolon"), ("X-A : 1", "X-A : 1")])
def test_http2_fails_a_row_it_cannot_send_as_written(api, h2server, cfg, line, why):  # noqa: F811
    row = _attack(api, h2server, f"GET /§a§ HTTP/1.1\nHost: a\n{line}\n\n", ["1"], scheme="https", http2=True)["results"][0]
    assert row["status"] is None and "HTTP/2 cannot carry" in row["error"] and why in row["error"] and h2server.requests == []


def test_http2_names_the_headers_it_drops(api, h2server, cfg):  # noqa: F811
    rows = _attack(api, h2server, "GET /§a§ HTTP/1.1\nHost: a\nConnection: close\n\n", ["1"], scheme="https", http2=True)["results"]
    assert (rows[0]["status"], rows[0]["session"]) == (200, ["HTTP/2: dropped connection-specific headers: Connection"])
    rows = _attack(api, h2server, "GET /§a§ HTTP/1.1\nHost: a\n\n", ["1"], scheme="https", http2=True)["results"]
    assert rows[0]["status"] == 200 and "session" not in rows[0]


def test_the_agent_policy_refuses_an_http2_attack_that_cannot_be_sent():
    ask = {"request_text": "GET /§a§ HTTP/1.1\nHost: a\nHost: b\n\n", "scheme": "https", "host": "a.test", "payload_sets": [["1"]], "http2": True}
    with pytest.raises(agentpolicy.BadArgs, match="HTTP/2"):
        agentpolicy._plan_intruder(IntruderStart(**ask))


# -- gonder-3, 8: History
def test_a_request_without_an_answer_is_in_history(api, silent, cfg):  # noqa: F811
    before = len(_flows())
    st = _attack(api, silent, "POST /slow§1§ HTTP/1.1\nHost: h\n\nq=1", ["1", "2"], timeout=0.2)
    new = _flows()[before:]
    assert [(f["path"], f["status_code"], bytes(f["req_body"])) for f in new] == [("/slow1", None, b"q=1"), ("/slow2", None, b"q=1")]
    assert all("ReadTimeout" in f["error"] and f["duration_ms"] > 100 for f in new)
    assert [r["flow_id"] for r in sorted(st["results"], key=lambda r: r["index"])] == [f["id"] for f in new]
    _attack(api, silent, "GET /quiet§1§ HTTP/1.1\nHost: h\n\n", ["1"], timeout=0.2, save_history=False)
    assert len(_flows()) == before + 2


def test_a_request_that_never_went_out_is_not_in_history(api, wire, cfg):  # noqa: F811
    before = len(_flows())
    s = socket.socket()
    s.bind(("127.0.0.1", 0))          # bound, not listening: the connection is refused
    st = _attack(api, SimpleNamespace(port=s.getsockname()[1]), "GET /§1§ HTTP/1.1\nHost: h\n\n", ["1"])
    s.close()
    assert st["results"][0]["error"].startswith("ConnectError") and st["sent"] == 0
    _attack(api, wire, "GET /§1§ HTTP/1.1\nHost: h\nHost: i\n\n", ["1"])
    assert len(_flows()) == before


def test_a_broken_redirect_chain_keeps_the_request_with_the_payload(api, wire, cfg):  # noqa: F811
    wire.responses[b"/loop"] = b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    before = len(_flows())
    _attack(api, wire, "GET /loop?x=§1§ HTTP/1.1\nHost: h\n\n", ["7"], follow_redirects=True)
    f, = _flows()[before:]
    assert f["path"] == "/loop?x=7" and "TooManyRedirects" in f["error"]


def test_a_body_cut_in_history_is_said(api, wire, cfg):  # noqa: F811
    wire.responses[b"/big"] = _answer(b"x" * 300_000 + b"NEEDLE")
    row = _attack(api, wire, "GET /big§1§ HTTP/1.1\nHost: h\n\n", ["1"], grep=["NEEDLE"])["results"][0]
    said = "response body cut in History: first 200000 of 300006 bytes"
    assert (row["length"], row["grep"], row["session"]) == (300_006, [True], [said])
    f = api.get(f"/api/flows/{row['flow_id']}").json()
    assert (f["note"], f["error"], f["resp_body"]["size"]) == (said, None, 200_000)
    row = _attack(api, wire, "GET /big§1§ HTTP/1.1\nHost: h\n\n", ["1"], save_history=False)["results"][0]
    assert "session" not in row
    row = _attack(api, wire, "GET /small§1§ HTTP/1.1\nHost: h\n\n", ["1"])["results"][0]
    assert not api.get(f"/api/flows/{row['flow_id']}").json()["note"] and "session" not in row


def test_get_flow_says_that_the_body_is_cut(mcp_agent):  # noqa: F811
    said = "response body cut in History: first 200000 of 300006 bytes"
    conn = db.connect()
    try:
        row = {"method": "GET", "scheme": "https", "host": "app.test", "port": 443, "path": "/x", "url": "https://app.test/x", "status_code": 200,
               "http_version": "HTTP/1.1", "req_headers": [], "resp_headers": [], "resp_body": b"part", "note": said + "\nmy own words"}
        db.insert_flows(conn, [{**row, "source": "intruder"}, {**row, "source": "proxy"}])
        last = conn.execute("SELECT max(id) FROM flows").fetchone()[0]
    finally:
        conn.close()
    assert mcp_server.get_flow(last - 1)["response_note"] == said
    assert mcp_server.get_flow(last - 1, parts=["response_body"])["response_note"] == said
    assert "response_note" not in mcp_server.get_flow(last - 1, parts=["request_body"])
    assert "my own words" not in json.dumps(mcp_server.get_flow(last - 1)) and "response_note" not in mcp_server.get_flow(last)


# -- gonder-4: the request target
@pytest.mark.parametrize("target", ["admin", "@evil/", "127.0.0.1:80", "HTTP://127.0.0.1/up", "?a=1", "*"])
def test_a_target_without_a_slash_is_not_changed(api, wire, cfg, target):  # noqa: F811
    rows = _attack(api, wire, "GET §x§ HTTP/1.1\nHost: h\n\n", [target, "/ok"])["results"]
    assert "cannot send the request target" in rows[0]["error"] and rows[1]["status"] == 200
    assert [q.split(b"\r\n")[0] for q in wire.requests] == [b"GET /ok HTTP/1.1"]


def test_an_absolute_url_is_still_sent(api, wire, cfg):  # noqa: F811
    assert _attack(api, wire, "GET §x§ HTTP/1.1\nHost: h\n\n", [wire.origin + "/abs"])["results"][0]["status"] == 200


# -- gonder-6: interim responses in a race
@pytest.mark.parametrize("interim", [b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", b"HTTP/1.1 100 Continue\r\n\r\n", b""])
def test_a_race_compares_the_final_status(api, wire, interim):
    wire.responses[b"/lose"] = interim + _answer(b"ok", b"HTTP/1.1 403 No")
    wire.responses[b"/win"] = interim + _answer(b"ok", b"HTTP/1.1 200 OK")
    group = "\n---\n".join(f"GET /{p} HTTP/1.1\nHost: h\n\n" for p in ("lose1", "lose2", "win", "lose3"))
    out = api.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, "request": group, "read_idle": 0.2}).json()
    assert [(r["status"], r["distinct"]) for r in out["results"]] == [(403, False), (403, False), (200, True), (403, False)]


def test_a_race_gives_no_status_to_what_is_not_http(api, wire):
    wire.responses[b"/x"] = b"garbage 200 OK\r\n\r\n"
    out = api.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, "request": "GET /x HTTP/1.1\nHost: h\n\n",
                                          "count": 1, "read_idle": 0.2}).json()
    assert out["results"][0]["status"] is None


# -- gonder-9: half an emoji
@pytest.mark.parametrize("part", [{"payload_sets": [["a", "\ud83d"]]}, {"grep": ["\ud83d"]}, {"grep_extract": ["\ud83d"]},
                                  {"request_text": "GET /\ud83d§1§ HTTP/1.1\nHost: h\n\n"}])
def test_half_a_character_is_refused_before_anything_is_sent(api, wire, cfg, part):  # noqa: F811
    ask = {"request_text": "GET /§1§ HTTP/1.1\nHost: h\n\n", "scheme": "http", "host": "127.0.0.1", "port": wire.port, "payload_sets": [["a"]], **part}
    for lang, word in (("tr", "yarım"), ("en", "half a character")):
        r = api.post("/api/intruder/start", content=json.dumps(ask), headers={"Content-Type": "application/json", "Cookie": f"lang={lang}"})
        assert r.status_code == 400 and word in r.json()["detail"]
    with pytest.raises(agentpolicy.BadArgs, match="half a character"):
        agentpolicy._plan_intruder(IntruderStart(**ask))
    assert wire.requests == []


def test_half_a_character_that_a_rule_encodes_is_sent(api, wire, cfg):  # noqa: F811
    text = json.dumps({"request_text": "GET /§1§ HTTP/1.1\nHost: h\n\n", "scheme": "http", "host": "127.0.0.1", "port": wire.port,
                       "payload_sets": [["\ud83d"]], "processing": [[{"op": "transform", "name": "hex-encode"}]]})
    r = api.post("/api/intruder/start", content=text, headers={"Content-Type": "application/json"})
    assert r.status_code == 200 and _wait(api, r.json()["job_id"])["results"][0]["status"] == 200


def test_a_rule_that_makes_half_a_character_ends_a_recursive_attack_readably(api, wire, cfg):  # noqa: F811
    text = json.dumps({"request_text": "GET /§x§ HTTP/1.1\nHost: h\n\n", "scheme": "http", "host": "127.0.0.1", "port": wire.port, "payload_specs": [
        {"type": "recursive", "regex": "o(k)", "initial": "0", "count": 3, "processing": [{"op": "prefix", "value": "\ud83d"}]}]})
    r = api.post("/api/intruder/start", content=text, headers={"Content-Type": "application/json"})
    assert r.status_code == 200, r.text
    st = _wait(api, r.json()["job_id"])
    assert "half a character" in st["stopped"] and st["results"] == [] and wire.requests == []
