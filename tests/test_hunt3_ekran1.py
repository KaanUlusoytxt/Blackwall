"""Third hunt, the traffic screens: Intercept -> Repeater, unsent edits, a client that left, late lists of findings,
and what a language switch, a swap and a saved note leave on the screen."""
from __future__ import annotations

import json
import re
import time

import pytest

from blackwall import db, intercept, project
from test_hunt_capture import Origin, ask, conn, origin, read_all, row_of, settings  # noqa: F401 (fixtures)
from test_hunt_ui import STATIC, _page

_ALL = {"requests": True, "responses": False, "hosts": [], "methods": [], "skip_ext": []}


# -- e1-0: the server a held request goes to
def _held(conn, n=1):  # noqa: F811
    end = time.monotonic() + 5
    while len(got := db.intercept_pending(conn)) < n and time.monotonic() < end:
        time.sleep(0.05)
    return got


def test_live_a_held_request_names_the_server_it_goes_to(proxy, origin, conn, settings, api, agent_api):  # noqa: F811
    project.new_project(True)
    settings(intercept=_ALL)
    s = ask(proxy, origin, "/held")
    try:
        assert _held(conn)
        # the Host header names another one: it is in the URL
        conn.execute("UPDATE intercepts SET url='http://evil.test:9/held' WHERE state='pending'")
        item = api.get("/api/intercept").json()["pending"][0]
        assert (item["scheme"], item["host"], item["port"]) == ("http", "127.0.0.1", origin.port)
        assert agent_api.get("/api/intercept").status_code == 403       # an agent sees nothing of the queue, as before
    finally:
        api.post("/api/intercept/forward-all")
        read_all(s)


def test_an_older_database_gets_the_new_columns():
    db.init_db()
    c = db.connect()
    try:
        for col in ("scheme", "port"):
            c.execute(f"ALTER TABLE intercepts DROP COLUMN {col}")
        c.execute("INSERT INTO intercepts (created_at, phase, flow_key, method, url, host, head) VALUES (1,'request','old','GET','http://a.test/','a.test','GET / HTTP/1.1')")
        old = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        db.init_db()
        row = db.intercept_get(c, old)
        assert row["scheme"] is None and row["port"] is None
        c.execute("DELETE FROM intercepts WHERE id=?", (old,))
    finally:
        c.close()


_IC = """const held = (id, text, extra = {}) => ({ id, phase: "request", method: "POST", url: "http://evil.test:9/p", host: "127.0.0.1", scheme: "http",
    port: 8099, encoding: "utf-8", created_at: 1, text: text.replace(/\\n/g, "\\r\\n"), ...extra });
  let queue = [], gone = []; const ed = $("#ic-editor");
  engine = (m, u) => u === "/api/intercept" ? { settings: {}, pending: queue, gone } : undefined;
  const show = async (...q) => { queue = q; await icRefresh(); };
  const rep = () => { icToRepeater(); return [$("#rep-target").value, $("#rep-raw").value, $("#rep-h2").checked]; };
"""


def test_a_held_request_goes_to_repeater_with_the_server_it_was_going_to():
    out = _page(_IC + """const got = [];
      for (const extra of [{}, { host: "::1", scheme: "https", port: 443 }, { scheme: null, port: null }]) {
        await show(held(got.length + 1, "GET /p HTTP/1.1\\nHost: evil.test:9\\n\\n", extra)); got.push(rep()[0]); }
      done(got);""")
    assert out == ["http://127.0.0.1:8099", "https://[::1]", "http://evil.test:9"]      # the last: held by an older version


# -- e1-1: headers and body as from History
def test_a_held_chunked_request_loses_its_transfer_encoding_in_repeater():
    out = _page(_IC + """await show(held(1, "POST /p HTTP/2.0\\nHost: a.test\\nTransfer-Encoding: chunked\\nX: 1\\n\\nhello\\n\\nyou"));
      const a = rep(); await show(held(2, "POST /p HTTP/1.1\\nHost: a.test\\n\\nx")); ed.value = "POST /p HTTP/1.1\\nHost: a.test\\nTransfer-Encoding: chunked\\n\\n0"; done([a, rep()]);""")
    assert out[0] == ["http://127.0.0.1:8099", "POST /p HTTP/1.1\nHost: a.test\nX: 1\n\nhello{{hex:0d0a}}{{hex:0d0a}}you", True]
    assert out[1][1:] == ["POST /p HTTP/1.1\nHost: a.test\nTransfer-Encoding: chunked\n\n0", False]     # typed on purpose: it stays


def test_a_held_binary_body_arrives_as_it_was(api, wire, scan_scope):
    body = bytes(range(256))
    text, enc = intercept.decode_body(body)
    assert enc == "latin-1"
    for typed, want in (("", body), ("ş", body.replace(b"ABC", "AşBC".encode()))):
        out = _page(_IC + "const it = held(1, 'POST /b HTTP/1.1\\nHost: a.test\\n\\n', { encoding: 'latin-1' }); it.text += " + json.dumps(text) + """;
          await show(it); ed.value = ic.original = it.text.replace(/\\r\\n?/g, "\\n"); ed.value = ed.value.replace("ABC", "A%sBC"); done(rep()[1]);""" % typed)
        r = api.post("/api/repeater/send", json={"target": wire.origin, "raw": out})
        assert r.status_code == 200, r.text
        assert wire.requests[-1].partition(b"\r\n\r\n")[2] == want


@pytest.mark.parametrize("original,edited", [
    ("a\r\nb\r\nc", "a\nB\nc"), ("a\rb\nc\r\nd", "a\nb\nNEW\nc\nd"), ("a\rb\nc\r\nd", "a\nd"), ("a\nb", "a\nb\nc"), ("one", "one\ntwo"), ("", "x\ny"), ("a\r\n", "")])
@pytest.mark.parametrize("multipart", [False, True])
def test_the_page_restores_line_ends_as_the_engine_does(original, edited, multipart):
    got = _page("done(icLineEnds(%s, %s, %s));" % (json.dumps(original), json.dumps(edited), json.dumps(multipart)))
    assert got == intercept._restore_line_ends(original, edited, multipart)


# -- e1-4: an unsent edit is kept
def test_an_unsent_edit_survives_a_look_at_another_message():
    out = _page(_IC + """const a = held(1, "GET /1 HTTP/1.1\\n\\n"), b = held(2, "GET /2 HTTP/1.1\\n\\n"); await show(a, b);
      const marks = () => $("#ic-list").children.map((li) => li.innerHTML.includes("unsent edit"));
      ed.value = "GET /mine"; $("#ic-catch-resp").checked = true; icSelect(2); const got = [[ed.value, $("#ic-catch-resp").checked, marks()]];
      await show(a, b); icSelect(1); got.push([ed.value, $("#ic-catch-resp").checked, marks()]);
      calls.length = 0; icDecide("forward"); await sleep(); got.push(calls[0].body);
      await show(b); icSelect(2); await show(a, b); icSelect(1); got.push(ed.value);      // decided: its edit is gone too
      done(got);""")
    assert out[0] == ["GET /2 HTTP/1.1\n\n", False, [True, False]]
    assert out[1] == ["GET /mine", True, [False, False]]
    assert out[2] == {"edited": "GET /mine", "intercept_response": True}
    assert out[3] == "GET /1 HTTP/1.1\n\n"


# -- e1-8: the client left while its request was held
def test_live_a_held_request_whose_client_left_leaves_the_queue(proxy, origin, conn, settings, api):  # noqa: F811
    project.new_project(True)
    settings(intercept=_ALL)
    s = ask(proxy, origin, "/left")
    item = _held(conn)[0]["id"]
    s.close()
    end = time.monotonic() + 5
    while db.intercept_get(conn, item)["state"] == "pending" and time.monotonic() < end:
        time.sleep(0.05)
    state = api.get("/api/intercept").json()
    if state["pending"]:
        api.post("/api/intercept/forward-all")
    assert db.intercept_get(conn, item)["state"] == "gone"
    assert state["pending"] == [] and item in state["gone"]
    assert row_of(conn, "/left")["status_code"] is None and origin.seen == []       # nothing was sent


def test_the_page_says_why_a_held_message_went_away():
    out = _page(_IC + """const a = held(1, "GET /1 HTTP/1.1\\n\\n"); await show(a); gone = [1]; await show(); const said = [...dialogs];
      await show(held(2, "GET /2 HTTP/1.1\\n\\n")); await show(); done([said, dialogs.length, ed.value]);""")
    assert len(out[0]) == 1 and out[0][0].startswith("#1: the connection closed")
    assert out[1:] == [1, ""]       # the second one was decided elsewhere: no message


# -- e1-2, e1-9: late answers on the Findings screen
_ISS = """const one = (id, extra = {}) => ({ id, name: "n" + id, severity: "high", confidence: "firm", host: "a.test", path: "/" + id, url: "http://a.test/" + id,
    count: 1, status: "open", origin: "passive", detail: "", evidence: "", description: "", remediation: "", flow_id: null, ...extra });
  const list = (...issues) => ({ issues, counts: {}, passive: true, scanned_upto: 0, last_flow: 0 }), title = () => $("#is-d-title").textContent;
"""


def test_a_late_false_positive_answer_leaves_the_finding_opened_since():
    out = _page(_ISS + """const a = one(1), b = one(2); engine = () => list(a, b); await issLoad(); const got = [];
      for (const [then, after] of [[() => issShow(b), list(b)], [() => issShow(b), list(a, b)], [() => $("#is-close").onclick(), list(a, b)], [() => {}, list(b)]]) {
        issShow(a); const [slow, go] = later(); engine = (m) => (m === "GET" ? slow : {}); const p = $("#is-fp-toggle").onclick(); await sleep(); then(); go(after); await p;
        got.push($("#is-detail").hidden ? null : title()); }
      done(got);""")
    assert out == ["n2", "n2", None, None]


@pytest.mark.parametrize("act", ["$('#is-clear').onclick()", "$('#is-fp').onchange()", "$('#is-fp-toggle').onclick()", "$('#is-passive').onchange()"])
def test_a_list_asked_for_before_a_change_is_dropped(act):
    out = _page(_ISS + """engine = () => list(one(1)); await issLoad(); issShow(iss.items[0]);
      const [slow, go] = later(); engine = () => slow; const poll = issLoad(); await sleep();
      engine = (m) => (m === "GET" ? { ...list(), passive: false } : {}); $("#is-passive").checked = false; await %s; await sleep(); const now = [iss.items.length, $("#is-passive").checked];
      go(list(one(1))); await poll; await sleep(); done([now, [iss.items.length, $("#is-passive").checked]]);""" % act)
    assert out == [[0, False], [0, False]]


def test_a_list_asked_for_while_a_change_runs_is_dropped():
    out = _page(_ISS + """engine = () => list(one(1)); await issLoad(); const [slow, go] = later();
      engine = (m) => (m === "POST" ? slow : list(one(1))); $("#is-passive").checked = false; const p = $("#is-passive").onchange(); await issLoad(); const during = $("#is-passive").checked;
      engine = () => ({ ...list(), passive: false }); go({}); await p; await sleep(); done([during, $("#is-passive").checked, iss.items.length, iss.loading, iss.changing]);""")
    assert out == [False, False, 0, False, 0]


# -- e1-3: the Start screen's link (ui.js runs in a browser only)
def test_the_high_findings_link_clears_the_old_filter():
    line = next(x for x in (STATIC / "ui.js").read_text(encoding="utf-8").splitlines() if "home.wHigh" in x)
    assert re.search(r'\$\("#is-host"\)\.value = \$\("#is-q"\)\.value = ""', line)


# -- e1-5, e1-6, e1-7
def test_websocket_messages_follow_the_language():
    out = _page("""const m = (id, extra) => ({ id, direction: "c2s", created_at: 1, type: "text", content: { text: "hi" }, injected: false, ...extra });
      engine = (x, u) => u.includes("/messages") ? { messages: [m(1, { type: "binary", content: { size: 2, base64: "AP8=" } }), m(2, { injected: true })] } : undefined;
      ws.flowId = "f1"; ws.state = "open"; await wsLoadMessages(true); const look = () => $("#ws-messages").children.map((d) => d.innerHTML).join();
      $("#ws-type").value = "binary"; $("#ws-inject-body").value = "?"; await $("#ws-send").onclick();
      const en = [look(), $("#ws-inject-state").textContent]; setLang("tr"); await sleep(); done([en, [look(), $("#ws-inject-state").textContent], calls.filter((c) => c.url.includes("/messages")).length]);""")
    (en, en_state), (tr, tr_state), asked = out
    assert "2 bytes" in en and "2 bayt" in tr and "2 bytes" not in tr and "enjekte" in tr
    assert en_state != tr_state and "base64" in tr_state and asked == 1


def test_a_swap_compares_again_when_a_result_is_shown():
    out = _page("""engine = (m, u, b) => ({ a: [["eq", b.a]], b: [["eq", b.b]], changes: 1, len_a: 1, len_b: 1, ratio: 0 });
      $("#cmp-result").hidden = true; $("#cmp-a").value = "one"; $("#cmp-b").value = "two"; await $("#cmp-swap").onclick(); const none = calls.length;
      await cmpRun(); const text = () => [$("#cmp-out-a").textContent, $("#cmp-out-b").textContent], first = text(); await $("#cmp-swap").onclick(); done([none, first, text()]);""")
    assert out == [0, ["two", "one"], ["one", "two"]]


def test_a_saved_note_shows_its_dot():
    out = _page("""const dot = $("#his-note-dot"), got = []; dot.hidden = true; current = flow(1); $("#ann-note").value = "n"; await $("#ann-save").onclick(); got.push(dot.hidden, current.note);
      $("#ann-note").value = ""; await $("#ann-save").onclick(); got.push(dot.hidden);
      const f = current, [slow, go] = later(); engine = (m) => (m === "POST" ? slow : undefined); $("#ann-note").value = "late"; const p = $("#ann-save").onclick(); current = flow(2); $("#ann-note").value = ""; go({}); await p;
      done([...got, dot.hidden, f.note, current.note]);""")
    assert out == [False, "n", True, True, "late", ""]
