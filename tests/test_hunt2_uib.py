"""The tool screens (Repeater, Intruder, Raw, Scanner, Tools): bytes of a loaded body, jobs that survive a reload or a
failed status poll, IPv6 targets, and what a refused request leaves on the screen."""
from __future__ import annotations

import json
import time

import pytest

from blackwall import config
from blackwall.web import intruder_routes, raw_routes, target_routes, tool_routes
from conftest import _free_port
from test_hunt_ui import _page


# -- uitools-1: line ends of a text body
def test_line_ends_of_a_text_body_become_markers():
    out = _page("""const b = (text, type) => bodyForEditor({ text, size: 9 }, type ? [["Content-Type", type]] : []);
      done([b("id,name\\r\\n1,a\\r\\n", "text/csv"), b("a\\rb"), b("ş\\r\\né\\r\\r\\n"), b("a\\nb\\n"),
            b("--x\\r\\nA: 1\\r\\n\\r\\nv\\rw\\r\\n--x--\\r\\n", "multipart/form-data; boundary=x")]);""")
    assert out == ["id,name{{hex:0d0a}}1,a{{hex:0d0a}}", "a{{hex:0d}}b", "ş{{hex:0d0a}}é{{hex:0d}}{{hex:0d0a}}", "a\nb\n",
                   "--x\r\nA: 1\r\n\r\nv{{hex:0d}}w\r\n--x--\r\n"]


@pytest.mark.parametrize("line", ["POST /c HTTP/1.1", "POST /c d HTTP/1.1"])       # the second one goes byte for byte
def test_the_marked_body_arrives_with_its_own_line_ends(api, wire, scan_scope, line):
    raw = f"{line}\nHost: 127.0.0.1:{wire.port}\nContent-Type: text/csv\n\nş,b{{{{hex:0d0a}}}}1,2{{{{hex:0d}}}}3"
    r = api.post("/api/repeater/send", json={"target": wire.origin, "raw": raw})
    assert r.status_code == 200 and not r.json().get("error"), r.text
    assert wire.requests[-1].partition(b"\r\n\r\n")[2] == "ş,b\r\n1,2\r3".encode()


# A Transfer-Encoding request goes byte for byte, and there the engine makes every editor line break a CRLF.
_TE = """const te = (body, source = "repeater") => ({ ...flow(1, "http://a.test/c"), source, req_body: body,
    req_headers: [["Host", "a.test"], ["Transfer-Encoding", "chunked"]] });
  const text = (f) => repInitFromFlow(f).raw.split("\\n\\n").slice(1).join("\\n\\n");
"""


def test_a_chunked_repeater_body_keeps_its_lines():
    out = _page(_TE + """const b = { text: "5\\r\\nhello\\r\\n0\\r\\n\\r\\nGET /admin HTTP/1.1\\r\\nX: 1\\r\\n\\r\\n", size: 9 };
      const lines = (s) => s.replace(/\\r\\n/g, "\\n"), bin = { base64: btoa("5\\r\\nhello wide\\xff\\nworld wide\\r\\n0\\r\\n\\r\\n"), size: 9 };
      done([lines(text(te(b))), lines(text(te(b, "proof"))), text(te({ text: "a\\nb\\rc\\r\\r\\n", size: 9 })), lines(text(te(bin))),
            text(te(b, "proxy")), rawFromFlow(te(b)).includes("5{{hex:0d0a}}hello"), raceRawFromFlow(te(b)).includes("5{{hex:0d0a}}hello")]);""")
    smuggled = "5\nhello\n0\n\nGET /admin HTTP/1.1\nX: 1\n\n"
    assert out == [smuggled, smuggled, "a{{hex:0a}}b{{hex:0d}}c{{hex:0d}}\r\n", "5\nhello wide{{hex:ff0a}}world wide\n0\n\n",
                   smuggled.replace("\n", "{{hex:0d0a}}"), True, True]      # the others are not sent byte for byte


def test_a_chunked_body_arrives_as_it_was_when_it_is_sent_again(api, wire, scan_scope):
    body = b"7\r\na\nb\rc\xc5\x9f\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nX: 1\r\n\r\n"
    text = _page(_TE + "done(text(te({ text: %s, size: 9 })));" % json.dumps(body.decode())).replace("\r\n", "\n")      # as a textarea has it
    r = api.post("/api/repeater/send", json={"target": wire.origin, "raw": f"POST /c HTTP/1.1\nHost: a.test\nTransfer-Encoding: chunked\n\n{text}"})
    assert r.status_code == 200, r.text
    assert r.json()["sent_raw"].encode().partition(b"\r\n\r\n")[2] == body


# -- uitools-2: jobs after a reload and after a failed poll
# Timers run only when the test says so: `tick()` fires those that wait, `waits` holds their delays.
_TIMERS = """const real = setTimeout; let timers = [];
  globalThis.setTimeout = (f, ms = 0) => { const h = { f, ms }; timers.push(h); return h; };
  globalThis.clearTimeout = (h) => { timers = timers.filter((x) => x !== h); };
  const calm = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => real(r, 1)); };
  const waits = () => timers.map((h) => h.ms);
  const tick = async () => { const now = timers; timers = []; now.forEach((h) => h.f()); await calm(); };
  await calm(); timers = [];
"""
_VIEWS = """const view = {
    "/api/intruder/status/i1": { state: "running", done: 6, total: 200, results: [], grep_terms: [], extract: [], stopped: null },
    "/api/raw/jobs/r1": { state: "running", round: 2, repeat: 9, matches: 0, elapsed: 1, rows: [], match_results: [] },
    "/api/tools/job/p1": { state: "running", done: 1, total: 5, requests: 1, log: [], found: [], rows: [] },
    "/api/tools/job/d1": { state: "running", done: 1, total: 5, loads: 1, log: [], found: [], rows: [] },
    "/api/tools/job/a1": { state: "running", done: 1, total: 5, log: [], found: [], rows: [] },
    "/api/target/job/c1": { state: "running", done: 1, max_pages: 5, queued: 1, log: [] },
    "/api/target/job/s1": { state: "running", done: 1, total: 5, hits: [] },
    "/api/recon/probe/b1": { state: "running", done: 1, total: 5, rows: [], skipped: [], log: [] } };
  const JOBS = [["i1", "intruder"], ["i0", "intruder"], ["r1", "raw"], ["p1", "paramminer"], ["d1", "domscan"], ["a1", "authz"],
    ["c1", "crawl"], ["s1", "discover"], ["b1", "probe"]].map(([id, kind]) => ({ id, kind, state: "running" }));
  let broken = null;
  engine = (m, u) => u === "/api/jobs/running" ? { jobs: JOBS } : m === "GET" && view[u] ? (broken || view[u]) : undefined;
  const BTN = { "#intr": "#intr-start", "#raw": "#raw-send", "#pm": "#pm-start", "#dsc": "#dsc-start", "#az": "#az-start",
    "#cr": "#cr-start", "#ds": "#ds-start", "#rc": "#rc-probe" };
  $("#raw-cancel").hidden = true;
  for (const [p, s] of Object.entries(BTN)) { $(p + "-cancel").disabled = p !== "#raw"; $(s).disabled = false; }
  // [Start is locked, Cancel can be used] of every screen
  const buttons = () => Object.entries(BTN).map(([p, s]) => [$(s).disabled, !$(p + "-cancel").disabled && !$(p + "-cancel").hidden]);
  const states = () => ["#intr-progress", "#raw-state", "#pm-state", "#dsc-state", "#az-state", "#cr-state", "#ds-state", "#rc-state"].map((s) => $(s).textContent);
"""


def test_running_jobs_are_followed_again_after_a_reload():
    out = _page(_TIMERS + _VIEWS + """const before = buttons(); await resumeJobs(); await calm();
      const after = buttons(); calls.length = 0;
      for (const p of Object.keys(BTN)) await $(p + "-cancel").onclick();
      done([before, after, $("#intr-progress").textContent, calls.filter((c) => c.method === "POST").map((c) => c.url)]);""")
    before, after, progress, cancels = out
    assert before == [[False, False]] * 8 and after == [[True, True]] * 8
    assert "6/200" in progress
    assert cancels == ["/api/intruder/cancel/i1", "/api/raw/jobs/r1/cancel", "/api/tools/job/p1/cancel", "/api/tools/job/d1/cancel",
                       "/api/tools/job/a1/cancel", "/api/target/job/c1/cancel", "/api/target/job/s1/cancel", "/api/recon/probe/b1/cancel"]


@pytest.mark.parametrize("answer", ['[500, { detail: "x" }]', 'Promise.reject(new Error("down"))'])
def test_one_failed_poll_leaves_cancel_and_goes_on(answer):
    out = _page(_TIMERS + _VIEWS + """await resumeJobs(); await calm();
      Object.defineProperty(globalThis, "bad", { get: () => %s });
      const ok = engine; engine = (m, u) => view[u] ? bad : ok(m, u);
      await tick(); const failed = [buttons(), states(), waits()];
      engine = ok; await tick(); done([failed, buttons(), states()]);""" % answer)
    (buttons, states, waits), later, texts = out
    assert buttons == [[True, True]] * 8 and later == [[True, True]] * 8
    assert all("could not be read" in s for s in states) and not any("could not be read" in s for s in texts)
    assert len(waits) == 7 and set(waits) == {3000}          # crawl and discovery share one timer


def test_a_job_the_engine_forgot_frees_the_buttons():
    out = _page(_TIMERS + _VIEWS + """await resumeJobs(); await calm();
      const ok = engine; engine = (m, u) => view[u] ? [404, { detail: "GONE" }] : ok(m, u);
      await tick(); done([buttons(), states(), waits()]);""")
    assert out == [[[False, False]] * 8, ["⚠ GONE"] * 8, []]


def test_a_restarted_engine_frees_the_buttons():      # its API token is new: the open page gets 401, never 404
    out = _page(_TIMERS + _VIEWS + """await resumeJobs(); await calm();
      $("#rc-domain").value = "a.test"; const ok = engine;
      engine = (m, u) => u === "/api/recon/subdomains" ? { job_id: "f1" } : u === "/api/recon/subdomains/f1" ? { state: "running" } : ok(m, u);
      await $("#rc-find").onclick(); await calm(); const find = $("#rc-find").disabled;
      engine = () => [401, { detail: "TOKEN" }];
      await tick(); const jobs = [buttons(), states(), find, $("#rc-find").disabled, $("#rc-find-state").textContent];
      await resumeJobs(); done([...jobs, waits()]);""")
    gone = "⚠ The job cannot be read (the engine may have restarted or forgotten it)."
    assert out == [[[False, False]] * 8, [gone] * 8, True, False, gone, []]


def test_a_raw_cancel_that_failed_can_be_pressed_again():
    out = _page(_TIMERS + _VIEWS + """await resumeJobs(); await calm(); const ok = engine, got = [];
      for (const status of [500, 200]) {
        engine = (m, u) => m === "POST" ? [status, {}] : ok(m, u);
        await $("#raw-cancel").onclick(); got.push($("#raw-cancel").disabled);
      }
      done(got);""")
    assert out == [False, True]


def test_the_list_of_running_jobs_holds_the_users_own(api, agent_api, monkeypatch):
    now = time.time()
    job = lambda age, **kw: {"created": now - age, "state": "running", **kw}      # noqa: E731
    for table, jobs in ((intruder_routes.INTRUDER_JOBS, {"i1": job(5, agent=False), "i2": job(1, agent=True)}),
                        (raw_routes.RAW_JOBS, {"r1": job(4), "r2": job(1, state="done")}),
                        (target_routes.TARGET_JOBS, {"c1": job(3, kind="crawl"), "c2": job(1, kind="crawl", agent=True)}),
                        (tool_routes.TOOL_JOBS, {"t1": job(2, kind="authz", agent=False), "t2": job(1, kind="probe", agent=True)})):
        for jid, j in jobs.items():
            monkeypatch.setitem(table, jid, j)
    r = api.get("/api/jobs/running")
    assert r.status_code == 200
    ours = [j for j in r.json()["jobs"] if j["id"] in ("i1", "i2", "r1", "r2", "c1", "c2", "t1", "t2")]
    assert ours == [{"id": "t1", "kind": "authz", "state": "running"}, {"id": "c1", "kind": "crawl", "state": "running"},
                    {"id": "r1", "kind": "raw", "state": "running"}, {"id": "i1", "kind": "intruder", "state": "running"}]
    assert agent_api.get("/api/jobs/running").status_code == 403


def test_a_tool_job_knows_who_started_it():
    from blackwall import netguard
    made = []
    try:
        for agent in (False, True):
            token = netguard.agent_ctx.set(agent)
            try:
                made.append(tool_routes._new_tool_job("probe"))
            finally:
                netguard.agent_ctx.reset(token)
        assert [j["agent"] for j in made] == [False, True]
    finally:
        for j in made:
            tool_routes.TOOL_JOBS.pop(j["id"], None)


# -- uitools-6, uitools-10: the scanner
_SCAN = _TIMERS + """const job = { id: 1, state: "running", points_total: 6, points_done: 0, requests_done: 0, requests_total: 1, requests: 0,
    found: [], targets: [], log: [], checks: [] };
  let list = { jobs: [job] }; engine = (m, u) => u === "/api/scan" ? (m === "POST" ? { oast: true } : list) : undefined;
"""


@pytest.mark.parametrize("answer", ["[500, {}]", 'Promise.reject(new Error("down"))'])
def test_the_scanner_goes_on_after_a_failed_poll(answer):
    out = _page(_SCAN + """await scPoll(); const good = [waits(), $("#sc-state").hidden];
      const ok = engine; engine = (m, u) => u === "/api/scan" ? %s : ok(m, u);
      await tick(); const bad = [waits().filter((w) => w === 3000).length, $("#sc-state").hidden, $("#sc-state").textContent];
      engine = ok; list = { jobs: [{ ...job, state: "done" }] };
      await tick(); done([good, bad, [waits(), $("#sc-state").hidden]]);""" % answer)
    good, bad, end = out
    assert good == [[1200], True] and end == [[], True]
    assert bad[:2] == [1, False] and "could not be read" in bad[2]


def test_the_scanner_stops_asking_a_restarted_engine():
    out = _page(_SCAN + """await scPoll(); engine = () => [401, { detail: "TOKEN" }]; await tick();
      done([waits(), $("#sc-state").hidden, $("#sc-state").textContent]);""")
    assert out[:2] == [[], False] and "may have restarted" in out[2]


def test_two_scanner_polls_at_once_leave_one_chain():
    assert _page(_SCAN + "await Promise.all([scPoll(), scPoll()]); done(waits());") == [1200]


def test_a_double_click_starts_one_scan():
    out = _page(_SCAN + """const posts = () => calls.filter((c) => c.method === "POST" && c.url === "/api/scan").length;
      const ok = engine; await Promise.all([scStart({ host: "a.test" }), scStart({ host: "a.test" })]); const once = posts();
      engine = (m, u) => m === "POST" ? [403, { detail: "NO" }] : ok(m, u); await scStart({ host: "a.test" });
      engine = (m, u) => m === "POST" ? Promise.reject(new Error("down")) : ok(m, u); await scStart({ host: "a.test" });
      engine = ok; await scStart({ host: "a.test" }); done([once, posts()]);""")
    assert out == [1, 4]           # after a refusal and after a lost engine a scan can be started again


def test_a_double_click_starts_one_attack():
    out = _page(_TIMERS + """engine = (m, u) => m === "POST" ? { job_id: "i1" } : { state: "done", done: 1, total: 1, results: [], grep_terms: [], extract: [] };
      $("#intr-req").value = "GET /§a§ HTTP/1.1\\nHost: a.test\\n\\n"; $("#intr-target").value = "https://a.test";
      const b = $("#intr-start"); await Promise.all([b.onclick(), b.onclick()]); await calm();
      done(calls.filter((c) => c.url === "/api/intruder/start").length);""")
    assert out == 1


# -- uitools-7: the box "request actually sent"
@pytest.mark.parametrize("answer", ['[403, { detail: "NO" }]', 'Promise.reject(new Error("down"))'])
def test_a_refused_send_leaves_no_earlier_request_in_the_sent_box(answer):
    out = _page("""repNewTab({ name: "n", target: "http://a.test", raw: "GET / HTTP/1.1\\n\\n" });
      engine = (m, u) => u === "/api/repeater/send" ? { sent_raw: "GET /first", status_code: 200, resp_headers: [], resp_body: null } : undefined;
      await sendRepeater(); const first = [$("#rep-sent").textContent, repActive().sent];
      engine = (m, u) => u === "/api/repeater/send" ? %s : undefined;
      await sendRepeater(); done([first, $("#rep-sent").textContent, repActive().sent, $("#rep-resp").textContent.length > 0]);""" % answer)
    assert out == [["GET /first", "GET /first"], "", "", True]


# -- uitools-9, intruder-2, uitraffic-7: targets
def test_targets_without_a_scheme_and_ipv6_targets():
    out = _page("""const v6 = flow(1, "http://[::1]:8081/x"); v6.host = "::1"; current = v6;
      tg.host = "::1"; $("#wsr-from-history").onclick(); const ws6 = $("#wsr-url").value;
      done([parseTarget("a.test:8443"), parseTarget("a b"), parseTarget("http://a.test"), flowTargetUrl(v6), parseTarget(flowTargetUrl(v6)),
            flowTargetUrl({ scheme: "https", host: "::1", port: 443 }), flowTargetUrl(flow(1, "http://a.test:81/")),
            tgOrigin({ scheme: "http", port: 8081 }), ws6]);""")
    assert out == [{"scheme": "https", "host": "a.test", "port": 8443}, {"scheme": "https", "host": "a b", "port": 0},
                   {"scheme": "http", "host": "a.test", "port": 0}, "http://[::1]:8081", {"scheme": "http", "host": "::1", "port": 8081},
                   "https://[::1]", "http://a.test:81", "http://[::1]:8081", "ws://[::1]:8081/x"]


def test_intruder_takes_a_bracketed_ipv6_host_that_is_in_scope(api):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["::1"], out_of_scope=[]))
    try:
        body = {"request_text": "GET /§a§ HTTP/1.1\nHost: x\n\n", "scheme": "http", "port": _free_port(), "payload_sets": [["1"]], "timeout": 1}
        r = api.post("/api/intruder/start", json={**body, "host": " [::1] "})
        assert r.status_code == 200, r.text
        assert intruder_routes.INTRUDER_JOBS[r.json()["job_id"]]["host"] == "::1"
        assert api.post("/api/intruder/start", json={**body, "host": "[::2]"}).status_code == 403
    finally:
        config.save(before)


# -- uixss-5: header and body views
@pytest.mark.parametrize("fn", ["lines", "halves"])
def test_the_views_of_a_verbatim_answer_split_after_its_headers(fn):
    notes = "# sent verbatim over a socket — request line is not 'METHOD target HTTP/1.1'\n# this mode does not apply HTTP/2\n\n"
    head, body = "HTTP/1.1 200 OK\nSet-Cookie: sid=1\n", "<html>\n\nHTTP/1.1 x"
    out = _page("""const src = fs.readFileSync(process.argv[3] + "/ui.js", "utf-8");
      const part = src.slice(src.indexOf("  const JSON_BIT ="), src.indexOf("  const small = (s) =>"));
      const fn = new Function(part + "; return %s;")(), box = new El("div"), got = [];
      for (const text of %s) { fn(box, text); got.push([box.querySelector(".hd").textContent, box.querySelector(".bd").textContent]); }
      done(got);""" % (fn, json.dumps([notes + head + "\n" + body, head + "\n" + body])))
    assert out == [[notes + head + "\n", body], [head + "\n", body]]


# -- uilang-7: a refused value
def test_a_list_of_validation_errors_is_shown_as_text(api):
    detail = api.post("/api/authz", json={"flow_ids": [1], "replace": [{"from": "a", "to": "x" * 9000}]})
    assert detail.status_code == 422 and isinstance(detail.json()["detail"], list)
    out = _page("""engine = (m) => m === "POST" ? [422, %s] : undefined;
      selectedId = 1; $("#az-target").value = "flow"; await $("#az-start").onclick(); const az = $("#az-state").textContent;
      $("#intr-req").value = "GET /§a§ HTTP/1.1\\n\\n"; $("#intr-target").value = "https://a.test"; await $("#intr-start").onclick();
      done([az, dialogs]);""" % json.dumps(detail.json()))
    az, dialogs = out
    assert az.startswith("⚠ replace.0.to: ") and "8192" in az
    assert len(dialogs) == 1 and "8192" in dialogs[0] and "[object" not in dialogs[0]
