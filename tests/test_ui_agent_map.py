"""The agent's map (graph.js) must never say something the log does not: what waits, what was stopped, what reached the
target. Each case is one a review found drawn wrong. The file runs in node on the small DOM of test_hunt_ui."""
from __future__ import annotations

import json

from test_hunt_ui import STATIC, _page

# What graph.js needs beyond that DOM.
_MAP = r"""
  Object.assign(El.prototype, { removeAttribute(k) { delete this.attrs[k]; }, replaceChildren(...c) { this._text = ""; this.children = []; this.append(...c); }, closest() { return this.gm ||= new El("section"); },
    contains(n) { return this === n || this.all().includes(n); }, getTotalLength: () => 100, scrollIntoView() { opened.push(this.name || this.dataset.key || this.className); }, dispatchEvent() {} });
  Object.defineProperty(El.prototype, "parentElement", { get() { return this.wrap ||= Object.assign(new El("div"), { clientWidth: 1100 }); } });
  const opened = [], timers = [], make = document.createElement; let D = { audit: [], approvals: [], findings: [] }, id = 0;
  document.createElement = (t) => { const e = make(t); e.style = { setProperty() {} }; return e; }; document.createElementNS = (_, t) => document.createElement(t);
  globalThis.MutationObserver = globalThis.ResizeObserver = class { observe() {} }; globalThis.setInterval = (f) => { timers.push(f); return 1; };
  engine = (m, u) => u.startsWith("/api/agent/audit") ? { audit: [...D.audit].reverse() } : u === "/api/agent/approvals" ? { approvals: D.approvals } : u === "/api/agent/findings" ? { findings: D.findings } : undefined;
  const M = "main:claude-code", S = "http://shop.test";
  const row = (x) => ({ id: ++id, run_id: M, tool: "send_request", decision: "allowed", requests: 1, summary: {}, approval_id: null, ...x }), to = (method, path) => ({ method, url: S + path });
  const ask = (i, x) => ({ id: i, run_id: M, status: "pending", tool: "send_request", created: 1, what: "", ...x }), found = (i, path, status, x) => ({ id: i, title: "F" + i, url: S + path, status, run_label: M, ...x });
  $("#pane-agent").classList.add("active");
  vm.runInThisContext(fs.readFileSync(process.argv[3] + "/graph.js", "utf-8"), { filename: "graph.js" }); await sleep(10);
  const nodes = () => $("#gm-body").children.filter((n) => n.classList.contains("gm-n"));
  const see = async (d) => { D = { audit: [], approvals: [], findings: [], ...d }; timers.at(-1)(); await sleep(10);
    return { n: ["ok", "w", "x", "p"].map((k) => +$("#gm-n-" + k).textContent), cards: nodes().slice(1).map((n) => n.children.slice(1).map((c) => c.textContent).join(" | ")),
      agent: nodes()[0] ? nodes()[0].children[2].textContent : "", empty: nodes().length ? "" : $("#gm-body").children[0].children[0].textContent,
      crossing: ($("#gm-body").querySelector("svg") || { children: [] }).children.filter((c) => c.tag === "path" && / ?L\d/.test(c.attrs.d) && c.attrs.d.includes("C")).length }; };
"""


def _map(case: str):
    return _page(_MAP + case)


def test_every_waiting_call_is_counted_also_without_an_address():
    out = _map("""done(await see({ audit: [row({ tool: "run_intruder", decision: "pending", requests: 0, approval_id: "a", summary: { request_lines: ["DELETE /api/orders/1 HTTP/1.1 -> http://shop.test:80"] } })],
      approvals: [ask("a", { tool: "run_intruder" }), ask("b", { tool: "run_authz", created: 2 })] }));""")
    assert out["n"] == [0, 2, 0, 0] and out["crossing"] == 0
    assert out["cards"] == ["Intruder /api/orders/1 | Waiting for your decision", "Access test | Waiting for your decision"]


def test_many_waiting_calls_fold_into_a_card_that_still_waits():
    out = _map("""const r = await see({ approvals: [1, 2, 3, 4, 5].map((i) => ask("k" + i, { created: i })) }); done([r, nodes().at(-1).className]);""")
    assert out[0]["n"][1] == 5 and out[0]["cards"][-1] == "3 more requests | Waiting for your decision" and out[1] == "gm-n more w"


def test_a_job_is_drawn_with_the_most_it_may_send_and_a_replay_of_the_engine_is_not_the_agents():
    out = _map("""done(await see({ audit: [row({ tool: "crawl", requests: 500, summary: { start_url: S + "/" } }), row({ tool: "proof_replay", requests: 10, summary: to("GET", "/a") }), row({ tool: "decode", requests: 0 })] }));""")
    assert out["n"] == [1, 0, 0, 0] and out["agent"] == "at most 500 requests" and out["cards"] == ["/ | at most 500 requests · Crawler"]


def test_refusals_without_an_address_are_counted_and_nothing_crosses_the_wall():
    out = _map("""done(await see({ audit: [row({ tool: "crawl", decision: "blocked-scope", requests: 0, summary: { start_url: "http://out.example/" } }), row({ tool: "forbidden", decision: "denied", requests: 0 }),
      row({ tool: "host_header", decision: "blocked-scope", requests: 0, summary: { connect: S, foreign_host: "evil.example" } }), row({ decision: "blocked-budget", requests: 0, summary: to("GET", "/z") })] }));""")
    assert out["n"] == [0, 0, 4, 0] and out["crossing"] == 0 and out["agent"] == "sent 0 requests"


def test_a_finding_on_a_refused_address_does_not_count_as_reached():
    out = _map("""done(await see({ audit: [row({ decision: "blocked-scope", requests: 0, summary: to("GET", "/adm") })], findings: [found(1, "/adm", "candidate"), found(2, "/x", "false_positive")] }));""")
    assert out["n"] == [0, 0, 1, 0] and out["crossing"] == 0
    assert out["cards"] == ["GET shop.test | Out of scope, blocked", "F1 | Not proven yet · no request in the log"]


def test_what_the_user_denied_is_shown_and_approved_calls_are_counted_one_by_one():
    out = _map("""done(await see({ audit: [...Array(3)].map(() => row({ summary: to("GET", "/o") })).concat([row({ approval_id: "o", summary: to("DELETE", "/o") }), row({ decision: "pending", requests: 0, approval_id: "n", summary: to("DELETE", "/z") }),
      row({ decision: "denied", requests: 0, approval_id: "n", summary: to("DELETE", "/z") })]), approvals: [ask("o", { status: "used" }), ask("n", { status: "denied" })], findings: [found(1, "/o", "proven")] }));""")
    assert out["n"] == [1, 0, 1, 1]      # the refused call is two rows of the log and one refusal
    assert out["cards"] == ["DELETE /z | You denied it", "/o | 4 requests · 1 approved · GET, DELETE", "F1 | Proven"]


def test_the_run_that_waits_is_shown_until_the_user_picks_one():
    out = _map("""const d = { audit: [row({ run_id: "cage:b2", summary: to("GET", "/b") }), row({ summary: to("GET", "/a") })], approvals: [ask("z", { run_id: "cage:b2" })] };
      const first = (await see(d)).n; $("#gm-run").onchange({ target: { value: M } }); const picked = (await see({ ...d, audit: [...d.audit, row({ summary: to("GET", "/c") })] })).n;
      done([first, picked, $("#gm-run").children.map((o) => o.textContent)]);""")
    assert out[0] == [1, 1, 0, 0] and out[1] == [2, 0, 0, 0] and out[2] == [M_RUN, "cage:b2 (1 waiting)"]


M_RUN = "main:claude-code"


def test_an_old_row_that_changes_later_changes_the_map():
    out = _map("""const a = [row({ summary: to("GET", "/slow") }), ...[...Array(30)].map(() => row({ summary: to("GET", "/x") }))]; const before = (await see({ audit: a })).n;
      a[0] = { ...a[0], decision: "blocked-scope", requests: 0 }; done([before, (await see({ audit: a })).n]);""")
    assert out == [[2, 0, 0, 0], [1, 0, 1, 0]]


def test_the_empty_map_tells_no_run_from_a_run_without_requests():
    out = _map("""done([(await see({ audit: [row({ tool: "decode", requests: 0 })] })).empty, (await see({})).empty]);""")
    assert out == ["The agent has not sent a request to a target yet", "The agent has not run yet"]


def test_the_cut_of_the_log_is_said_and_text_of_the_target_stays_text():
    out = _map("""await see({ audit: [...Array(2000)].map(() => row({ summary: to("GET", "/x") })), findings: [found(1, "/x", "proven", { title: "<img src=x>\\u202e" })] });
      const n = nodes().at(-1); done([$("#gm-cut").hidden, n.querySelector("b").textContent, $("#gm-body").querySelectorAll("img").length]);""")
    assert out == [False, "<img src=x>\ufffd", 0]


def test_a_card_never_puts_the_focus_on_a_button_that_decides():
    out = _map("""const on = []; El.prototype.focus = function () { on.push(this.tag); }; agDrawPending([ask("a1", { request_details: { requests: [], requests_total: 0 } })], []);
      await see({ approvals: [ask("a1")], findings: [found(1, "/x", "candidate")] }); for (const n of nodes()) if (n.onclick) n.onclick(); done([on, calls.filter((c) => c.method === "POST").length]);""")
    assert "button" not in out[0] and out[0] and out[1] == 0


def test_a_raw_request_keeps_its_own_path():
    """The engine writes only the server into "url" for a raw request; its path is in the request line."""
    from blackwall import agentpolicy
    raw = [json.dumps({"raw": f"{m} {p} HTTP/1.1\r\nHost: shop.test\r\n\r\n", "target": "http://shop.test"}).encode() for m, p in (("GET", "/a"), ("GET", "/b"), ("DELETE", "/users/7"))]
    one, two, three = (agentpolicy.describe("send_request", "POST", "/api/agent/send", "", b)["summary"] for b in raw)
    assert one["url"] == "http://shop.test" and one["request_lines"] == ["GET /a HTTP/1.1 -> http://shop.test:80"]
    out = _map("""done(await see({ audit: [row({ summary: %s }), row({ summary: %s }), row({ decision: "pending", requests: 0, approval_id: "r", summary: %s })], approvals: [ask("r")], findings: [found(1, "/a", "proven")] }));""" % tuple(map(json.dumps, (one, two, three))))
    assert out["n"] == [2, 1, 0, 1]
    assert out["cards"] == ["DELETE /users/7 | Waiting for your decision", "GET /a | 1 request · shop.test", "GET /b | 1 request · shop.test", "F1 | Proven"]


def test_a_waiting_card_opens_its_own_approval_and_a_refused_one_the_log():
    out = _map("""El.prototype.scrollIntoView = function () { opened.push(this === $("#ag-audit-card") ? "log" : (this.children[0] || this).textContent); };
      agDrawPending([ask("a1", { request_details: { requests: [], requests_total: 0 } }), ask("a2", { created: 2, request_details: { requests: [], requests_total: 0 } })], []);
      await see({ audit: [row({ decision: "denied", requests: 0, summary: to("GET", "/n") }), row({ decision: "denied", requests: 0, summary: to("GET", "/n") })], approvals: [ask("a1"), ask("a2", { created: 2 })] });
      const text = nodes()[3].children[2].textContent; for (const i of [2, 3]) nodes()[i].onclick(); done([opened.map((x) => x.includes("a2") ? "a2" : x), text.endsWith("2\u00d7")]);""")
    assert out == [["a2", "log"], True]


def test_redirects_count_as_at_most_and_the_log_is_read_as_far_as_the_label_says():
    out = _map("""const r = await see({ audit: [row({ requests: 6, summary: { ...to("GET", "/r"), follow_redirects: true } })] }); done([r.agent, calls.filter((c) => c.url.includes("audit")).at(-1).url]);""")
    assert out == ["at most 6 requests", "/api/agent/audit?limit=2000"]


def test_the_map_tells_when_it_is_drawn_also_after_a_failed_load():
    out = _page(_MAP.replace("await sleep(10);\n", "const start = window.bwMapDrawn; await sleep(10); const loaded = window.bwMapDrawn;\n") + """
      window.bwMapDrawn = false; engine = () => [500, {}]; timers.at(-1)(); await sleep(10); done([start, loaded, window.bwMapDrawn]);""")
    assert out == [False, True, True]


def test_the_page_loads_the_map_after_the_scripts_it_uses():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert html.index("/static/app.js") < html.index("/static/ui.js") < html.index("/static/graph.js") and json.dumps("gm-body")[1:-1] in html
