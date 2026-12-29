"""Second hunt, UI part A: the agent limits, the scope, network and DOM monitor forms, History, Intercept, the site map, the
agent's map and the language switch. app.js runs in node on the small DOM of test_hunt_ui."""
from __future__ import annotations

import json
import re

import pytest
from test_hunt_ui import STATIC, _page
from test_ui_agent_map import _map

from blackwall import agentpolicy, db, ratelimit
from blackwall.agentpolicy import facts

UI = (STATIC / "ui.js").read_text(encoding="utf-8")
APP = (STATIC / "app.js").read_text(encoding="utf-8")


# -- proxy-4: the Repeater goes to the server that was contacted

def test_a_history_row_goes_back_to_the_server_that_was_contacted():
    out = _page("""const init = (x, url) => repInitFromFlow(flow(1, url, x)), at = (x, url) => init(x, url).target;
      const edited = init({ host: "127.0.0.1", port: 41489, req_headers: [["Host", "evil.test:39177"]] }, "http://evil.test:39177/reset");
      done([edited.target, edited.raw.split("\\n").slice(0, 2), at({ scheme: "https", port: 443 }, "https://a.test/x"), at({ host: "::1", port: 8080 }, "http://x.test/"),
        at({ host: null, port: null }, "https://old.test:8443/x")]);""")
    assert out[0] == "http://127.0.0.1:41489" and out[1] == ["GET /reset HTTP/1.1", "Host: evil.test:39177"]
    assert out[2:] == ["https://a.test", "http://[::1]:8080", "https://old.test:8443"]


# -- policy-3, uitraffic-2, uitraffic-3, uilang-1: the agent limits

_POLICY = """let pol = { budget: { max_requests: 5000, max_duration_s: 7200, max_concurrent_jobs: 4 }, approval: { large_job: "ask", large_job_threshold: 1000, unsafe_methods: "ask", race: "ask", exploit_write: "allow", foreign_host: "allow", password_guess: "ask", password_guess_threshold: 20, internal_address: "ask" } };
  let broken = false; const sent = () => calls.filter((c) => c.method === "POST" && c.url === "/api/agent/policy").map((c) => c.body);
  engine = (m, u, b) => { if (u !== "/api/agent/policy") return undefined; if (m === "POST") { pol = b; return pol; } return broken ? [500, { detail: "x" }] : pol; };
  const F = ["#ag-max-requests", "#ag-max-duration", "#ag-max-jobs", "#ag-thr", "#ag-guess-thr"], state = () => $("#ag-state").textContent;
"""


def test_a_limit_that_is_no_whole_number_is_refused_and_named():
    out = _page(_POLICY + """await agLoad(); const res = [];
      for (const f of F) for (const v of ["", "2h", "5.000", "7,200", "-5", "1e4", "abc"]) {
        const was = $(f).value; $(f).value = v; await $("#ag-save").onclick(); await sleep(0); res.push([sent().length, state().includes("Nothing was saved"), $(f).value === v]); $(f).value = was; }
      const name = state(); $(F[0]).value = " 300 "; $(F[1]).value = "0"; await $("#ag-save").onclick(); await sleep(); done([res, name, sent().map((b) => b.budget), state(), $(F[0]).value]);""")
    assert out[0] == [[0, True, True]] * 35 and "Guessing threshold" in out[1]
    assert out[2] == [{"max_requests": 300, "max_duration_s": 0, "max_concurrent_jobs": 4}]
    assert out[3:] == ["Saved", "300"]


def test_a_policy_that_was_not_read_cannot_be_saved():
    out = _page("""const off = $("#ag-save").disabled;""" + _POLICY + """broken = true; for (const f of F) $(f).value = "7"; await agLoad(); await $("#ag-save").onclick(); const first = [sent().length, $("#ag-save").disabled, state()];
      broken = false; await agLoad(); const read = [$("#ag-save").disabled, state(), $("#ag-unsafe_methods").value, $(F[0]).value]; broken = true; await agLoad();
      done([off, first, read, $("#ag-save").disabled]);""")
    assert out[0] is True and out[1][:2] == [0, True] and "could not be read" in out[1][2]
    assert out[2] == [False, "", "ask", "5000"]
    assert out[3] is False      # a later failed read does not lock what is known


@pytest.mark.parametrize("bad", [-1, 0.5, "", "2h", "-3", None, True, [], "9" * 400])
@pytest.mark.parametrize("part,key", [("budget", "max_requests"), ("approval", "large_job_threshold")])
def test_the_engine_refuses_a_limit_it_cannot_read(agent_api, bad, part, key):
    h = agent_api.human
    before = h.get("/api/agent/policy").json()
    r = h.post("/api/agent/policy", json={part: {key: bad}})
    assert r.status_code == 400 and key in r.json()["detail"]
    assert h.get("/api/agent/policy").json() == before


def test_the_engine_takes_whole_limits_in_every_form(agent_api):
    h = agent_api.human
    got = [h.post("/api/agent/policy", json={"budget": {"max_requests": v}}).json()["budget"]["max_requests"] for v in (0, 12, "300", 5000.0)]
    assert got == [0, 12, 300, 5000]


def test_only_a_written_zero_in_the_config_means_unlimited():
    got = [agentpolicy.normalize({"budget": {"max_requests": v}})["budget"]["max_requests"] for v in (0, "0", 7, -1, 0.5, "x", float("inf"), 2.5)]
    assert got == [0, 0, 7, 5000, 5000, 5000, 5000, 2]


@pytest.mark.parametrize("value,want", [(-1, 1), (0, 1), (0.5, 1), (300, 300), ("x", 1000), (float("inf"), 1000)])
def test_a_low_job_threshold_in_the_config_stays_the_strict_one(value, want):
    """Too low a threshold asks for every job; the default would let jobs of 1000 requests go."""
    assert agentpolicy.normalize({"approval": {"large_job_threshold": value}})["approval"]["large_job_threshold"] == want


# -- uilang-0, uitraffic-6: unsaved edits survive a look at another screen

_SCOPE = """let cfg = { scope_enabled: true, allowed_hosts: ["a.test"], excluded_hosts: ["x.a.test"], global_headers: [{ name: "X-H", value: "me", enabled: true }], rate_limit: { enabled: true, rps: 10, exempt_hosts: [], per_host: { "p.test": 2 } } };
  const posts = () => calls.filter((c) => c.method === "POST" && c.url === "/api/scope").map((c) => c.body); const state = () => $("#scope-state").textContent;
  engine = (m, u, b) => { if (u !== "/api/scope") return undefined; if (m === "POST") cfg = { ...cfg, ...b, rate_limit: { ...cfg.rate_limit, ...b.rate_limit } }; return cfg; };
  const look = async () => { tab("history"); tab("scope"); await sleep(); }; typeof formBase === "undefined" || delete formBase.scope; await loadScope();
"""


def test_unsaved_scope_edits_survive_a_look_at_another_screen():
    out = _page(_SCOPE + """$("#scope-excluded").value += "\\nadmin.a.test"; $("#rl-rps").value = "3"; $("#scope-header-add").click(); $("#scope-headers").querySelectorAll(".scope-h-name").at(-1).value = "X-New";
      cfg = { ...cfg, allowed_hosts: ["a.test", "b.test"], excluded_hosts: ["y.a.test"] }; await look();
      const kept = [$("#scope-hosts").value, $("#scope-excluded").value, $("#rl-rps").value, scopeHeaderList().map((h) => h.name), state()];
      await saveScope(); const saved = state(); await look(); cfg = { ...cfg, excluded_hosts: [] }; await look(); done([kept, saved, posts(), $("#scope-excluded").value]);""")
    kept, saved, (post,), last = out
    assert kept[0] == "a.test\nb.test"                     # not edited: follows the engine
    assert kept[1] == "admin.a.test\ny.a.test"             # edited: keeps the edit, takes what changed elsewhere
    assert kept[2:] == ["3", ["X-H", "X-New"], "There are unsaved changes"]
    assert saved.startswith("✓") and post["excluded_hosts"] == ["admin.a.test", "y.a.test"] and post["rate_limit"]["rps"] == 3
    assert last == ""                                       # saved: follows the engine again


def test_a_host_added_from_the_site_map_joins_the_edited_list():
    out = _page(_SCOPE + """$("#scope-hosts").value = "a.test\\ntyped.test"; $("#scope-excluded").value = "no.test"; tg.host = "map.test"; const usual = engine;
      engine = (m, u, b) => { if (u !== "/api/scope/hosts") return usual(m, u, b); cfg = { ...cfg, allowed_hosts: [...cfg.allowed_hosts, b.host] }; return { added: true, config: cfg }; };
      await $("#tg-scope-add").onclick(); const form = [$("#scope-hosts").value, $("#scope-excluded").value]; await saveScope(); done([form, posts()[0].allowed_hosts]);""")
    assert out == [["a.test\ntyped.test\nmap.test", "no.test"], ["a.test", "typed.test", "map.test"]]


def test_what_is_typed_while_the_scope_is_saved_stays():
    out = _page(_SCOPE + """const [slow, go] = later(), usual = engine; engine = (m, u, b) => { const r = usual(m, u, b); return m === "POST" ? slow.then(() => r) : r; };
      $("#scope-excluded").value = "x.test"; const p = saveScope(); await sleep(); $("#scope-excluded").value = "x.test\\ny.test"; go(); await p; done([$("#scope-excluded").value, cfg.excluded_hosts]);""")
    assert out == ["x.test\ny.test", ["x.test"]]


def test_scope_edits_of_the_old_project_do_not_reach_the_new_one():
    out = _page(_SCOPE + """$("#scope-hosts").value = "old.test"; cfg = { ...cfg, allowed_hosts: ["new.test"] }; await projectChanged(); await sleep(); done([$("#scope-hosts").value, state()]);""")
    assert out == ["new.test", ""]


def test_forms_that_were_not_read_are_not_saved():
    """An empty form saved over the settings would delete them."""
    out = _page("""engine = () => [500, { detail: "locked" }]; for (const k of Object.keys(formBase)) delete formBase[k]; Object.assign(ssSaved, { mr: null, jar: null, sr: null });
      calls.length = 0; await loadScope(); await saveScope(); for (const b of ["#nw-save", "#dm-save", "#mr-save", "#jar-save", "#sr-save"]) await $(b).onclick();
      done([calls.filter((c) => c.method === "POST").length, ["#scope-state", "#nw-state", "#dm-state", "#mr-state", "#jar-state", "#sr-state"].map((s) => $(s).textContent.includes("could not be read"))]);""")
    assert out == [0, [True] * 6]


@pytest.mark.parametrize("pane,url,field,settings,key", [
    ("project", "/api/network", "#nw-pass", '{ settings: { upstream: "", upstream_auth: "", verify_upstream_tls: true, client_cert: "", reverse: [], passthrough: V }, status: null }', "passthrough"),
    ("tools", "/api/dom/settings", "#dm-hosts", '{ enabled: true, hosts: V, canary: "c", strip_csp: false, postmessage: true }', "hosts"),
    ("agent", "/api/agent/policy", "#ag-max-requests", '{ budget: { max_requests: V, max_duration_s: 1, max_concurrent_jobs: 1 }, approval: { large_job_threshold: 1, password_guess_threshold: 1 } }', "max_requests")])
def test_the_other_forms_keep_unsaved_edits_too(pane, url, field, settings, key):
    """Kept while unsaved; saved, the form follows the engine again."""
    btn = {"project": "#nw-save", "tools": "#dm-save", "agent": "#ag-save"}[pane]
    out = _page("""let V = %s; const U = %s, f = $(%s), wrap = (x) => Array.isArray(V) ? [x] : +x; engine = (m, u, b) => u === U ? (%s) : undefined;
      const wait = setTimeout; globalThis.setTimeout = (fn, ms, ...a) => wait(fn, Math.min(ms || 0, 20), ...a);
      const look = async () => { tab("history"); tab(%s); await sleep(30); }; await look(); f.value = "300"; await look(); const kept = f.value;
      await $(%s).onclick(); V = wrap("300"); await sleep(40); V = wrap("44"); await look(); done([kept, calls.filter((c) => c.method === "POST" && c.url === U).length, f.value]);"""
                % ("5" if pane == "agent" else "[]", json.dumps(url), json.dumps(field), settings, json.dumps(pane), json.dumps(btn)))
    assert out == ["300", 1, "44"]


# -- uitraffic-9, uilang-4: numbers are read whole or refused

@pytest.mark.parametrize("line", ["foo.test", "s.test 2x", "s.test 1 2", "https://x.test/ 3", "x.test:8080 3", "s.test -1"])
def test_a_rate_line_that_cannot_be_read_stops_the_save_and_is_named(line):
    out = _page(_SCOPE + """$("#rl-perhost").value = "ok.test 1\\n" + %s; const r = await saveScope(); done([r, posts().length, state()]);""" % json.dumps(line))
    assert out[:2] == [False, 0] and f"'{line}'" in out[2]


def test_a_decimal_comma_is_a_decimal_and_an_unreadable_rate_is_refused():
    out = _page(_SCOPE + """$("#rl-rps").value = "abc"; await saveScope(); const bad = [posts().length, state()]; $("#rl-rps").value = "0,5";
      $("#rl-perhost").value = "s.test 2,5\\n10.0.0.0/8 1.5\\n\\n2001:db8::1 3"; await saveScope(); $("#rl-rps").value = ""; await saveScope(); done([bad, posts().map((b) => b.rate_limit)]);""")
    assert out[0][0] == 0 and "'abc'" in out[0][1]
    assert out[1][0]["rps"] == 0.5 and out[1][0]["per_host"] == {"s.test": 2.5, "10.0.0.0/8": 1.5, "2001:db8::1": 3}
    assert "rps" not in out[1][1]      # left empty: stays as it is saved


@pytest.mark.parametrize("rate,ok", [("0,05", False), ("0", False), ("1000.5", False), ("0,1", True), ("1000", True)])
def test_a_rate_the_engine_would_change_is_refused_with_the_range(rate, ok):
    assert (ratelimit.MIN_RPS, ratelimit.MAX_RPS) == (0.1, 1000)      # the numbers in app.js and in the message
    out = _page(_SCOPE + """const R = %s, res = []; for (const [f, v] of [["#rl-rps", R], ["#rl-perhost", "s.test " + R]]) for (const lang of ["en", "tr"]) {
        setLang(lang); const was = $(f).value, n = posts().length; $(f).value = v; const r = await saveScope(); res.push([r, posts().length - n, state()]); $(f).value = was; } done(res);""" % json.dumps(rate))
    assert [r[:2] for r in out] == [[ok, int(ok)]] * 4
    if not ok:
        assert all(rate in said and "1000" in said and low in said for (_, _, said), low in zip(out, ["0.1", "0,1"] * 2, strict=True))


def test_the_tools_do_not_cut_a_number_either():
    out = _page("""const post = (u) => calls.filter((c) => c.method === "POST" && c.url === u).map((c) => c.body), P = "/api/recon/probe", C = "/api/poc/clickjacking", K = "/api/target/crawl", D = "/api/target/discover";
      engine = () => undefined; $("#rc-hosts").value = "a.test"; $("#rc-max").value = "1.000"; $("#rc-rps").value = "0,5"; await $("#rc-probe").onclick(); const said = $("#rc-state").textContent;
      $("#rc-max").value = "1000"; await $("#rc-probe").onclick(); $("#rc-rps").value = "2/s"; await $("#rc-probe").onclick(); $("#cj-op").value = "0,1"; await $("#cj-gen").onclick(); $("#cj-op").value = "x"; await $("#cj-gen").onclick();
      $("#cr-max").value = "1.000"; await $("#cr-start").onclick(); $("#ds-delay").value = "1s"; await $("#ds-start").onclick();
      done([said, post(P).map((b) => [b.max_hosts, b.rps]), post(C).map((b) => b.opacity), post(K).length + post(D).length]);""")
    assert "'1.000'" in out[0] and out[1:] == [[[1000, 0.5]], [0.1], 0]


# -- uitraffic-5, uitraffic-8: History

def test_a_late_search_does_not_replace_the_current_one():
    out = _page("""const [slow, go] = later(); engine = (m, u) => u.includes("q=shop") ? slow : u.includes("q=other") ? { flows: [flow(2)] } : undefined;
      $("#search").value = "shop"; const a = loadFlows(); $("#search").value = "other"; await loadFlows(); go({ flows: [flow(1), flow(3)] }); await a; done([body.children.length, flowBusy]);""")
    assert out == [1, False]


def test_the_timer_does_not_overtake_its_own_slow_answer():
    out = _page("""let tick = null; const src = fs.readFileSync(process.argv[3] + "/app.js", "utf-8"), line = src.split("\\n").find((l) => l.startsWith("setInterval(") && l.includes("autorefresh"));
      globalThis.setInterval = (f) => { tick = f; return 1; }; vm.runInThisContext(line); $("#autorefresh").checked = true;
      const [slow, go] = later(); engine = (m, u) => u.startsWith("/api/flows?") ? slow : undefined; tick(); tick(); tick(); const n = calls.length; go({ flows: [flow(1)] }); await sleep(); done([n, body.children.length]);""")
    assert out == [1, 1]


def test_a_failed_search_and_a_failed_clear_are_said():
    out = _page("""engine = () => ({ flows: [flow(1)] }); await loadFlows(); current = flow(1); selectedId = 1; engine = () => [500, { detail: "database is locked" }];
      $("#search").value = "zzz"; await loadFlows(); await loadFlows(); const search = dialogs.splice(0); await $("#clear").onclick(); const clear = [dialogs.splice(0), selectedId];
      engine = () => ({ flows: [] }); await loadFlows(); engine = () => [500, { detail: "again" }]; await loadFlows(); engine = () => [401, {}]; $("#search").value = "y"; await loadFlows(); done([search, clear, dialogs]);""")
    assert len(out[0]) == 1 and "database is locked" in out[0][0]      # once, not every two seconds
    assert len(out[1][0]) == 1 and "could not be deleted: database is locked" in out[1][0][0] and out[1][1] == 1
    assert len(out[2]) == 1 and "again" in out[2][0]


# -- uitraffic-10: Intercept

@pytest.mark.parametrize("ok", [True, False])
def test_a_slow_forward_leaves_the_next_edit_alone(ok):
    out = _page("""const held = (id) => ({ id, phase: "request", method: "GET", url: "http://a.test/h" + id, text: "GET /h" + id, created_at: 1 }); let queue = [held(1), held(2), held(3)];
      const [slow, go] = later(); engine = (m, u) => u === "/api/intercept" ? { settings: {}, pending: queue } : u === "/api/intercept/1/forward" ? slow : undefined;
      ic.selId = null; await icRefresh(); const p = icDecide("forward"); queue = queue.slice(1); await icRefresh(); $("#ic-editor").value = "GET /EDITED"; go(%s); await p; await sleep();
      done([ic.selId, $("#ic-editor").value, ic.pending.map((x) => x.id), errors, $("#ic-msg").textContent, dialogs]);""" % ("{}" if ok else '[409, { detail: "gone" }]'))
    assert out[:5] == [2, "GET /EDITED", [2, 3], [], ""]
    assert out[5] == ([] if ok else ["#1: ⚠ gone"])


# -- uitraffic-11: the site map

def test_the_old_tree_does_not_stand_under_the_new_site():
    out = _page("""const n = (path) => ({ scheme: "http", port: 80, path, requested: true, methods: [], statuses: [], params: [] }), [slow, go] = later();
      engine = (m, u) => u.endsWith("host=one.test") ? { nodes: [n("/user")] } : u.endsWith("host=two.test") ? slow : u.endsWith("host=bad.test") ? [500, { detail: "locked" }] : undefined;
      const look = () => [tg.host, $("#tg-nodes").children.length, tg.sel, $("#tg-node-head").textContent, $("#tg-use-crawl").disabled];
      await tgLoadHost("one.test"); tg.sel = "/user"; tg.node = { path: "/user", node: n("/user") }; await tgLoadHost("one.test"); const same = [tg.sel, tg.node.path];
      const p = tgLoadHost("two.test"), during = look(); go({ nodes: [n("/y")] }); await p; const after = look(); await tgLoadHost("bad.test"); done([same, during, after, look()]);""")
    assert out[0] == ["/user", "/user"]      # the same site read again keeps the selection
    assert out[1] == ["two.test", 0, None, "Loading the addresses…", True]
    assert out[2] == ["two.test", 2, None, "Pick a host and a path on the left.", False]
    assert out[3] == ["bad.test", 0, None, "⚠ The addresses of bad.test could not be read: locked", True]


# -- uilang-2, uilang-9: the agent's map

def test_a_call_with_unreadable_arguments_is_not_called_blocked():
    out = _map("""done(await see({ audit: [row({ tool: "record_finding", decision: "denied", status: 400, requests: 0, reason: "Invalid argument: x. Nothing was sent." }), row({ decision: "denied", status: 403, requests: 0, summary: to("DELETE", "/z") })] }));""")
    assert out["n"] == [0, 0, 1, 0] and out["cards"] == ["DELETE /z | Against a rule, blocked"]


def test_the_runs_table_does_not_count_it_either(agent_api):
    run = lambda: next((r["blocked"] for r in agent_api.human.get("/api/agent/runs").json()["runs"]), 0)  # noqa: E731
    before = run()
    assert agent_api.post("/api/agent/findings", json={"title": 5}).status_code == 400
    assert run() == before
    row = agent_api.human.get("/api/agent/audit", params={"limit": 1}).json()["audit"][0]
    assert (row["decision"], row["status"]) == ("denied", 400)      # still in the log


@pytest.mark.parametrize("path,body", [
    ("/api/target/crawl", {"start_url": "http://127.0.0.1/logout"}),
    ("/api/target/crawl", {"start_url": "http://127.0.0.1/", "js": True}),
    ("/api/target/crawl", {"start_url": "http://127.0.0.1/", "delay_ms": 9999999}),
    ("/api/target/discover", {"base_url": "http://127.0.0.1/", "words": ["a"], "recursion": 1}),
    ("/api/target/discover", {"base_url": "http://127.0.0.1/", "words": ["a"], "robots": True}),
    ("/api/intruder/start", {"request_text": "GET /?a=§1§ HTTP/1.1\nHost: a.test\n\n", "host": "a.test", "payload_sets": [["1"]], "delay_ms": 60000}),
    ("/api/intruder/start", {"request_text": "GET /?a=§1§ HTTP/1.1\nHost: a.test\n\n", "host": "a.test", "payload_specs": [{"type": "numbers", "from": 1, "to": 9000}]}),
    ("/api/authz", {"host": "a.test", "low_headers": "X-HTTP-Method-Override: DELETE"})])
def test_a_call_that_an_agent_rule_refused_is_blocked_in_the_table_and_on_the_map(agent_api, path, body):
    """A 400 like a typing error, but something was stopped."""
    r = agent_api.post(path, json=body)
    assert r.status_code == 400 and "Nothing was sent" in r.json()["detail"], r.text
    assert [x["blocked"] for x in agent_api.human.get("/api/agent/runs").json()["runs"]] == [1]
    row = agent_api.human.get("/api/agent/audit", params={"limit": 1}).json()["audit"][0]
    assert (row["decision"], row["status"], row["summary"].get("rule")) == ("denied", 400, True)
    out = _map("done(await see({ audit: [{ ...%s, run_id: M }] }));" % json.dumps(row))
    assert out["n"] == [0, 0, 1, 0] and len(out["cards"]) == 1 and out["cards"][0].endswith("Against a rule, blocked")


@pytest.mark.parametrize("filtered", [True, False])
def test_an_address_card_clears_a_filter_that_would_hide_its_requests(filtered):
    out = _map("""const seen = [], r = $("#hf-reset"); r.hidden = %s; r.onclick = () => { seen.push($("#search").value); r.hidden = true; };
      await see({ audit: [row({ summary: to("GET", "/api") })] }); nodes()[1].onclick(); done([seen, $("#search").value, dialogs.length]);""" % json.dumps(not filtered))
    assert out == ([["shop.test/api"], "shop.test/api", 1] if filtered else [[], "shop.test/api", 0])


# -- uilang-3: Start

def test_a_request_the_scope_stopped_is_in_one_bar_only():
    cls = UI[UI.index("const cls = ["):]
    cls = cls[:cls.index("]];") + 3]
    out = _page(cls + """const rec = [{ status_code: 403, source: "blocked" }, { status_code: 403, source: "proxy" }, { status_code: 200, source: "proxy" }, { status_code: null, source: "proxy" }];
      done(cls.map(([k, is]) => [k, rec.filter(is).length]).filter((x) => x[1]));""")
    assert out == [["home.st2", 1], ["home.st4", 1], ["home.stE", 1], ["home.stB", 1]]


# -- uilang-5: the language switch

def test_results_and_states_of_the_tools_follow_the_language():
    out = _page("""const job = { state: "done", done: 1, total: 1, requests: 6, log: [], found: [], max_pages: 9, queued: 0,
        rows: [{ flow_id: 1, method: "GET", url: "u", orig_status: 200, orig_len: 1, low: { verdict: "bypassed", status: 200, len: 1 } }] };
      engine = (m, u) => u === "/api/authz" || u === "/api/paramminer" || u === "/api/target/crawl" ? { job_id: "j" } : u.includes("/job/j") ? job : u === "/api/project/save" ? { name: "p", size: 5 }
        : u === "/api/jwt/crack" ? { secret: null, alg: "HS256", tried: 1 } : undefined;
      const S = ["#az-state", "#az-rows", "#pm-state", "#pm-found", "#cr-state", "#pj-state", "#jwt-crack-state"], see = () => S.map((s) => $(s).textContent);
      selectedId = 1; $("#az-target").value = "flow"; $("#pj-name").value = "p"; await $("#az-start").onclick(); await $("#pm-start").onclick(); await $("#cr-start").onclick(); await $("#pj-save").onclick(); await $("#jwt-crack").onclick(); await sleep();
      const en = see(); setLang("tr"); await sleep(); const tr = see(); selectedId = null; await $("#pm-start").onclick(); const newer = $("#pm-state").textContent; setLang("en"); await sleep(); const back = see(); await projectChanged(); setLang("tr"); await sleep();
      done([en, tr, back, newer, $("#az-state").textContent, $("#az-rows").children.length, $("#cr-state").textContent]);""")
    en, tr, back, newer, *old = out
    assert all(a and b and a != b for a, b in zip(en, tr, strict=True)), list(zip(en, tr, strict=True))
    assert back[2] != en[2] and back[2] != newer      # the newer message, in the new language, not the finished job again
    assert back[:2] + back[3:] == en[:2] + en[3:]
    assert old == ["", 0, ""]                         # nothing of the old project comes back


def test_a_lost_dom_scan_does_not_come_back_over_the_next_one():
    out = _page("""let lost = true; const S = () => $("#dsc-state").textContent, job = { state: "done", done: 3, total: 3, loads: 9, found: [] };
      engine = (m, u) => u === "/api/tools/domscan" ? { job_id: "j" } : u.includes("/job/j") ? (lost ? [404, { detail: "engine forgot" }] : job) : undefined;
      $("#ds-urls").value = "http://a.test/"; await $("#dsc-start").onclick(); await sleep(); const gone = S(); lost = false; await $("#dsc-start").onclick(); await sleep(); const en = S();
      setLang("tr"); await sleep(); const tr = S(); $("#dsc-start").disabled = true; setLang("en"); await sleep(); done([gone, en, tr, S(), $("#dsc-start").disabled]);""")
    gone, en, tr, back, untouched = out
    assert gone == "⚠ engine forgot" and "3/3" in en and "3/3" in tr and en != tr and back == en
    assert untouched is True      # drawn again only: the buttons belong to the running state


def test_the_notes_of_the_forms_follow_the_language_and_still_go_away():
    out = _page(_SCOPE + """const see = () => state(); $("#scope-hosts").value = "typed.test"; await loadScope(); const en = see(); setLang("tr"); const tr = see();
      $("#scope-hosts").value = "a.test"; await loadScope(); const gone = see(); $("#scope-hosts").value = "typed.test"; $("#rl-rps").value = "abc"; await saveScope(); const bad = see() === "⚠ " + t("rl.badRps", { v: "abc" }); setLang("en"); done([en, tr, gone, bad && see() === "⚠ " + t("rl.badRps", { v: "abc" })]);""")
    assert out == ["There are unsaved changes", "Kaydedilmemiş değişiklikler var", "", True]      # another message is not overwritten


def test_the_note_of_unread_settings_follows_the_language():
    out = _page("""engine = () => [500, { detail: "locked" }]; for (const k of Object.keys(formBase)) delete formBase[k]; Object.assign(ssSaved, { mr: null, jar: null, sr: null });
      const S = ["#scope-state", "#dm-state", "#ag-state", "#nw-state", "#mr-state", "#jar-state", "#sr-state"], see = () => S.map((s) => $(s).textContent);
      await loadScope(); await dmLoad(); await agLoad().catch(() => {}); await nwLoad(); for (const b of ["#mr-save", "#jar-save", "#sr-save"]) await $(b).onclick();
      const en = see(); setLang("tr"); done([en, see()]);""")
    assert all("could not be read" in x for x in out[0]) and all("okunamadı" in x for x in out[1])


# -- uilang-6, uilang-8: messages

def test_a_note_that_is_too_long_is_refused_not_cut(api):
    conn = db.connect()
    try:
        fid = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="n.test", port=80, path="/", url="http://n.test/", http_version="HTTP/1.1",
                             req_headers=[], req_body=None, status_code=200, reason="OK", resp_headers=[], resp_body=b"")
    finally:
        conn.close()
    url = f"/api/flows/{fid}"
    assert api.post(url + "/annotate", json={"note": "ş" * 2000}).status_code == 200
    try:
        for lang, word in (("en", "at most 2000"), ("tr", "en çok 2000")):
            api.cookies.set("lang", lang)
            r = api.post(url + "/annotate", json={"note": "x" * 2503})
            assert r.status_code == 400 and word in r.json()["detail"] and "2503" in r.json()["detail"]
    finally:
        api.cookies.delete("lang")
    assert api.get(url).json()["note"] == "ş" * 2000


def test_the_repeater_shows_the_reason_and_not_json():
    out = _page("""const res = []; for (const d of [{ detail: "Host out of scope: a.test" }, { odd: 1 }]) { engine = (m, u) => u === "/api/repeater/send" ? [403, d] : undefined; await sendRepeater(); res.push($("#rep-resp").textContent); } done(res);""")
    assert out == ["Request failed: Host out of scope: a.test", 'Request failed: {"odd":1}']


def test_a_broken_request_line_is_explained_in_both_languages(api):
    got = {}
    try:
        for lang in ("tr", "en"):
            api.cookies.set("lang", lang)
            r = api.post("/api/repeater/send", json={"target": "http://127.0.0.1:9", "raw": "BOZUK\n\n"})
            assert r.status_code == 400
            got[lang] = r.json()["detail"]
    finally:
        api.cookies.delete("lang")
    assert got["tr"].startswith("Geçersiz istek satırı: 'BOZUK'") and got["en"].startswith("invalid request line: 'BOZUK'")


# -- uilang-10: one item

def test_one_item_is_written_in_the_singular():
    keys = ["his.count", "is.seen", "js.wsMsgCount", "is.shown", "tg.found", "rc.found", "ag.waitingN"]
    out = _page("""const K = %s, all = () => K.map((k) => [many(k, 1), many(k, 2)]); const en = all(); setLang("tr"); const tr = all(); setLang("en");
      iss.items = [{ id: 1, name: "n", severity: "low", status: "open", count: 1, host: "h", path: "/", url: "u" }]; issRender(); issShow(iss.items[0]); done([en, tr, $("#is-shown").textContent, $("#is-d-meta").textContent.split(" · ").at(-1), many("his.count", 300, "300+")]);""" % json.dumps(keys))
    en, tr, shown, seen, cut = out
    assert not [one for one, _ in en if re.search(r"\b1 \w+s\b|\{n\}", one)] and all("2" in two for _, two in en + tr)
    assert not [one for one, _ in tr if "{n}" in one or "." in one]
    assert (shown, seen, cut) == ("1 finding shown", "seen once", "300+ requests")
    assert not [k for k in keys if f't("{k}"' in APP + UI]


# -- uixss-4: the decision log

def test_a_decided_request_names_the_server_it_went_to():
    fact = facts._fact("DELETE", "DELETE /api/users/1  ->  http://staging.evil.test:80  | body 0 B HTTP/1.1", "http://127.0.0.1:20336", 0,
                       [("Transfer-Encoding", "x  ->  http://other.test")])
    what = "\n".join(facts._render([fact])[0])
    out = _page("""const w = %s; agDrawDone($("#ag-approvals"), [{ id: "a", run_id: "r", tool: "send_request", what: w, status: "used" }]); const r = agRequestLine(w); done([r.to, r.line, $("#ag-approvals").querySelector(".mono").textContent]);""" % json.dumps(what))
    assert out[0] == "http://127.0.0.1:20336" and "->" not in out[1] and "-\\u003e" in out[1]
    assert out[2].endswith("→ http://127.0.0.1:20336")


# -- Issues: a click on a finding does not draw the list again

def test_a_click_on_a_finding_marks_it_and_keeps_every_row():
    out = _page("""const it = (id, x) => ({ id, name: "n" + id, severity: "low", confidence: "firm", status: "open", count: 1, host: "h", path: "/", url: "u", ...x });
      const rows = () => [...$("#is-list").children], sel = () => rows().map((r) => r.classList.contains("sel"));
      iss.sel = null; iss.items = [it(1), it(2), it(3)]; issRender(); const first = rows(), res = [sel()];
      first[0].onclick(); res.push(sel()); first[2].onclick(); res.push(sel(), $("#is-d-title").textContent, rows().every((r, i) => r === first[i]));
      iss.items = [it(1), it(2, { count: 5 }), it(3)]; issRender(); res.push(rows().map((r, i) => r === first[i]), sel());
      iss.items = [it(1), it(3, { count: 9 })]; issRender(); res.push(rows().length, sel());
      $("#is-close").onclick(); res.push(sel()); iss.items = []; issRender(); res.push(rows().length); done(res);""")
    assert out[:4] == [[False] * 3, [True, False, False], [False, False, True], "n3"] and out[4] is True
    assert out[5] == [True, False, True] and out[6] == [False, False, True]      # only the changed row is new
    assert out[7:] == [2, [False, True], [False, False], 1]
