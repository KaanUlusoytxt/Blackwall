"""Third hunt, the tool screens: ids that start again with a new project, number and line fields that were read halfway,
tables that went stale or lost what was typed, and answers that came after the user had moved on."""
from __future__ import annotations

import pytest
import test_hunt_ui

from blackwall import agentpolicy, authz, config, db, project, session

# The page of test_hunt_ui with its repeating timers in hand (tick()), and with the element that has the focus.
_DOM = (test_hunt_ui._DOM.replace("setInterval: () => 1", "setInterval: (f) => ticks.push(f)")
        .replace("const store = {};", "const store = {}, ticks = [];")
        .replace("insertAdjacentHTML() {} focus() {}", "insertAdjacentHTML() {} focus() { doc.activeElement = this; }"))
_HELP = """
  const tick = async () => { for (const f of ticks) f(); await sleep(20); };
  const at = (sel) => $(sel).textContent, posts = (part) => calls.filter((c) => c.method === "POST" && c.url.includes(part));
  El.prototype.dispatchEvent = () => true;
  const fill = (o) => { for (const [k, v] of Object.entries(o)) $(k).value = v; };
"""


@pytest.fixture
def page(monkeypatch):
    monkeypatch.setattr(test_hunt_ui, "_DOM", _DOM)
    return lambda main: test_hunt_ui._page(_HELP + main)


@pytest.fixture
def conn(api, tmp_path, monkeypatch):
    before = dict(config.load())
    monkeypatch.setattr(project, "PROJECT_DIR", tmp_path / "projects")
    project.new_project(False)
    c = db.connect()
    yield c
    c.close()
    project.new_project(False)
    config.save(before)


# -- e2-0: a kept session rule never gets another macro

_STEP = {"scheme": "http", "host": "a.test", "port": 0, "request_text": "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n", "extracts": []}


def _macro(api, name: str) -> int:
    r = api.post("/api/macros", json={"name": name, "steps": [_STEP]})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _rule(macro_id: int) -> dict:
    s = config.load()["session"]
    config.save(dict(config.load(), session=dict(s, rules=[{"enabled": True, "name": "r", "tools": ["repeater"], "hosts": [], "macro_id": macro_id}])))
    return config.load()["session"]["rules"][0]


def test_a_rule_kept_into_a_new_project_does_not_run_the_next_macro(api, conn):
    rule = _rule(_macro(api, "login of A"))
    project.new_project(True)
    assert config.load()["session"]["rules"][0]["macro_id"] == rule["macro_id"]
    _macro(api, "delete everything in B")
    notes: list[str] = []
    assert session._macro_for(rule) is None
    assert session._run_rule_macros([rule], notes, False, should_send=lambda: False) == [] and "macro not found" in notes[0]


def test_opening_a_project_takes_the_macro_ids_of_the_file(api, conn):
    first = _macro(api, "of the file")
    rule = _rule(first)
    project.save("p")
    project.new_project(True)
    for i in range(5):
        _macro(api, f"live {i}")
    project.open_project("p")
    assert session._macro_for(rule)["name"] == "of the file" and _macro(api, "next") == first + 1
    project.new_project(False)                      # the rules go too: the ids start again
    assert _macro(api, "x") == 1


# -- e2-11: an approval names requests by id, and the ids start again

@pytest.mark.parametrize("how", ["new", "open"])
def test_an_approval_does_not_outlive_the_project_it_was_given_in(conn, agent_api, how):
    human = agent_api.human
    add = lambda i: db.insert_flow(conn, source="proxy", method="DELETE", scheme="http", host="127.0.0.1", port=9, path=f"/{i}",      # noqa: E731
                                    url=f"http://127.0.0.1:9/{i}", http_version="HTTP/1.1", req_headers=[("Host", "127.0.0.1:9")], req_body=None, status_code=200, reason="OK", resp_headers=[], resp_body=b"x")
    for i in (1, 2, 3):
        assert add(i) == i
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    human.post("/api/project/save", json={"name": "p"})
    ask = lambda i: agent_api.post("/api/authz", json={"flow_ids": [i], "unauth": True, "low_headers": "Cookie: s=1"})      # noqa: E731
    ids = [ask(i).json()["approval_id"] for i in (1, 2, 3)]
    assert human.post(f"/api/agent/approvals/{ids[0]}/approve").status_code == 200
    assert human.post(f"/api/agent/approvals/{ids[1]}/deny").status_code == 200
    r = human.post("/api/project/new", json={}) if how == "new" else human.post("/api/project/open", json={"name": "p"})
    assert r.status_code == 200, r.text
    now = {a["id"]: a["status"] for a in human.get("/api/agent/approvals").json()["approvals"]}
    assert [now[i] for i in ids] == ["expired", "denied", "expired"]      # the grant, the denial, the open question
    assert not any("view" in a for a in agentpolicy._approvals.values() if a["id"] in ids)
    assert human.post(f"/api/agent/approvals/{ids[2]}/approve").status_code == 409
    if how == "new":
        assert add("another") == 1
    again = ask(1)
    assert again.status_code == 428 and again.json()["approval_id"] != ids[0]


# -- e2-1, e2-7: the tables of the Agent screen

_AGENT = """
  const long = "r".repeat(200), find = (id, x) => ({ id, status: "proven", title: "T" + id, vuln_class: "x", confidence: "high", host: "h", proof: { kind: "k" }, proof_result: { reason: long }, ...x });
  let findings = [find(1), find(2)], secs = 1, audit = [{ ts: 1, run_id: "r", tool: "a", summary: {}, decision: "allowed", requests: 1 }], held = null;
  const lim = (used) => ({ used, limit: 9 });
  engine = (m, u) => u.endsWith("/retest") ? held : u === "/api/agent/findings" ? { findings }
    : u === "/api/agent/runs" ? { runs: [{ run_id: "r", requests: lim(1), duration_s: lim(secs), concurrent_jobs: lim(0), blocked: 0 }] }
    : u.startsWith("/api/agent/audit") ? { audit } : undefined;
  const pane = $("#pane-agent"), rows = () => $("#ag-findings").children, retest = (r) => r.children[6];
  const sess = (r) => retest(r).querySelector(".ag-rt-sess"), btn = (r) => retest(r).querySelector("button");
"""


def test_the_agent_tables_follow_while_they_are_shown(page):
    out = page(_AGENT + """pane.classList.add("active"); await agLoadTables(); const run = $("#ag-runs").children[0];
      findings = [find(3), ...findings]; secs = 7; audit = [{ ts: 2, run_id: "r", tool: "b", summary: {}, decision: "denied", requests: 0 }, ...audit]; await tick();
      const seen = [rows().length, $("#ag-runs").children[0] === run, run.children[2].textContent, $("#ag-audit").children.length];
      pane.classList.remove("active"); calls.length = 0; await tick();
      done([seen, calls.some((c) => /findings|runs|audit/.test(c.url)), calls.some((c) => c.url.includes("/approvals"))]);""")
    assert out == [[3, True, "7/9", 2], False, True]


def test_an_unchanged_row_of_the_agent_tables_is_not_replaced(page):
    out = page(_AGENT + """pane.classList.add("active"); await agLoadTables();
      const f = [...rows()], a = $("#ag-audit").children[0]; sess(f[0]).value = "12"; f[1].children[4].onclick();
      findings = [find(1), find(2, { title: "new" })]; await tick();
      const now = rows(), same = [now[0] === f[0], now[1] === f[1], $("#ag-audit").children[0] === a];
      done([same, sess(now[0]).value, now[1].children[1].textContent.startsWith("new"), now[1].children[4].textContent.length > 200]);""")
    assert out == [[True, False, True], "12", True, True]      # the changed row takes over what was open in it


def test_a_running_retest_keeps_its_field_and_state_when_its_row_changes(page):
    out = page(_AGENT + """const [slow, go] = later(); held = slow; await agLoadTables(); sess(rows()[0]).value = "#12"; btn(rows()[0]).onclick(); await sleep();
      findings = [find(1, { status: "proven", title: "again" })]; await agLoadTables(); const r = rows()[0];
      const during = [sess(r).value, btn(r).disabled, btn(r).textContent, posts("/retest")[0].body]; go({ verdict: "fixed", recorded: true }); await sleep(20);
      done([during, btn(rows()[0]).disabled, btn(rows()[0]).textContent, sess(rows()[0]).value]);""")
    assert out == [["#12", True, "Retesting…", {"session_from_flow_id": 12}], False, "Retest", "#12"]


def test_a_retest_with_an_unreadable_session_is_not_started(page):
    out = page(_AGENT + """held = { verdict: "fixed" }; await agLoadTables(); const res = [];
      for (const v of ["12a", "abc", "0", "1.5"]) { sess(rows()[0]).value = v; await btn(rows()[0]).onclick(); res.push(at("#ag-state").includes(`'${v}'`)); }
      done([res, posts("/retest").length]);""")
    assert out == [[True] * 4, 0]


def test_a_retest_answer_of_the_old_project_is_not_told_about_the_new_ones_finding(page):
    out = page(_AGENT + """const [slow, go] = later(); held = slow; await agLoadTables(); sess(rows()[0]).value = "12"; btn(rows()[0]).onclick(); await sleep();
      await projectSwitch("/api/project/new", {}); $("#ag-state").textContent = ""; go({ verdict: "fixed", recorded: true }); await sleep(20); await agLoadTables();
      done([at("#ag-state"), sess(rows()[0]).value, btn(rows()[0]).disabled]);""")
    assert out == ["", "", False]


# -- e2-2: number fields

_BAD = {
    "intruder": ("""$("#intr-req").value = "GET /§a§ HTTP/1.1"; $("#intr-target").value = "http://a.test";""", "intruderStart()", "/api/intruder",
                 ["#intr-delay", "#intr-jitter", "#intr-conc", "#intr-timeout"]),
    "raw": ("""$("#raw-repeat").value = "2";""", "rawSend()", "/api/raw", ["#raw-port", "#raw-timeout", "#raw-idle", "#raw-delay", "#raw-pause", "#raw-repeat",
                                                                           "#raw-repeat-delay", "#raw-max-seconds", "#raw-after-wait"]),
    "race": ("", "raceRun()", "/api/race", ["#race-port", "#race-count", "#race-timeout", "#race-idle", "#race-prefix"]),
    "scan": ("", "scStart({ flow_ids: [1] })", "/api/scan", ["#sc-conc", "#sc-delay", "#sc-sleep", "#sc-oast"]),
    "authz": ('selectedId = 1; $("#az-target").value = "flow";', '$("#az-start").onclick()', "/api/authz", ["#az-lowflow"]),
}


@pytest.mark.parametrize("tool", _BAD)
def test_a_number_that_cannot_be_read_is_never_cut(page, tool):
    prep, start, url, fields = _BAD[tool]
    out = page(prep + """const res = []; const F = %r;
      for (const f of F) { const was = $(f).value; $(f).value = "1e3"; $(f).setAttribute("aria-label", "NAME"); dialogs.length = 0; calls.length = 0; await %s;
        const said = [...dialogs, ...["#raw-state", "#race-state", "#az-state"].map(at)].join(" "); res.push([posts("%s").length, said.includes("NAME: '1e3'"), doc.activeElement === $(f)]); $(f).value = was; }
      done(res);""" % (fields, start, url))
    assert out == [[0, True, True]] * len(fields)


def test_what_a_number_field_shows_but_does_not_give_is_not_taken_for_empty(page):
    out = page("""$("#race-count").value = ""; $("#race-count").validity = { badInput: true }; await raceRun(); const bad = [posts("/api/race").length, at("#race-state")];
      $("#race-count").validity = { badInput: false }; engine = () => [400, {}]; await raceRun(); done([bad, posts("/api/race")[0].body.count]);""")
    assert out[0][0] == 0 and "whole number" in out[0][1] and out[1] == 20


def test_readable_numbers_are_sent_as_typed(page):
    out = page("""fill({ "#raw-port": "8443", "#raw-timeout": "2,5", "#raw-idle": "0.5" }); engine = (m) => m === "POST" ? [400, {}] : undefined; await rawSend(); const b = posts("/api/raw")[0].body;
      fill({ "#sc-conc": "2", "#sc-delay": "", "#sc-sleep": "7" }); await scStart({ flow_ids: [1] }); const s = posts("/api/scan")[0].body;
      done([b.port, b.timeout, b.read_idle, s.concurrency, s.delay_ms, s.sleep_s, s.oast_wait, intText("-5"), intText("5.000"), intText("--5")]);""")
    assert out == [8443, 2.5, 0.5, 2, 0, 7, 20, -5, None, None]


def test_payload_number_ranges_are_read_whole(page):
    out = page("""const div = new El("div"), F = {}; for (const c of ["pset-type", "n-from", "n-to", "n-step", "n-pad"]) { const e = F[c] = new El("input"); e.className = c; div.appendChild(e); }
      div.className = "pset"; $("#intr-payloads").appendChild(div); F["pset-type"].value = "numbers";
      const say = (a, b) => { F["n-from"].value = a; F["n-to"].value = b; const x = psetBad(); return x ? x() : null; };
      done([say("-5", "10"), say("1", "5.000"), say("1e3", "2")]);""")
    assert out[0] is None and "5.000" in out[1] and "1e3" in out[2]


def test_scan_settings_do_not_store_or_restore_a_bad_number(page):
    out = page("""const K = "bw-scan-settings", F = ["#sc-conc", "#sc-delay", "#sc-sleep", "#sc-oast"], now = () => F.map((f) => String($(f).value));
      fill({ "#sc-conc": "8", "#sc-delay": "0", "#sc-sleep": "5", "#sc-oast": "20" }); scSave(); $("#sc-conc").value = "5.000"; scSave();
      const kept = JSON.parse(store[K]).concurrency;
      store[K] = JSON.stringify({ checks: [], insertion_points: [], concurrency: "2h", delay_ms: null, sleep_s: 3 }); scLoad(); done([kept, now()]);""")
    assert out == [8, ["4", "0", "3", "20"]]


def test_a_macro_port_and_a_clickjacking_line_are_not_cut(page):
    out = page("""const port = Object.assign(new El("input"), { value: "80a", placeholder: "port" }), all = document.querySelectorAll;
      document.querySelectorAll = (s) => s === "#macro-steps .st-port" ? [port] : all(s); macroCur = { id: 1, name: "m", steps: [] }; await $("#macro-save").onclick();
      const mac = [calls.filter((c) => c.method === "PUT").length, at("#macro-state")]; calls.length = 0;
      $("#cj-decoys").value = "3OO,60,Click"; await $("#cj-gen").onclick(); const cj = [posts("clickjacking").length, at("#cj-state")];
      $("#cj-decoys").value = "300,-6,a, b\\n10"; await $("#cj-gen").onclick(); done([mac, cj, posts("clickjacking")[0].body.decoys]);""")
    assert out[0][0] == 0 and "port: '80a'" in out[0][1] and out[1][0] == 0 and "3OO,60,Click" in out[1][1]
    assert out[2] == [{"top": 300, "left": -6, "text": "a, b"}, {"top": 10, "left": 0, "text": "Click me"}]


# -- e2-3: the lines of the authorization tester

@pytest.mark.parametrize("field, text, bad", [
    ("#az-repl", "a => b\norg-7a -> org-9b", "org-7a -> org-9b"), ("#az-repl", "a=b", "a=b"), ("#az-repl", "=> b", "=> b"),
    ("#az-member", "org-1234567 -> viewer", "org-1234567 -> viewer"), ("#az-member", "=> viewer", "=> viewer"),
])
def test_a_line_that_cannot_be_read_stops_the_authorization_test(page, field, text, bad):
    out = page("""selectedId = 1; $("#az-target").value = "flow"; $(%r).value = %r; await $("#az-start").onclick(); done([posts("/api/authz").length, at("#az-state"), doc.activeElement === $(%r)]);""" % (field, text, field))
    assert out[0] == 0 and f"'{bad}'" in out[1] and out[2]


def test_the_readable_lines_are_sent(page):
    out = page("""selectedId = 1; $("#az-target").value = "flow"; $("#az-repl").value = "a => b=>c\\n\\n d=>"; $("#az-member").value = "orgs/7\\norg-1234567 => read only"; await $("#az-start").onclick();
      const b = posts("/api/authz")[0].body; done([b.replace, b.low_member_of]);""")
    assert out == [[{"from": "a", "to": "b=>c"}, {"from": "d", "to": ""}], {"orgs/7": "", "org-1234567": "read only"}]


def test_a_refused_membership_names_the_id_in_both_languages(api):
    with pytest.raises(authz.MemberError, match=r"\('acme'\)"):
        authz.member_map({"orgs/7": "", "acme": ""})
    said = {}
    for lang in ("tr", "en"):
        r = api.post("/api/authz", json={"flow_ids": [1], "low_headers": "Cookie: s=1", "low_member_of": {"acme": ""}}, headers={"Cookie": f"lang={lang}"})
        assert r.status_code == 400
        said[lang] = r.json()["detail"]
    assert "'acme'" in said["tr"] and "önüne ne olduğunu yaz" in said["tr"] and "write what it is in front of it" in said["en"]


# -- e2-4: macros

_MACRO = """
  const M = [{ id: 1, name: "m1", steps: [] }, { id: 2, name: "m2", steps: [] }]; let slow = null;
  engine = (m, u) => u === "/api/macros" && m === "GET" ? { macros: M } : u.includes("/run") ? slow || { ok: true, steps: [], cookies: {} } : m === "PUT" || (m === "POST" && u === "/api/macros") ? slow || M[0] : undefined;
  ssMacros = M; macroShow(M[0]);
"""


def test_run_does_not_run_the_saved_macro_when_the_screen_shows_another(page):
    out = page(_MACRO + """$("#macro-name").value = "edited"; await $("#macro-run").onclick(); const no = [posts("/run").length, at("#macro-state")];
      await $("#macro-save").onclick(); $("#macro-name").value = "m1"; macroShow(M[0]); await $("#macro-run").onclick(); done([no, posts("/run").length]);""")
    assert out[0][0] == 0 and "Save it first" in out[0][1] and out[1] == 1


def test_a_macro_answer_does_not_replace_the_macro_opened_meanwhile(page):
    out = page(_MACRO + """const [p, go] = later(); slow = p; const run = $("#macro-run").onclick(); await sleep(); macroShow(M[1]); go({ ok: true, steps: [], cookies: {} }); await run;
      const ran = [at("#macro-state"), $("#macro-result").hidden]; macroShow(M[0]); const [q, go2] = later(); slow = q; const save = $("#macro-save").onclick(); await sleep(); macroShow(M[1]);
      go2(M[0]); await save; done([ran, macroCur.id]);""")
    assert out == [["", True], 2]


def test_a_double_click_is_one_action(page):
    out = page(_MACRO + """engine = (m, u) => u.includes("/recon/subdomains") ? { job_id: "x", state: "running" } : u.includes("/oast/generate") ? { url: "u" } : u.includes("/exploit-server") ? { ok: true } : u === "/api/macros" ? { ...M[0], macros: M } : { ok: true, steps: [], cookies: {} };
      $("#ex-server").value = "http://127.0.0.1:1"; const res = {};
      for (const [b, part] of [["#macro-run", "/run"], ["#ex-deliver", "/exploit-server"], ["#rep-oob", "/oast/generate"], ["#rc-find", "/recon/subdomains"]]) {
        calls.length = 0; await Promise.all([$(b).onclick(), $(b).onclick()]); res[b] = posts(part).length; }
      macroShow({ id: null, name: "n", steps: [] }); calls.length = 0; await Promise.all([$("#macro-save").onclick(), $("#macro-save").onclick()]); res.save = posts("/api/macros").length; done(res);""")
    assert out == {"#macro-run": 1, "#ex-deliver": 1, "#rep-oob": 1, "#rc-find": 1, "save": 1}


def test_a_slow_macro_does_not_hold_up_another_one(page):
    out = page(_MACRO + """const [p, go] = later(); slow = p; const run = $("#macro-run").onclick(); await sleep(); macroShow(M[1]); slow = null; await $("#macro-run").onclick();
      const n = posts("/macros/2/run").length; go({ ok: true, steps: [], cookies: {} }); await run; done([n, at("#macro-state")]);""")
    assert out == [1, "✓"]


# -- e2-5: nothing of the old target goes into the next project

FIELDS = ["#az-low", "#az-member", "#az-repl", "#az-lowflow", "#ds-urls", "#csrf-fields", "#csrf-action", "#cj-url", "#mcp-endpoint", "#mcp-headers", "#cr-url", "#cr-login-url",
          "#cr-user", "#cr-pass", "#ds-url", "#rc-domain", "#rc-hosts", "#macro-target", "#wsr-url", "#wsr-headers", "#intr-req", "#intr-target", "#raw-host", "#raw-req1", "#race-host",
          "#race-req", "#jwt-token", "#jwt-secret", "#ex-server", "#ex-html"]


@pytest.mark.parametrize("how", ["projectSwitch('/api/project/new', {})", "projectElsewhere('other')"])
def test_a_new_project_empties_the_fields_of_the_old_target(page, how):
    out = page("""const F = %r; for (const f of F) $(f).value = "OLD"; $("#raw-port").defaultValue = "80"; $("#raw-port").value = "9";
      mcp.last = { session_id: "S" }; tl.pmJob = "j"; rc.job = "k"; $("#pm-start").disabled = true; for (const s of ["#pm-found", "#ds-found", "#rc-rows"]) $(s).appendChild(new El("tr"));
      await %s; done([F.filter((f) => $(f).value), $("#raw-port").value, mcp.last, tl.pmJob, rc.job, $("#pm-start").disabled, ["#pm-found", "#ds-found", "#rc-rows"].map((s) => $(s).children.length)]);""" % (FIELDS, how))
    assert out == [[], "80", None, None, None, False, [0, 0, 0]]


def test_the_first_project_id_and_a_refused_switch_leave_the_fields(page):
    out = page("""$("#az-low").value = "Cookie: s=1"; project.id = null; const same = [projectSame("p1"), projectSame("p1")];
      engine = (m, u) => u === "/api/project/new" ? [409, {}] : undefined; await projectSwitch("/api/project/new", {}); done([same, $("#az-low").value]);""")
    assert out == [[True, True], "Cookie: s=1"]


# -- e2-6: why there is no row

@pytest.mark.parametrize("state, text", [("cancelled", "Cancelled"), ("done", "No issues"), ("running", "Searching"), ("error", "could not be completed")])
def test_a_job_without_rows_says_why(page, state, text):
    out = page("""const j = { state: %r, rows: [], found: [], log: [], done: 0, total: 1, requests: 0 }; azShow(j); pmShow(j); dsShow(j);
      engine = (m, u) => u.includes("/target/job/") ? { ...j, hits: [] } : undefined; tg.discJob = "d"; await tgPoll();
      done(["#az-rows", "#pm-found", "#ds-found", "#ds-hits"].map(at));""" % state)
    assert all(text in x for x in out), out


# -- e2-8: plugins

def test_what_is_typed_in_a_plugin_form_stays(page):
    out = page("""let label = "L"; engine = (m, u) => u === "/api/plugins" ? { dir: "", files: [], loaded: [{ id: "p", name: "P", fields: [{ name: "a", label, type: "text", default: "d" }] }] }
        : u.includes("/run") ? { result: "RES" } : { log: [] };
      await plLoad(); const box = () => $("#pl-forms").children[0], inp = () => box().querySelector("input"); inp().value = "typed"; await box().querySelector("button").onclick();
      await plLoad(); const kept = [inp().value, box().textContent.includes("RES"), $("#pl-forms").children.length]; label = "M"; await plLoad(); done([kept, inp().value]);""")
    assert out == [["typed", True, 1], "d"]


# -- e2-9: a message is only taken away by its own timer

def test_a_timer_leaves_a_newer_message(page):
    out = page("""const waits = []; globalThis.setTimeout = (f) => { waits.push(f); return 1; }; const go = () => waits.splice(0).forEach((f) => f());
      sayFor("#scope-state", "saved", 1); go(); const own = at("#scope-state"); sayFor("#scope-state", "saved", 1); $("#scope-state").textContent = "NEW"; go(); const newer = at("#scope-state");
      sayFor("#scope-state", "saved", 1); const first = waits.splice(0); sayFor("#scope-state", "saved", 1); first.forEach((f) => f()); done([own, newer, at("#scope-state")]);""")
    assert out == ["", "NEW", "saved"]


def test_the_real_timers_leave_a_newer_message(page):
    out = page("""formBase.scope = {}; formBase.nw = {}; applyScope = () => {}; const real = setTimeout, waits = []; let up = true;
      engine = (m, u) => u === "/api/scope" ? { allowed_hosts: [], excluded_hosts: [], global_headers: [], rate_limit: { per_host: {}, exempt_hosts: [] } } : u === "/api/network" && m === "GET" ? { settings: { reverse: [], passthrough: [] }, status: null }
        : u === "/api/network" ? {} : u === "/api/oast/generate" ? (up ? { url: "u" } : [400, {}]) : undefined;
      const under = async (f, sel) => { globalThis.setTimeout = (g) => { waits.push(g); return 1; }; try { await f(); } finally { globalThis.setTimeout = real; } $(sel).textContent = "NEW"; waits.splice(0).forEach((g) => g()); await sleep(10); return at(sel); };
      const res = [await under(saveScope, "#scope-state"), await under(() => $("#rep-oob").onclick(), "#rep-oob-state")]; up = false; res.push(await under(() => $("#rep-oob").onclick(), "#rep-oob-state"));
      await nwLoad(); $("#nw-up").value = "typed"; res.push(await under(async () => { await $("#nw-save").onclick(); $("#nw-up").value = "more"; }, "#nw-state")); done(res);""")
    assert out == ["NEW"] * 4


# -- e2-10: the MCP session

def test_an_mcp_session_only_goes_to_its_own_server(page):
    out = page("""engine = (m, u) => u === "/api/mcp/discover" ? { session_id: "SECRET", tools: [{ name: "t" }], resources: [], resource_templates: [], prompts: [] } : undefined;
      $("#mcp-endpoint").value = "http://a.test/mcp"; await $("#mcp-discover").onclick(); const has = () => rep.tabs[rep.tabs.length - 1].raw.includes("SECRET"), msg = { method: "tools/call" }, res = [];
      mcpToRepeater("t", msg); res.push(has()); $("#mcp-init").onclick(); res.push(has()); $("#mcp-endpoint").value = "http://b.test/mcp"; mcpToRepeater("t", msg); res.push(has()); done(res);""")
    assert out == [True, False, False]


# -- e2-12: answers that come after the user moved on

def test_a_found_secret_is_not_written_for_another_token(page):
    out = page("""const [p, go] = later(); engine = (m, u) => u === "/api/jwt/crack" ? p : undefined; $("#jwt-token").value = "A"; $("#jwt-secret").value = "mine"; const run = $("#jwt-crack").onclick();
      await sleep(); $("#jwt-token").value = "B"; go({ secret: "s3", alg: "HS256", tried: 1 }); await run; done([$("#jwt-secret").value, at("#jwt-crack-state").includes("s3")]);""")
    assert out == ["mine", True]


def test_subdomains_found_do_not_replace_hosts_typed_meanwhile(page):
    out = page("""const [p, go] = later(); engine = (m, u) => m === "POST" ? { job_id: "j" } : u.includes("subdomains") ? p : undefined; $("#rc-hosts").value = "old.test"; await $("#rc-find").onclick();
      $("#rc-hosts").value = "typed.test"; go({ state: "done", hosts: ["a.test", "typed.test"], log: [] }); await sleep(20); done($("#rc-hosts").value);""")
    assert out == "typed.test\na.test"


def test_late_answers_of_the_old_project_are_not_shown(page):
    out = page("""const waits = []; engine = (m, u) => { if (!/crack|raw|race|discover$|subdomains|exploit-server|csrf/.test(u)) return undefined; const [p, go] = later(); waits.push([u, go]); return p; };
      fill({ "#mcp-endpoint": "http://a.test/mcp", "#ex-server": "http://a.test" }); poc.flow = 1; $("#jwt-token").value = "A";
      const runs = [rawSend(), raceRun(), $("#mcp-discover").onclick(), $("#jwt-crack").onclick(), exSend("STORE"), csrfGenerate(null), $("#rc-find").onclick()]; await sleep();
      engine = () => undefined; await projectSwitch("/api/project/new", {}); $("#raw-send").disabled = true;      // in use again
      const all = { requests: [{ index: 0, label: "OLD", sent_size: 1, response_size: 1, duration_ms: 1, response_base64: "", sent_base64: "" }], results: [{ index: 0, signature: "OLD" }], count: 1, sync_spread_ms: 1,
        tools: [], resources: [], resource_templates: [], prompts: [], session_id: "OLD", secret: "OLD", alg: "x", exploit_url: "OLD", html: "OLD", head: "", fields: [["OLD", "1"]], job_id: "OLD" };
      for (const [, go] of waits) go(all); await Promise.all(runs);
      done([waits.length, ["#raw-results", "#raw-state", "#race-tbody", "#race-state", "#mcp-state", "#mcp-server", "#jwt-crack-state", "#exs-state", "#csrf-state"].filter((s) => at(s)), $("#ex-html").value, $("#jwt-secret").value,
        lastRaceData, mcp.last, rc.find, $("#raw-send").disabled]);""")
    assert out == [7, [], "", "", None, None, None, True]


def test_a_job_started_across_a_project_change_is_followed_only_while_it_runs(page):
    out = page("""const [p, go] = later(); selectedId = 1; engine = (m, u) => u === "/api/paramminer" ? p : undefined; const run = $("#pm-start").onclick(); await sleep();
      engine = (m, u) => u === "/api/jobs/running" ? { jobs: [] } : undefined; await projectSwitch("/api/project/new", {}); calls.length = 0; go({ job_id: "OLD" }); await run; await sleep();
      done([tl.pmJob, $("#pm-start").disabled, calls.map((c) => c.url)]);""")
    assert out == [None, False, ["/api/jobs/running"]]


def test_find_and_oast_show_the_row_asked_for_last(page):
    out = page("""const held = {}; engine = (m, u) => { if (!/find\\?|interaction/.test(u)) return undefined; const [p, go] = later(); held[u] = go; return p; };
      tg.host = "a.test"; const a = $("#fd-run").onclick(); await sleep(); tg.host = "b.test"; const b = $("#fd-run").onclick(); await sleep(); const U = Object.keys(held); held[U[1]]({ items: [{ value: "B", url: "u" }] }); await b; held[U[0]]({ items: [{ value: "A", url: "u" }] }); await a;
      const c = showOastDetail(1), d = showOastDetail(2); await sleep(); held["/api/oast/interaction/2"]({ protocol: "two" }); await d; held["/api/oast/interaction/1"]({ protocol: "one" }); await c;
      done([$("#fd-items").children.map((r) => r.children[0].textContent), at("#oast-detail-idx")]);""")
    assert out == [["B"], "#2 · two"]


def test_an_engine_that_cannot_be_reached_does_not_leave_running_on_the_screen(page):
    out = page(_MACRO + """engine = () => Promise.reject(new Error("down")); fill({ "#mcp-endpoint": "http://a.test/mcp", "#ex-server": "http://a.test" }); const res = {};
      for (const [f, s] of [[() => rawSend(), "#raw-state"], [() => raceRun(), "#race-state"], [() => $("#mcp-discover").onclick(), "#mcp-state"], [() => $("#jwt-crack").onclick(), "#jwt-crack-state"],
        [() => $("#macro-run").onclick(), "#macro-state"], [() => exSend("STORE"), "#exs-state"], [() => $("#oast-start").onclick(), "#oast-state"]]) { try { await f(); } catch {} res[s] = at(s) === "⚠ " + t("js.down"); }
      done([res, $("#oast-start").disabled]);""")
    assert out == [dict.fromkeys(["#raw-state", "#race-state", "#mcp-state", "#jwt-crack-state", "#macro-state", "#exs-state", "#oast-state"], True), False]
