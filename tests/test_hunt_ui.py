"""Behaviour tests of the single-page UI: the whole app.js runs in node on a minimal DOM with a fake engine, and
the tests press the buttons and read the screen (and the requests the page sent)."""
from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "blackwall" / "web" / "static"

# A DOM just large enough for app.js. "#id" always exists; lists come from the elements the page builds.
_DOM = r"""
const fs = require("fs"), vm = require("vm");
class El {
  constructor(tag) {
    this.tag = tag; this.children = []; this.attrs = {}; this.dataset = {}; this.style = {}; this.listeners = {};
    this.className = ""; this._text = ""; this.value = ""; this.checked = false; this.disabled = false; this.hidden = false;
    this.options = []; this.scrollHeight = this.scrollTop = this.clientHeight = 0;
    const self = this, has = () => self.className.split(/\s+/).filter(Boolean);
    const ok = (c) => { if (c === "" || /\s/.test(c)) throw new Error("InvalidCharacterError: " + JSON.stringify(c)); };
    this.classList = {
      add: (c) => { ok(c); if (!has().includes(c)) self.className = [...has(), c].join(" "); },
      remove: (c) => { ok(c); self.className = has().filter((x) => x !== c).join(" "); },
      contains: (c) => has().includes(c),
      toggle: (c, on) => { (on === undefined ? !has().includes(c) : on) ? self.classList.add(c) : self.classList.remove(c); },
    };
  }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  set innerHTML(v) { this._text = String(v); this.children = []; }
  get innerHTML() { return this._text; }
  get firstElementChild() { return this.children.find((c) => c.tag !== "#text") || null; }
  get lastChild() { return this.children[this.children.length - 1] || null; }
  appendChild(c) { c.parent = this; this.children.push(c); return c; }
  append(...cs) { for (const c of cs) this.appendChild(typeof c === "string" ? text(c) : c); }
  insertRow() { return this.appendChild(new El("tr")); }
  insertCell() { return this.appendChild(new El("td")); }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  getAttribute(k) { return this.attrs[k] ?? null; }
  addEventListener(k, f) { (this.listeners[k] = this.listeners[k] || []).push(f); }
  insertAdjacentHTML() {} focus() {} getContext() { return null; }
  click() { const r = this.onclick && this.onclick({ target: this, preventDefault() {}, stopPropagation() {} });
            (this.listeners.click || []).forEach((f) => f({ target: this })); return r; }
  is(s) { return s[0] === "." ? this.classList.contains(s.slice(1)) : this.tag === s; }
  all() { return this.children.flatMap((c) => [c, ...c.all()]); }
  querySelectorAll(s) {
    const [first, ...rest] = s.trim().split(/\s+/);
    const hit = this.all().filter((c) => c.is(first));
    return rest.length ? [...new Set(hit.flatMap((c) => c.querySelectorAll(rest.join(" "))))] : hit;
  }
  querySelector(s) { return this.querySelectorAll(s)[0] || (this.built ? null : (this.memo ||= {})[s] ||= new El("?")); }
}
const text = (s) => { const n = new El("#text"); n._text = s; return n; };
const memo = {};
const PANES = JSON.parse(process.argv[2]);
const doc = {
  hidden: false, cookie: "", documentElement: new El("html"), body: new El("body"),
  createElement: (t) => { const e = new El(t); return e; }, createTextNode: text,
  getElementById: (id) => doc.querySelector("#" + id), addEventListener() {},
  querySelector(s) {
    if (/\s/.test(s) && s[0] === "#") { const [id, ...r] = s.split(/\s+/); return doc.querySelector(id).querySelector(r.join(" ")); }
    return memo[s] ||= new El("?");
  },
  querySelectorAll(s) {
    if (s === ".tab") return PANES.map((p) => { const e = doc.querySelector(`.tab[data-pane="${p}"]`); e.dataset.pane = p; return e; });
    if (s[0] === "#" && /\s/.test(s)) { const [id, ...r] = s.split(/\s+/); return doc.querySelector(id).querySelectorAll(r.join(" ")); }
    return [];
  },
};
const calls = [], dialogs = [], errors = [];
let engine = () => undefined;      // (method, url, body, raw body) => object | [status, object] | promise of one
const EMPTY = { flows: [], issues: [], counts: {}, tabs: [], rules: [], macros: [], cookies: [], hosts: [], nodes: [], jobs: [],
  projects: [], pending: [], lists: [], wordlists: [], approvals: [], findings: [], runs: [], audit: [], events: [], messages: [],
  cookie_jar: { tools: [] }, settings: { hosts: [], methods: [], skip_ext: [], reverse: [], passthrough: [] }, rows: {} };
async function fetch(url, opts = {}) {
  const method = opts.method || "GET", raw = typeof opts.body === "string" ? opts.body : "";
  let body = null; try { body = JSON.parse(raw); } catch {}
  calls.push({ method, url, body, raw });
  let r = await engine(method, url, body, raw);
  if (r === undefined) r = EMPTY;
  const [status, data] = Array.isArray(r) ? r : [200, r];
  return { ok: status < 400, status, json: async () => JSON.parse(JSON.stringify(data)), text: async () => JSON.stringify(data) };
}
const store = {};
const storage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); } };
Object.assign(globalThis, { document: doc, fetch, localStorage: storage, sessionStorage: storage, El,
  location: { reload() {} }, alert: (m) => { dialogs.push(String(m)); }, confirm: () => true, prompt: () => null,
  requestAnimationFrame: () => 0, cancelAnimationFrame() {}, setInterval: () => 1, clearInterval() {}, addEventListener() {} });
globalThis.window = globalThis;
process.on("unhandledRejection", (e) => errors.push(String(e && e.message || e)));
store["bw-lang"] = "en";
for (const f of ["i18n.js", "app.js"]) vm.runInThisContext(fs.readFileSync(process.argv[3] + "/" + f, "utf-8"), { filename: f });
const sleep = (ms = 5) => new Promise((r) => setTimeout(r, ms));
const later = () => { let go; const p = new Promise((r) => { go = r; }); return [p, go]; };
const tab = (p) => doc.querySelector(`.tab[data-pane="${p}"]`).click();
const flow = (id, url = "http://a.test/p" + id, extra = {}) => { const u = new URL(url); return { id, url, created_at: 1, source: "proxy",
  method: "GET", scheme: u.protocol.slice(0, -1), host: u.hostname, port: +u.port || 80, path: u.pathname, http_version: "HTTP/1.1",
  status_code: 200, reason: "OK", resp_size: 1, duration_ms: 1, req_headers: [["Host", u.host]], resp_headers: [], req_body: null,
  resp_body: null, highlight: null, note: "", ...extra }; };
const done = (v) => { process.stdout.write(JSON.stringify(v) + "\n", () => process.exit(0)); };
(async () => { await sleep(20); calls.length = 0; errors.length = 0; await main(); })().catch((e) => { console.error(e); process.exit(1); });
"""


def _page(main: str):
    """Load the page, run ``main`` (the body of an async function; ``done(value)`` ends it), return the value."""
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    panes = sorted(set(re.findall(r'class="tab[^"]*"[^>]*data-pane="([^"]+)"', (STATIC / "index.html").read_text(encoding="utf-8"))))
    assert "session" in panes
    out = subprocess.run(["node", "-", json.dumps(panes), str(STATIC)], capture_output=True, text=True, timeout=60,
                         input=_DOM + "\nasync function main() {\n" + main + "\n}\n")
    assert out.returncode == 0 and out.stdout, out.stderr[-3000:]
    return json.loads(out.stdout.splitlines()[-1])


# -- 134 / 135: History and the detail pane

def test_an_unknown_highlight_does_not_stop_the_history_list():
    rows = _page("""bwLastFlowId = null; renderFlows([flow(3), flow(2, undefined, { highlight: "red blue" }), flow(1, undefined, { highlight: "red" })]);
      done(body.children.map((tr) => tr.className));""")
    assert rows == ["", "", "hl-red"]


def test_highlight_colours_are_the_engines():
    from blackwall.web.traffic_routes import HIGHLIGHTS
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    m = re.search(r"^const HIGHLIGHTS = (\[.*?\]);$", app, re.M)
    assert m and set(json.loads(m.group(1))) == HIGHLIGHTS


def test_a_late_answer_for_an_earlier_click_does_not_replace_the_selected_flow():
    out = _page("""const [slow, go] = later();
      engine = (m, u) => u === "/api/flows/3" ? slow : u === "/api/flows/2" ? flow(2) : undefined;
      const a = selectFlow(3); await selectFlow(2); go(flow(3)); await a;
      const first = [selectedId, current.id, $("#req-view").textContent.split("\\n")[0]];
      const [bad, fail] = later();
      engine = (m, u) => u === "/api/flows/9" ? bad : u === "/api/flows/2" ? flow(2) : undefined;
      const b = selectFlow(9); await selectFlow(2); fail([404, {}]); await b;
      done([first, current && current.id]);""")
    assert out == [[2, 2, "GET /p2 HTTP/1.1"], 2]


def test_issue_to_repeater_stays_quiet_when_another_flow_was_selected_meanwhile():
    out = _page("""const [slow, go] = later();
      engine = (m, u) => u === "/api/flows/3" ? slow : u === "/api/flows/2" ? flow(2) : undefined;
      issShow({ id: 1, flow_id: 3, severity: "low", status: "open", count: 1 });
      const n = rep.tabs.length; const p = $("#is-repeater").onclick(); await selectFlow(2); go(flow(3)); await p;
      done([dialogs, rep.tabs.length - n]);""")
    assert out == [[], 0]


# -- 136 / 137 / 138: Repeater

def test_repeater_tabs_from_history_and_intercept_keep_their_name():
    names = _page("""repNewTab(repInitFromFlow(flow(1, "http://a.test/named"))); repNewTab(null);
      ic.pending = [{ id: 1, phase: "request", method: "GET", url: "http://a.test/held" }]; ic.selId = 1;
      $("#ic-editor").value = "PUT /held HTTP/1.1\\nHost: a.test\\n\\n"; icToRepeater(); renderRepTabs();
      done(rep.tabs.slice(-3).map((x) => x.name));""")
    assert names[0] == "GET /named" and names[2] == "PUT /held"
    assert names[1].startswith("Tab ")


def test_a_long_readable_run_in_a_binary_body_opens_a_repeater_tab():
    n = 300_000
    body = base64.b64encode(b"\xe9" + b"a" * n).decode()
    out = _page("""const f = flow(1, undefined, { method: "POST", req_body: { size: 1, text: null, base64: %s } });
      const raw = repInitFromFlow(f).raw; const b = raw.slice(raw.indexOf("\\n\\n") + 2);
      done([b.slice(0, 12), b.length, /^a+$/.test(b.slice(10))]);""" % json.dumps(body))
    assert out == ["{{hex:e9}}aa", n + 10, True]


def test_a_repeater_answer_is_not_written_into_the_next_projects_tab():
    out = _page("""const [slow, go] = later();
      const saved = (raw) => ({ tabs: [{ id: 1, name: "x", raw, resp: "" }], active_id: 1, seq: 1 });
      engine = (m, u) => u === "/api/repeater/send" ? slow : m === "GET" && u === "/api/repeater/tabs" ? saved("GET /project-A") : undefined;
      await repLoadTabs(); const p = sendRepeater();
      engine = (m, u) => m === "GET" && u === "/api/repeater/tabs" ? saved("GET /project-B") : undefined;
      await repLoadTabs(); go({ ...flow(1), sent_raw: "GET /project-A" }); await p;
      done([rep.tabs[0].raw, rep.tabs[0].resp, $("#rep-resp").textContent, $("#rep-send").disabled]);""")
    assert out == ["GET /project-B", "", "", False]


def test_old_repeater_tabs_are_not_saved_while_a_project_is_opened():
    # a change just before the click is saved 500 ms later: by then the engine holds the new project
    out = _page("""await repLoadTabs(); await sleep(600); calls.length = 0;
      const [slow, go] = later(), puts = () => calls.filter((c) => c.method === "PUT" && c.url === "/api/repeater/tabs");
      engine = (m, u) => u === "/api/project/open" ? slow
        : m === "GET" && u === "/api/repeater/tabs" ? { tabs: [{ id: 1, name: "b", raw: "B-RAW" }], active_id: 1, seq: 1 }
        : u === "/api/project" ? { dir: "", projects: [{ name: "B", size: 1, modified: 1 }] } : undefined;
      await pjLoad(); $("#rep-raw").value = "A-RAW"; repPersist();
      const p = $("#pj-list").querySelector("button").onclick(); await sleep(650);
      const during = puts().length; go({ name: "B", rows: { flows: 0 } }); await p; await sleep(650);
      done([during, puts().map((c) => c.body.tabs.map((x) => x.raw))]);""")
    assert out[0] == 0
    assert out[1] and all(raws == ["B-RAW"] for raws in out[1])


# -- 139 / 140: JWT

def _seg(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


BIG = 1234567890123456789


def test_jwt_decode_then_sign_keeps_large_integers(api):
    payload = '{"sub":%d,"7":1.0,"n":[],"o":{},"name":"\\u00e9 \\"x\\"","l":[1,{"a":null}]}' % BIG
    token = _seg('{"alg":"HS256","kid":%d}' % BIG) + "." + _seg(payload) + ".AAAA"
    decoded = api.post("/api/jwt/decode", json={"token": token}).json()
    out = _page("""engine = (m, u) => u === "/api/jwt/decode" ? %s : u === "/api/jwt/sign" ? { token: "T" } : undefined;
      $("#jwt-token").value = %s; await jwtDecode();
      const shown = [$("#jwt-header").value, $("#jwt-payload").value];
      await jwtSign("HS256"); const sent = calls.pop().raw;
      $("#jwt-mr-1").value = "a"; $("#jwt-mr-2").value = "b"; await recoverModulus();
      done([shown, sent, calls.pop().raw]);""" % (json.dumps(decoded), json.dumps(token)))
    (header, body), sent, recover = out
    assert header == json.dumps({"alg": "HS256", "kid": BIG}, indent=2)
    assert body == json.dumps(json.loads(payload), indent=2, ensure_ascii=False)      # readable, as before
    signed = api.post("/api/jwt/sign", content=sent, headers={"Content-Type": "application/json"}).json()["token"]
    h, p = (json.loads(base64.urlsafe_b64decode(s + "===")) for s in signed.split(".")[:2])
    assert h["kid"] == BIG and p == json.loads(payload)
    assert json.loads(recover)["payload"]["sub"] == BIG and json.loads(recover)["header"]["kid"] == BIG


def test_jwt_parts_that_are_not_json_are_shown_as_text():
    token = _seg('{"alg":"none"}') + "." + _seg("plain text") + "."
    out = _page("""engine = () => ({ header: { alg: "none" }, payload: "plain text", alg: "none", parts: 3, signature: "" });
      $("#jwt-token").value = %s; await jwtDecode(); done([$("#jwt-header").value, $("#jwt-payload").value]);""" % json.dumps(token))
    assert out == ['{\n  "alg": "none"\n}', "plain text"]


def test_jwt_sign_reports_a_broken_header_and_accepts_an_empty_one():
    out = _page("""engine = () => ({ token: "T", candidates: [] });
      $("#jwt-payload").value = '{"a":1}'; $("#jwt-header").value = '{"kid":"x",}'; await jwtSign("HS256");
      const broken = [calls.length, $("#jwt-out").textContent];
      $("#jwt-mr-1").value = "a"; $("#jwt-mr-2").value = "b"; await recoverModulus();
      const rec = [calls.length, $("#jwt-mr-state").textContent];
      $("#jwt-header").value = " "; await jwtSign("HS256"); const sent = calls.pop().body;
      $("#jwt-payload").value = ""; await recoverModulus(); const r = calls.pop().body;
      done([broken, rec, sent.header, sent.payload, r.header, r.payload]);""")
    (n, msg), (n2, msg2), *rest = out
    assert n == 0 and "Header" in msg and n2 == 0 and "Header" in msg2
    assert rest == [{}, {"a": 1}, {}, {}]


# -- 141: Intruder / Race

def test_intruder_and_race_load_a_binary_body_as_byte_markers():
    out = _page("""const b = { size: 5, text: null, base64: %s };
      current = flow(1, undefined, { method: "POST", req_body: b });
      $("#intr-load").click(); $("#race-load").click(); const one = $("#race-req").value; $("#race-add").click();
      done([$("#intr-req").value, one, $("#race-req").value]);""" % json.dumps(base64.b64encode(b"\xff\x00\x01\x02A").decode()))
    head = "POST /p1 HTTP/1.1\nHost: a.test\n\n{{hex:ff000102}}A"
    assert out == [head, head, head + "\n---\n" + head]


# -- 142 / 143: Raw

def test_hidden_http2_options_are_not_sent_with_http11():
    out = _page("""engine = (m, u) => u === "/api/raw/send" ? { requests: [] } : undefined;
      const send = async (v) => { $("#raw-httpver").value = v; $("#raw-httpver").onchange(); calls.length = 0; await rawSend();
        const b = calls[0].body; return [b.smuggle, b.h2_malformed, b.repeat ?? 1]; };
      $("#raw-smuggle").checked = $("#raw-malformed").checked = true; $("#raw-repeat").value = "5";
      done([await send("2"), await send("1.1")]);""")
    assert out == [[True, True, 1], [False, False, 5]]


def test_hex_toggle_and_language_switch_redraw_the_repeat_job():
    out = _page("""renderRawResult({ requests: [{ index: 0, label: "OLD", sent_size: 1, response_size: 1, duration_ms: 1,
        response_base64: "", sent_base64: "" }] });
      renderRawJob({ rows: [], match_results: [{ round: 7, responses_base64: ["QUI="] }] });
      const box = $("#raw-results"), res = [];
      $("#raw-hex").checked = true; $("#raw-hex").onchange(); res.push(box.textContent);
      $("#raw-hex").checked = false; onLangChange(); res.push(box.textContent);
      renderRawResult({ error: "NEW", requests: [] }); $("#raw-hex").onchange(); res.push(box.textContent);
      done(res);""")
    assert "41 42" in out[0] and "OLD" not in out[0]
    assert out[1].endswith("AB") and "OLD" not in out[1]
    assert "NEW" in out[2] and "41 42" not in out[2]


# -- 144 / 149: WebSocket

def test_websocket_panel_follows_the_connection_state():
    out = _page("""const f = { flow_id: "abcdefghij", state: "open", host: "a", port: 1, path: "/", msg_count: 0, created_at: 1 };
      engine = (m, u) => u === "/api/ws/flows" ? { flows: [f] } : { messages: [] };
      wsSelect(f.flow_id, "open"); await sleep(); const a = [$("#ws-msg-head").textContent, $("#ws-send").disabled];
      f.state = "closed"; await wsLoadFlows(); done([a, [$("#ws-msg-head").textContent, $("#ws-send").disabled]]);""")
    assert out[0][0].startswith("abcdefgh… · open") and out[0][1] is False
    assert out[1][0].startswith("abcdefgh… · closed") and out[1][1] is True


def test_websocket_repeater_polls_that_overlap_show_each_message_once():
    out = _page("""const log = ["a", "b"].map((x) => ({ dir: "out", type: "text", text: x, t: 1 }));
      const held = [];
      engine = (m, u) => { const since = +u.split("since=")[1]; const [p, go] = later(); held.push(() => go({ state: "open", total: log.length, messages: log.slice(since) })); return p; };
      wsr.id = "s"; wsr.seen = 0;
      const p1 = wsrPoll(), p2 = wsrPoll(); await sleep(); held[0](); await p1;
      log.push({ dir: "in", type: "text", text: "c", t: 1 });      // only the second answer has it
      held[1](); await p2;
      const shown = $("#wsr-messages").children.map((d) => d.children[1].textContent);
      const p3 = wsrPoll(); await sleep(); wsr.id = "other"; wsr.seen = 0; held[2](); await p3;
      done([shown, $("#wsr-messages").children.length, wsr.seen]);""")
    assert out == [["a", "b", "c"], 3, 0]


# -- 145 / 148: Session tab, projects

_SESSION = """
  let macros = [{ id: 1, name: "login", steps: [{ scheme: "http", host: "a", port: 0, request_text: "SAVED", extracts: [] }] }];
  const ssEngine = (m, u) => u === "/api/macros" ? { macros } : u === "/api/session" ? { cookie_jar: { tools: [] }, rules: [] }
    : u === "/api/match-replace" ? { rules: [] } : undefined;
  const editors = () => [$("#macro-steps").children.map((s) => s.querySelector(".st-req").value), $("#mr-rows").children.length,
    $("#sr-rows").children.length, $("#macro-select").value];
  const edit = async () => { tab("session"); await sleep(); $("#macro-select").value = "1"; $("#macro-select").onchange();
    $("#macro-steps").querySelector(".st-req").value = "EDITED"; $("#macro-add-step").click(); $("#mr-add").click(); $("#sr-add").click(); };
"""


def test_session_edits_survive_a_look_at_another_tab():
    out = _page(_SESSION + """engine = ssEngine; await edit(); const before = editors();
      macros = [...macros, { id: 2, name: "new", steps: [] }]; calls.length = 0;
      tab("req"); tab("session"); await sleep();
      done([before, editors(), $("#macro-select").children.length, calls.some((c) => c.url === "/api/cookies")]);""")
    before, after, options, cookies = out
    assert before == [["EDITED", ""], 1, 1, "1"] and after == before
    assert options == 3 and cookies          # the macro choices and the cookie list are still refreshed


def test_session_editors_are_loaded_again_after_a_failed_first_load():
    out = _page(_SESSION + """engine = (m, u) => u === "/api/match-replace" ? [500, {}] : ssEngine(m, u);
      tab("session"); await sleep();
      engine = (m, u) => u === "/api/match-replace" ? { rules: [{ type: "req_body", match: "x" }] } : ssEngine(m, u);
      tab("session"); await sleep(); done($("#mr-rows").children.length);""")
    assert out == 1


_PROJECT = _SESSION + """
  const base = (m, u) => u === "/api/flows/2" ? flow(2, "http://a.test/a-two") : u === "/api/project"
    ? { dir: "", projects: [{ name: "B", size: 1, modified: 1 }] } : ssEngine(m, u);
  engine = base; await pjLoad(); await edit(); await selectFlow(2);
  bwLastFlowId = 9; iss.sel = 4; h1.id = 4; $("#is-detail").hidden = false; poc.flow = 2; $("#az-lowflow").value = "2";
  tg.host = "a.test"; tg.sel = "/x"; tg.nodes = [{}]; $("#tg-host").value = "a.test"; ws.flowId = "w"; ws.state = "open"; $("#ws-send").disabled = false;
  for (const s of ["#fd-items", "#ds-hits", "#az-rows", "#tg-flows"]) $(s).appendChild(new El("tr"));
  const state = () => ({ selectedId, current: current && current.id, view: $("#req-view").textContent, last: bwLastFlowId, iss: iss.sel, h1: h1.id,
    detail: $("#is-detail").hidden, poc: poc.flow, low: $("#az-lowflow").value, tg: [tg.host, tg.sel, tg.nodes.length, $("#tg-host").value],
    ws: [ws.flowId, $("#ws-send").disabled], rows: ["#fd-items", "#ds-hits", "#az-rows", "#tg-flows"].map((s) => $(s).children.length),
    macro: [macroCur && macroCur.id, $("#macro-editor").hidden], unsaved: editors().slice(1, 3) });
  const press = { open: () => $("#pj-list").querySelector("button").onclick(), new: () => $("#pj-new").onclick() };
"""


@pytest.mark.parametrize("how", ["open", "new"])
def test_nothing_of_the_old_project_stays_selected(how):
    out = _page(_PROJECT + """macros = []; await press[%s](); await sleep(); const s = state(); calls.length = 0; dialogs.length = 0;
      $("#req-scan").click(); $("#ann-save").click(); await $("#pm-start").onclick(); await sleep();
      done([s, calls.filter((c) => c.method === "POST"), dialogs.length]);""" % json.dumps(how))
    s, posts, asked = out
    assert s == {"selectedId": None, "current": None, "view": "", "last": 0, "iss": None, "h1": None, "detail": True, "poc": None,
                 "low": "", "tg": [None, None, 0, ""], "ws": [None, True], "rows": [0, 0, 0, 0], "macro": [None, True],
                 "unsaved": [0, 0]}
    assert posts == [] and asked == 2


@pytest.mark.parametrize("in_flight", [False, True])
def test_authorization_rows_of_the_old_project_do_not_come_back(in_flight):
    """The job's poll went on after the project change and drew the old rows again."""
    out = _page(_PROJECT + """const job = { state: "running", done: 1, total: 2, found: [], rows: [{ flow_id: 2, method: "GET", url: "http://OLD.test/x", orig_status: 200, orig_len: 1 }] };
      let wait = null;
      engine = (m, u) => m === "POST" && u === "/api/authz" ? { job_id: "j1" } : u === "/api/tools/job/j1" ? (wait || job) : base(m, u);
      $("#az-lowflow").value = ""; $("#az-target").value = "flow"; await $("#az-start").onclick(); await sleep();
      const n = () => $("#az-rows").children.length, before = n(); let go = null;
      if (%s) { [wait, go] = later(); await sleep(850); }
      calls.length = 0; await press.new(); const right = n(); if (go) go(job); await sleep(900);
      done([before, right, n(), $("#az-start").disabled, $("#az-cancel").disabled, $("#az-state").textContent, tl.azJob,
            calls.filter((c) => c.url.startsWith("/api/tools/job/")).map((c) => c.url)]);""" % json.dumps(in_flight))
    assert out == [1, 0, 0, False, True, "", None, ["/api/tools/job/j1/cancel"]]


@pytest.mark.parametrize("how", ["open", "new"])
def test_a_refused_project_change_keeps_the_screen(how):
    out = _page(_PROJECT + """const before = state(); engine = (m, u) => m === "POST" ? [400, { detail: "NO" }] : base(m, u);
      calls.length = 0; await press[%s](); await sleep(650);
      done([before, state(), $("#pj-state").textContent, calls.some((c) => c.method === "PUT")]);""" % json.dumps(how))
    before, after, msg, persisted = out
    assert after == before and before["selectedId"] == 2
    assert msg == "⚠ NO" and persisted          # tab changes held back during the attempt are saved after it


def test_a_project_change_that_failed_halfway_drops_the_old_selection():
    out = _page(_PROJECT + """engine = (m, u) => m === "POST" ? [500, {}] : base(m, u);
      await press.new(); done([selectedId, current, $("#pj-state").textContent.slice(0, 1)]);""")
    assert out == [None, None, "⚠"]


# -- 146: Target

def test_use_for_crawl_takes_the_origin_of_the_selected_folder():
    out = _page("""const n = (scheme, port, path, requested = true) => ({ scheme, port, path, requested, methods: [], statuses: [], params: [] });
      tg.host = "m.test"; tg.nodes = [n("http", 80, "/"), n("https", 8443, "/admin/"), n("https", 8443, "/admin/users"), n("https", 9443, "/deep/er/x")];
      const use = (sel) => { tg.sel = sel; $("#tg-use-crawl").onclick(); $("#tg-use-disc").onclick(); return [$("#cr-url").value, $("#ds-url").value]; };
      const res = [use("/admin"), use("/admin/users"), use("/deep"), use("/deep/er"), use(null)];
      await tgShowNode({ path: "/admin", node: null }); done([...res, $("#tg-node-head").textContent]);""")
    assert out == [["https://m.test:8443/admin/", "https://m.test:8443/admin/"],
                   ["https://m.test:8443/admin/users", "https://m.test:8443/admin/users/"],
                   ["https://m.test:9443/deep", "https://m.test:9443/deep/"],
                   ["https://m.test:9443/deep/er", "https://m.test:9443/deep/er/"],
                   ["http://m.test/", "http://m.test/"], "https://m.test:8443/admin/"]


# -- 147: scan without an OAST session

def test_the_no_oast_warning_stays_on_screen():
    out = _page("""const note = $("#sc-no-oast"); note.hidden = true; const seen = [];
      const start = async (oast, checks) => { engine = (m, u) => m === "POST" ? { oast, job_id: "j" } : undefined;
        scSettings = () => ({ checks }); await scStart({ flow_ids: [1] }); await sleep(); seen.push(note.hidden); };
      await start(false, ["xss", "ssrf"]); await start(true, ["ssrf"]); await start(false, ["bxss"]); await start(false, ["xss"]); done(seen);""")
    assert out == [False, True, False, True]
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert re.search(r'id="sc-no-oast"[^>]*data-i18n="sc.noOast"[^>]*hidden', html)


# -- 150: Agent policy

def test_agent_actions_leave_unsaved_policy_fields_alone():
    out = _page("""engine = (m, u) => u === "/api/agent/policy" ? { budget: { max_requests: 5000 }, approval: {} }
        : u === "/api/agent/runs" ? { runs: [{ run_id: "r", requests: {}, duration_s: {}, concurrent_jobs: {}, blocked: 0 }] } : undefined;
      await agLoad(); const f = $("#ag-max-requests"), res = [];
      for (const act of [() => agSetFinding(1, "open"), () => agDecide(1, "approve"), () => $("#ag-runs").querySelector("button").onclick()]) {
        f.value = 777; calls.length = 0; await act(); await sleep(); res.push([f.value, calls.some((c) => c.url === "/api/agent/runs")]); }
      done(res);""")
    assert out == [[777, True]] * 3


# -- last round: late answers in the other panes, byte-exact bodies, Session rows, jobs of the old project

@pytest.mark.parametrize("body,ctype", [
    (b"\x01\x02\xffheader: one\r\nheader: two\r\n\x00\xfe", "application/octet-stream"),
    (b"%PDF-1.4\r\n%\xe2\xe3\r\n1 0 obj\r\n\r\nendobj\r\n", "application/pdf"),
    (b"\xffline one of it\nline two of it\r\nline three\n", None),
    (b"\xff" + b"a readable run\r\n\n", "text/plain"),
    (b'--b\r\nContent-Disposition: form-data; name="f"\r\n\r\n\xff\x00\r\n--b--', "multipart/form-data; boundary=b"),
])
def test_a_binary_body_with_line_breaks_is_sent_byte_for_byte(body, ctype):
    from blackwall import httpsend, tools
    from blackwall.web import raw_routes, repeater_routes
    headers = [["Host", "a.test"]] + ([["Content-Type", ctype]] if ctype else [])
    f = {"method": "POST", "req_headers": headers, "req_body": {"size": len(body), "text": None, "base64": base64.b64encode(body).decode()}}
    out = _page("""current = flow(1, undefined, %s); $("#intr-load").click(); $("#race-load").click();
      done([repInitFromFlow(current).raw, $("#intr-req").value, $("#race-req").value]);""" % json.dumps(f))
    rep, intr, race = (x.replace("\r\n", "\n") for x in out)      # what a textarea does to its text
    assert repeater_routes._repeater_from_raw(rep, "http://a.test")[3] == body
    _, _, h, b = tools.parse_request(intr)
    assert httpsend.expand_bytes(httpsend.fix_multipart_crlf(h, b)) == body
    assert raw_routes._race_plan(raw_routes.RaceRequest(host="a.test", request=race))[1][0][3] == body


def test_a_binary_body_with_crlf_is_exact_in_a_verbatim_send_too():
    from blackwall import rawrequest
    body = b"\xffheader: one\r\nheader: two\r\n"
    f = {"method": "POST", "req_body": {"size": len(body), "text": None, "base64": base64.b64encode(body).decode()}}
    text = _page("done(repInitFromFlow(flow(1, undefined, %s)).raw);" % json.dumps(f)).replace("\r\n", "\n")
    assert rawrequest.build_wire(text).partition(b"\r\n\r\n")[2] == body


def test_jwt_tools_show_the_reason_of_a_validation_error(api):
    out = _page("""engine = () => [422, { detail: [{ loc: ["body", "header"], msg: "Input should be a valid dictionary" }] }];
      $("#jwt-payload").value = '{"a":1}'; $("#jwt-header").value = "[1]"; await jwtSign("HS256"); const res = [$("#jwt-out").textContent];
      $("#jwt-token").value = "x"; await jwtDecode(); res.push($("#jwt-out").textContent);
      $("#jwt-jwk-in").value = "x"; await jwkToPem(); res.push($("#jwt-pem").value);
      $("#jwt-mr-1").value = $("#jwt-mr-2").value = "x"; await recoverModulus(); res.push($("#jwt-mr-state").textContent);
      engine = () => [400, { detail: "plain" }]; await jwtSign("HS256"); done([...res, $("#jwt-out").textContent]);""")
    assert all(x.endswith("Input should be a valid dictionary") for x in out[:4]) and out[4].endswith("plain")
    r = api.post("/api/jwt/sign", json={"payload": {"a": 1}, "header": [1]})      # what the engine really answers
    assert r.status_code == 422 and "valid dictionary" in r.json()["detail"][0]["msg"]


def test_a_late_intruder_result_does_not_replace_the_selected_one():
    out = _page("""const [slow, go] = later(), [slow2, go2] = later(); intr.jobId = "j"; intr.results = [{ index: 1 }, { index: 2 }];
      engine = (m, u) => u.endsWith("/1") ? slow : u.endsWith("j/2") ? { request: "REQ2", response: "" } : slow2;
      const a = showIntrDetail(1); await showIntrDetail(2); go({ request: "REQ1", response: "" }); await a;
      const first = [$("#intr-detail-idx").textContent, intr.detail.request, $("#intr-detail").textContent.includes("REQ2")];
      intr.jobId = "k"; const b = showIntrDetail(2); intr.jobId = "l"; go2({ request: "OLD", response: "" }); await b;
      done([first, intr.detail.request]);""")
    assert out == [["#2", "REQ2", True], "REQ2"]


def test_a_late_target_answer_does_not_fill_the_list_of_another_node():
    out = _page("""const [slow, go] = later(), [tree, grow] = later(); const n = (path) => ({ scheme: "http", port: 80, path, requested: true, methods: [], statuses: [], params: [] });
      tg.host = "h.test"; tg.nodes = [n("/a"), n("/b")]; const rows = () => $("#tg-flows").children.map((r) => r.children[0].textContent);
      engine = (m, u) => u.includes("path_prefix=%2Fa") ? slow : u.includes("path_prefix=%2Fb") ? { flows: [flow(2)] } : u.endsWith("host=x.test") ? tree : { nodes: [n("/y")] };
      tg.sel = "/a"; const a = tgShowNode({ path: "/a" }); tg.sel = "/b"; await tgShowNode({ path: "/b" }); go({ flows: [flow(1)] }); await a;
      const first = rows(); const h = tgLoadHost("x.test"); await tgLoadHost("y.test"); grow({ nodes: [n("/x")] }); await h;
      done([first, tg.nodes.map((x) => x.path)]);""")
    assert out == [["2"], ["/y"]]


def test_a_late_report_does_not_open_under_another_issue():
    out = _page("""const [slow, go] = later(), [tr, goTr] = later(); const it = (id) => ({ id, name: "I" + id, severity: "low", status: "open", count: 1 });
      engine = (m, u) => u.includes("/issues/1/") ? slow : u.includes("lang=tr") ? tr : u.includes("/issues/2/") ? { markdown: "MD2-en" } : undefined;
      issShow(it(1)); const a = $("#is-h1").onclick(); issShow(it(2)); go({ markdown: "MD1" }); await a;
      const first = [$("#h1-box").hidden, $("#h1-md").value, h1.id];
      $("#h1-lang").value = "tr"; const b = $("#is-h1").onclick(); $("#h1-lang").value = "en"; await $("#h1-lang").onchange(); goTr({ markdown: "MD2-tr" }); await b;
      done([first, $("#h1-box").hidden, $("#h1-md").value, h1.id]);""")
    assert out == [[True, "", None], False, "MD2-en", 2]


_STORED = _SESSION + """
  let mr = [{ enabled: true, type: "req_body", match: "one", replace: "", regex: false, comment: "" }];
  const rule = (name, macro_id = null) => ({ enabled: true, name, tools: ["repeater"], hosts: ["a.test", "b.test"], macro_id, when: "invalid",
    invalid_where: "body", invalid_regex: "x", update_params: true });
  let sess = { cookie_jar: { enabled: false, from_proxy: false, tools: [] }, rules: [rule("r1", 1)] };
  engine = (m, u, b) => {
    if (u === "/api/match-replace") { if (m === "POST") mr = b.rules; return { rules: mr }; }
    if (u === "/api/session") { if (m === "POST") sess = { ...sess, ...b, rules: (b.rules || sess.rules).map((r) => ({ ...r, hosts: [].concat(r.hosts) })) }; return sess; }
    return ssEngine(m, u); };
  const again = async () => { tab("req"); tab("session"); await sleep(); };
  const vals = (s) => $(s[0] === "m" ? "#mr-rows" : "#sr-rows").querySelectorAll("." + s).map((x) => x.value);
"""


def test_session_tab_shows_what_another_window_saved():
    """Only the editors with unsaved edits stay as they are: an old list saved again deleted the other window's rules."""
    out = _page(_STORED + """await again(); const res = [];
      mr = [...mr, { ...mr[0], match: "two" }]; sess = { cookie_jar: { enabled: true, from_proxy: true, tools: ["race"] }, rules: [rule("r1", 1), rule("r2")] };
      await again(); await $("#mr-save").onclick(); await $("#sr-save").onclick(); await $("#jar-save").onclick();
      res.push(mr.map((r) => r.match), sess.rules.map((r) => [r.name, r.macro_id]), sess.cookie_jar);
      $("#mr-rows").querySelector(".mr-match").value = "EDIT"; $("#jar-race").checked = false;      // unsaved: kept; the rules have none
      mr = []; sess = { cookie_jar: { enabled: false, from_proxy: false, tools: ["race"] }, rules: [rule("r3")] };
      await again(); res.push([vals("mr-match"), vals("sr-name"), $("#jar-enabled").checked, $("#jar-race").checked]);
      await $("#mr-save").onclick(); await sleep(); mr = [{ ...mr[0], match: "later" }]; await again(); res.push(vals("mr-match"));
      done(res);""")
    assert out[0] == ["one", "two"] and out[1] == [["r1", "1"], ["r2", None]]
    assert out[2] == {"enabled": True, "from_proxy": True, "tools": ["race"]}
    assert out[3] == [["EDIT", "two"], ["r3"], True, False]
    assert out[4] == ["later"]          # saved: follows the engine again


def test_an_edit_made_while_the_session_tab_loads_is_kept():
    out = _page(_STORED + """await again(); const [slow, go] = later(), usual = engine;
      engine = (m, u, b) => u === "/api/match-replace" ? slow : usual(m, u, b);
      tab("session"); await sleep(); $("#mr-add").click(); go({ rules: mr }); await sleep(); done($("#mr-rows").children.length);""")
    assert out == 2


def test_language_switch_translates_the_session_rows_and_keeps_edits():
    out = _page(_STORED + """await again(); $("#macro-select").value = "1"; $("#macro-select").onchange();
      const step = $("#macro-steps").children[0]; step.querySelector(".st-req").value = "EDITED\\nx";
      step.querySelectorAll("button").at(-1).click(); step.querySelector(".ex-name").value = "half";
      $("#mr-rows").querySelector(".mr-match").value = "EDIT"; $("#mr-add").click();
      const texts = () => ["#mr-rows", "#sr-rows", "#macro-steps"].map((s) => $(s).textContent);
      const held = () => JSON.stringify([mrRules(), srRules(), macroFromDom(true), macroCur.id]);
      const en = texts(), before = held(); setLang("tr"); await sleep(); const tr = texts(), after = held();
      setLang("en"); await sleep(); await again();
      done([before === after, held() === before, en, tr, texts()]);""")
    same, still, en, tr, back = out
    assert same and still and back == en
    assert "request header" in en[0] and "istek header" in tr[0] and "request header" not in tr[0]
    assert "always" in en[1] and "her zaman" in tr[1]
    assert "Step 1" in en[2] and "Adım 1" in tr[2]


@pytest.mark.parametrize("state,in_flight", [("done", False), ("running", False), ("running", True)])
def test_discovery_hits_of_the_old_project_do_not_come_back(state, in_flight):
    out = _page(_PROJECT + """const job = { state: %s, done: 1, total: 1, queued: 0, max_pages: 1, hits: [{ url: "http://OLD.test/x", status: 200, length: 1, flow_id: 2 }] };
      let wait = null;
      engine = (m, u) => u === "/api/target/discover" ? { job_id: "d1" } : u === "/api/target/crawl" ? { job_id: "c2" } : u === "/api/target/job/d1" ? (wait || job)
        : u === "/api/target/job/c2" ? { ...job, state: "done", hits: undefined } : base(m, u);
      $("#ds-hits").innerHTML = ""; await $("#ds-start").onclick(); await sleep();
      const n = () => $("#ds-hits").children.length, before = n(); let go = null;
      if (%s) { [wait, go] = later(); await sleep(750); }
      await press.new(); const right = n(), ui = [$("#ds-start").disabled, $("#ds-cancel").disabled, $("#ds-state").textContent];
      if (go) go(job); await sleep(750); calls.length = 0; await $("#cr-start").onclick(); await sleep();
      done([before, right, n(), ui, calls.some((c) => c.url.endsWith("/d1")), $("#cr-state").textContent !== ""]);""" % (json.dumps(state), json.dumps(in_flight)))
    assert out == [1, 0, 0, [False, True, ""], False, True]


@pytest.mark.parametrize("source,kept", [("proxy", False), ("agent-proxy", False), ("repeater", True), ("proof", True)])
def test_a_captured_chunked_request_loads_without_transfer_encoding(source, kept):
    from blackwall import rawrequest
    f = {"method": "POST", "source": source, "req_headers": [["Host", "a.test"], ["Transfer-Encoding", "chunked"]],
         "req_body": {"size": 3, "text": "a=1", "base64": None}}
    texts = _page("""current = flow(1, undefined, %s); $("#intr-load").click();
      done([repInitFromFlow(current).raw, $("#intr-req").value, raceRawFromFlow(current)]);""" % json.dumps(f))
    for x in texts:
        assert ("Transfer-Encoding" in x) is kept and ("Transfer-Encoding body sent as written" in rawrequest.raw_reasons(x)) is kept
    if not kept:
        assert b"Content-Length: 3\r\n" in rawrequest.build_wire(texts[0])


def test_the_scope_tab_tells_why_a_save_was_refused():
    out = _page("""engine = (m, u) => m === "POST" && u === "/api/scope" ? [409, { detail: "repair <the file>" }] : undefined;
      await saveScope(); const refused = $("#scope-state").textContent;
      engine = (m, u) => m === "POST" && u === "/api/scope" ? { scope_enabled: true, allowed_hosts: ["a.test"], excluded_hosts: [],
        global_headers: [], rate_limit: {} } : undefined;
      await saveScope(); done([refused, $("#scope-state").textContent === t("js.scopeSaved"), errors]);""")
    assert out == ["⚠ repair <the file>", True, []]


def test_adding_to_a_race_group_keeps_the_body_in_the_box():
    from blackwall.web import raw_routes
    one = 'POST /a HTTP/1.1\nHost: a.test\n\n{"a":1}\n{"b":2}\n'
    text = _page("""current = flow(2); $("#race-req").value = %s; $("#race-add").click(); $("#race-add").click();
      const a = $("#race-req").value; $("#race-req").value = " \\n"; $("#race-add").click(); done([a, $("#race-req").value]);""" % json.dumps(one))
    parsed = raw_routes._race_plan(raw_routes.RaceRequest(host="a.test", request=text[0]))[1]
    assert [(p[1], p[3] or b"") for p in parsed] == [("/a", b'{"a":1}\n{"b":2}\n'), ("/p2", b""), ("/p2", b"")]
    assert text[1].startswith("GET /p2 ")


def test_a_reset_after_a_complete_race_answer_is_shown():
    out = _page("""lastRaceData = { results: [{ index: 0, label: "x", status: 200, response_size: 1, signature: "s", error: null, note: "reset <later>" }] };
      renderRaceTable(lastRaceData); done($("#race-tbody").children[0].innerHTML);""")
    assert "reset &lt;later&gt;" in out and "ERR" not in out
