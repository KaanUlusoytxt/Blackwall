"""Third hunt, the page as a whole: a language switch (in this window or another), the keyboard focus, Escape, and texts
that said something else than what happens."""
from __future__ import annotations

import json
import re

import pytest
import test_hunt_ui

from blackwall import mcpclient, security

STATIC = test_hunt_ui.STATIC
# The page of test_hunt_ui with the element that has the focus, and with the window's listeners in hand.
_DOM = (test_hunt_ui._DOM.replace("insertAdjacentHTML() {} focus() {}", "insertAdjacentHTML() {} focus() { doc.activeElement = this; }")
        .replace("clearInterval() {}, addEventListener() {} });", "clearInterval() {}, addEventListener: (k, f) => { (heard[k] ||= []).push(f); } });")
        .replace("const store = {};", "const store = {}, heard = {};"))
_HELP = """
  const at = (sel) => $(sel).textContent, sess = "Missing or invalid Blackwall API token";
  const fill = (o) => { for (const [k, v] of Object.entries(o)) $(k).value = v; };
"""


@pytest.fixture
def page(monkeypatch):
    monkeypatch.setattr(test_hunt_ui, "_DOM", _DOM)
    return lambda main: test_hunt_ui._page(_HELP + main)


def _text(key: str, lang: str) -> str:
    src = (STATIC / "i18n.js").read_text(encoding="utf-8")
    return re.findall(rf'^\s*"{re.escape(key)}": "((?:[^"\\]|\\.)*)"', src, re.M)[0 if lang == "tr" else 1]


# -- e3-0: the language chosen in another window
def test_a_language_chosen_in_another_window_is_taken_over(page):
    out = page("""const seen = []; const tell = (key) => (heard.storage || []).forEach((f) => f({ key })); let redrawn = 0;
      const was = window.onLangChange; window.onLangChange = () => { redrawn++; was(); };
      store["bw-lang"] = "tr"; tell("other"); seen.push(getLang()); tell("bw-lang"); seen.push(getLang(), t("nav.history")); tell("bw-lang"); seen.push(redrawn);
      delete store["bw-lang"]; tell("bw-lang"); seen.push(getLang()); done(seen);""")
    assert out == ["en", "tr", _text("nav.history", "tr"), 1, "tr"]


# -- e3-1: History keeps the keyboard
def test_history_gives_the_focus_back_when_its_row_goes_or_is_drawn_again(page):
    out = page("""El.prototype.contains = function (n) { return n === this || this.all().includes(n); };
      El.prototype.closest = function () { for (let n = this; n; n = n.parent) if (n.dataset.key) return n; return null; };
      El.prototype.hasAttribute = function (k) { return k in this.attrs; };
      Object.defineProperty(El.prototype, "lastElementChild", { get() { return this.children[this.children.length - 1] || null; } });
      const all = El.prototype.querySelectorAll; El.prototype.querySelectorAll = function (s) { return s === "[data-key]" ? this.all().filter((n) => n.dataset.key) : s.includes(",") ? [] : all.call(this, s); };
      const list = $("#flows-body"), row = (id) => list.children.find((r) => r.dataset.key === "flow:" + id), where = () => list.contains(doc.activeElement) ? doc.activeElement.dataset.key : "lost";
      // the browser drops the focus of a row that is taken out
      const put = Object.getOwnPropertyDescriptor(El.prototype, "innerHTML"); Object.defineProperty(list, "innerHTML", { get() { return ""; }, set(v) { doc.activeElement = doc.body; put.set.call(this, v); } });
      const res = []; renderFlows([flow(3), flow(2), flow(1)]); selectedId = 2; row(1).focus(); renderFlows([flow(4), flow(3), flow(2)]); res.push(where());
      selectedId = null; renderFlows([flow(5), flow(4), flow(3)]); res.push(where()); row(4).focus(); setLang("tr"); renderFlows([flow(5), flow(4), flow(3)]); res.push(where());
      doc.activeElement = $("#rep-raw"); renderFlows([flow(6), flow(5)]); res.push(doc.activeElement === $("#rep-raw") || doc.activeElement === doc.body); done(res);""")
    assert out == ["flow:2", "flow:3", "flow:4", True]


# -- e3-2: Escape (ui.js runs in a browser only: its key handler with the names it uses)
@pytest.mark.parametrize("opened,small,inside,want", [
    ("issues", True, False, ["#is-close"]), ("issues", True, True, ["#is-close"]), ("issues", False, True, ["#is-close"]),
    ("issues", False, False, []), ("history", True, False, ["#his-close"]), ("history", False, False, []), (None, True, False, [])])
def test_escape_closes_a_finding_that_covers_its_list_wherever_the_focus_is(page, opened, small, inside, want):
    src = (STATIC / "ui.js").read_text(encoding="utf-8")
    handler = src[src.rindex('document.addEventListener("keydown"', 0, src.index("function lang()")):src.index("function lang()")]
    out = page("""const clicked = [], keys = []; const [opened, small, inside] = %s; const pal = { open: false }, app = new El("div"), window = { innerWidth: small ? 600 : 1400 };
      const document = { activeElement: {}, addEventListener: (k, f) => keys.push(f) }, isBox = { contains: () => inside && opened === "issues" };
      const sheets = [["history", "#his-close"], ["issues", "#is-close"]].map(([p, x]) => ({ x, open: () => opened === p, small: { matches: small } })), drawer = () => {}, openPalette = () => {};
      const $ = (s) => s === "details.pop[open]" ? null : { classList: { contains: () => opened === "history" }, click: () => clicked.push(s), focus() {} };
      %s; keys[0]({ key: "Escape" }); done(clicked);""" % (json.dumps([opened, small, inside]), handler))
    assert out == want


# -- e3-3: what the screens said is said again after a language switch
def _switched(page, act: str, sels: list[str], more: str = "") -> list:
    """[each line in English, the same after a switch to Turkish]"""
    return page(f"""const sels = {json.dumps(sels)}, read = () => sels.map(at); {more}
      {act}; await sleep(); const en = read(); setLang("tr"); await sleep(20); done([en, read()]);""")


@pytest.mark.parametrize("act,answer,sel,key", [
    ("await cmpRun()", {"a": [], "b": [], "identical": True}, "#cmp-state", "cmp.identical"),
    ('await $("#pl-examples").onclick()', {"copied": [1, 2], "files": [], "loaded": [], "log": []}, "#pl-state", "pl.copied"),
    ("await $(\"#mcp-discover\").onclick()", None, "#mcp-state", "mcp.needEndpoint"),
    ('fill({ "#mcp-endpoint": "http://a.test" }); await $("#mcp-discover").onclick()',
     {"tools": [], "resources": [], "resource_templates": [], "prompts": [], "errors": ["tools/list: no JSON-RPC response (HTTP 200)"]}, "#mcp-errors", "mcp.noJsonRpc"),
    ("await recoverModulus()", None, "#jwt-mr-state", "js.mrNeedTwo"),
    ('fill({ "#jwt-token": "a.b.c" }); await jwtDecode()', {"alg": "HS256", "parts": 3, "header": {}, "payload": {}}, "#jwt-out", "js.jwtOut"),
    ('fill({ "#jwt-payload": "{", "#jwt-header": "{}" }); await jwtSign("none")', None, "#jwt-out", "js.invalidJson"),
    ("await macroRun()", None, "#macro-state", "ss.saveFirst"),
    ("await scopeImport(false)", None, "#scope-import-state", "scope.needText"),
    ('fill({ "#rl-rps": "x" }); await loadScope(); fill({ "#rl-rps": "x" }); await saveScope()',
     {"allowed_hosts": [], "excluded_hosts": [], "global_headers": [], "rate_limit": {"rps": 10, "per_host": {}, "exempt_hosts": []}}, "#scope-state", "rl.badRps"),
    ('await exSave({}, "#rp-state")', {"path": "/x"}, "#rp-state", "pj.written"),
    ("await exSend('STORE')", None, "#exs-state", "ex.needServer"),
    ('await $("#wsr-open").onclick()', None, "#wsr-state", "wsr.needUrl"),
    ('wsrSetState({ state: "open" })', None, "#wsr-state", "wsr.state"),
    ('selectedId = null; $("#csrf-gen").onclick()', None, "#csrf-state", "js.selectFlowFirst"),
    ('await $("#cj-gen").onclick()', {"html": "", "head": ""}, "#cj-state", "cj.done"),
    ('ssMsg("#dm-state", true, {})', None, "#dm-state", "ic.rulesSaved"),
    ("icToRepeater()", None, "#ic-msg", "ic.onlyRequests"),
    ('await agLoad(); fill({ "#ag-max-requests": "x" }); await $("#ag-save").onclick()',
     {"budget": {"max_requests": 1, "max_duration_s": 1, "max_concurrent_jobs": 1}, "approval": {"large_job_threshold": 5, "password_guess_threshold": 5}, "approvals": [], "findings": [], "runs": [], "audit": []},
     "#ag-state", "ag.badNum"),
])
def test_a_message_follows_a_language_switch(page, act, answer, sel, key):
    more = "" if answer is None else f"""const plain = {json.dumps(answer)}; engine = (m, u) => /compare|install-ex|plugins|discover|decode|export|poc|agent|api.scope$/.test(u) ? plain : undefined;"""
    (en,), (tr,) = _switched(page, act, [sel], more)

    def like(lang):
        return re.escape(_text(key, lang).replace('\\"', '"').replace("\\n", "\n")).replace(r"\{", "{").replace(r"\}", "}")
    for got, lang in ((en, "en"), (tr, "tr")):
        assert re.search(re.sub(r"\{\w+\}", ".*?", like(lang)), got, re.S), (lang, got)
    assert en != tr


def test_a_line_that_was_cleared_or_written_over_is_not_brought_back(page):
    out = page("""stateLine("#cmp-state", () => t("cmp.identical")); $("#cmp-clear").onclick(); stateLine("#tg-state", () => t("js.sending")); $("#tg-state").textContent = "newer";
      setLang("tr"); await sleep(20); done([at("#cmp-state"), at("#tg-state")]);""")
    assert out == ["", "newer"]


def test_tables_of_an_open_screen_are_drawn_again_and_a_plugin_form_keeps_what_was_typed(page):
    out = page("""engine = (m, u) => u === "/api/plugins" ? { dir: "d", files: [{ file: "f", plugins: [], enabled: false }], loaded: [{ id: "p", name: "P", fields: [{ name: "x", label: "x" }] }] } : u.startsWith("/api/plugins/log") ? { log: [] } : undefined;
      for (const p of ["plugins", "tools"]) $("#pane-" + p).classList.add("active");
      await plLoad(); await dmLoad(); const box = () => $("#pl-forms").children[0], input = () => box().all().find((n) => n.tag === "input");
      input().value = "typed"; const read = () => [$("#pl-files").textContent.includes(t("pl.off")), $("#dm-events").textContent === t("dm.none"), box().textContent.includes(t("pl.run")), input().value];
      const en = read(); setLang("tr"); await sleep(20); done([en, read()]);""")
    assert out == [[True, True, True, "typed"]] * 2


def test_the_imported_scope_and_its_rate_are_said_again(page):
    out = page("""engine = (m, u) => u === "/api/scope/import" ? { format: "csv", allowed: ["a.test"], excluded: [], skipped: [], instructions: [], suggested_rps: 5 } : undefined;
      $("#scope-import-text").value = "a.test"; await scopeImport(false); const read = () => [at("#scope-import-out").includes(t("scope.inScope") + " (1)"), at("#rl-suggest").includes(t("rl.programSays", { n: 5 })), $("#rl-suggest").children.length];
      const en = read(); setLang("tr"); done([en, read()]);""")
    assert out == [[True, True, 2]] * 2


# -- e3-4, e3-5: texts that said something else than what happens
def test_the_texts_say_what_happens():
    assert "Keşfedilmemiş" not in _text("tg.showDisc", "tr") and "açılmamış" in _text("tg.showDisc", "tr")
    assert _text("tg.showDisc", "tr") in (STATIC / "index.html").read_text(encoding="utf-8")
    # a restart has a new token: the page does not go on by itself then
    for lang, by_itself, reload in (("tr", "Bağlantı geri gelirse", "yenile"), ("en", "If the connection comes back", "reload")):
        assert by_itself in _text("js.down", lang) and reload in _text("js.down", lang)


# -- e3-6: the engine's own English
def test_a_session_that_ended_is_said_in_the_language_of_the_page(page):
    _, reason = security.check_request("POST", "/api/scope", {"host": "127.0.0.1"}, {})
    out = page(f"""engine = () => [401, {{ detail: {json.dumps(reason)} }}]; setLang("tr"); fill({{ "#mcp-endpoint": "http://a.test/" }}); await $("#mcp-discover").onclick();
      const a = at("#mcp-state"), r = await icPost("/api/intercept/forward-all"); setLang("en");
      done([a, at("#mcp-state"), r.data.detail, agDetail({{ detail: {json.dumps(reason)} }}), agDetail({{ detail: "other" }})]);""")
    ended = _text("js.sessionEnded", "en")
    assert out == ["⚠ " + _text("js.sessionEnded", "tr"), "⚠ " + ended, ended, ended, "other"]


def test_the_authorization_tester_and_the_scanner_speak_the_language_of_the_page(page):
    out = page("""setLang("tr"); const td = (r) => azRow({ flow_id: 1, method: "GET", url: "u", ...r }).children[2];
      const known = td({ skipped: "original request carries no session header", skip_code: "no_session" }), other = td({ skipped: "engine text", skip_code: "new" });
      engine = (m, u) => u === "/api/scan" ? { jobs: [{ id: 1, state: "running", points_done: 0, points_total: 2, requests_done: 0, requests_total: 1, requests: 3, found: [], log: [], targets: [] }] } : undefined;
      await scPoll(); done([known.attrs.title === t("az.skipped"), known.textContent === t("az.skipped"), other.attrs.title, $("#sc-jobs").textContent]);""")
    assert out[:3] == [True, True, "engine text"] and "0/1 istek · 0/2 nokta" in out[3] and " req" not in out[3]


def test_the_mcp_line_the_page_translates_is_the_engines():
    """The page knows it by its text."""
    import inspect
    assert '{method}: no JSON-RPC response (HTTP {resp.status_code})' in inspect.getsource(mcpclient)
