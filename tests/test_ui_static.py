"""Static checks on the single-page UI (index.html / app.js) for bugs that broke whole tools."""
import re
from collections import Counter
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "blackwall" / "web" / "static"


def _html() -> str:
    return (STATIC / "index.html").read_text(encoding="utf-8")


def _app() -> str:
    return (STATIC / "app.js").read_text(encoding="utf-8")


def test_index_html_has_no_duplicate_ids():
    # A repeated id makes $("#x") hit the first element only: one tool's handler overwrote another's
    # (content discovery "Start" ran the DOM scanner, and the DOM scanner's own button was dead).
    ids = re.findall(r'\bid="([^"]+)"', _html())
    dup = sorted(k for k, n in Counter(ids).items() if n > 1)
    assert not dup, dup


def test_dom_scanner_and_content_discovery_have_their_own_handlers():
    app = _app()
    assert app.count('$("#ds-start").onclick') == 1
    assert app.count('$("#dsc-start").onclick') == 1
    assert "/api/target/discover" in app[app.index('$("#ds-start").onclick'):][:600]


def _fn(src: str, start: str, end: str) -> str:
    i = src.index(start)
    return src[i:src.index(end, i)]


def test_repeater_tabs_persist_is_bounded_and_reports_failure():
    # 16 MB of tab JSON is refused with 413; the UI swallowed it, so every later change was lost.
    app = _app()
    body = _fn(app, "const repPersist = debounce(", "// What a tab holds")
    assert "catch {}" not in body
    assert "res.ok" in body and "#rep-save-state" in body
    assert "rep.tabs.map(repPersistCopy)" in body
    assert "const REP_PERSIST_BODY_MAX = 256 * 1024;" in app
    assert 'id="rep-save-state"' in _html()


def test_repeater_tabs_of_shortened_bodies_fit_the_engine_limit():
    from blackwall.web import app as web
    # 16 tabs whose response and sent copy are each at the stored maximum (plus the marker)
    assert 16 * 2 * (256 * 1024 + 80) < web.REPEATER_TABS_MAX


def test_repeater_answer_goes_to_the_tab_that_sent_it():
    # A slow answer was written into whichever tab was open when it arrived.
    body = _fn(_app(), "async function sendRepeater() {", '$("#req-to-repeater").onclick')
    assert "const tabId = rep.activeId;" in body
    assert "rep.tabs.find((x) => x.id === tabId)" in body
    assert "if (rep.activeId === tabId)" in body
    # the DOM is written only under the still-active check
    head, tail = body.split("if (rep.activeId === tabId)", 1)
    assert '$("#rep-resp").textContent' not in head
    assert "res.json().catch(" in body


def test_select_flow_failure_drops_the_stale_flow():
    # A finding whose flow was deleted opened the previously selected request in Repeater.
    app = _app()
    sel = _fn(app, "async function selectFlow(id) {", "renderInspector(current);")
    fail = sel[sel.index("if (!res || !res.ok)"):sel.index("await res.json();")]
    assert "clearDetail(" in fail and "return;" in fail
    clear = _fn(app, "function clearDetail(msg) {", "\n}\n")
    assert "current = null;" in clear and "renderInspector(null)" in clear
    assert 'clearDetail("")' in _fn(app, '$("#clear").onclick', "\n};\n")
    rep = _fn(app, '$("#is-repeater").onclick', "\n  };\n")
    assert "Number(current.id) !== Number(it.flow_id)" in rep


def test_saving_a_macro_keeps_unsaved_session_rules_and_its_message():
    app = _app()
    load = _fn(app, "async function macroLoad(selectId) {", "\n}\n")
    assert "srRender()" not in load          # re-rendering from saved settings dropped unsaved rule rows
    assert "srMacroOptionsUpdate()" in load
    upd = _fn(app, "function srMacroOptionsUpdate() {", "\n}\n")
    assert "#sr-rows .sr-macro" in upd and "dataset.macro" in upd
    save = _fn(app, '$("#macro-save").onclick', "\n};\n")
    # the "saved" message comes after macroLoad (whose macroShow empties the status line)
    assert save.index("await macroLoad(") < save.index('ssMsg("#macro-state"')


def test_retest_button_can_send_a_session_flow_and_shows_the_verdict():
    app = _app()
    body = _fn(app, 'const b = agBtn(t("ag.retest")', "agLoadFindings();")
    assert "session_from_flow_id: n" in body             # a human can give the fresh session an IDOR proof needs
    assert 'body: "{}"' not in body
    assert '$("#ag-state").textContent' in body and "d.reason" in body and "agDetail(d)" in body
    dec = _fn(app, "async function agDecide(id, verb) {", "\n}\n")
    assert "res.ok" in dec and "agDetail(d)" in dec        # a second "approve" (409) says why


def test_retest_session_field_is_translated():
    js = (STATIC / "i18n.js").read_text(encoding="utf-8")
    for k in ("ag.rtSessPh", "ag.rtSessTitle", "ag.rtNotRecorded"):
        assert js.count(f'"{k}":') == 2, k


def test_agent_findings_proof_is_shortened_and_the_table_wraps():
    # In a ~500 px panel the proof column stacked a long reason one word per line and the
    # retest column was cut off on the right.
    app = _app()
    body = _fn(app, "async function agLoadFindings() {", "\nasync function agLoad() {")
    assert "proofText.slice(0, 77)" in body and "pc.title = proofText" in body and "pc.onclick" in body
    assert 'marginRight = "6px"' not in body
    assert 'class="ss-table ag-find-table"' in _html()
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    assert ".ag-find-table th { white-space: normal; }" in css
    assert ".ag-find-table td.ag-proof {" in css


def test_comparer_button_is_disabled_while_running_and_says_when_it_fell_back():
    body = _fn(_app(), "async function cmpRun() {", "\n}\n")
    assert body.index("btn.disabled = true") < body.index('ssJson("/api/compare"') < body.index("btn.disabled = false")
    assert "data.fallback_from" in body and 't("cmp.fellBack"' in body


def test_websocket_messages_are_not_shown_twice():
    body = _fn(_app(), "async function wsLoadMessages(reset) {", "\n}\n")
    assert "if (m.id <= ws.lastId) continue;" in body
    # an answer for another connection or from before a reset is dropped
    assert body.count("flowId !== ws.flowId") >= 1 and body.count("gen !== ws.gen") >= 1


def test_ui_survives_failed_answers_and_frees_job_buttons():
    app = _app()
    dec = _fn(app, "async function runDecoder() {", "\n}\n")
    assert "Array.isArray(data.steps)" in dec and dec.index("Array.isArray(data.steps)") < dec.index("renderPipeline(")
    inj = _fn(app, '$("#ws-send").onclick', "\n};\n")
    assert "await res.json();" not in inj and "await r.json();" not in inj
    intr = _fn(app, "async function pollIntruder() {", "\n}\n")
    gone = intr[intr.index("if (!data) {"):]
    assert '$("#intr-start").disabled = false' in gone.split("return;")[0]
    tl = _fn(app, "async function tlPollJob(kind, id, render) {", "\n}\n")
    assert "if (!ok) return;" not in tl and '-start").disabled = false' in tl
    for p in ("#pm", "#dsc", "#az"):         # every tool the poller serves has these controls
        for s in ("-start", "-cancel", "-state"):
            assert f'id="{p[1:]}{s}"' in _html(), p + s


def test_language_switch_keeps_an_unsaved_intercept_edit():
    body = _fn(_app(), "window.onLangChange = () => {", "\n};\n")
    assert "icSelect(" not in body and "icRenderHead()" in body


def test_history_says_when_it_shows_only_the_newest_rows():
    app = _app()
    assert "const HIST_LIMIT = 300;" in app
    assert '$("#flows-cap").hidden = (data.flows || []).length < HIST_LIMIT' in _fn(app, "async function loadFlows() {", "\n}\n")
    assert 'id="flows-cap"' in _html() and 'data-i18n="hist.cap"' in _html()
    js = (STATIC / "i18n.js").read_text(encoding="utf-8")
    assert js.count('"hist.cap":') == 2 and js.count('"js.jobGone":') == 2
