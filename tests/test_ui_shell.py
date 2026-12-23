"""The shell of the web UI: menu, screens, texts and the safety rules of the new files (ui.js, index.html)."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "blackwall" / "web" / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
CSS = (STATIC / "style.css").read_text(encoding="utf-8")
APP = (STATIC / "app.js").read_text(encoding="utf-8")
UI = (STATIC / "ui.js").read_text(encoding="utf-8")
I18N = (STATIC / "i18n.js").read_text(encoding="utf-8")

needs_node = pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")


def _node(code: str):
    out = subprocess.run(["node", "-e", code], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def _dicts():
    stub = ("globalThis.window=globalThis;globalThis.localStorage={getItem:()=>null,setItem(){}};"
            "globalThis.document={documentElement:{},querySelectorAll:()=>[],getElementById:()=>null};")
    return _node(f"{stub}(0,eval)(require('fs').readFileSync({json.dumps(str(STATIC / 'i18n.js'))},'utf-8'));"
                 "console.log(JSON.stringify(window.I18N))")


def test_every_menu_entry_opens_a_screen_of_its_own():
    tabs = re.findall(r'<button class="tab[^"]*"[^>]*data-pane="([^"]+)"', HTML)
    assert len(tabs) == len(set(tabs))
    for pane in ["home", "agent", "history", "intercept", "websocket", "target", "repeater", "intruder", "scanner", "race", "raw",
                 "tools", "issues", "oast", "report", "decoder", "comparer", "jwt", "scope", "session", "project", "plugins",
                 "req", "resp", "inspector"]:
        assert pane in tabs
    for pane in tabs:
        assert f'id="pane-{pane}"' in HTML, pane


def test_the_shell_loads_after_the_app_and_nothing_comes_from_outside():
    assert HTML.index("/static/i18n.js") < HTML.index("/static/app.js") < HTML.index("/static/ui.js")
    assert not re.search(r'(?:src|href)="(?:https?:)?//', HTML)
    assert not re.search(r"@import|url\(\s*[\"']?(?:https?:)?//", CSS)


def test_one_type_family_and_no_serif():
    assert "Source Serif" not in CSS
    assert not re.search(r"(?<!sans-)\bserif\b", CSS)


def test_at_most_one_bright_button_per_screen():
    for block in re.split(r'(?=<section class="pane)', HTML)[1:]:
        assert len(re.findall(r'<button[^>]*class="pri\b', block)) <= 1, block[:80]


def test_the_shell_never_writes_raw_html():
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", UI)


def test_the_whole_action_of_an_agent_is_on_the_approval_card():
    card = APP[APP.index("function agDrawPending("):APP.index("async function agSetFinding(")]
    assert "text: visText(a.what)" in card and "truncate(" not in card
    assert "e.detail > 1" in card          # a double click must not decide on the next card


def test_adding_a_target_keeps_the_saved_scope():
    """The engine adds the host: a list that is read here and written back would undo what is saved in between."""
    save = UI[UI.index("async function saveTarget()"):UI.index("async function openBrowser()")]
    add = APP[APP.index('$("#tg-scope-add").onclick'):APP.index('$("#tg-use-crawl").onclick')]
    for part in (save, add):
        assert '"/api/scope/hosts", "POST"' in part and "allowed_hosts" not in part


def test_start_never_shows_an_unread_number_as_zero():
    over = UI[UI.index("function overview()"):UI.index("const isNew")]
    assert 'iss.counts ? stat("home.cIss"' in over and '!asked ? stat("home.cAp", "?"' in over
    assert "rec.length < HIST_LIMIT ? rec.length" in over      # past the list limit the number is "at least"


@needs_node
def test_every_text_of_the_page_exists_in_both_languages():
    d = _dicts()
    used = set(re.findall(r'data-i18n(?:-\w+)?="([^"]+)"', HTML)) | set(re.findall(r'\bt\("([\w.-]+)"', APP + UI))
    assert used and not {k for k in used if k not in d["tr"] and not k.endswith(".")}
    assert not {k for k in used if k in d["tr"] and k not in d["en"]}
    assert set(d["tr"]) == set(d["en"])


@needs_node
@pytest.mark.parametrize("browser, saved, want", [("tr-TR", None, "tr"), ("tr", None, "tr"), ("en-US", None, "en"), ("de-DE", None, "en"),
                                                  ("de-DE", "tr", "tr"), ("tr-TR", "en", "en"), ("tr-TR", "xx", "tr")])
def test_the_first_language_follows_the_browser(browser, saved, want):
    got = _node("globalThis.window=globalThis;"
                f"Object.defineProperty(globalThis,'navigator',{{value:{{language:{json.dumps(browser)}}}}});"
                f"globalThis.localStorage={{getItem:()=>{json.dumps(saved)},setItem(){{}}}};"
                "globalThis.document={documentElement:{},querySelectorAll:()=>[],getElementById:()=>null};"
                f"(0,eval)(require('fs').readFileSync({json.dumps(str(STATIC / 'i18n.js'))},'utf-8'));"
                "console.log(JSON.stringify(getLang()))")
    assert got == want
