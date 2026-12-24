"""Authz screen (human UI): a row whose state-changing replay got a non-refusal 2xx as another identity
(the engine's state_changed_as_low / state_change_note) carries a visible mark and the note. The row
renderer of app.js runs headless in node with a minimal DOM; the job API is checked to carry the fields."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from test_authz import _flow, _wait, app_server  # noqa: F401
from test_authz_writes import NOTE, _contact, _fresh_history  # noqa: F401

STATIC = Path(__file__).resolve().parent.parent / "blackwall" / "web" / "static"


def _fn(src: str, name: str) -> str:
    """The source of a top-level ``function name(...) {...}`` of app.js (up to the first line that is "}")."""
    m = re.search(rf"^function {name}\(.*?^\}}$", src, re.S | re.M)
    assert m, name
    return m.group(0)


_DOM = r"""
class Node { constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this.className = ""; this._text = ""; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  appendChild(c) { this.children.push(c); return c; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  get title() { return this.attrs.title; } }
globalThis.document = { createElement: (t) => new Node(t), createTextNode: (s) => { const n = new Node("#text"); n._text = s; return n; } };
globalThis.localStorage = { getItem: () => LANG_WANTED };
"""


def _render(rows: list, lang: str) -> list:
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    i18n = (STATIC / "i18n.js").read_text(encoding="utf-8")
    i18n = i18n[:i18n.index("\nfunction applyStaticI18n")]       # the dictionaries, LANG and t()
    script = (f"const LANG_WANTED = {json.dumps(lang)};\n{_DOM}\n{i18n}\n{_fn(app, 'el')}\n{_fn(app, 'statusClass')}\n{_fn(app, 'azCell')}\n"
              f"{_fn(app, 'azRow')}\n"
              "const dump = (n) => ({ tag: n.tag, cls: n.className, title: n.attrs.title, text: n.textContent,\n"
              "  kids: n.children.map(dump) });\n"
              f"console.log(JSON.stringify({json.dumps(rows)}.map((r) => dump(azRow(r)))));")
    out = subprocess.run(["node", "-"], input=script, capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


ROW = {"flow_id": 7, "method": "POST", "url": "http://127.0.0.1/api/contact", "orig_status": 201, "orig_len": 40,
       "low": {"status": 200, "len": 30, "verdict": "unknown", "reason": "same status", "state_changed": True},
       "unauth": None, "swap": None, "state_changed_as_low": True, "state_change_note": NOTE}
PLAIN = {"flow_id": 8, "method": "GET", "url": "http://127.0.0.1/leaky/1", "orig_status": 200, "orig_len": 10,
         "low": {"status": 200, "len": 10, "verdict": "bypassed", "reason": "same"}, "unauth": None, "swap": None}


@pytest.mark.parametrize("lang,word", [("tr", "durum değiştirici"), ("en", "state-changing")])
def test_marked_row_shows_the_sign_and_the_note(lang, word):
    marked, plain = _render([ROW, PLAIN], lang)
    url = marked["kids"][1]
    (mark,) = [k for k in url["kids"] if k["tag"] == "div"]
    assert mark["cls"] == "az-write" and mark["text"].startswith("⚠ ") and word in mark["text"]
    assert mark["title"] == NOTE                                    # the engine's note, word for word
    assert marked["kids"][3]["text"].endswith(" · ⚠")             # the low replay cell that changed state
    assert not any(k["tag"] == "div" for k in plain["kids"][1]["kids"]) and "⚠" not in json.dumps(plain)
    assert [k["text"] for k in plain["kids"][:3]] == ["8", "GET http://127.0.0.1/leaky/1", "200 · 10 B"]


def test_keys_exist_in_both_languages_and_the_poller_counts_rows():
    js = (STATIC / "i18n.js").read_text(encoding="utf-8")
    tr, en = js[:js.index("\n  en: {")], js[js.index("\n  en: {"):]
    for key in ("az.stateChanged", "az.stateChangedN"):
        assert f'"{key}":' in tr and f'"{key}":' in en
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "j.rows.filter((r) => r.state_changed_as_low)" in app and "const tr = azRow(r);" in app
    assert ".az-write {" in (STATIC / "style.css").read_text(encoding="utf-8")


def test_job_api_rows_carry_the_fields(api, scan_scope, app_server):  # noqa: F811
    """What the screen polls (/api/tools/job/<id>) carries state_changed_as_low and the note."""
    a = _contact(app_server)
    b = _flow(app_server, "sessB", "/own/200")
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": False}).json()["job_id"])
    row = job["rows"][0]
    assert row["state_changed_as_low"] is True and row["state_change_note"] == NOTE
    assert row["low"]["state_changed"] is True
