"""browser_type on real (headless) Chromium. Field: `browser_type(selector="input", text=..., clear=True)` on a
React login form said `typed: 15` while the field stayed empty: the form's first <input> was a hidden
authenticity_token, focus() on it did nothing, the text went nowhere, and submit pressed Enter on <body>."""
from __future__ import annotations

import http.server
import threading

import pytest

from blackwall import agentbrowser, browser, cdp

# A login form shaped like the field case: hidden token first, then disabled / readonly / zero-size inputs,
# then the one visible text input, a password input, and a "controlled" input that (like React) writes its
# state back into the field on every input event and only changes state from input events.
_PAGE = b"""<title>login</title>
<form id=f onsubmit="document.title='submitted:'+document.getElementById('email').value.length;return false">
<input type=hidden name=authenticity_token value=abcdefabcdef>
<input name=d disabled>
<input name=r readonly value=ro>
<input name=z style="width:0;height:0;border:0;padding:0">
<input name=n style="display:none">
<input id=email name=email>
<input id=pw type=password name=password>
<button type=submit>go</button>
</form>
<input id=ctl value="old value">
<input id=masked maxlength=4>
<div id=nothing>text</div>
<script>
var state = 'old value', ctl = document.getElementById('ctl');
ctl.addEventListener('input', function (e) { state = e.target.value; setTimeout(function () { ctl.value = state; }, 0); });
</script>"""


@pytest.fixture
def session(tmp_path, monkeypatch):
    if browser.find_browser() is None:
        pytest.skip("needs Chromium")

    class H(http.server.BaseHTTPRequestHandler):      # also the "proxy": the browser sends absolute URLs
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(_PAGE)))
            self.end_headers()
            self.wfile.write(_PAGE)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True, "timeout": 10.0}))
    s = agentbrowser.AgentSession("TY", f"127.0.0.1:{srv.server_address[1]}", profile=tmp_path / "prof")
    try:
        s.nav("http://site.test/")
        yield s
    finally:
        s.close()
        srv.shutdown()


def _val(s, css):
    return s.evaluate(f"document.querySelector({css!r}).value")


def test_selector_matching_hidden_inputs_types_into_the_visible_field_and_submits(session):
    out = session.type("someone@x.test", selector="input", clear=True, submit=True)
    assert out["typed"] == 14 and out["value_length"] == 14 and "warning" not in out
    assert _val(session, "#email") == "someone@x.test"
    assert _val(session, "input[name=authenticity_token]") == "abcdefabcdef"
    assert _val(session, "input[name=r]") == "ro"
    assert session.evaluate("document.title") == "submitted:14"     # Enter went to the field, the form submitted


def test_password_reports_only_the_length(session):
    out = session.type("hunter2-secret", selector="#pw")
    assert out["value_length"] == 14 and out["password_field"] is True
    assert "hunter2" not in repr(out)


def test_clear_replaces_a_controlled_value_and_keeps_it(session):
    out = session.type("new", selector="#ctl", clear=True)
    assert out["value_length"] == 3 and "warning" not in out
    assert _val(session, "#ctl") == "new"
    out = session.type("", selector="#ctl", clear=True)
    assert out["value_length"] == 0 and _val(session, "#ctl") == ""


def test_append_without_clear_counts_the_old_value(session):
    session.type("ab", selector="#email", clear=True)
    out = session.type("cd", selector="#email")
    assert out["value_length"] == 4 and "warning" not in out


def test_page_refusing_part_of_the_text_is_a_warning(session):
    out = session.type("123456", selector="#masked", clear=True)
    assert out["value_length"] == 4 and "expected 6" in out["warning"]


@pytest.mark.parametrize("sel,why", [
    ("input[type=hidden]", "hidden"), ("input[name=d]", "disabled"), ("input[name=r]", "readonly"),
    ("input[name=z]", "zero size"), ("#nothing", "not editable"), ("#nope", "no element matches")])
def test_no_suitable_element_is_an_error(session, sel, why):
    with pytest.raises(agentbrowser.AgentBrowserError) as e:
        session.type("x", selector=sel)
    assert "Nothing typed" in str(e.value) and why in str(e.value)
    assert _val(session, "input[type=hidden]") == "abcdefabcdef"


def test_bad_selector_is_an_error(session):
    with pytest.raises(agentbrowser.AgentBrowserError) as e:
        session.type("x", selector="input[")
    assert "Bad selector" in str(e.value)


def test_without_selector_and_without_focus_is_an_error(session):
    session.evaluate("document.activeElement && document.activeElement.blur()")
    with pytest.raises(agentbrowser.AgentBrowserError) as e:
        session.type("x")
    assert "no element has focus" in str(e.value)
