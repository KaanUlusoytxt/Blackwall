"""browser_click(selector=...) on real (headless) Chromium: the first VISIBLE, ENABLED match is clicked (as
browser_type picks its field), not document.querySelector's first match; the result names how many elements
matched and which one was clicked; none suitable = an error naming why. text= and x,y are unchanged."""
from __future__ import annotations

import http.server
import threading

import pytest

from blackwall import agentbrowser, browser, cdp

# Several ".go" buttons: hidden ones and a disabled one first, then the two real ones. Each click writes the
# clicked button's id into the title.
_PAGE = b"""<title>start</title>
<style>button{width:120px;height:30px;display:block;margin:4px}</style>
<button class=go id=b-none style="display:none">none</button>
<button class=go id=b-vis style="visibility:hidden">vis</button>
<button class=go id=b-zero style="width:0;height:0;border:0;padding:0;margin:0"></button>
<button class=go id=b-dis disabled>dis</button>
<div class=go id=b-aria role=button aria-disabled=true>aria</div>
<button class=go id=b-ok>ok</button>
<button class=go id=b-two>two</button>
<button class=only-bad id=x1 style="display:none">x1</button>
<button class=only-bad id=x2 disabled>x2</button>
<button class=only-bad id=x3 disabled>x3</button>
<p id=label>Press here</p>
<script>
document.addEventListener('click', function (e) {
  var t = e.target.closest('[id]');
  document.title = 'clicked:' + (t ? t.id : 'none');
}, true);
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
    s = agentbrowser.AgentSession("CL", f"127.0.0.1:{srv.server_address[1]}", profile=tmp_path / "prof")
    try:
        s.nav("http://site.test/")
        yield s
    finally:
        s.close()
        srv.shutdown()


def _title(s):
    return s.evaluate("document.title")


def test_selector_skips_hidden_zero_size_and_disabled_matches(session):
    out = session.click(selector=".go")
    assert _title(session) == "clicked:b-ok"
    assert out["matches"] == 7 and out["match_index"] == 5


def test_single_visible_match_reports_one_match(session):
    out = session.click(selector="#b-two")
    assert _title(session) == "clicked:b-two" and out["matches"] == 1 and out["match_index"] == 0


def test_no_suitable_match_is_an_error_and_nothing_is_clicked(session):
    with pytest.raises(agentbrowser.AgentBrowserError) as e:
        session.click(selector=".only-bad")
    msg = str(e.value)
    assert "Nothing clicked" in msg and "3 element(s) match" in msg
    assert "1 hidden" in msg and "2 disabled" in msg
    assert _title(session) == "start"


@pytest.mark.parametrize("sel,why", [("#b-vis", "1 hidden"), ("#b-zero", "1 zero size"), ("#b-aria", "1 disabled")])
def test_each_reason_is_named(session, sel, why):
    with pytest.raises(agentbrowser.AgentBrowserError) as e:
        session.click(selector=sel)
    assert why in str(e.value) and _title(session) == "start"


def test_no_match_is_the_old_error(session):
    with pytest.raises(agentbrowser.AgentBrowserError) as e:
        session.click(selector="#nope")
    assert "No element found for selector" in str(e.value)


def test_text_and_coordinates_are_unchanged(session):
    out = session.click(text="press here")
    assert _title(session) == "clicked:label" and "matches" not in out and out["clicked"]["on"] in ("text", "element")
    pos = session.evaluate("(function(){var r=document.getElementById('b-two').getBoundingClientRect();"
                           "return [r.left + r.width / 2, r.top + r.height / 2];})()")
    out = session.click(x=pos[0], y=pos[1])
    assert _title(session) == "clicked:b-two" and "matches" not in out
