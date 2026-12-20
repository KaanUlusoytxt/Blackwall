"""DOM XSS monitor injection: the script lands right after <head>, and it does not change what the
page's own code does (a direct eval keeps its local scope)."""
from __future__ import annotations

import base64
import time

import pytest

from blackwall import browser, dommon

S = dommon.normalize_settings({"enabled": True})
TAG = "<script>" + dommon.script(S) + "</script>"


@pytest.mark.parametrize("n", [0, 1, 5, 6, 10, 40])
def test_dotted_capital_i_before_head_does_not_shift_the_insertion(n):
    # "İ".lower() is two characters: an index from a lower-cased copy pointed past <head>
    page = (f'<!DOCTYPE html><html lang="tr"><!-- {"İ" * n} --><head>'
            '<script>if (a>b) { go(); }</script></head><body></body></html>')
    out = dommon.inject(page, S)
    assert out.replace(TAG, "", 1) == page
    assert "<head>" + TAG + "<script>if (a>b) { go(); }</script>" in out


def test_head_tag_variants():
    assert dommon.inject("<HTML><HEAD lang=x><title>t</title>", S) == "<HTML><HEAD lang=x>" + TAG + "<title>t</title>"
    # <header> is not <head>: the script goes after <html>
    assert dommon.inject("<html><body><header>x</header>", S) == "<html>" + TAG + "<body><header>x</header>"
    assert dommon.inject("<p>fragment</p>", S) == TAG + "<p>fragment</p>"


def test_eval_is_not_wrapped():
    # any wrapper makes the page's eval(...) an indirect (global-scope) eval
    assert "window.eval =" not in dommon.script(S) and "window.eval=" not in dommon.script(S)


PAGE = """<html><head><title>t</title></head><body><script>
function f(){ var secretLocal = 41; try { return String(eval("secretLocal + 1")); } catch(e) { return "ERR " + e; } }
document.title = f();
</script></body></html>"""


@pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
def test_monitored_page_keeps_direct_eval_local_scope():
    from blackwall import cdp
    b = cdp.Browser(None)
    try:
        sid = b.new_page()
        url = "data:text/html;base64," + base64.b64encode(dommon.inject(PAGE, S).encode()).decode()
        b.call("Page.navigate", {"url": url}, sid)
        title = ""
        for _ in range(40):
            time.sleep(0.1)
            title = b.call("Runtime.evaluate", {"expression": "document.title", "returnByValue": True},
                           sid)["result"].get("value")
            if title and title != "t":
                break
        assert title == "42"
    finally:
        b.close()
