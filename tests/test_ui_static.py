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
