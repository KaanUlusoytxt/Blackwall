"""The Agent tab must be translatable like the other tabs: every key it uses exists in both languages."""
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "blackwall" / "web" / "static"


def _dicts() -> tuple[str, str]:
    js = (STATIC / "i18n.js").read_text(encoding="utf-8")
    i = js.index("\n  en: {")
    return js[:i], js[i:]


def _keys(block: str) -> set[str]:
    return set(re.findall(r'^\s+"(ag\.[\w.]+)":', block, re.M))


def test_agent_keys_match_in_both_languages():
    tr, en = _dicts()
    assert _keys(tr) == _keys(en)
    assert _keys(tr)


def test_agent_pane_uses_only_defined_keys():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    pane = html[html.index('id="pane-agent"'):html.index("<!-- Scope & global headers -->")]
    assert 'lang="en"' not in html[html.index('id="pane-agent"') - 40:html.index('id="pane-agent"') + 40]
    used = set(re.findall(r'data-i18n(?:-html|-ph|-title)?="(ag\.[\w.]+)"', pane))
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    used |= set(re.findall(r'\bt\("(ag\.[\w.]+)"', app))
    used = {k for k in used if not k.endswith(".")}  # "ag.st." + status are built at run time
    tr, en = _dicts()
    assert used
    assert used <= _keys(tr) and used <= _keys(en), sorted(used - (_keys(tr) & _keys(en)))
