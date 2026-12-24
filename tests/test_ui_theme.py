"""The light and the dark theme: one stylesheet, two sets of values, and a choice that is kept."""
from __future__ import annotations

import re
from types import SimpleNamespace

import pytest
import test_hunt_ui
from test_hunt_ui import STATIC, _page

CSS = re.sub(r"/\*.*?\*/", "", (STATIC / "style.css").read_text(encoding="utf-8"), flags=re.S)


def _tokens(selector: str) -> dict:
    block = re.search(re.escape(selector) + r"\s*\{(.*?)\}", CSS, re.S).group(1)
    return dict(re.findall(r"--([\w-]+):\s*([^;]+);", block))


DARK, LIGHT = _tokens(":root"), _tokens(':root[data-theme="light"]')


def test_every_colour_has_a_value_in_both_themes():
    colour = {k for k, v in DARK.items() if re.search(r"#[0-9a-f]{3,8}\b|rgba?\(", v)}
    assert colour <= set(LIGHT) and set(LIGHT) <= set(DARK)
    assert re.search(r":root \{\s*color-scheme: dark;", CSS) and re.search(r'data-theme="light"\] \{\s*color-scheme: light;', CSS)
    assert _contrast(LIGHT["wire"], LIGHT["map"]) >= 3 and _contrast(LIGHT["grip"], LIGHT["bg"]) >= 3


def test_rules_name_colours_and_do_not_write_them():
    """A colour written into a rule would stay dark on the light theme. Red badges and row highlights are the same in both."""
    rules = re.sub(r":root[^{]*\{.*?\}", "", CSS, flags=re.S)
    left = [m for m in re.findall(r"[^{}]*\{[^{}]*\}", rules) if re.search(r"#[0-9a-fA-F]{3,8}(?![\w-])|rgba?\(|[:\s](?:white|black)\s*[;}]", re.sub(r'url\("[^"]*"\)', "", m.split("{", 1)[1]))]
    known = ("#ag-badge", ".gm-n.p > .ic", "tr.hl-", "tr.bw-new", ".rep-tabs.more")
    assert [r.strip()[:80] for r in left if not any(k in r for k in known)] == []


def _lum(c: str) -> float:
    v = [int(c[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    v = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in v]
    return .2126 * v[0] + .7152 * v[1] + .0722 * v[2]


def _contrast(a: str, b: str) -> float:
    x, y = sorted((_lum(a), _lum(b)), reverse=True)
    return (x + .05) / (y + .05)


@pytest.mark.parametrize("theme", [DARK, LIGHT], ids=["dark", "light"])
def test_text_is_readable_on_its_ground(theme):
    text = ["text", "muted", "code-text", "bright", "high", "medium", "low", "good", "key", "str", "amber", "get", "post", "fine"]
    pairs = [(t, g) for t in text for g in ("bg", "card", "code", "hover")]
    pairs += [("dim", g) for g in ("bg", "card", "code")] + [("high-soft", "high-bg"), ("medium-soft", "medium-bg"), ("del", "high-bg"), ("ins", "ok-bg"), ("on-strong", "strong"), ("on-strong", "strong-hover")]
    bad = [(t, g, round(_contrast(theme[t], theme[g]), 2)) for t, g in pairs if _contrast(theme[t], theme[g]) < 4.5]
    assert bad == []
    assert _contrast(theme["ctl"], theme["card"]) >= 3 and _contrast(theme["ctl"], theme["bg"]) >= 3      # the edge of a field


@pytest.mark.parametrize("theme", [DARK, LIGHT], ids=["dark", "light"])
def test_the_signals_are_readable_on_a_highlighted_row(theme):
    rows = re.findall(r"tr\.hl-(\w+) td \{ background-color: rgba\((\d+), (\d+), (\d+), ([.\d]+)\)", CSS)
    assert len(rows) == 6
    card, bad = [int(theme["card"][i:i + 2], 16) for i in (1, 3, 5)], []
    for name, *rgb, alpha in rows:
        ground = "#" + "".join(f"{round(int(c) * float(alpha) + k * (1 - float(alpha))):02x}" for c, k in zip(rgb, card))
        bad += [(name, t, round(_contrast(theme[t], ground), 2)) for t in ("text", "muted", "high-soft", "medium", "amber", "get", "post", "fine") if _contrast(theme[t], ground) < 4.5]
    assert bad == []


def test_the_button_switches_the_theme_and_the_engine_keeps_the_choice():
    out = _page("""const root = doc.documentElement, b = $("#theme-toggle"), icon = b.querySelector(".i"), seen = () => [getTheme(), root.attrs["data-theme"], b.attrs.title, b.attrs["aria-label"], icon.className];
      const sent = () => calls.filter((c) => c.url === "/api/ui/prefs" && c.method === "POST").map((c) => c.body.prefs); const first = seen(); b.onclick(); const light = seen(); await sleep(20); const at_once = sent();
      setLang("tr"); const turkish = t(b.attrs["data-i18n-title"]); b.onclick(); done([first, light, at_once, turkish, seen()[0], Object.keys(store).filter((k) => k.includes("theme"))]);""")
    assert out[0] == ["dark", "dark"] + ["Switch to the light theme"] * 2 + ["i i-sun"]
    assert out[1] == ["light", "light"] + ["Switch to the dark theme"] * 2 + ["i i-moon"]
    assert out[2:] == [[{"bw-theme": "light"}], "Koyu temaya geç", "dark", []]


def test_a_page_that_comes_in_a_theme_keeps_it(monkeypatch):
    """Another browser may have switched it since: what this browser stored earlier does not count."""
    start = 'store["bw-lang"] = "en";'
    assert test_hunt_ui._DOM.count(start) == 1
    monkeypatch.setattr(test_hunt_ui, "_DOM", test_hunt_ui._DOM.replace(start, start + """ doc.documentElement.setAttribute("data-theme", "light"); store["bw-theme"] = '"dark"';"""))
    assert _page("""await sleep(30); done([getTheme(), $("#theme-toggle").attrs.title]);""") == ["light", "Switch to the dark theme"]


def test_the_search_of_actions_offers_the_other_theme():
    ui = (STATIC / "ui.js").read_text(encoding="utf-8")
    assert re.search(r'act\(getTheme\(\) === "light" \? "top\.toDark" : "top\.toLight", [^\n]*, switchTheme\)', ui)


@pytest.mark.parametrize("saved, ground", [("light", "#f4f4f6"), ("dark", "#0a0a0b"), (None, "#0a0a0b")])
def test_the_window_opens_in_the_colour_of_the_theme(saved, ground, monkeypatch):
    from blackwall import desktop, launch, uiprefs
    got = {}

    class Stop(Exception):
        pass

    def create_window(*_a, **kw):
        got.update(kw)
        raise Stop

    monkeypatch.setattr(launch, "wait_port", lambda *a, **kw: True)
    monkeypatch.setattr(launch, "login_url", lambda *a: "http://127.0.0.1/")
    monkeypatch.setattr(uiprefs, "load", lambda: {"bw-theme": saved} if saved else {})
    monkeypatch.setenv("BLACKWALL_DB", "x.db")
    args = SimpleNamespace(listen_host="127.0.0.1", web_port=1, proxy_port=2, agent_proxy_port=3, db="x.db")
    with pytest.raises(Stop):
        desktop._show_window(args, SimpleNamespace(create_window=create_window), "127.0.0.1", lambda: None)
    assert got["background_color"] == ground and DARK["bg"] == "#0a0a0b" and LIGHT["bg"] == "#f4f4f6"


def test_the_page_comes_in_the_saved_theme(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from blackwall import config, security, uiprefs
    from blackwall.web import app as webapp
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "blackwall_config.json")
    monkeypatch.setattr(config, "dir_pin_ok", lambda p: True)
    client = TestClient(webapp.app, base_url="http://127.0.0.1:8000")
    monkeypatch.setattr(security, "cookie_token_ok", lambda v: v == "x")
    get = lambda **c: client.get("/", cookies=c)  # noqa: E731
    assert uiprefs.theme() == "dark" and "data-theme" not in get(**{security.TOKEN_COOKIE: "x"}).text[:200]
    for value in ("light", "dark", "<script>", 5):
        uiprefs.update({"bw-theme": value})
        page, login = get(**{security.TOKEN_COOKIE: "x"}), client.get("/", cookies={security.TOKEN_COOKIE: "no"})
        light = value == "light"
        assert ('<html data-theme="light" lang=' in page.text) is light and page.text.count("<script>") == 0
        assert page.headers["cache-control"] == "no-store" and page.headers["content-type"].startswith("text/html")
        assert login.status_code == 401 and ("#f4f4f6" in login.text) is light
