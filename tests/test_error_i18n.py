"""Every Turkish HTTPException detail raised by the engine's routes has an English translation (lang=en)."""
import ast
import re
from pathlib import Path

from blackwall.web import app as web

WEB = Path(__file__).resolve().parent.parent / "blackwall" / "web"
TR_CHARS = re.compile(r"[çğıöşüÇĞİÖŞÜ]")
TR_WORDS = re.compile(r"\b(gerekli|yok|ve|veya|ya da|Bilinmeyen|olmalı|bulunamadı|boş|için)\b")


def _sample(node: ast.AST) -> str | None:
    """The detail as it would read at run time; formatted parts become digits."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "123" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _sample(node.left), _sample(node.right)
        return a + b if a is not None and b is not None else None
    return None


def _turkish_details() -> list[tuple[str, int, str]]:
    out = []
    for p in sorted(WEB.glob("*.py")):
        src = p.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) == "HTTPException":
                args = list(node.args[1:]) + [k.value for k in node.keywords if k.arg == "detail"]
                for a in args:
                    text = _sample(a)
                    if text and (TR_CHARS.search(text) or TR_WORDS.search(text)):
                        out.append((p.name, node.lineno, text))
    return out


def test_scan_finds_the_turkish_details():
    found = _turkish_details()
    assert len(found) > 40
    assert any(t.startswith("Bilinmeyen kontrol") for _f, _l, t in found)


def test_every_turkish_detail_is_translated():
    missing = []
    for name, line, text in _turkish_details():
        en = web._translate_detail(text)
        if en == text or TR_CHARS.search(en) or TR_WORDS.search(en):
            missing.append(f"{name}:{line}: {text}")
    assert not missing, "\n".join(missing)


def test_translation_is_applied_for_lang_en(api):
    api.cookies.set("lang", "en")
    r = api.post("/api/scope/import", json={"text": "  "})
    assert r.status_code == 400 and r.json()["detail"] == "The scope text is empty"
    api.cookies.delete("lang")
    r = api.post("/api/scope/import", json={"text": "  "})
    assert r.json()["detail"] == "Scope metni boş"
