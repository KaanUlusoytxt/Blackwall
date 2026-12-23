"""Every relative link and image in the public documents points at a file, and at a heading, that exists."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = [ROOT / n for n in ("README.md", "MCP_README.md", "SECURITY.md", "CONTRIBUTING.md")] + sorted(ROOT.glob("docs/*.md"))


def _prose(path: Path) -> str:
    return re.sub(r"^```.*?^```", "", path.read_text(), flags=re.M | re.S)


def _anchors(path: Path) -> set[str]:
    """Heading ids the way GitHub makes them (without its suffix for repeated headings)."""
    heads = re.findall(r"^#{1,6} (.+)$", _prose(path), flags=re.M)
    heads = [re.sub(r"\]\([^)]*\)", "]", h).strip().lower() for h in heads]
    return {re.sub(r"[^\w\- ]", "", h).replace(" ", "-") for h in heads}


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: str(p.relative_to(ROOT)))
def test_relative_links_resolve(doc):
    text = _prose(doc)
    bad = []
    for link in re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'(?:src|href)="([^"]+)"', text):
        if re.match(r"[a-z][a-z0-9+.-]*:", link):
            continue
        name, _, anchor = link.partition("#")
        target = (doc.parent / name).resolve() if name else doc
        if not target.exists() or (anchor and target.suffix == ".md" and anchor not in _anchors(target)):
            bad.append(link)
    assert not bad
