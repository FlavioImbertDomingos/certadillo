"""The PDF guide's contents: every page is in it, in reading order. (Rendering is a CI job, guide-pdf.)"""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _builder():
    spec = importlib.util.spec_from_file_location("build_pdf", ROOT / "scripts" / "build_pdf.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_guide_page_and_track_is_in_the_book_once():
    b = _builder()
    pages = [p.resolve() for _, ps in b.chapters() for p in ps]
    assert len(pages) == len(set(pages)), "a page appears twice"
    wanted = set((ROOT / "docs" / "guide").glob("[0-9][0-9]-*.md")) | set((ROOT / "docs" / "learn").glob("*.md"))
    wanted.add(ROOT / "docs" / "RUNBOOK.md")
    assert {p.resolve() for p in wanted} <= set(pages), sorted(str(p) for p in wanted - set(pages))


def test_the_learning_path_comes_before_the_reference_and_starts_with_the_lab():
    b = _builder()
    parts = dict(b.chapters())
    names = [p.name for p in parts["Learning path: step by step"]]
    assert names[:3] == ["README.md", "00-lab.md", "app-team.md"]
    assert [t for t, _ in b.chapters()].index("Learning path: step by step") == 1


def test_links_between_pages_stay_inside_the_book():
    b = _builder()
    parts = b.chapters()
    in_book = {p.resolve() for _, ps in parts for p in ps}
    html = "".join(b.convert(p.resolve(), in_book) for _, ps in parts for p in ps)
    ids = set(re.findall(r'id="([^"]+)"', html))
    broken = sorted({h for h in re.findall(r'href="#([^"]+)"', html) if h not in ids})
    assert not broken, broken[:10]
    assert not re.search(r'href="[^"#:]+\.md', html), "a relative .md link was left unconverted"
