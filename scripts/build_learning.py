"""Write docs/learn/ from certadillo/lab.py. Run after changing a track:

    python scripts/build_learning.py

tests/test_learning_path.py fails when the pages are out of date."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from certadillo.lab import TRACKS, index, render, script  # noqa: E402

OUT = ROOT / "docs" / "learn"


def pages() -> dict[str, str]:
    out = {"README.md": index()}
    for t in TRACKS.values():
        out[f"{t.slug}.md"] = render(t)
        out[f"scripts/{t.slug}.sh"] = script(t)
    return out


if __name__ == "__main__":
    (OUT / "scripts").mkdir(parents=True, exist_ok=True)
    for name, text in pages().items():
        (OUT / name).write_text(text)
    print(f"{len(pages())} pages in {OUT}")
