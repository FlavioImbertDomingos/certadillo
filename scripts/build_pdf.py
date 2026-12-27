"""Build the Certadillo user guide as one PDF from the Markdown in docs/.

    pip install "weasyprint==70.0" "markdown==3.11.4"
    python scripts/build_pdf.py                 # -> dist/certadillo-guide.pdf
    python scripts/build_pdf.py --out guide.pdf

The order follows docs/guide/README.md: the first pages, then the learning
path (docs/learn, with a link to each track's video), then every page the
guide index links to, then the runbook. Links between pages become links
inside the PDF; links to anything else point at GitHub. The release workflow
attaches the result to each GitHub release.
"""
from __future__ import annotations

import argparse
import html
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
REPO = "https://github.com/FlavioImbertDomingos/certadillo"


def version() -> str:
    m = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M)
    return m.group(1) if m else "dev"


def chapters() -> list[tuple[str, list[Path]]]:
    """(part title, pages) in reading order."""
    guide = DOCS / "guide"
    index = (guide / "README.md").read_text()
    index = index[index.find("## Protocols"):] if "## Protocols" in index else index  # skip "Start here"
    linked: list[Path] = []
    for target in re.findall(r"\]\(([^)#\s]+\.md)", index):
        p = (guide / target).resolve()
        if p.parent == guide and p.exists() and p not in linked:
            linked.append(p)
    first = [p for p in (guide / "01-concepts.md", guide / "02-getting-started.md", guide / "03-onboarding.md")
             if p.exists()]
    learn = DOCS / "learn"
    tracks = [learn / "README.md", learn / "00-lab.md"]
    readme = (learn / "README.md").read_text()
    for slug in re.findall(r"\]\(([\w-]+)\.md\)", readme):
        p = learn / f"{slug}.md"
        if p.exists() and p not in tracks:
            tracks.append(p)
    rest = [p for p in linked if p not in first]
    missing = sorted(set(guide.glob("[0-9][0-9]-*.md")) - set(first) - set(rest))
    return [("Getting started", first),
            ("Learning path: step by step", tracks),
            ("Reference", rest + missing),
            ("Runbook", [DOCS / "RUNBOOK.md"])]


def anchor(path: Path) -> str:
    return "p-" + re.sub(r"[^a-z0-9]+", "-", str(path.relative_to(DOCS)).lower()).strip("-")


def convert(path: Path, in_book: set[Path]) -> str:
    import markdown

    text = path.read_text()
    # <details> blocks (the plain curl in the learning path) are printed open, with their summary as a label
    text = re.sub(r"<details><summary>(.*?)</summary>", r"*\1:*", text)
    text = text.replace("</details>", "")
    body = markdown.markdown(text, extensions=["tables", "fenced_code", "toc", "sane_lists"],
                             extension_configs={"toc": {"slugify": lambda v, s: anchor(path) + "--" +
                                                        re.sub(r"[^a-z0-9]+", "-", v.lower()).strip("-")}})

    def link(m: re.Match) -> str:
        href = html.unescape(m.group(1))
        if re.match(r"^[a-z]+:", href) or href.startswith("#"):
            if href.startswith("#"):
                href = "#" + anchor(path) + "--" + href[1:]
            return f'href="{html.escape(href)}"'
        target, _, frag = href.partition("#")
        dest = (path.parent / target).resolve()
        if dest in in_book:
            return f'href="#{anchor(dest)}{"--" + frag if frag else ""}"'
        try:
            rel = dest.relative_to(ROOT)
        except ValueError:
            return f'href="{html.escape(href)}"'
        kind = "tree" if dest.is_dir() else "blob"
        return f'href="{REPO}/{kind}/main/{rel}{"#" + frag if frag else ""}"'

    body = re.sub(r'href="([^"]*)"', link, body)
    # images: absolute file paths so the renderer finds them from any page
    body = re.sub(r'src="(?!https?:|data:)([^"]+)"', lambda m: f'src="{(path.parent / m.group(1)).resolve().as_uri()}"',
                  body)
    return f'<section class="page" id="{anchor(path)}">{body}</section>'


CSS = """
@page { size: Letter; margin: 22mm 20mm 20mm 20mm;
  @bottom-center { content: counter(page); font-size: 9pt; color: #667; }
  @top-right { content: string(part); font-size: 8.5pt; color: #889; } }
@page :first { @bottom-center { content: none; } @top-right { content: none; } }
html { font-family: "Inter", "DejaVu Sans", sans-serif; font-size: 10.5pt; line-height: 1.45; color: #1b2430; }
h1 { font-size: 21pt; margin: 0 0 10pt; color: #0f1720; }
h2 { font-size: 14.5pt; margin: 16pt 0 6pt; color: #0f1720; }
h3 { font-size: 12pt; margin: 12pt 0 4pt; }
h2, h3 { break-after: avoid; }
p, li { orphans: 2; widows: 2; }
a { color: #1f5fa8; text-decoration: none; }
code { font-family: "DejaVu Sans Mono", monospace; font-size: 8.8pt; background: #f1f4f8; padding: 0 2pt; }
pre { background: #f1f4f8; border-left: 3px solid #c9d4e2; padding: 6pt 8pt; white-space: pre-wrap;
      word-wrap: break-word; font-size: 8.5pt; line-height: 1.35; break-inside: avoid; }
pre code { background: none; padding: 0; font-size: inherit; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt; font-size: 9pt; }
th, td { border: 1px solid #d5dde8; padding: 3pt 5pt; vertical-align: top; text-align: left; }
th { background: #eef2f7; }
tr { break-inside: avoid; }
img { max-width: 100%; }
section.page { break-before: page; }
.part { break-before: page; string-set: part attr(data-title); padding-top: 60mm; }
.part h1 { font-size: 30pt; }
.part p { color: #556; font-size: 12pt; }
.cover { padding-top: 70mm; }
.cover h1 { font-size: 38pt; margin-bottom: 4pt; }
.cover .sub { font-size: 15pt; color: #445; }
.cover .meta { margin-top: 70mm; color: #667; font-size: 10pt; }
.toc h1 { break-before: page; }
.toc ul { list-style: none; padding: 0; }
.toc { font-size: 9.5pt; line-height: 1.3; }
.toc li.part-entry { font-weight: 600; margin-top: 5pt; }
.toc li a::after { content: leader('.') target-counter(attr(href), page); }
.toc li.page-entry { margin-left: 12pt; font-size: 9pt; }
"""

PART_NOTES = {
    "Getting started": "What Certadillo is, how to run it, and how an app gets onboarded.",
    "Learning path: step by step": "Hands-on tracks, one per role. Every command in them is run against a real "
                                   "Certadillo on every build. Each track has a short narrated video.",
    "Reference": "Each feature in full: the protocols, operating the platform, and the API.",
    "Runbook": "What to do when an alert fires.",
}


def title_of(path: Path) -> str:
    m = re.search(r"^#\s+(.+)$", path.read_text(), re.M)
    return m.group(1).strip() if m else path.stem


def build(out: Path) -> Path:
    from weasyprint import HTML

    parts = chapters()
    in_book = {p.resolve() for _, pages in parts for p in pages}
    ver = version()
    toc = ['<section class="toc"><h1>Contents</h1><ul>']
    body = []
    for n, (title, pages) in enumerate(parts, 1):
        pid = f"part-{n}"
        toc.append(f'<li class="part-entry"><a href="#{pid}">Part {n}. {html.escape(title)}</a></li>')
        body.append(f'<section class="part" id="{pid}" data-title="{html.escape(title)}">'
                    f"<h1>Part {n}<br>{html.escape(title)}</h1><p>{html.escape(PART_NOTES.get(title, ''))}</p>"
                    "</section>")
        for p in pages:
            toc.append(f'<li class="page-entry"><a href="#{anchor(p.resolve())}">'
                       f"{html.escape(title_of(p))}</a></li>")
            body.append(convert(p.resolve(), in_book))
    toc.append("</ul></section>")
    cover = (f'<section class="cover"><h1>Certadillo</h1><div class="sub">User guide and step-by-step '
             f'learning path</div><div class="meta">Version {ver} &middot; {date.today():%B %Y}<br>'
             f'{REPO}<br>Training videos: {REPO}/releases/tag/v{ver}</div></section>')
    doc = (f'<!DOCTYPE html><html><head><meta charset="utf-8"><title>Certadillo user guide {ver}</title>'
           f"<style>{CSS}</style></head><body>{cover}{''.join(toc)}{''.join(body)}</body></html>")
    out.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=doc, base_url=str(DOCS)).write_pdf(out)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=ROOT / "dist" / "certadillo-guide.pdf")
    a = ap.parse_args()
    try:
        import markdown  # noqa: F401
        import weasyprint  # noqa: F401
    except ImportError:
        sys.exit('needs: pip install "weasyprint==70.0" "markdown==3.11.4"')
    out = build(a.out)
    print(f"{out} ({out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
