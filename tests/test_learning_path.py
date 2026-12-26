"""The learning path works as written.

Every track in certadillo/lab.py is run against the app, step by step, with
the expected status checked; and the guide pages in docs/learn are what
scripts/build_learning.py makes from the same steps, so the two cannot drift.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from certadillo.lab import TRACKS, _curl, run
from conftest import ADMIN, APPROVER

ROOT = Path(__file__).resolve().parent.parent
KEYS = {"admin": ADMIN["X-API-Key"], "approver": APPROVER["X-API-Key"]}


@pytest.mark.parametrize("slug", list(TRACKS))
def test_each_track_runs_as_written(client, slug):
    log = []
    v = run(client, TRACKS[slug], KEYS, log=log.append)
    assert len(log) == len(TRACKS[slug].setup) + len(TRACKS[slug].steps)
    assert v  # each track keeps at least one value for a later step


def test_the_guide_pages_are_up_to_date():
    spec = importlib.util.spec_from_file_location("build_learning", ROOT / "scripts" / "build_learning.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name, text in mod.pages().items():
        page = ROOT / "docs" / "learn" / name
        assert page.exists() and page.read_text() == text, \
            f"docs/learn/{name} is out of date: run python scripts/build_learning.py"
    assert (ROOT / "docs" / "learn" / "00-lab.md").exists()


def test_every_step_explains_itself_and_every_page_links_back():
    for t in TRACKS.values():
        assert t.checklist and t.intro and t.minutes
        for s in t.steps:
            assert s.title and (s.why or s.method == "GET"), (t.slug, s.title)
    idx = (ROOT / "docs" / "learn" / "README.md").read_text()
    for t in TRACKS.values():
        assert f"({t.slug}.md)" in idx


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
def test_rendered_commands_are_valid_shell():
    for t in TRACKS.values():
        for s in t.steps:
            if s.method:
                cmd = _curl(s)
                r = subprocess.run(["bash", "-n", "-c", cmd], capture_output=True, text=True)
                assert r.returncode == 0, (t.slug, s.title, cmd, r.stderr)
                assert not re.search(r"\$\{\w+\}", cmd), cmd  # every placeholder became a shell variable


def test_cli_lists_tracks_and_refuses_unknown_ones():
    from click.testing import CliRunner

    from certadillo.cli import main

    r = CliRunner().invoke(main, ["lab", "list"])
    assert r.exit_code == 0 and all(slug in r.output for slug in TRACKS)
    r = CliRunner().invoke(main, ["lab", "run", "nope", "--server", "http://x", "--admin-key", "a",
                                  "--approver-key", "b"])
    assert r.exit_code != 0 and "unknown track" in r.output


def test_evaluate_alerts_needs_admin_or_operator(client):
    assert client.post("/api/v1/alerts/evaluate", headers=APPROVER).status_code == 403
    r = client.post("/api/v1/alerts/evaluate", headers=ADMIN)
    assert r.status_code == 200
    assert any(e["action"] == "alerts.evaluate" for e in client.get("/api/v1/audit", headers=ADMIN).json())
