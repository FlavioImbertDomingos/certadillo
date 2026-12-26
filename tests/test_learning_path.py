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


def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(any(shutil.which(t) is None for t in ("bash", "curl", "jq")),
                    reason="needs bash, curl and jq")
def test_track_scripts_run_against_a_live_server(tmp_path):
    """docs/learn/scripts/*.sh, with docs/learn/lab.sh, against `certadillo serve`, as a reader would run them."""
    import os
    import secrets
    import sys
    import time
    import urllib.request

    port = _free_port()
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower() and not k.startswith("CERTADILLO_")}
    admin, approver = secrets.token_hex(24), secrets.token_hex(24)
    server_env = dict(env, CERTADILLO_BOOTSTRAP_ADMIN_KEY=admin, CERTADILLO_BOOTSTRAP_APPROVER_KEY=approver,
                      CERTADILLO_DATA_DIR=str(tmp_path / "data"))
    bindir = str(Path(sys.executable).parent)
    server = subprocess.Popen([sys.executable, "-c", "from certadillo.cli import main; main()", "serve",
                               "--port", str(port)], env=server_env, stdout=subprocess.DEVNULL,
                              stderr=subprocess.STDOUT)
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(60):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.5)
        run_env = dict(env, S=base, ADMIN_KEY=admin, APPROVER_KEY=approver, LAB_AUTO="1",
                       PATH=bindir + os.pathsep + env.get("PATH", ""))
        for slug in TRACKS:
            work = tmp_path / slug
            work.mkdir()
            r = subprocess.run(["bash", str(ROOT / "docs" / "learn" / "scripts" / f"{slug}.sh")],
                               env=dict(run_env, LAB_WORK=str(work)), capture_output=True, text=True, timeout=180)
            assert r.returncode == 0, f"{slug}.sh failed:\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}"
            assert f"{slug}: every step passed" in r.stdout
    finally:
        server.terminate()
        server.wait(timeout=10)


def test_api_commands_are_valid_shell():
    from certadillo.lab import _api, script

    for t in TRACKS.values():
        for s in t.setup + t.steps:
            if s.method:
                r = subprocess.run(["bash", "-n", "-c", _api(s)], capture_output=True, text=True)
                assert r.returncode == 0, (t.slug, s.title, _api(s), r.stderr)
        r = subprocess.run(["bash", "-n", "-c", script(t)], capture_output=True, text=True)
        assert r.returncode == 0, (t.slug, r.stderr)
