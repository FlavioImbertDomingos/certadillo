#!/usr/bin/env python3
"""Make the narration for a training video with ElevenLabs.

Your API key stays in your environment; nothing else reads it:

    export ELEVENLABS_API_KEY=...            # from elevenlabs.io, Profile > API keys
    python3 video/tts.py --list              # the voices you can use
    python3 video/tts.py app-team --voice VOICE_ID

It reads video/narration/<track>.json and writes one MP3 per scene to
video/audio/<track>/ (00.mp3, 01.mp3, ...). Scenes that already have an MP3
are skipped, so after editing one line of narration delete that scene's file
and run it again. --force remakes them all. Python 3.9 or newer, no packages.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

API = "https://api.elevenlabs.io/v1"
HERE = Path(__file__).resolve().parent


def call(method: str, path: str, key: str, body: dict | None = None) -> bytes:
    # API is a fixed https URL, so urlopen never sees file: or other schemes
    req = urllib.request.Request(API + path, method=method, headers={"xi-api-key": key, "Accept": "*/*"})  # noqa: S310
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data, timeout=120) as r:  # noqa: S310
            return r.read()
    except urllib.error.HTTPError as e:
        sys.exit(f"ElevenLabs answered {e.code}: {e.read().decode(errors='replace')[:500]}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("track", nargs="?", help="e.g. app-team")
    ap.add_argument("--list", action="store_true", help="list the voices in your account")
    ap.add_argument("--voice", help="voice ID, from --list")
    ap.add_argument("--model", default="eleven_multilingual_v2")
    ap.add_argument("--force", action="store_true", help="remake MP3s that already exist")
    a = ap.parse_args()

    key = os.environ.get("ELEVENLABS_API_KEY")
    if not key:
        sys.exit("set ELEVENLABS_API_KEY first")
    if a.list:
        voices = json.loads(call("GET", "/voices", key))["voices"]
        for v in sorted(voices, key=lambda v: v["name"]):
            labels = ", ".join(str(x) for x in (v.get("labels") or {}).values())
            print(f"{v['voice_id']}  {v['name']:<20} {labels}")
        return
    if not (a.track and a.voice):
        sys.exit("give a track and --voice (see --list)")

    scenes = json.loads((HERE / "narration" / f"{a.track}.json").read_text())["scenes"]
    out = HERE / "audio" / a.track
    out.mkdir(parents=True, exist_ok=True)
    (out / "voice.txt").write_text(a.voice + "\n")
    for i, text in enumerate(scenes):
        mp3 = out / f"{i:02d}.mp3"
        if mp3.exists() and not a.force:
            print(f"{mp3.name}: already there")
            continue
        audio = call("POST", f"/text-to-speech/{a.voice}?output_format=mp3_44100_128", key,
                     {"text": text, "model_id": a.model})
        mp3.write_bytes(audio)
        print(f"{mp3.name}: {len(audio) // 1024} KB")
    print(f"done: {out}")


if __name__ == "__main__":
    main()
