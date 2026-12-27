# Training videos

One video per learning-path track (docs/learn). Each scene shows a step's
command and the real answer from a run of that track, with narration.

- `narration/<track>.json`: what the voice says, one entry per scene (the
  title, each step in order, then the checklist).
- `tts.py`: makes the narration with ElevenLabs, one MP3 per scene, in
  `audio/<track>/`. Your API key stays in `ELEVENLABS_API_KEY`.

```bash
export ELEVENLABS_API_KEY=...
python3 video/tts.py --list
python3 video/tts.py app-team --voice VOICE_ID
```

The video is then cut so each scene lasts as long as its narration.
