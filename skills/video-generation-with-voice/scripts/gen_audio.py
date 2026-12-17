#!/usr/bin/env python3
"""Generate Edge TTS audio files for a video project.

Run this only after the Markdown script has been approved by the user.

Usage:
    python3 gen_audio.py <audio-manifest.json>

Manifest:
{
  "output_dir": "audio",
  "scenes": [
    {"name": "01-apertura", "voice": "es-ES-AlvaroNeural", "rate": "+5%", "text": "..."}
  ]
}
"""

import json
import os
import shutil
import subprocess
import sys


def find_edge_tts():
    candidates = [
        shutil.which("edge-tts"),
        os.path.expanduser("~/.local/bin/edge-tts"),
    ]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def probe_duration(path):
    return float(
        subprocess.check_output(
            [
                "ffprobe",
                "-v",
                "error",
                "-show_entries",
                "format=duration",
                "-of",
                "default=nw=1:nk=1",
                path,
            ],
            text=True,
        ).strip()
    )


def main():
    if len(sys.argv) != 2:
        print("Uso: gen_audio.py <audio-manifest.json>")
        sys.exit(1)

    manifest_path = os.path.abspath(sys.argv[1])
    base_dir = os.path.dirname(manifest_path)
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)

    edge_tts = find_edge_tts()
    if not edge_tts:
        print("edge-tts no está instalado.")
        print("Instálalo con: pip3 install --user edge-tts")
        sys.exit(1)

    output_dir = manifest.get("output_dir", "audio")
    if not os.path.isabs(output_dir):
        output_dir = os.path.join(base_dir, output_dir)
    os.makedirs(output_dir, exist_ok=True)

    total = 0.0
    for scene in manifest["scenes"]:
        name = scene["name"]
        out = os.path.join(output_dir, name + ".mp3")
        cmd = [
            edge_tts,
            "--voice",
            scene.get("voice", "es-ES-ElviraNeural"),
            "--rate",
            scene.get("rate", "+0%"),
            "--text",
            scene["text"],
            "--write-media",
            out,
        ]
        if scene.get("pitch"):
            cmd += ["--pitch", scene["pitch"]]
        if scene.get("volume"):
            cmd += ["--volume", scene["volume"]]

        print(f"Generando {name}...", flush=True)
        subprocess.run(
            cmd,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        duration = probe_duration(out)
        total += duration
        print(f"  {name}: {duration:.1f}s")

    print(f"Total audio: {total:.1f}s ({total / 60:.2f} min)")
    print(f"Audios en: {output_dir}")


if __name__ == "__main__":
    main()
