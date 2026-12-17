#!/usr/bin/env python3
"""Monta una grabación real (1920x1080, 30 fps) con la narración por escenas.

Uso:
    python3 mux_screencast.py \
        --video raw.mp4 \
        --timings timings.json \
        --out ~/Escritorio/video-tema.mp4

timings.json:
{
  "scenes": [
    {"name": "01-apertura", "start": 0.0, "audio": "audio/01-apertura.mp3"},
    {"name": "02-como-funciona", "start": 22.4, "audio": "audio/02-como-funciona.mp3"}
  ]
}

`start` es el instante real (en segundos) en el que empieza la escena en el vídeo
grabado. El script coloca cada audio en ese instante (con 300 ms de margen),
rellena con silencio hasta la duración del vídeo, normaliza el volumen, aplica
fundidos de entrada/salida y exporta H.264 + AAC a 1920x1080 y 30 fps.
"""

import argparse
import json
import os
import subprocess
import sys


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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--video", required=True, help="Grabación real de entrada (mp4/webm)")
    parser.add_argument("--timings", required=True, help="JSON con inicio y audio de cada escena")
    parser.add_argument("--out", default=os.path.expanduser("~/Escritorio/video-final.mp4"))
    parser.add_argument("--trim-start", type=float, default=0.0, help="Segundos a recortar del inicio")
    parser.add_argument("--duration", type=float, default=None, help="Duración final; por defecto la del vídeo")
    parser.add_argument("--audio-delay-ms", type=int, default=300)
    parser.add_argument("--fade-in", type=float, default=0.5)
    parser.add_argument("--fade-out", type=float, default=1.2)
    parser.add_argument("--width", type=int, default=1920)
    parser.add_argument("--height", type=int, default=1080)
    parser.add_argument("--fps", type=int, default=30)
    parser.add_argument("--crf", default="18")
    parser.add_argument("--preset", default="medium")
    args = parser.parse_args()

    video_path = os.path.abspath(os.path.expanduser(args.video))
    timings_path = os.path.abspath(os.path.expanduser(args.timings))
    out_path = os.path.abspath(os.path.expanduser(args.out))
    if not os.path.exists(video_path):
        sys.exit(f"No existe el vídeo: {video_path}")

    base_dir = os.path.dirname(timings_path)
    with open(timings_path, encoding="utf-8") as fh:
        data = json.load(fh)
    scenes = data.get("scenes", [])
    if not scenes:
        sys.exit("El archivo de timings no tiene escenas.")

    raw_duration = probe_duration(video_path)
    final_duration = args.duration if args.duration else max(0.1, raw_duration - args.trim_start)
    print(f"Vídeo: {raw_duration:.2f}s, recorte inicial: {args.trim_start:.2f}s, duración final: {final_duration:.2f}s")

    # Construir la pista de narración con cada audio en su inicio real.
    inputs = []
    filter_parts = []
    for index, scene in enumerate(scenes):
        audio = scene["audio"]
        if not os.path.isabs(audio):
            audio = os.path.join(base_dir, audio)
        if not os.path.exists(audio):
            sys.exit(f"No existe el audio de la escena {scene.get('name')}: {audio}")
        inputs += ["-i", audio]
        start = max(0.0, float(scene.get("start", 0.0)) - args.trim_start)
        delay_ms = int(round(start * 1000.0)) + args.audio_delay_ms
        filter_parts.append(f"[{index}:a]adelay={delay_ms}|{delay_ms}[a{index}]")

    mix_inputs = "".join(f"[a{index}]" for index in range(len(scenes)))
    filter_parts.append(
        f"{mix_inputs}amix=inputs={len(scenes)}:duration=longest:normalize=0,"
        f"apad=whole_dur={final_duration:.3f}[a]"
    )
    narration_path = os.path.join(os.path.dirname(timings_path), "narracion_actual.wav")
    subprocess.run(
        ["ffmpeg", "-y"] + inputs + ["-filter_complex", ";".join(filter_parts),
                                     "-map", "[a]", "-c:a", "pcm_s16le", narration_path],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    print(f"Narración construida: {narration_path}")

    # Montar el vídeo real con la narración.
    video_filters = (
        f"[0:v]fps={args.fps},scale={args.width}:{args.height}:flags=lanczos,"
        f"format=yuv420p,tpad=stop_mode=clone:stop_duration=10"
    )
    if args.fade_in > 0:
        video_filters += f",fade=t=in:st=0:d={args.fade_in}"
    if args.fade_out > 0:
        fade_start = max(0.0, final_duration - args.fade_out)
        video_filters += f",fade=t=out:st={fade_start:.3f}:d={args.fade_out}"
    video_filters += "[v];[1:a]loudnorm=I=-16:TP=-1.5:LRA=11[a]"

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    cmd = [
        "ffmpeg", "-y",
        "-ss", f"{args.trim_start:.3f}",
        "-i", video_path,
        "-i", narration_path,
        "-filter_complex", video_filters,
        "-map", "[v]", "-map", "[a]",
        "-t", f"{final_duration:.3f}",
        "-c:v", "libx264", "-preset", args.preset, "-crf", str(args.crf),
        "-pix_fmt", "yuv420p", "-r", str(args.fps),
        "-c:a", "aac", "-b:a", "192k", "-ar", "48000", "-ac", "2",
        "-movflags", "+faststart", out_path,
    ]
    print("Renderizando vídeo final...")
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"Vídeo final: {out_path}")
    print(f"Duración: {probe_duration(out_path):.2f}s")


if __name__ == "__main__":
    main()
