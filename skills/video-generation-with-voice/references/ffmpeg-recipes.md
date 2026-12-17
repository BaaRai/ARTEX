# Recetas de ffmpeg para grabación real + narración

Reglas de salida: **1920×1080, 30 fps, H.264 yuv420p, AAC 48 kHz estéreo**.

El vídeo base es siempre una **grabación real** (interfaz o diapositiva
interactiva). No se construyen vídeos a partir de una secuencia de imágenes
estáticas.

## Grabar el display con el cursor real

```bash
bash scripts/record-x11.sh /tmp/opencode/grabacion/raw.mp4 :99
```

Equivale a:

```bash
ffmpeg -y -f x11grab -framerate 30 -video_size 1920x1080 \
  -draw_mouse 1 -i :99.0 \
  -c:v libx264 -preset ultrafast -crf 18 -pix_fmt yuv420p \
  /tmp/opencode/grabacion/raw.mp4
```

- `-draw_mouse 1` incluye el cursor real del X server.
- La salida ya sale a 1920×1080 y 30 fps.
- Para parar: `Ctrl-C` o `kill -INT`.

Si se usa otro grabador (OBS, etc.), configurar 1920×1080, 30 fps y activar la
captura del cursor.

## Mezclar la narración por escenas

Con un `timings.json` que indique el inicio real de cada escena en la grabación:

```bash
python3 scripts/mux_screencast.py \
  --video /tmp/opencode/grabacion/raw.mp4 \
  --timings /tmp/opencode/grabacion/timings.json \
  --out "$HOME/Escritorio/video-tema.mp4"
```

El script:

- Coloca cada MP3 en su `start` real + 300 ms con `adelay`.
- Mezcla con `amix` y rellena con `apad` hasta la duración del vídeo.
- Fuerza `fps=30, scale=1920:1080, format=yuv420p`.
- Añade fundido de entrada (`0.5 s`) y de salida (`1.2 s`).
- Aplica `loudnorm=I=-16:TP=-1.5:LRA=11`.
- Exporta H.264 + AAC 192 kbps 48 kHz estéreo con `+faststart`.

## Comando manual equivalente

```bash
ffmpeg -y \
  -ss <trim_start> -i raw.mp4 \
  -i narracion_actual.wav \
  -filter_complex "\
[0:v]fps=30,scale=1920:1080:flags=lanczos,format=yuv420p,\
tpad=stop_mode=clone:stop_duration=10,\
fade=t=in:st=0:d=0.5,\
fade=t=out:st=<duracion-1.2>:d=1.2[v];\
[1:a]loudnorm=I=-16:TP=-1.5:LRA=11[a]" \
  -map "[v]" -map "[a]" -t <duracion> \
  -c:v libx264 -preset medium -crf 18 -pix_fmt yuv420p -r 30 \
  -c:a aac -b:a 192k -ar 48000 -ac 2 \
  -movflags +faststart "$HOME/Escritorio/video-tema.mp4"
```

## Verificación

```bash
ffprobe -v error \
  -show_entries format=duration,size \
  -show_entries stream=codec_name,width,height,r_frame_rate,avg_frame_rate,sample_rate,channels \
  -of default=nw=1 "$HOME/Escritorio/video-tema.mp4"
```

Debe aparecer:

- `width=1920`, `height=1080`.
- `r_frame_rate=30/1` y `avg_frame_rate=30/1`.
- Audio `aac`, 48000 Hz, 2 canales.

Decodificación completa:

```bash
ffmpeg -v error -i "$HOME/Escritorio/video-tema.mp4" -f null -
```

Volumen:

```bash
ffmpeg -i "$HOME/Escritorio/video-tema.mp4" -af volumedetect -f null - 2>&1 \
  | grep -E "mean_volume|max_volume"
```

Silencios largos:

```bash
ffmpeg -i "$HOME/Escritorio/video-tema.mp4" -af silencedetect=noise=-35dB:d=3 -f null - 2>&1 \
  | grep -E "silence_start|silence_end"
```

Fotogramas de control:

```bash
mkdir -p frames
for t in 1 30 60 120; do
  ffmpeg -y -ss "$t" -i "$HOME/Escritorio/video-tema.mp4" -frames:v 1 "frames/frame_${t}.png"
done
```

Revisar los fotogramas para confirmar que se ve el cursor real, la interfaz o
diapositiva correcta y que no hay avisos de error.
