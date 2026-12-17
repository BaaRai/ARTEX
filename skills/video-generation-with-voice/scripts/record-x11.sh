#!/usr/bin/env bash
# Graba un display X a 1920x1080 y 30 fps incluyendo el cursor real.
# Uso: scripts/record-x11.sh <salida.mp4> [:99] [duracion_segundos]

set -u
OUT="${1:?Uso: record-x11.sh <salida.mp4> [:99] [duracion_segundos]}"
DISPLAY_NUM="${2:-:99}"
DURATION="${3:-}"

if ! command -v ffmpeg >/dev/null 2>&1; then
  echo "ffmpeg no está instalado." >&2
  exit 1
fi
if command -v xdpyinfo >/dev/null 2>&1 && ! DISPLAY="$DISPLAY_NUM" xdpyinfo >/dev/null 2>&1; then
  echo "El display $DISPLAY_NUM no está disponible. Arranca Xvfb con scripts/start-xvfb.sh o usa :0." >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"
ARGS=(
  -y
  -f x11grab
  -framerate 30
  -video_size 1920x1080
  -draw_mouse 1
  -i "${DISPLAY_NUM}.0"
  -c:v libx264
  -preset ultrafast
  -crf 18
  -pix_fmt yuv420p
)
if [ -n "$DURATION" ]; then
  ARGS+=(-t "$DURATION")
fi
ARGS+=("$OUT")

echo "Grabando $DISPLAY_NUM a 1920x1080 30fps -> $OUT"
echo "Pulsa Ctrl-C para detener la grabación."
exec ffmpeg "${ARGS[@]}"
