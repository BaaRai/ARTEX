#!/usr/bin/env bash
# Arranca un display virtual Xvfb de 1920x1080 con el tema de cursor del sistema.
# Uso: scripts/start-xvfb.sh [:99]

set -u
DISPLAY_NUM="${1:-:99}"
SCREEN="1920x1080x24"
PID_FILE="/tmp/opencode/xvfb${DISPLAY_NUM//:/_}.pid"
LOG_FILE="/tmp/opencode/xvfb${DISPLAY_NUM//:/_}.log"
mkdir -p /tmp/opencode

if ! command -v Xvfb >/dev/null 2>&1; then
  echo "Xvfb no está instalado. Ejecuta scripts/bootstrap.sh o instala xvfb." >&2
  exit 1
fi

# Detectar el cursor configurado en el escritorio del usuario (o respetar override).
if [ -z "${XCURSOR_THEME:-}" ]; then
  CURSOR_THEME="$(gsettings get org.gnome.desktop.interface cursor-theme 2>/dev/null | tr -d "'\"")"
else
  CURSOR_THEME="$XCURSOR_THEME"
fi
if [ -z "${XCURSOR_SIZE:-}" ]; then
  CURSOR_SIZE="$(gsettings get org.gnome.desktop.interface cursor-size 2>/dev/null | tr -d "'\"")"
else
  CURSOR_SIZE="$XCURSOR_SIZE"
fi
[ -n "$CURSOR_THEME" ] || CURSOR_THEME="Adwaita"
case "$CURSOR_SIZE" in ''|*[!0-9]*) CURSOR_SIZE=24 ;; esac

if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "Xvfb ya está arrancado en $DISPLAY_NUM (PID $(cat "$PID_FILE"))"
else
  XCURSOR_THEME="$CURSOR_THEME" XCURSOR_SIZE="$CURSOR_SIZE" \
    Xvfb "$DISPLAY_NUM" -screen 0 "$SCREEN" -ac -nolisten tcp >"$LOG_FILE" 2>&1 &
  echo $! > "$PID_FILE"
  for _ in $(seq 1 50); do
    if command -v xdpyinfo >/dev/null 2>&1 && DISPLAY="$DISPLAY_NUM" xdpyinfo >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
fi

if command -v xdpyinfo >/dev/null 2>&1 && ! DISPLAY="$DISPLAY_NUM" xdpyinfo >/dev/null 2>&1; then
  echo "No se pudo arrancar Xvfb en $DISPLAY_NUM. Revisa $LOG_FILE" >&2
  exit 1
fi

echo "DISPLAY=$DISPLAY_NUM"
echo "XCURSOR_THEME=$CURSOR_THEME"
echo "XCURSOR_SIZE=$CURSOR_SIZE"
echo "Exporta estas variables en el proceso de Chrome y de grabación:"
echo "  export DISPLAY=$DISPLAY_NUM XCURSOR_THEME=$CURSOR_THEME XCURSOR_SIZE=$CURSOR_SIZE"
