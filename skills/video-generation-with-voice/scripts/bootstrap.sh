#!/usr/bin/env bash
# Bootstrap de herramientas y skills para video-generation-with-voice.
# Comprueba e intenta instalar: ffmpeg, edge-tts, ffmpeg de Playwright,
# xvfb/xdotool, playwright-cli y Chrome/Chromium.

set -u

info()  { printf '[INFO]  %s\n' "$*"; }
ok()    { printf '[ OK ]  %s\n' "$*"; }
warn()  { printf '[WARN]  %s\n' "$*"; }
fail()  { printf '[FAIL]  %s\n' "$*"; }

MISSING=0
APT_UPDATED=0

has_cmd() { command -v "$1" >/dev/null 2>&1; }

apt_install() {
  # $@ = paquetes
  if ! has_cmd apt-get; then
    warn "No hay apt-get. Instala manualmente: $*"
    return 1
  fi
  if [ "$(id -u)" -eq 0 ]; then
    apt-get update -qq && apt-get install -y "$@"
    return $?
  fi
  if sudo -n true >/dev/null 2>&1; then
    if [ "$APT_UPDATED" -eq 0 ]; then
      sudo -n apt-get update -qq && APT_UPDATED=1
    fi
    sudo -n apt-get install -y "$@"
    return $?
  fi
  warn "Se necesita sudo para instalar: $*"
  warn "Ejecuta: sudo apt-get update && sudo apt-get install -y $*"
  return 1
}

# --- ffmpeg / ffprobe -------------------------------------------------------
if has_cmd ffmpeg && has_cmd ffprobe; then
  ok "ffmpeg y ffprobe disponibles"
else
  info "Instalando ffmpeg..."
  apt_install ffmpeg || MISSING=1
  if has_cmd ffmpeg && has_cmd ffprobe; then ok "ffmpeg instalado"; else MISSING=1; fi
fi
if has_cmd ffmpeg; then
  if ffmpeg -hide_banner -devices 2>/dev/null | grep -q x11grab; then
    ok "ffmpeg soporta x11grab"
  else
    warn "ffmpeg no soporta x11grab; instala una build con X11 (por ejemplo el paquete ffmpeg de la distro)"
    MISSING=1
  fi
fi

# --- python3 / node / npm / npx ---------------------------------------------
for cmd in python3 node npm npx; do
  if has_cmd "$cmd"; then
    ok "$cmd disponible"
  else
    warn "Falta $cmd. Instálalo antes de continuar."
    MISSING=1
  fi
done

# --- edge-tts ---------------------------------------------------------------
if has_cmd edge-tts || [ -x "$HOME/.local/bin/edge-tts" ]; then
  ok "edge-tts disponible"
else
  info "Instalando edge-tts (pip --user)..."
  if has_cmd pip3; then
    pip3 install --user edge-tts && ok "edge-tts instalado en ~/.local/bin" || { warn "No se pudo instalar edge-tts"; MISSING=1; }
  else
    warn "Falta pip3. Instala edge-tts con: pip3 install --user edge-tts"
    MISSING=1
  fi
  if ! has_cmd edge-tts && [ ! -x "$HOME/.local/bin/edge-tts" ]; then
    MISSING=1
  fi
fi

# --- ffmpeg interno de Playwright -------------------------------------------
if has_cmd npx; then
  info "Comprobando ffmpeg de Playwright..."
  npx playwright install ffmpeg >/tmp/playwright_ffmpeg_install.log 2>&1 && ok "ffmpeg de Playwright instalado" || warn "No se pudo instalar el ffmpeg de Playwright; revisa /tmp/playwright_ffmpeg_install.log"
else
  warn "No hay npx; no se puede instalar el ffmpeg de Playwright"
fi

# --- Xvfb / xdotool / x11-utils ---------------------------------------------
for cmd in Xvfb xdotool xdpyinfo; do
  if has_cmd "$cmd"; then
    ok "$cmd disponible"
  else
    info "Instalando $cmd..."
    case "$cmd" in
      Xvfb) apt_install xvfb ;;
      xdotool) apt_install xdotool ;;
      xdpyinfo) apt_install x11-utils ;;
    esac
    if has_cmd "$cmd"; then ok "$cmd instalado"; else MISSING=1; fi
  fi
done

# --- Chrome / Chromium ------------------------------------------------------
if has_cmd google-chrome || has_cmd chromium || has_cmd chromium-browser; then
  ok "Chrome/Chromium disponible"
else
  warn "No se encontró Chrome/Chromium. Instala google-chrome o chromium."
  MISSING=1
fi

# --- playwright-cli y su skill ---------------------------------------------
if has_cmd playwright-cli; then
  ok "playwright-cli disponible"
else
  info "Instalando @playwright/cli..."
  if has_cmd npm; then
    npm install -g @playwright/cli && ok "playwright-cli instalado" || warn "No se pudo instalar playwright-cli"
  fi
  has_cmd playwright-cli || { warn "Instala la skill playwright-cli o @playwright/cli antes de grabar."; MISSING=1; }
fi

# La skill playwright-cli viene dentro del paquete @playwright/cli.
if [ -d "$HOME/.config/opencode/skills/playwright-cli" ] || [ -d "$HOME/.agents/skills/playwright-cli" ]; then
  ok "skill playwright-cli ya instalada"
else
  if has_cmd npm; then
    NODE_GLOBAL="$(npm root -g 2>/dev/null)"
    PW_SKILL="$NODE_GLOBAL/@playwright/cli/skills/playwright-cli"
    if [ -f "$PW_SKILL/SKILL.md" ]; then
      mkdir -p "$HOME/.config/opencode/skills"
      cp -r "$PW_SKILL" "$HOME/.config/opencode/skills/playwright-cli"
      ok "skill playwright-cli instalada en ~/.config/opencode/skills/playwright-cli"
    else
      warn "No se encontró la skill playwright-cli dentro de @playwright/cli"
    fi
  fi
fi

# --- cierre -----------------------------------------------------------------
if [ "$MISSING" -ne 0 ]; then
  fail "Faltan dependencias críticas. Revisa los avisos anteriores."
  exit 1
fi
ok "Entorno listo para grabar vídeos con cursor real."
