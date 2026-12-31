#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Install AstraREx (the visual security workbench) into an unpacked OS root.
#   apply-astrarex.sh ROOT [SRC_DIR] [NODE_MODULES_DIR]
# -----------------------------------------------------------------------------
#   SRC_DIR           the staged program (stage-astrarex.sh makes it):
#                     server/, dist/, public/, package.json, node_modules/
#   NODE_MODULES_DIR  the libraries the server needs (default SRC_DIR/node_modules)
#
# Every user of every plan sees it: the menu entry and the commands astrarex and
# astrarex-audit. The launcher asks the plan first (llm/spectranox_astrarex.py) and
# starts nothing on the Free Edition. It is started on demand only: this installs no
# unit and no session start, so a computer with little memory carries nothing of it
# until somebody opens it.
#
# Skips when nothing is staged. Fails when what is staged is not whole, or is the
# development folder in place of the staged one. Safe to run more than once.
# =============================================================================

ROOT="${1:?usage: apply-astrarex.sh ROOT [SRC_DIR] [NODE_MODULES_DIR]}"
ROOT="${ROOT%/}"
SRC="${2:-/build/artifacts/astrarex}"
MODULES="${3:-${SRC}/node_modules}"
HOME_UI="${HOME_UI:-/workspace/live-build/home-ui}"
LLM_DIR="${LLM_DIR:-/workspace/llm}"
APP="${ROOT}/opt/astrarex-ai"

if [[ ! -d "$SRC" ]]; then
  echo "[astrarex] nothing staged at $SRC (stage-astrarex.sh makes it), skipped"
  exit 0
fi

fail() { echo "[astrarex] ERROR: $*" >&2; exit 1; }
for f in server/index.mjs server/cli/astrarexAuditCli.mjs dist/index.html public/assets package.json; do
  [[ -e "${SRC}/${f}" ]] || fail "${SRC}/${f} is missing: run stage-astrarex.sh again"
done
for f in express cors; do
  [[ -f "${MODULES}/${f}/package.json" ]] || fail "${MODULES}/${f} is missing: run stage-astrarex.sh again"
done
for f in "${HOME_UI}/astrarex/astrarex-launcher" "${HOME_UI}/astrarex/astrarex-audit" "${HOME_UI}/astrarex/astrarex.desktop" \
         "${LLM_DIR}/spectranox_astrarex.py"; do
  [[ -f "$f" ]] || fail "missing ${f}"
done
# The libraries are plain JavaScript. A compiled one means the development folder was given.
if [[ -n "$(find "$MODULES" \( -name '*.node' -o -name 'vite' -o -name 'typescript' \) -print -quit)" ]]; then
  fail "${MODULES} is the development folder, not the staged libraries: run stage-astrarex.sh"
fi
if [[ -f "${SRC}/MANIFEST.sha256" ]]; then
  ( cd "$SRC" && sha256sum --quiet -c MANIFEST.sha256 ) || fail "the staged files are not the ones stage-astrarex.sh made: run it again"
fi

# 1. The program, owned by root and not writable by users. What a user makes with it goes to
#    ~/.astrarex-ai. Replaced as a whole, so nothing of an earlier version stays.
rm -rf "$APP"
install -d "$APP"
cp -r "${SRC}/server" "${SRC}/dist" "${SRC}/public" "$APP/"
cp "${SRC}/package.json" "$APP/package.json"
cp -r "$MODULES" "$APP/node_modules"
# AstraREx runs its tools for real only on a system it knows by name, and practises
# (simulated runs) everywhere else. It looks for the base system's name in
# /etc/os-release, which this OS does not carry, so a paying user would get simulated
# runs. The installed copy is told this OS's name as well. The source is not touched;
# if its check ever changes shape, this stops the install instead of shipping practice mode.
for f in server/index.mjs server/defensive/kaliToolCatalog.mjs; do
  [[ "$(grep -c -F '/kali/i.test(' "${APP}/${f}")" == 1 ]] \
    || fail "${f}: the check for the system's name is not where it was; look at it before installing"
  sed -i 's#/kali/i\.test(#/kali|spectranox/i.test(#' "${APP}/${f}"
done
chown -R 0:0 "$APP"
chmod -R u=rwX,go=rX "$APP"
find "$APP" -type f -exec chmod 0644 {} +

# 2. The commands and the library that decides (the launcher finds both from where it lies).
install -d "${ROOT}/usr/local/bin" "${ROOT}/usr/bin" "${ROOT}/usr/local/lib/spectranox"
sed 's/\r$//' "${HOME_UI}/astrarex/astrarex-launcher" > "${ROOT}/usr/local/bin/astrarex"
sed 's/\r$//' "${HOME_UI}/astrarex/astrarex-audit" > "${ROOT}/usr/local/bin/astrarex-audit"
sed 's/\r$//' "${LLM_DIR}/spectranox_astrarex.py" > "${ROOT}/usr/local/lib/spectranox/spectranox_astrarex.py"
chown 0:0 "${ROOT}/usr/local/bin/astrarex" "${ROOT}/usr/local/bin/astrarex-audit" "${ROOT}/usr/local/lib/spectranox/spectranox_astrarex.py"
chmod 0755 "${ROOT}/usr/local/bin/astrarex" "${ROOT}/usr/local/bin/astrarex-audit"
chmod 0644 "${ROOT}/usr/local/lib/spectranox/spectranox_astrarex.py"
ln -sf /usr/local/bin/astrarex "${ROOT}/usr/bin/astrarex"
ln -sf /usr/local/bin/astrarex-audit "${ROOT}/usr/bin/astrarex-audit"

# 3. The menu entry and its picture.
install -d "${ROOT}/usr/share/applications" "${ROOT}/usr/share/pixmaps"
sed 's/\r$//' "${HOME_UI}/astrarex/astrarex.desktop" > "${ROOT}/usr/share/applications/astrarex.desktop"
chmod 0644 "${ROOT}/usr/share/applications/astrarex.desktop"
if [[ -f "${SRC}/public/assets/astrarex-mark.png" ]]; then
  install -m 0644 "${SRC}/public/assets/astrarex-mark.png" "${ROOT}/usr/share/pixmaps/astrarex.png"
else
  sed -i 's/^Icon=.*/Icon=utilities-terminal/' "${ROOT}/usr/share/applications/astrarex.desktop"
fi
echo "[astrarex] installed $(du -sh "$APP" | awk '{print $1}') in /opt/astrarex-ai, the commands astrarex and astrarex-audit, the menu entry"
