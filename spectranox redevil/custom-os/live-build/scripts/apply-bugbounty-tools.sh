#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# The bug bounty set (top 50 tools).   apply-bugbounty-tools.sh ROOT [STAGE]
# -----------------------------------------------------------------------------
# Most of the set comes from the package lists (spectranox-default.list.chroot).
# This installs the rest into ROOT:
#   * the project's own commands (live-build/bugbounty/bin): crtsh, dorks,
#     wappalyzer, and the starters postman and mobsf (both fetch their program
#     on first use, after asking: neither may or can be part of the image);
#   * what stage-go.sh and stage-python.sh put in STAGE/root (chaos, puredns,
#     waybackurls, gf with its patterns, kr, interactsh-client, subzy,
#     linkfinder, ssrfmap, jwt_tool, corsy);
#   * the short names people type: gau (the package calls it getallurls),
#     kiterunner (kr);
#   * the list of the set, /usr/local/share/spectranox/bugbounty-tools.tsv.
# Without STAGE (or when it holds nothing) only the own commands go in, and
# that is said. Prints "file <path>" for every file it installed. ROOT may be
# "/" on a running system. Safe to run more than once.
# =============================================================================
ROOT="${1:?usage: apply-bugbounty-tools.sh ROOT [STAGE]}"
ROOT="${ROOT%/}"
STAGE="${2:-${BUGBOUNTY_STAGE:-/build/artifacts/bugbounty}}"
SRC="${BUGBOUNTY_DIR:-/workspace/live-build/bugbounty}"
OWN=(crtsh dorks wappalyzer postman mobsf)

for name in "${OWN[@]}"; do
  [[ -f "${SRC}/bin/${name}" ]] || { echo "[bugbounty] ERROR: missing ${SRC}/bin/${name}" >&2; exit 1; }
done

BIN="${ROOT}/usr/local/bin"
SHARE="${ROOT}/usr/local/share/spectranox"
install -d "$BIN" "$SHARE"
LIST="${SHARE}/bugbounty-tools.tsv"
: > "${LIST}.new"
own_root() { chown -R 0:0 "$@" 2>/dev/null || true; }

for name in "${OWN[@]}"; do
  sed 's/\r$//' "${SRC}/bin/${name}" > "${BIN}/${name}"
  chmod 0755 "${BIN}/${name}"; own_root "${BIN}/${name}"
  printf '%s\t%s\t%s\t%s\n' "$name" "1.0" "Spectranox" "usr/local/bin/${name}" >> "${LIST}.new"
  echo "file usr/local/bin/${name}"
done

staged=0
if [[ -d "${STAGE}/root/usr/local/bin" ]]; then
  for f in "${STAGE}"/root/usr/local/bin/*; do
    [[ -f "$f" ]] || continue
    name="$(basename "$f")"
    if [[ "$name" == gf ]]; then
      # gf looks for its patterns in the user's own folder only: the starter
      # points a new user at the system's set, then runs the real program.
      install -d "${ROOT}/usr/local/lib/bugbounty"
      install -m 0755 "$f" "${ROOT}/usr/local/lib/bugbounty/gf"
      cat > "${BIN}/gf" <<'STARTER'
#!/bin/sh
if [ -n "${HOME:-}" ] && [ ! -e "$HOME/.gf" ] && [ ! -e "$HOME/.config/gf" ] && [ -d /usr/share/gf ]; then
  ln -s /usr/share/gf "$HOME/.gf" 2>/dev/null || true
fi
exec /usr/local/lib/bugbounty/gf "$@"
STARTER
      chmod 0755 "${BIN}/gf"; own_root "${BIN}/gf" "${ROOT}/usr/local/lib/bugbounty"
      echo "file usr/local/lib/bugbounty/gf"
    else
      install -m 0755 "$f" "${BIN}/${name}"; own_root "${BIN}/${name}"
    fi
    echo "file usr/local/bin/${name}"
    staged=$((staged + 1))
  done
  if [[ -d "${STAGE}/root/usr/share/gf" ]]; then
    install -d "${ROOT}/usr/share/gf"
    install -m 0644 "${STAGE}"/root/usr/share/gf/*.json "${ROOT}/usr/share/gf/"
    own_root "${ROOT}/usr/share/gf"
    echo "file usr/share/gf/redirect.json"
  fi
  if [[ -d "${STAGE}/root/opt/bugbounty" ]]; then
    install -d "${ROOT}/opt/bugbounty"
    for d in "${STAGE}"/root/opt/bugbounty/*/; do
      name="$(basename "$d")"
      rm -rf "${ROOT}/opt/bugbounty/${name}"
      cp -r "$d" "${ROOT}/opt/bugbounty/${name}"
      find "${ROOT}/opt/bugbounty/${name}" -type d -exec chmod 0755 {} +
      find "${ROOT}/opt/bugbounty/${name}" -type f -exec chmod 0644 {} +
    done
    own_root "${ROOT}/opt/bugbounty"
  fi
  for m in "${STAGE}"/manifest-go.tsv "${STAGE}"/manifest-python.tsv; do
    [[ -f "$m" ]] && cut -f1-4 "$m" >> "${LIST}.new"
  done
fi

# The names people type.
if [[ -e "${ROOT}/usr/bin/getallurls" && ! -e "${ROOT}/usr/bin/gau" ]]; then
  ln -sfn /usr/bin/getallurls "${BIN}/gau"; echo "file usr/local/bin/gau"
fi
if [[ -e "${BIN}/kr" ]]; then
  ln -sfn kr "${BIN}/kiterunner"; echo "file usr/local/bin/kiterunner"
fi

mv "${LIST}.new" "$LIST"; chmod 0644 "$LIST"; own_root "$LIST"
echo "file usr/local/share/spectranox/bugbounty-tools.tsv"
if (( staged == 0 )); then
  echo "[bugbounty] nothing is staged in ${STAGE}: only the project's own commands went in (run stage-go.sh and stage-python.sh first)"
else
  echo "[bugbounty] installed the own commands and ${staged} staged ones into ${ROOT:-/}"
fi
