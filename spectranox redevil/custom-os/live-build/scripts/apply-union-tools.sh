#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# The tool collections.   apply-union-tools.sh ROOT
# -----------------------------------------------------------------------------
# Installs into ROOT (an unpacked system, or "/" on a running one):
#   * the engine    /usr/local/lib/spectranox/spectranox_arsenal.py
#   * the tool list /usr/local/lib/spectranox/arsenal/tools.json
#     (every tool of nine collections, with where it comes from: already in the
#     system, the package source, or a recipe that was tried for real)
#   * the command   /usr/local/bin/spectranox-arsenal
#   * the commands of live-build/union/features (built here in place of features
#     that other systems have and that cannot be taken over as they are)
#   * /etc/profile.d/spectranox-tools.sh, which puts the folder of fetched tools
#     (/opt/spectranox-tools/bin) on the PATH
# Nothing is fetched from the internet here: tools come when the user asks.
# Prints "file <path>" for every file it installed. Safe to run more than once.
# =============================================================================
ROOT="${1:?usage: apply-union-tools.sh ROOT}"
ROOT="${ROOT%/}"
LLM="${SPECTRANOX_LLM_DIR:-/workspace/llm}"
UNION="${SPECTRANOX_UNION_DIR:-/workspace/live-build/union}"

for need in "${LLM}/spectranox_arsenal.py" "${LLM}/arsenal/tools.json"; do
  [[ -s "$need" ]] || { echo "[tools] ERROR: missing ${need}" >&2; exit 1; }
done
python3 -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); assert d["tools"] and d["collections"]' \
  "${LLM}/arsenal/tools.json" || { echo "[tools] ERROR: the tool list is not valid" >&2; exit 1; }

LIB="${ROOT}/usr/local/lib/spectranox"
BIN="${ROOT}/usr/local/bin"
install -d -m 0755 "$LIB" "${LIB}/arsenal" "$BIN" "${ROOT}/etc/profile.d" "${ROOT}/opt/spectranox-tools/bin"

put() {  # put SOURCE TARGET MODE : copy with Unix line ends, owned by root
  sed 's/\r$//' "$1" > "$2"
  chmod "$3" "$2"
  chown 0:0 "$2" 2>/dev/null || true
  echo "file ${2#"$ROOT"}"
}

put "${LLM}/spectranox_arsenal.py" "${LIB}/spectranox_arsenal.py" 0644
put "${LLM}/arsenal/tools.json" "${LIB}/arsenal/tools.json" 0644

cat > "${BIN}/spectranox-arsenal" <<'EOF'
#!/bin/sh
# Find and get the security tools of the tool collections.
exec /usr/bin/python3 /usr/local/lib/spectranox/spectranox_arsenal.py "$@"
EOF
chmod 0755 "${BIN}/spectranox-arsenal"; chown 0:0 "${BIN}/spectranox-arsenal" 2>/dev/null || true
echo "file /usr/local/bin/spectranox-arsenal"

cat > "${ROOT}/etc/profile.d/spectranox-tools.sh" <<'EOF'
# Tools fetched with spectranox-arsenal start from this folder.
case ":${PATH}:" in *:/opt/spectranox-tools/bin:*) ;; *) PATH="${PATH}:/opt/spectranox-tools/bin" ;; esac
export PATH
EOF
chmod 0644 "${ROOT}/etc/profile.d/spectranox-tools.sh"
echo "file /etc/profile.d/spectranox-tools.sh"

# The feature commands: every file named spectranox-* in the features folder.
if [[ -d "${UNION}/features" ]]; then
  for src in "${UNION}/features"/spectranox-*; do
    [[ -f "$src" ]] || continue
    name="$(basename "$src")"
    case "$name" in *.md|*.json|*.txt|*.tsv|*.service|*.rules|*.conf|*.desktop) continue ;; esac
    put "$src" "${BIN}/${name}" 0755
  done
  for src in "${UNION}/features"/spectranox-*.desktop; do   # menu entries
    [[ -f "$src" ]] || continue
    install -d -m 0755 "${ROOT}/usr/share/applications"
    put "$src" "${ROOT}/usr/share/applications/$(basename "$src")" 0644
  done
  # what the features need beside their commands: install-map.tsv says source, place and rights
  MAP="${UNION}/features/install-map.tsv"
  if [[ -f "$MAP" ]]; then
    while IFS=$'\t' read -r src dest mode; do
      src="${src//\\//}"; mode="${mode%$'\r'}"
      case "$src" in ''|'#'*) continue ;; esac
      case "$dest" in /usr/local/bin/*) continue ;; esac          # the commands went in above
      [[ -f "${UNION}/features/${src}" ]] || { echo "[tools] ERROR: install-map.tsv names ${src}, which is missing" >&2; exit 1; }
      [[ "$dest" == /* && "$dest" != *..* && "$mode" =~ ^[0-7]{3}$ ]] || { echo "[tools] ERROR: bad line in install-map.tsv for ${src}" >&2; exit 1; }
      install -d -m 0755 "${ROOT}$(dirname "$dest")"
      put "${UNION}/features/${src}" "${ROOT}${dest}" "0${mode}"
    done < "$MAP"
    # Switched on at every start, but each one first asks spectranox-privacy whether the person
    # chose it, and all choices are off until they do.
    install -d -m 0755 "${ROOT}/etc/systemd/system/multi-user.target.wants" "${ROOT}/etc/systemd/user/timers.target.wants"
    for unit in spectranox-privacy spectranox-wipe-memory spectranox-stick-watch spectranox-usb-lock spectranox-more-software; do
      [[ -f "${ROOT}/etc/systemd/system/${unit}.service" ]] || continue
      target="$(sed -n 's/^WantedBy=\([a-z-]*\.target\).*/\1/p' "${ROOT}/etc/systemd/system/${unit}.service" | head -1)"
      target="${target:-multi-user.target}"
      install -d -m 0755 "${ROOT}/etc/systemd/system/${target}.wants"
      ln -sfn "/etc/systemd/system/${unit}.service" "${ROOT}/etc/systemd/system/${target}.wants/${unit}.service"
      echo "file /etc/systemd/system/${target}.wants/${unit}.service"
    done
    if [[ -f "${ROOT}/etc/systemd/user/spectranox-health.timer" ]]; then
      ln -sfn /etc/systemd/user/spectranox-health.timer "${ROOT}/etc/systemd/user/timers.target.wants/spectranox-health.timer"
      echo "file /etc/systemd/user/timers.target.wants/spectranox-health.timer"
    fi
  fi
fi
echo "[tools] the tool collections are installed"
