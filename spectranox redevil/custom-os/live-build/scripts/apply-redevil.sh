#!/usr/bin/env bash
# Install the Spectranox Redevil browser into an unpacked OS root.
#   apply-redevil.sh ROOT [BINARY]
# Skips when no Linux binary is staged. Fails when the OS image lacks a library the binary needs.
set -euo pipefail

ROOT="${1:?usage: apply-redevil.sh ROOT [BINARY]}"
BIN="${2:-/build/artifacts/spectranox-redevil}"

if [[ ! -f "$BIN" ]]; then
  echo "[redevil] no binary at $BIN, skipped"
  exit 0
fi

missing=0
for lib in $(readelf -d "$BIN" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
  if ! find "$ROOT/usr/lib" "$ROOT/usr/lib64" -name "$lib" -print -quit 2>/dev/null | grep -q .; then
    echo "[redevil] OS image lacks $lib" >&2
    missing=1
  fi
done
[[ $missing -eq 0 ]] || exit 1

install -D -m 0755 "$BIN" "$ROOT/usr/local/bin/spectranox-redevil"
ln -sf /usr/local/bin/spectranox-redevil "$ROOT/usr/bin/spectranox-redevil"

mkdir -p "$ROOT/usr/share/applications"
cat > "$ROOT/usr/share/applications/spectranox-redevil.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Spectranox Redevil
GenericName=Web Browser
Exec=/usr/local/bin/spectranox-redevil %U
Icon=web-browser
Terminal=false
Categories=Network;WebBrowser;
MimeType=text/html;x-scheme-handler/http;x-scheme-handler/https;
StartupNotify=true
EOF
cat > "$ROOT/usr/share/applications/spectranox-student.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Redevil Student
Exec=/usr/local/bin/spectranox student
TryExec=/usr/local/bin/spectranox
Icon=web-browser
Terminal=true
Categories=Network;WebBrowser;Education;
EOF
echo "[redevil] installed $(du -h "$BIN" | awk '{print $1}') browser"
