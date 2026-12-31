#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# sign-manifest.sh ROOT [KEYDIR] [LLM_DIR]
# -----------------------------------------------------------------------------
# Builds the integrity manifest of the Spectranox files in an unpacked OS root
# and signs it with the vendor Ed25519 private key. Writes, inside the image:
#     /etc/spectranox/integrity-manifest.json
#     /etc/spectranox/integrity-manifest.json.sig
#     /etc/spectranox/guard-public.pem
#
# The private key stays in KEYDIR (default /build/keys, i.e.
# C:\SpectranoxOS-Build\keys on the host) and is never copied into the image.
#
# What is covered: the Spectranox programs, the guard and its configuration, the
# activation screen, the home-screen shell, the browser, AstraREx's launchers and the units that start
# them. What is deliberately NOT covered, because it changes in normal use:
# the OS version file, the license and telemetry state, and the AI policy files
# (guardrails, ethics policy, workflows), which `sudo spectranox` can rewrite.
# =============================================================================

# `sign-manifest.sh --list ROOT` only prints the files that would be covered.
LIST_ONLY=0
if [[ "${1:-}" == "--list" ]]; then LIST_ONLY=1; shift; fi
ROOT="${1:?usage: sign-manifest.sh [--list] ROOT [KEYDIR] [LLM_DIR]}"
ROOT="${ROOT%/}"
KEYDIR="${2:-/build/keys}"
LLM_DIR="${3:-/workspace/llm}"

covered_files() {
  # Paths relative to the OS root. Each `find` may match nothing in a given image.
  (
    cd "${ROOT:-/}"
    list() { find "$@" 2>/dev/null || true; }
    list usr/local/bin -maxdepth 1 -type f \( -name 'spectranox*' -o -name 'deepseek-ctl' -o -name 'protocol' -o -name 'astrarex*' \)
    list usr/local/sbin -maxdepth 1 -type f -name 'spectranox'      # the command's quick starter
    list usr/local/lib/spectranox -maxdepth 1 -type f
    list usr/local/share/spectranox-shell -type f -name '*.py'
    list usr/local/share/spectranox-activation -maxdepth 1 -type f
    list usr/local/libexec -maxdepth 1 -type f -name 'spectranox-*'
    list etc/spectranox -maxdepth 1 -type f \( -name 'guard.json' -o -name 'guard-public.pem' -o -name 'hw-thresholds.env' \)
    list etc/systemd/system -maxdepth 1 -type f -name 'spectranox-*'
    list etc/systemd/system -mindepth 2 -maxdepth 2 -type f -name '*spectranox*.conf'
    list etc/systemd/system-generators -maxdepth 1 -type f -name 'spectranox-*'
    list etc/systemd/user -maxdepth 1 -type f -name 'spectranox-*'
    list etc/systemd/oomd.conf.d -maxdepth 1 -type f -name '*spectranox*.conf'
    list etc/sysctl.d -maxdepth 1 -type f -name '*spectranox*.conf'
    list etc/X11/Xsession.d -maxdepth 1 -type f -name '*spectranox*'
    list etc/profile.d -maxdepth 1 -type f -name '*spectranox*'
    list etc/chromium.d -maxdepth 1 -type f -name '*spectranox*'
    list etc/firefox-esr -maxdepth 1 -type f -name '*spectranox*'
    list etc/initramfs-tools/conf.d -maxdepth 1 -type f -name '*spectranox*'
    list etc/NetworkManager/dispatcher.d -maxdepth 1 -type f -name '*spectranox*'
    list etc/udev/rules.d -maxdepth 1 -type f -name '*spectranox*'
    list etc/xdg/autostart -maxdepth 1 -type f -name 'spectranox-*'
    list opt/spectranox-desktop -type f \( -name '*.sh' -o -name '*.py' -o -name 'spectranox-shell' \)
  ) | sed 's#^#/#' | LC_ALL=C sort -u
}
if [[ "$LIST_ONLY" == "1" ]]; then covered_files; exit 0; fi

PRIV="${KEYDIR}/guard-private.pem"
PUB="${KEYDIR}/guard-public.pem"
MANIFEST="${ROOT}/etc/spectranox/integrity-manifest.json"
SIG="${MANIFEST}.sig"

command -v openssl >/dev/null || { echo "ERROR: openssl required" >&2; exit 1; }
[[ -f "${LLM_DIR}/spectranox_guard.py" ]] || { echo "ERROR: ${LLM_DIR}/spectranox_guard.py not found" >&2; exit 1; }

mkdir -p "$KEYDIR"
chmod 700 "$KEYDIR" 2>/dev/null || true

# 1. The vendor key pair: made once, then reused for every image and update.
# A missing key is never replaced silently: an image signed with a new key is
# refused by every machine that trusts the old one. A new key is made only when
# the caller sets SPECTRANOX_NEW_VENDOR_KEY=yes (first set-up, throwaway tests).
if [[ ! -f "$PRIV" && "${SPECTRANOX_NEW_VENDOR_KEY:-}" != "yes" ]]; then
  echo "ERROR: vendor private key not found: ${PRIV}" >&2
  echo "  Restore guard-private.pem into ${KEYDIR} from your backup of the keys folder" >&2
  echo "  (C:\\SpectranoxOS-Build\\keys on the host) and run this again." >&2
  echo "  Only on the very first set-up, when no vendor key exists anywhere yet," >&2
  echo "  set SPECTRANOX_NEW_VENDOR_KEY=yes to create one." >&2
  exit 1
fi
if [[ ! -f "$PRIV" ]]; then
  echo "  [sign] creating the vendor Ed25519 key pair in ${KEYDIR}"
  openssl genpkey -algorithm ed25519 -out "$PRIV"
  chmod 600 "$PRIV"
  echo "  [sign] BACK UP ${PRIV}: it signs every image and update, and cannot be recreated."
fi
openssl pkey -in "$PRIV" -pubout -out "$PUB"

# 2. The image verifies with the public half of the key that signs it.
install -d "${ROOT}/etc/spectranox"
cp "$PUB" "${ROOT}/etc/spectranox/guard-public.pem"
chmod 0644 "${ROOT}/etc/spectranox/guard-public.pem"

# 3. The files to cover.
LIST_FILE="$(mktemp)"
CANON_FILE="$(mktemp)"
trap 'unlink "$LIST_FILE" 2>/dev/null; unlink "$CANON_FILE" 2>/dev/null; true' EXIT
covered_files > "$LIST_FILE"

COUNT="$(wc -l < "$LIST_FILE")"
if [[ "$COUNT" -lt 5 ]]; then
  echo "ERROR: only ${COUNT} files found to sign in ${ROOT:-/}; is the guard installed?" >&2
  exit 1
fi
echo "  [sign] hashing ${COUNT} files"

# 4. Build the manifest with the same code that will check it.
python3 - "$ROOT" "$LIST_FILE" "$MANIFEST" "$CANON_FILE" "$LLM_DIR" <<'PY'
import importlib.util, json, sys
from pathlib import Path
root, list_file, manifest_path, canon_path, llm = sys.argv[1:6]
spec = importlib.util.spec_from_file_location("spectranox_guard", str(Path(llm) / "spectranox_guard.py"))
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
rels = [l.strip() for l in Path(list_file).read_text(encoding="utf-8").splitlines() if l.strip()]
version = "1.0.0"
try:
    version = (Path(root or "/") / "etc/spectranox/version").read_text(encoding="utf-8").strip() or version
except OSError:
    pass
manifest = g.build_manifest(Path(root or "/"), rels, {"version": version})
if manifest.get("missing_at_build"):
    sys.exit("unreadable files: %s" % manifest["missing_at_build"])
Path(manifest_path).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
Path(canon_path).write_bytes(g.canonical_manifest_bytes(manifest))
PY

# 5. Sign exactly the bytes the checker will rebuild from the manifest.
openssl pkeyutl -sign -inkey "$PRIV" -rawin -in "$CANON_FILE" -out "$SIG"
chmod 0644 "$MANIFEST" "$SIG"

# 6. Prove it: the image must verify with what is now inside it.
python3 - "$ROOT" "$LLM_DIR" <<'PY'
import importlib.util, sys
from pathlib import Path
root = Path(sys.argv[1] or "/"); llm = Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("spectranox_guard", str(llm / "spectranox_guard.py"))
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
res = g.verify_integrity(root=root,
                         manifest_path=root / "etc/spectranox/integrity-manifest.json",
                         sig_path=root / "etc/spectranox/integrity-manifest.json.sig",
                         public_key_path=root / "etc/spectranox/guard-public.pem")
print("  [sign] check: %s (signature_ok=%s, files=%d, changed=%d, missing=%d)"
      % (res["reason"], res["signature_ok"], res["checked"], len(res["mismatches"]), len(res["missing"])))
sys.exit(0 if res["ok"] else 2)
PY

FPR="$(openssl pkey -pubin -in "$PUB" -outform DER | sha256sum | awk '{print $1}')"
echo "  [sign] manifest signed and verified. Vendor key fingerprint (SHA-256): ${FPR}"
