#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# sign-iso.sh ISO [KEYDIR]
# -----------------------------------------------------------------------------
# Signs a finished ISO with the vendor key so that anyone can check that it is
# the vendor's image and has not been altered. Ed25519 signs a whole message at
# once, so the 12 GB ISO is not signed directly: its SHA-512 checksum file is.
#
#   <ISO>.sha512              checksum of the ISO
#   <ISO>.sha512.sig          vendor signature over that checksum file
#   <ISO>.guard-public.pem    the vendor public key (a convenience copy)
#   <ISO>.VERIFY.txt          instructions for the person checking
#
# A signature only proves something if the checker knows the vendor's key from
# somewhere other than the download. So this prints the key FINGERPRINT: publish
# it where your students already trust you (your website, the email or message
# that delivers the key). The check compares against that fingerprint.
# =============================================================================

ISO="${1:?usage: sign-iso.sh ISO [KEYDIR]}"
KEYDIR="${2:-/build/keys}"
PRIV="${KEYDIR}/guard-private.pem"
PUB="${KEYDIR}/guard-public.pem"

command -v openssl >/dev/null || { echo "ERROR: openssl required" >&2; exit 1; }
[[ -f "$ISO" ]] || { echo "ERROR: ISO not found: $ISO" >&2; exit 1; }
[[ -f "$PRIV" ]] || { echo "ERROR: vendor key not found: $PRIV. Restore guard-private.pem into ${KEYDIR} from your backup of the keys folder; only on the very first set-up, when no vendor key exists anywhere yet, run the build with SPECTRANOX_NEW_VENDOR_KEY=yes to create one." >&2; exit 1; }
openssl pkey -in "$PRIV" -pubout -out "$PUB"

NAME="$(basename "$ISO")"
DIR="$(dirname "$ISO")"
echo "[sign-iso] computing the SHA-512 of ${NAME} (reads the whole ISO)"
( cd "$DIR" && sha512sum "$NAME" > "${NAME}.sha512" )

echo "[sign-iso] signing the checksum with the vendor key"
openssl pkeyutl -sign -inkey "$PRIV" -rawin -in "${ISO}.sha512" -out "${ISO}.sha512.sig"
cp "$PUB" "${ISO}.guard-public.pem"

FPR="$(openssl pkey -pubin -in "$PUB" -outform DER | sha256sum | awk '{print $1}')"
# The page that publishes the fingerprint (verify_url in guard.json).
VERIFY_URL="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("verify_url") or "")' \
  "$(dirname "$0")/guard.json" 2>/dev/null || true)"
VERIFY_URL="${VERIFY_URL:-https://spectranox.in/securityos/verify}"
printf '%s\n' "$FPR" > "${KEYDIR}/guard-public.fingerprint"

cat > "${ISO}.VERIFY.txt" <<EOF
Spectranox Security OS - check that this image is genuine and unaltered
======================================================================
You need openssl and sha512sum, and these files in one folder:
  ${NAME}
  ${NAME}.sha512
  ${NAME}.sha512.sig
  ${NAME}.guard-public.pem

You also need the vendor key FINGERPRINT (64 letters and digits). It is
published at
  ${VERIFY_URL}
Take it from that page, typed into your browser yourself - never from a file or
a link that came with this download. A copy that has been tampered with can
carry its own key; only the fingerprint tells them apart.

1. The key beside the image must be the vendor's key. This prints its
   fingerprint; it must equal the published one:
     openssl pkey -pubin -in ${NAME}.guard-public.pem -outform DER | sha256sum

2. The checksum must be signed by that key:
     openssl pkeyutl -verify -pubin -inkey ${NAME}.guard-public.pem \\
       -rawin -in ${NAME}.sha512 -sigfile ${NAME}.sha512.sig
   Expect: Signature Verified Successfully

3. The image must match the signed checksum:
     sha512sum -c ${NAME}.sha512
   Expect: ${NAME}: OK

If any step fails, this is not a genuine, intact Spectranox Security OS image.
The script verify-iso-signature.sh does the three steps:
     verify-iso-signature.sh ${NAME} <the published fingerprint>
EOF

echo "[sign-iso] done:"
echo "   ${ISO}.sha512.sig"
echo "   ${ISO}.guard-public.pem"
echo "   ${ISO}.VERIFY.txt"
echo "[sign-iso] vendor key fingerprint (publish it at ${VERIFY_URL}):"
echo "   ${FPR}"
