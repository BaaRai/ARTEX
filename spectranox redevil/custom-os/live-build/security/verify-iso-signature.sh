#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# verify-iso-signature.sh ISO [FINGERPRINT]
# -----------------------------------------------------------------------------
# Checks that an ISO is the vendor's image and has not been altered.
#
# FINGERPRINT is the SHA-256 fingerprint of the vendor key, obtained from the
# vendor directly (website, or the message that delivered the license key).
# The key file lying beside the ISO is NOT trusted on its own: a tampered copy
# can ship its own key, checksum and signature. Without a fingerprint this
# script only succeeds on the vendor's own machine, where the signing key's
# public half is in the key folder (default /build/keys).
#
# Exit status: 0 genuine, 2 wrong key or bad signature, 3 image altered,
#              4 no trusted fingerprint to compare with, 1 missing files.
# =============================================================================

ISO="${1:?usage: verify-iso-signature.sh ISO [FINGERPRINT]}"
WANT="${2:-${SPECTRANOX_KEY_FINGERPRINT:-}}"
KEYDIR="${GUARD_KEYDIR:-/build/keys}"
PUB="${ISO}.guard-public.pem"
SUM="${ISO}.sha512"
SIG="${ISO}.sha512.sig"

command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
for f in "$ISO" "$PUB" "$SUM" "$SIG"; do
  [[ -f "$f" ]] || { echo "MISSING: $f" >&2; exit 1; }
done

fingerprint() { openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | sha256sum | awk '{print $1}'; }
clean() { printf '%s' "$1" | tr -d ' :\r\n' | tr 'A-F' 'a-f'; }

HAVE="$(fingerprint "$PUB")"
[[ -n "$HAVE" ]] || { echo "FAIL - ${PUB} is not a public key" >&2; exit 2; }

echo "== 1. Is the key beside the image the vendor's key? =="
if [[ -n "$WANT" ]]; then
  SOURCE="the fingerprint you supplied"
  WANT="$(clean "$WANT")"
elif [[ -f "${KEYDIR}/guard-public.pem" ]]; then
  SOURCE="the vendor key in ${KEYDIR}"
  WANT="$(fingerprint "${KEYDIR}/guard-public.pem")"
else
  echo "  CANNOT TELL - no vendor fingerprint was given." >&2
  echo "  The key beside this image has the fingerprint:" >&2
  echo "      ${HAVE}" >&2
  echo "  Compare it with the fingerprint published at https://spectranox.in/securityos/verify, then run:" >&2
  echo "      $(basename "$0") $(basename "$ISO") <the published fingerprint>" >&2
  exit 4
fi
if [[ "$HAVE" != "$WANT" ]]; then
  echo "  FAIL - the key beside this image is NOT the vendor's key." >&2
  echo "      beside the image : ${HAVE}" >&2
  echo "      expected         : ${WANT}" >&2
  exit 2
fi
echo "  OK - it matches ${SOURCE}"

echo "== 2. Is the checksum signed by that key? =="
if openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$SUM" -sigfile "$SIG" 2>&1 \
     | grep -q "Signature Verified Successfully"; then
  echo "  OK - signed by the vendor key"
else
  echo "  FAIL - the signature does not match" >&2
  exit 2
fi

echo "== 3. Does the image match the signed checksum? (reads the whole ISO) =="
if ( cd "$(dirname "$ISO")" && sha512sum -c "$(basename "$SUM")" ); then
  echo "  OK - the image is unaltered"
else
  echo "  FAIL - the image does not match the signed checksum" >&2
  exit 3
fi

echo "GENUINE: an intact Spectranox Security OS image, signed by the vendor key ${HAVE}"
