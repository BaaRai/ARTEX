#!/bin/sh
# entrypoint-proxy.sh — PEP container entrypoint (non-root `pep`).
#
# 1. Boots the unified 3-plane supervisor (v2.2.0), which itself starts:
#      Plane 1: mitmdump + the scope-enforcement addon (:8080 — CA is
#               generated into $RHODAWK_PROXY_CA_DIR, private key 0600)
#      Plane 2: Scoped DNS forwarder (:${RHODAWK_PROXY_DNS_PORT:-53}, UDP+TCP)
#      Plane 3: Scoped SOCKS5 forwarder (:${RHODAWK_PROXY_SOCKS_PORT:-1080})
#    All three planes share ONE SHA-256 audit ledger via fcntl.flock, and
#    the supervisor verifies the scope manifest BEFORE binding any socket
#    (fail-closed exit 3) and exits non-zero the moment any plane dies.
# 2. Exports ONLY the public CA cert (0644) into $RHODAWK_PROXY_CA_PUB_DIR,
#    which the runner mounts read-only. The private key NEVER leaves
#    $RHODAWK_PROXY_CA_DIR (never mounted into rhodawk-runner).
set -eu

CA_DIR="${RHODAWK_PROXY_CA_DIR:-/var/lib/rhodawk-proxy/ca}"
CA_PUB_DIR="${RHODAWK_PROXY_CA_PUB_DIR:-/var/lib/rhodawk-proxy/ca-pub}"
LISTEN_HOST="${RHODAWK_PROXY_BIND_HOST:-0.0.0.0}"
LISTEN_PORT="${RHODAWK_PROXY_PORT:-8080}"
export RHODAWK_PROXY_BIND_HOST="${LISTEN_HOST}"
export RHODAWK_PROXY_PORT="${LISTEN_PORT}"
export RHODAWK_PROXY_DNS_PORT="${RHODAWK_PROXY_DNS_PORT:-53}"
export RHODAWK_PROXY_SOCKS_PORT="${RHODAWK_PROXY_SOCKS_PORT:-1080}"
export RHODAWK_PROXY_CA_DIR="${CA_DIR}"

mkdir -p "${CA_DIR}" "${CA_PUB_DIR}"

# Fail fast with an actionable message when the bind-mounted confdir is not
# writable by the (deliberately non-root) container user — otherwise mitmdump
# dies with bare PermissionError tracebacks on config.yaml / mitmproxy-ca.pem.
if ! ( : > "${CA_DIR}/.pep-write-probe" ) 2>/dev/null; then
    echo "[pep] FATAL: confdir ${CA_DIR} is NOT writable by uid=$(id -u) " \
         "gid=$(id -g) — the host-side bind-mount source must be chowned to " \
         "the container user (enclave.py does this automatically; for manual " \
         "docker compose runs see RHODAWK_PROXY_USER in .env.example). " \
         "Refusing to start (fail-closed)." >&2
    exit 1
fi
rm -f "${CA_DIR}/.pep-write-probe"

# Resolve the scope-enforcement addon from the INSTALLED package at runtime.
# Dockerfile.proxy pip-installs rhodawk into site-packages (and removes its
# build staging dir), so a hardcoded path would point at a file that does
# not exist in the image. `|| true` keeps the friendly fatal below reachable
# under set -e when the import itself fails.
ADDON_PATH="$(python3 -c 'import pathlib, rhodawk.proxy.addon as m; print(pathlib.Path(m.__file__).resolve())' || true)"
if [ -z "${ADDON_PATH}" ] || [ ! -f "${ADDON_PATH}" ]; then
    echo "[-] scope-proxy fatal: could not resolve rhodawk.proxy.addon script path" >&2
    exit 3
fi

# Wait (bounded) for the addon's BOOT audit entry, i.e. for mitmdump to be
# up; then keep exporting the public cert as it (re)appears.
#
# v2.3.4 QA (Batch 1-8, Issue 1 — curl rc=77 / CURLE_SSL_CACERT_BADFILE):
# the OLD loop had an unconditional `break` after the first sight of the
# source file, so a failed cp (or a HALF-WRITTEN cert still being serialized
# by mitmdump) silently ended the export and the runner mounted a missing /
# stale ca-pub dir forever. The loop now only terminates after BOTH copies
# verify as PEM (`grep "BEGIN CERTIFICATE"` on the source AND on the copied
# .tmp) — anything else retries on the next 1s tick. chmod 0644 + atomic
# `mv` are unchanged, and the PRIVATE key (mitmproxy-ca.pem) is still NEVER
# copied out of ca-priv/.
(
    i=0
    while [ "$i" -lt 60 ]; do
        if [ -f "${CA_DIR}/mitmproxy-ca-cert.pem" ] \
           && grep -q "BEGIN CERTIFICATE" "${CA_DIR}/mitmproxy-ca-cert.pem" \
           && cp "${CA_DIR}/mitmproxy-ca-cert.pem" \
                 "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp" 2>/dev/null \
           && [ -f "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp" ] \
           && grep -q "BEGIN CERTIFICATE" \
                 "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp"; then
            chmod 0644 "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp"
            mv "${CA_PUB_DIR}/mitmproxy-ca-cert.pem.tmp" \
               "${CA_PUB_DIR}/mitmproxy-ca-cert.pem"
            echo "[pep] public CA cert exported to ${CA_PUB_DIR}"
            break
        fi
        i=$((i + 1))
        sleep 1
    done
) &

# The 3-plane supervisor owns every plane's lifecycle: it verifies the
# manifest (exit 3), starts mitmdump with the addon above, runs the Scoped
# DNS + SOCKS5 planes, shares the ONE hash-chained audit ledger across all
# of them (fcntl.flock) and exits non-zero the moment any plane dies.
exec python3 -m rhodawk.proxy.supervisor
