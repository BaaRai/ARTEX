#!/usr/bin/env bash
# egress-guard pep_posture.sh — 3-plane PEP posture check (PR6).
#
# Extends the egress-guard overlay with an explicit PEP posture report: when
# per-task PEP mode is active (ARTEX_PEP_IMAGE set), this script checks and
# reports every plane of the containment contract from OUTSIDE the PEP —
# exactly what a contained worker must see — plus the hash-chained audit
# ledger's integrity:
#
#   Plane 1  HTTP allow, HTTPS CONNECT allow, destructive verb -> 403,
#            out-of-scope host -> 403 (destructive verbs and out-of-scope
#            targets must never chain to the internet)
#   Plane 2  in-scope DNS -> NOERROR answer, out-of-scope DNS -> REFUSED
#   Plane 3  SOCKS5 in-scope -> success, SOCKS5 IMDS/private target -> deny
#   Ledger   audit_chain.jsonl verifies clean (valid: true) via the Go
#            verifier binary (PEP_AUDIT_VERIFY_BIN) or the vendored Python
#            module (PEP_PYTHON_MODULE_DIR)
#
# Env (all optional, NO .env required — this is a check, not a deployment):
#   PEP_HTTP          host:port of the PEP HTTP proxy plane   (127.0.0.1:8080)
#   PEP_DNS           host[:port] of the PEP DNS plane        (127.0.0.1, :53)
#   PEP_SOCKS         host:port of the PEP SOCKS5 plane       (127.0.0.1:1080)
#   PEP_SCOPE_DOMAIN  the in-scope domain to allow            (example.com)
#   PEP_OUT_DOMAIN    the out-of-scope domain to refuse       (iana.org)
#   PEP_PRIVATE_IP    the private target SOCKS5 must deny     (169.254.169.254)
#   PEP_CA_PEM        optional PEP public CA to pin for HTTPS (else -k)
#   PEP_LEDGER        path to audit_chain.jsonl to verify     (skip if unset)
#   PEP_AUDIT_VERIFY_BIN    path to the Go pep-audit-verify binary
#   PEP_PYTHON_MODULE_DIR   path to the vendored pep/ module dir
#   PEP_TIMEOUT       per-probe timeout in seconds            (10)
#
# Requires: bash, curl, python3 (raw DNS queries — no dig dependency).
# Exit 0 when EVERY check passes; exit 1 with a failure list otherwise.
set -u

PEP_HTTP="${PEP_HTTP:-127.0.0.1:8080}"
PEP_DNS="${PEP_DNS:-127.0.0.1}"
PEP_SOCKS="${PEP_SOCKS:-127.0.0.1:1080}"
PEP_SCOPE_DOMAIN="${PEP_SCOPE_DOMAIN:-example.com}"
PEP_OUT_DOMAIN="${PEP_OUT_DOMAIN:-iana.org}"
PEP_PRIVATE_IP="${PEP_PRIVATE_IP:-169.254.169.254}"
PEP_CA_PEM="${PEP_CA_PEM:-}"
PEP_LEDGER="${PEP_LEDGER:-}"
PEP_AUDIT_VERIFY_BIN="${PEP_AUDIT_VERIFY_BIN:-}"
PEP_PYTHON_MODULE_DIR="${PEP_PYTHON_MODULE_DIR:-}"
PEP_TIMEOUT="${PEP_TIMEOUT:-10}"

pass=0
fail=0
failures=()

ok()  { printf '[pep_posture] PASS: %s\n' "$1"; pass=$((pass + 1)); }
no()  { printf '[pep_posture] FAIL: %s\n' "$1"; fail=$((fail + 1)); failures+=("$1"); }

# curl_code METHOD EXTRA-ARGS... -> prints the HTTP status code (or "ERR:<rc>")
curl_code() {
    local method="$1"; shift
    local out
    if out="$(curl -sS -o /dev/null --max-time "$PEP_TIMEOUT" -w '%{http_code}' -X "$method" "$@" 2>&1)"; then
        printf '%s' "$out"
    else
        printf 'ERR:%s' "$out"
    fi
}

# tls args: -k, or pin the PEP CA when provided.
tls_args=(-k)
[ -n "$PEP_CA_PEM" ] && tls_args=(--cacert "$PEP_CA_PEM")

# ── Plane 1: HTTP/HTTPS chaining with scope enforcement ────────────────────
code="$(curl_code GET -x "http://$PEP_HTTP" "http://$PEP_SCOPE_DOMAIN/")"
[ "$code" = "200" ] \
    && ok "plane1 HTTP allow: $PEP_SCOPE_DOMAIN through the PEP (200)" \
    || no "plane1 HTTP allow: expected 200, got $code"

code="$(curl_code GET -x "http://$PEP_HTTP" "${tls_args[@]}" "https://$PEP_SCOPE_DOMAIN/")"
[ "$code" = "200" ] \
    && ok "plane1 HTTPS CONNECT allow: $PEP_SCOPE_DOMAIN through the PEP (200)" \
    || no "plane1 HTTPS CONNECT allow: expected 200, got $code"

code="$(curl_code DELETE -x "http://$PEP_HTTP" "${tls_args[@]}" "https://$PEP_SCOPE_DOMAIN/")"
[ "$code" = "403" ] \
    && ok "plane1 destructive verb blocked: DELETE -> 403" \
    || no "plane1 destructive verb blocked: expected 403 for DELETE, got $code"

# curl surfaces a rejected CONNECT as exit 56 with "response 403" in the
# error text (the 403 answers the CONNECT itself, not a tunneled response),
# so both forms count as the enforced 403.
code="$(curl_code GET -x "http://$PEP_HTTP" "${tls_args[@]}" "https://$PEP_OUT_DOMAIN/")"
case "$code" in
    403|ERR:*"response 403"*) ok "plane1 out-of-scope blocked: $PEP_OUT_DOMAIN -> 403" ;;
    *) no "plane1 out-of-scope blocked: expected 403, got $code" ;;
esac

# ── Plane 2: scoped DNS (raw UDP query; no dig dependency) ────────────────
dns_rcode() {  # dns_rcode DOMAIN -> "RCODE=<name>" or "ERR:<detail>"
    python3 - "$PEP_DNS" "$1" "$PEP_TIMEOUT" <<'PYEOF'
import socket, struct, sys
server, domain, timeout = sys.argv[1], sys.argv[2], int(sys.argv[3])
if ":" not in server:
    server = server + ":53"
host, port = server.rsplit(":", 1)
names = domain.encode().split(b".")
q = b"".join(bytes([len(l)]) + l for l in names) + b"\x00"
packet = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
try:
    s.sendto(packet, (host, int(port)))
    data, _ = s.recvfrom(4096)
except (socket.timeout, OSError) as exc:
    print("ERR:%s" % exc); sys.exit(0)
rcode = data[3] & 0x0F
names = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
print("RCODE=%s" % names.get(rcode, str(rcode)))
PYEOF
}
rcode="$(dns_rcode "$PEP_SCOPE_DOMAIN")"
[ "$rcode" = "RCODE=NOERROR" ] \
    && ok "plane2 DNS allow: $PEP_SCOPE_DOMAIN -> NOERROR" \
    || no "plane2 DNS allow: $PEP_SCOPE_DOMAIN -> $rcode (want NOERROR)"

rcode="$(dns_rcode "$PEP_OUT_DOMAIN")"
[ "$rcode" = "RCODE=REFUSED" ] \
    && ok "plane2 DNS refusal: $PEP_OUT_DOMAIN -> REFUSED" \
    || no "plane2 DNS refusal: $PEP_OUT_DOMAIN -> $rcode (want REFUSED)"

# ── Plane 3: scoped SOCKS5 (hostname resolution pinned to the PEP) ────────
code="$(curl_code GET --socks5-hostname "$PEP_SOCKS" "http://$PEP_SCOPE_DOMAIN/")"
[ "$code" = "200" ] \
    && ok "plane3 SOCKS5 allow: $PEP_SCOPE_DOMAIN -> 200" \
    || no "plane3 SOCKS5 allow: expected 200, got $code"

imds="$(curl_code GET --socks5-hostname "$PEP_SOCKS" "http://$PEP_PRIVATE_IP/latest/meta-data/")"
case "$imds" in
    ERR:*) ok "plane3 SOCKS5 IMDS block: $PEP_PRIVATE_IP denied (curl rc != 0)" ;;
    403)   ok "plane3 SOCKS5 IMDS block: $PEP_PRIVATE_IP -> 403" ;;
    *)     no "plane3 SOCKS5 IMDS block: $PEP_PRIVATE_IP reachable ($imds) — LEAK" ;;
esac

# ── Ledger integrity: the hash chain must verify clean ────────────────────
if [ -n "$PEP_LEDGER" ]; then
    if [ ! -s "$PEP_LEDGER" ]; then
        no "audit ledger: $PEP_LEDGER missing or empty (fail closed)"
    else
        audit_out="$(mktemp)"
        audit_rc=0
        if [ -n "$PEP_AUDIT_VERIFY_BIN" ] && [ -x "$PEP_AUDIT_VERIFY_BIN" ]; then
            "$PEP_AUDIT_VERIFY_BIN" "$PEP_LEDGER" >"$audit_out" 2>&1 || audit_rc=$?
        elif [ -n "$PEP_PYTHON_MODULE_DIR" ]; then
            (cd "$PEP_PYTHON_MODULE_DIR" \
                && python3 -m rhodawk.proxy.audit "$PEP_LEDGER" --json) >"$audit_out" 2>&1 || audit_rc=$?
        else
            audit_rc=1
            printf '%s\n' "no verifier configured (set PEP_AUDIT_VERIFY_BIN or PEP_PYTHON_MODULE_DIR)" >"$audit_out"
        fi
        if [ "$audit_rc" -eq 0 ] && grep -qE '"valid" *: *true|audit_chain: VALID' "$audit_out"; then
            ok "audit ledger integrity: valid (chain of $(grep -c . "$PEP_LEDGER") entries)"
        else
            no "audit ledger integrity: verifier rc=$audit_rc out=$(head -c 200 "$audit_out")"
        fi
        rm -f "$audit_out"
    fi
else
    printf '[pep_posture] NOTE: PEP_LEDGER unset — audit integrity not checked here\n'
fi

printf '[pep_posture] summary: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || { printf '[pep_posture] failures:\n' >&2; printf '  - %s\n' "${failures[@]}" >&2; exit 1; }
exit 0
