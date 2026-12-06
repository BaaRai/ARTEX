#!/bin/sh
# ARTEX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >artex.log 2>&1 &   run persistently in the background
#   ./start.sh -addr :9000           extra arguments are passed through to artex as-is
#
# It does exactly one thing: run artex and, once the process exits, decide by exit code whether to relaunch it.
#
#   0      user stopped normally  -> exit the loop
#   other  crash               -> rerun after backoff (1→2→4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] executable $BIN not found" >&2; exit 1; }

# --- Trust-store wiring for the recording proxy's MITM CA ---------------------
# Worker shells already receive per-process CA/proxy env (agent/worker.go); this
# extends the same trust to every other process inheriting from start.sh
# (ad-hoc shells, the shared browser MCP, Go-internal TLS clients). The CA file
# appears once traffic recording has run at least once.
#
# curl/python/git/Go treat these variables as REPLACEMENT trust stores, so the
# replacement stores must be the system bundle WITH the MITM CA appended (direct
# egress such as LLM API calls keeps trusting public roots). Node's
# NODE_EXTRA_CA_CERTS appends to its default store, so the bare CA is enough.
MITM_CA="/app/data/traffic/_ca/mitmproxy-ca-cert.pem"
if [ -f "$MITM_CA" ]; then
	MERGED_CA="/app/data/traffic/_ca/full-ca-bundle.pem"
	SYSTEM_BUNDLE="/etc/ssl/certs/ca-certificates.crt"
	if [ -f "$SYSTEM_BUNDLE" ]; then
		cat "$SYSTEM_BUNDLE" "$MITM_CA" > "$MERGED_CA"
	else
		cp "$MITM_CA" "$MERGED_CA"
	fi
	export SSL_CERT_FILE="$MERGED_CA"
	export CURL_CA_BUNDLE="$MERGED_CA"
	export REQUESTS_CA_BUNDLE="$MERGED_CA"
	export GIT_SSL_CAINFO="$MERGED_CA"
	export NODE_EXTRA_CA_CERTS="$MITM_CA"
fi

# --- Agent-isolation permission prep (root container over bind mounts) -----------
# The startup isolation self-test (server/isolation.go) refuses to start when the
# executor (the uid agents run as) could write under skills/ or plant entries in
# the data/, keys/ or config roots. On Windows/Docker Desktop those bind mounts
# present every entry as root-owned 0777, which fails the check even though
# chmod/chown DO take effect on the mounts. Normalize before the first launch:
# drop all other-write bits under skills/ (preserving exec bits on scripts) and
# make the data/ and keys/ roots non-creatable by non-root. The server manages
# per-file modes itself afterwards (secret.key, jwt.key, mitmproxy-ca.pem are
# written 0600; task run dirs are group-shared with the executor by design).
if [ "$(id -u)" = "0" ]; then
	for d in /app/data /app/keys /app/skills; do
		[ -d "$d" ] || continue
		chown 0:0 "$d" 2>/dev/null || true
		chmod 0755 "$d" 2>/dev/null || true
	done
	# Subtrees shared with the executor uid (capture payloads, sidecar
	# egress audit): group-writeable for artex-exec, not world-writable
	# (audit M1). The panel stays root — isolation drops privileges per agent.
	for d in /app/data/payloads /app/data/egress-audit; do
		[ -d "$d" ] || continue
		chown 0:"$(id -g artex-exec 2>/dev/null || echo 0)" "$d" 2>/dev/null || true
		chmod 0770 "$d" 2>/dev/null || true
	done
	if [ -d /app/skills ]; then
		find /app/skills -type d -exec chown 0:0 {} + -exec chmod 0755 {} + 2>/dev/null || true
		find /app/skills -type f -perm /111 -exec chown 0:0 {} + -exec chmod 0755 {} + 2>/dev/null || true
		find /app/skills -type f ! -perm /111 -exec chown 0:0 {} + -exec chmod 0644 {} + 2>/dev/null || true
	fi
	if [ -f /app/data/traffic/_ca/mitmproxy-ca.pem ]; then
		chmod 0600 /app/data/traffic/_ca/mitmproxy-ca.pem 2>/dev/null || true
	fi
fi

MAX_DELAY=60

child=0
stopping=0

# Forward stop signals to artex itself.
#
# Under Docker this is required: docker stop sends SIGTERM only to PID 1 (this script),
# never to the child. Without forwarding, artex never sees the signal and cannot shut down gracefully; after 10 seconds it gets
# hard-killed by SIGKILL and any running task is cut off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	# A stop that arrived after the last check (e.g. during the backoff below) must not start artex again.
	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is still shutting down gracefully;
	# wait must be called once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] exited normally"
			exit 0
			;;
		*)
			echo "[artex] abnormal exit (code=$code), restarting in ${delay}s" >&2
			# Sleep in the background and wait on it: a trap runs only after a foreground command
			# returns, but it interrupts wait at once, and forward() kills the sleep. A stop during
			# the backoff (up to 60 seconds, past docker stop's 10-second grace period) then exits now.
			sleep "$delay" &
			child=$!
			wait "$child"
			child=0
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
