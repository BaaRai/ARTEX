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

if [ -n "${ARTEX_OPENCODE_ACCOUNT_ID:-}" ]; then
	if command -v python3 >/dev/null 2>&1; then
		if python3 -c '
import os
import sqlite3
import sys
required = ("ARTEX_OPENCODE_ACCOUNT_ID", "ARTEX_OPENCODE_ACCOUNT_EMAIL", "ARTEX_OPENCODE_ACCOUNT_URL", "ARTEX_OPENCODE_ACCESS_TOKEN", "ARTEX_OPENCODE_REFRESH_TOKEN", "ARTEX_OPENCODE_TOKEN_EXPIRY", "ARTEX_OPENCODE_TIME_CREATED", "ARTEX_OPENCODE_TIME_UPDATED")
missing = [k for k in required if not os.environ.get(k)]
if missing:
    print("[opencode] incomplete account bootstrap, skipping: " + ", ".join(missing), file=sys.stderr)
    sys.exit(2)
p = os.path.expanduser("~/.local/share/opencode/opencode.db")
os.makedirs(os.path.dirname(p), exist_ok=True)
c = sqlite3.connect(p, timeout=10)
aid = os.environ["ARTEX_OPENCODE_ACCOUNT_ID"]
c.execute("INSERT INTO account(id,email,url,access_token,refresh_token,token_expiry,time_created,time_updated) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET email=excluded.email,url=excluded.url,access_token=excluded.access_token,refresh_token=excluded.refresh_token,token_expiry=excluded.token_expiry,time_created=excluded.time_created,time_updated=excluded.time_updated", (aid, os.environ["ARTEX_OPENCODE_ACCOUNT_EMAIL"], os.environ["ARTEX_OPENCODE_ACCOUNT_URL"], os.environ["ARTEX_OPENCODE_ACCESS_TOKEN"], os.environ["ARTEX_OPENCODE_REFRESH_TOKEN"], int(os.environ["ARTEX_OPENCODE_TOKEN_EXPIRY"]), int(os.environ["ARTEX_OPENCODE_TIME_CREATED"]), int(os.environ["ARTEX_OPENCODE_TIME_UPDATED"])))
c.execute("INSERT INTO account_state(id,active_account_id,active_org_id) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET active_account_id=excluded.active_account_id,active_org_id=excluded.active_org_id", (aid, os.environ.get("ARTEX_OPENCODE_ACTIVE_ORG_ID", "")))
c.commit()
c.close()
'; then
			opencode models --pure >/dev/null 2>&1 || true
		fi
	else
		echo "[opencode] python3 not found; skipping account bootstrap" >&2
	fi
fi

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] executable $BIN not found" >&2; exit 1; }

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
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
