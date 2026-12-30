#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# apply-on-demand-services.sh ROOT
# -----------------------------------------------------------------------------
# The AI engine, ARTEX and ARTEX's database start when they are first used, not
# at every start of the machine (owner, 2026-12-24).
#
# Measured on a real boot with one processor: while the desktop was trying to
# appear, the AI engine was looking for graphics cards (9 s), the database was
# starting and ARTEX was setting its database up (10 s). Many sessions never
# use any of the three.
#
#   AI engine   The engine's address (127.0.0.1:11434) is kept open by systemd
#               (spectranox-ai-door.socket). The first program that connects to
#               it (the spectranox command, the AI app, Ask AI in the browser,
#               ARTEX, the ollama command) makes systemd start the engine, which
#               listens one port further (11435), and passes the connection on.
#               No program has to know: they all keep using 11434.
#   ARTEX       Its menu entry and "artex-ctl open" already start it, and the
#               database with it. It is only no longer started at boot.
#   Database    PostgreSQL is started by ARTEX's unit (Wants=) and by Metasploit's
#               own "msfdb", as on Kali. It is only no longer started at boot.
#
# A locked-down machine (protocol lockdown / doomsday) keeps the engine off as
# before: its hold is a condition on ollama.service, which the door cannot get
# around; a program that knocks is then turned away at once.
#
# One service goes the other way: cron, which timed scans need, is kept started at boot.
#
# Run after everything that switches these services on (hooks 0300 and 0600,
# install-artex.sh): this takes their "start at boot" links away. It can be run
# any number of times.
# =============================================================================

ROOT="${1:-/}"
ROOT="${ROOT%/}"
SYSD="${ROOT}/etc/systemd/system"
DOOR_PORT=11434      # what every program uses
ENGINE_PORT=11435    # where the engine itself listens

taken=""
off_at_boot() {       # off_at_boot UNIT: no longer started by a target at boot
  local unit="$1" link
  for link in "${SYSD}"/*.target.wants/"${unit}"; do
    if [[ -L "$link" || -e "$link" ]]; then
      unlink "$link"
      taken="${taken} ${unit}"
    fi
  done
}

# ----------------------------------------------------------------------------- AI engine
if [[ -f "${SYSD}/ollama.service" ]]; then
  PROXY=""
  for p in /usr/lib/systemd/systemd-socket-proxyd /lib/systemd/systemd-socket-proxyd; do
    if [[ -x "${ROOT}${p}" ]]; then PROXY="$p"; break; fi
  done
  if [[ -z "$PROXY" ]]; then
    echo "  [on demand] AI engine: systemd-socket-proxyd is not in this system, so the engine keeps starting at boot"
  else
    mkdir -p "${SYSD}/ollama.service.d" "${SYSD}/sockets.target.wants" "${ROOT}/usr/local/libexec"
    cat > "${SYSD}/ollama.service.d/20-spectranox-on-demand.conf" <<EOF
# Installed by apply-on-demand-services.sh. The engine listens on ${ENGINE_PORT}; programs
# use ${DOOR_PORT}, which spectranox-ai-door.socket holds and passes on to here.
[Service]
Environment="OLLAMA_HOST=127.0.0.1:${ENGINE_PORT}"
EOF
    cat > "${SYSD}/spectranox-ai-door.socket" <<EOF
[Unit]
Description=Spectranox AI: the engine starts when it is first used

[Socket]
ListenStream=127.0.0.1:${DOOR_PORT}
# the engine is started once and stays; the door only passes connections on
Accept=no

[Install]
WantedBy=sockets.target
EOF
    cat > "${SYSD}/spectranox-ai-door.service" <<EOF
[Unit]
Description=Spectranox AI: passes connections on to the engine
Requires=ollama.service
After=ollama.service
# when the engine is stopped the door's helper goes too; the next knock starts both
BindsTo=ollama.service

[Service]
ExecStartPre=/usr/local/libexec/spectranox-ai-door-wait ${ENGINE_PORT}
ExecStart=${PROXY} 127.0.0.1:${ENGINE_PORT}
PrivateTmp=yes
NoNewPrivileges=yes
EOF
    cat > "${ROOT}/usr/local/libexec/spectranox-ai-door-wait" <<'EOF'
#!/bin/sh
# Waits until the AI engine answers on its own port, so that the first
# connection is not passed on to nothing. Gives up at once when the engine is
# not running at all (a locked-down machine keeps it off).
PORT="${1:-11435}"
LONGEST="${SPECTRANOX_AI_DOOR_LONGEST:-60}"
tries=0
while [ "$tries" -lt "$((LONGEST * 5))" ]; do
  if python3 -c "import socket,sys; s=socket.create_connection(('127.0.0.1', int(sys.argv[1])), 0.5); s.close()" "$PORT" 2>/dev/null; then
    exit 0
  fi
  case "$(systemctl is-active ollama.service 2>/dev/null)" in
    active|activating|reloading) ;;
    *) exit 1 ;;
  esac
  sleep 0.2
  tries=$((tries + 1))
done
exit 1
EOF
    chmod 0755 "${ROOT}/usr/local/libexec/spectranox-ai-door-wait"
    ln -sf /etc/systemd/system/spectranox-ai-door.socket "${SYSD}/sockets.target.wants/spectranox-ai-door.socket"
    off_at_boot ollama.service
    echo "  [on demand] AI engine: starts at the first connection to 127.0.0.1:${DOOR_PORT} (it listens on ${ENGINE_PORT} behind that)"
  fi
fi

# ----------------------------------------------------------------------------- ARTEX and its database
if [[ -f "${SYSD}/artex.service" ]]; then
  off_at_boot artex.service
  off_at_boot postgresql.service
  echo "  [on demand] ARTEX and its database: started by opening ARTEX (its menu entry, or 'artex-ctl open')"
fi

# ----------------------------------------------------------------------------- timed scans
# The opposite case. A timed scan ("scan this every night") is a line for cron, and it runs
# only while cron.service does. The package switches its service on when it is installed;
# where the system has cron and its service was left off, it is switched on here. A
# service an administrator has masked stays off.
for unit_dir in /usr/lib/systemd/system /lib/systemd/system; do
  if [[ -f "${ROOT}${unit_dir}/cron.service" ]]; then
    if [[ ! -e "${SYSD}/cron.service" && ! -L "${SYSD}/cron.service" \
          && ! -e "${SYSD}/multi-user.target.wants/cron.service" && ! -L "${SYSD}/multi-user.target.wants/cron.service" ]]; then
      mkdir -p "${SYSD}/multi-user.target.wants"
      ln -s "${unit_dir}/cron.service" "${SYSD}/multi-user.target.wants/cron.service"
      echo "  [on demand] timed scans: cron was installed but not started at boot; switched on"
    else
      echo "  [on demand] timed scans: cron starts at boot"
    fi
    break
  fi
done

if [[ -n "$taken" ]]; then
  echo "  [on demand] no longer started at boot:${taken}"
else
  echo "  [on demand] none of them was set to start at boot"
fi
