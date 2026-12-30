#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# apply-doomsday.sh ROOT [LLM_DIR] [LIVE_BUILD_DIR]
# -----------------------------------------------------------------------------
# Installs the Spectranox `protocol` superuser command into an unpacked OS root:
#   * the engine library and the `protocol` command (/usr/local/bin/protocol)
#   * /etc/spectranox/doomsday.json (default recovery/driver policy)
#   * a boot-time re-enforcer unit that re-applies a doomsday lockdown on every
#     boot *only while it is armed* (ConditionPathExists), ordered before any
#     networking so a card never comes up first, and after any other firewall
#     loader so that none of them wipes the drop-all
#   * a udev rule that, while a lockdown/doomsday is in force, brings down any
#     network interface that appears later (new or re-installed hardware), via a
#     systemd template unit — never a sandboxed udev RUN+= ip call
#   * a start-up unit that ends a lockdown which a restart interrupted: it puts
#     back the two things the system itself remembers across a restart (blocked
#     radios, NetworkManager's "networking off")
#   * a "Spectranox Root Terminal" launcher (the superuser terminal)
#
# It only INSTALLS these (inert) pieces. Nothing here cuts networking: the
# enforcer and the udev hook are no-ops until an operator runs `protocol
# doomsday` / `protocol lockdown`. Run before the guard signs the manifest
# (guard-root.sh) so these files are covered by the integrity manifest.
# =============================================================================

ROOT="${1:?usage: apply-doomsday.sh ROOT [LLM_DIR] [LIVE_BUILD_DIR]}"
ROOT="${ROOT%/}"
LLM_DIR="${2:-/workspace/llm}"
LB_DIR="${3:-/workspace/live-build}"

strip_cr() { sed 's/\r$//' "$1"; }
need() { [[ -f "$1" ]] || { echo "  [doomsday] ERROR: missing source file $1" >&2; exit 1; }; }

need "$LLM_DIR/spectranox_doomsday.py"
need "$LLM_DIR/spectranox-protocol.py"

echo "  [doomsday] installing into ${ROOT:-/}"
SYSD="${ROOT}/etc/systemd/system"
install -d "${ROOT}/usr/local/lib/spectranox" "${ROOT}/usr/local/bin" "${ROOT}/usr/bin" \
           "${ROOT}/etc/spectranox" "${ROOT}/etc/udev/rules.d" \
           "${ROOT}/usr/share/applications" \
           "$SYSD" "$SYSD/multi-user.target.wants"

# --- engine library + the command ------------------------------------------- #
strip_cr "$LLM_DIR/spectranox_doomsday.py"  > "${ROOT}/usr/local/lib/spectranox/spectranox_doomsday.py"
strip_cr "$LLM_DIR/spectranox-protocol.py"  > "${ROOT}/usr/local/bin/protocol"
chmod 0644 "${ROOT}/usr/local/lib/spectranox/spectranox_doomsday.py"
chmod 0755 "${ROOT}/usr/local/bin/protocol"
ln -sf /usr/local/bin/protocol "${ROOT}/usr/bin/protocol"

# --- default policy (written only if absent, so a vendor master code survives
#     a rebuild if it was added to the image by hand) --------------------------- #
if [[ ! -f "${ROOT}/etc/spectranox/doomsday.json" ]]; then
  cat > "${ROOT}/etc/spectranox/doomsday.json" <<'EOF'
{
  "recovery": true,
  "vendor_recovery_sha256": "",
  "delete_driver_files": true,
  "backup_driver_files": true
}
EOF
  chmod 0644 "${ROOT}/etc/spectranox/doomsday.json"
fi

# --- boot-time re-enforcer (no-op unless /etc/spectranox/doomsday.armed) ----- #
# Ordered before all networking (the search confirmed: DefaultDependencies=no +
# Before/Wants network-pre.target, plus an explicit Before on the managers since
# not all of them order after network-pre.target), and after the other firewall
# loaders: nftables.service starts with `flush ruleset`, which would otherwise
# remove the drop-all again if it ran second. An After= on a unit that is not
# installed is ignored.
cat > "$SYSD/spectranox-doomsday-enforce.service" <<'EOF'
[Unit]
Description=Spectranox doomsday lockdown re-enforcer (no-op unless armed)
DefaultDependencies=no
After=local-fs.target systemd-remount-fs.service nftables.service netfilter-persistent.service firewalld.service ufw.service
Wants=network-pre.target
Before=network-pre.target network.target NetworkManager.service networking.service systemd-networkd.service wpa_supplicant.service ModemManager.service bluetooth.service shutdown.target
Conflicts=shutdown.target
RequiresMountsFor=/etc /var /run
ConditionPathExists=/etc/spectranox/doomsday.armed

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/protocol enforce
# Long enough for the rare start that has to delete the drivers of a newly
# installed kernel and rebuild the start-up image.
TimeoutStartSec=900

[Install]
WantedBy=multi-user.target
EOF
ln -sf ../spectranox-doomsday-enforce.service \
   "$SYSD/multi-user.target.wants/spectranox-doomsday-enforce.service"

# --- udev-triggered per-interface bring-down (new / re-installed hardware) --- #
# A net interface that appears while a lockdown or doomsday is in force is downed
# by this templated unit. It is pulled in through SYSTEMD_WANTS (runs outside the
# udev sandbox, which forbids `ip` in RUN+=), and does nothing otherwise.
#
# The rule names the template WITHOUT an instance. systemd then fills in the
# device's sysfs path, escaped by systemd itself (systemd.device(5)), so an
# interface name with characters a unit name cannot hold still gets its unit.
# %f is that path again; `protocol netdown` takes the interface name from its end.
cat > "$SYSD/spectranox-doomsday-netdown@.service" <<'EOF'
[Unit]
Description=Spectranox doomsday: bring down the network interface at %f
DefaultDependencies=no
ConditionPathExists=|/etc/spectranox/doomsday.armed
ConditionPathExists=|/run/spectranox/doomsday.locked

[Service]
Type=oneshot
ExecStart=/usr/local/bin/protocol netdown %f
EOF

cat > "${ROOT}/etc/udev/rules.d/90-spectranox-doomsday.rules" <<'EOF'
# While a Spectranox lockdown/doomsday is in force, bring down every network
# interface that appears (so newly-installed or re-plugged hardware stays dead).
# The unit's own ConditionPathExists makes this a no-op on a normal boot.
ACTION=="add", SUBSYSTEM=="net", KERNEL!="lo", TAG+="systemd", ENV{SYSTEMD_WANTS}+="spectranox-doomsday-netdown@.service"
EOF

# --- a lockdown ends with a restart: put back what the system remembers ------ #
# The firewall table and the stopped services are back by themselves after a
# restart. Blocked radios (systemd-rfkill) and NetworkManager's "networking off"
# are remembered, so this unit restores them to what they were before the
# lockdown. It runs only when a lockdown was in force at the last shutdown.
cat > "$SYSD/spectranox-lockdown-clear.service" <<'EOF'
[Unit]
Description=Spectranox: end a lockdown that a restart interrupted
After=NetworkManager.service systemd-rfkill.socket spectranox-doomsday-enforce.service
ConditionPathExists=/var/lib/spectranox/doomsday/lockdown.json

[Service]
Type=oneshot
ExecStart=/usr/local/bin/protocol lockdown-clear

[Install]
WantedBy=multi-user.target
EOF
ln -sf ../spectranox-lockdown-clear.service \
   "$SYSD/multi-user.target.wants/spectranox-lockdown-clear.service"

# --- the superuser terminal the operator types `protocol ...` into ----------- #
cat > "${ROOT}/usr/share/applications/spectranox-root-terminal.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Spectranox Root Terminal
GenericName=Superuser Terminal
Comment=A root (superuser) terminal — e.g. `protocol lockdown`, `protocol doomsday`
Exec=xfce4-terminal --title="Spectranox Root Terminal (superuser)" --command="bash -lc 'sudo -i || exec bash'"
Icon=spectranox-shield
Terminal=false
Categories=System;Security;X-AIToolsFrameworks;X-SkillsUprise;
Keywords=root;sudo;superuser;terminal;protocol;lockdown;doomsday;
EOF

echo "  [doomsday] installed: /usr/local/bin/protocol, boot re-enforcer, udev hook, lockdown clear-up, root terminal"
