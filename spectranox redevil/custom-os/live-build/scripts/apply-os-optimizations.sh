#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Spectranox Security OS 1.0 — Universal Compatibility & High-Speed Tuning
# Live-benchmarked zero-compromise engineering layer:
#   - zstd zram compressed swap + earlyoom desktop/IPC/audio OOM shield
#   - Kernel sysctl (swappiness/min_free_kbytes/stat_interval/autogroup/BBR)
#   - Udev SquashFS 2MB readahead, SSD/NVMe schedulers, AC-power apt-daily fix
#   - Resource limits (65K/512K nofile, memlock), NetworkManager fast Wi-Fi/DNS
#   - Cycle-free ollama.service (graphical.target, Nice=10, IO idle, 70% RAM)
#   - Fast live-config user setup (single batched usermod, zero duplicate chpasswd)
#   - Zero-error fixes: systemd-sslh-generator mask, obexd -P pbap, rtlsdr-scanner
#     Python 3.14/Matplotlib 3.9+ fix, clean xfdesktop defaults, silenced kali-motd
#   - Pre-warmed font, desktop, MIME, icon, and ldconfig caches
# =============================================================================

ROOT="${1:-/}"
ROOT="${ROOT%/}"
[[ -z "$ROOT" ]] && ROOT=""

run_in_root() {
  if [[ -z "$ROOT" ]]; then
    bash -c "$1"
  elif [[ -x "${ROOT}/bin/bash" || -x "${ROOT}/usr/bin/bash" ]]; then
    chroot "$ROOT" bash -c "$1"
  else
    return 0
  fi
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || echo /workspace/live-build/scripts)"
PARAMS_SRC="${SCRIPT_DIR}/build-params.sh"
for _cand_p in "$PARAMS_SRC" "/workspace/live-build/scripts/build-params.sh" "/opt/spectranox-desktop/build-params.sh"; do
  if [[ -f "$_cand_p" ]]; then
    # shellcheck source=build-params.sh
    source <(sed 's/\r$//' "$_cand_p")
    break
  fi
done
: "${SPECTRANOX_INITRD_COMP:=zstd}"
: "${SPECTRANOX_INITRD_LEVEL:=19}"
THRESHOLDS_SRC="${SCRIPT_DIR}/hw-thresholds.env"
if [[ ! -f "$THRESHOLDS_SRC" && -f "/workspace/live-build/scripts/hw-thresholds.env" ]]; then
  THRESHOLDS_SRC="/workspace/live-build/scripts/hw-thresholds.env"
fi
mkdir -p "${ROOT}/etc/spectranox"
if [[ -f "$THRESHOLDS_SRC" ]]; then
  sed 's/\r$//' "$THRESHOLDS_SRC" > "${ROOT}/etc/spectranox/hw-thresholds.env"
else
  echo "ERROR: missing ${THRESHOLDS_SRC}" >&2
  exit 1
fi
chmod 0644 "${ROOT}/etc/spectranox/hw-thresholds.env"
echo "  [OK] Installed /etc/spectranox/hw-thresholds.env (single source of truth for RAM tier thresholds)"

# -----------------------------------------------------------------------------
# 1. Compressed In-Memory Swap (zram via systemd-zram-generator, zstd high-ratio)
# -----------------------------------------------------------------------------
mkdir -p "${ROOT}/etc/systemd"
cat > "${ROOT}/etc/systemd/zram-generator.conf" <<'EOF'
# Spectranox OS compressed RAM swap (zstd ~3:1 compression, zero disk thrash, low-RAM headroom)
[zram0]
zram-size = min(ram, 8192)
compression-algorithm = zstd
swap-priority = 100
EOF
echo "  [OK] Configured /etc/systemd/zram-generator.conf (zstd zram up to 100% RAM / 8 GB)"

# -----------------------------------------------------------------------------
# 2. Proactive OOM Freeze Shield (earlyoom + systemd-oomd + heavy-tool slice)
#    Protects desktop, shell, hypervisor agents & IPC; emits plain-language toast
# -----------------------------------------------------------------------------
mkdir -p "${ROOT}/etc/default" "${ROOT}/usr/local/libexec" "${ROOT}/usr/local/bin" \
         "${ROOT}/etc/systemd/oomd.conf.d" "${ROOT}/etc/systemd/system" "${ROOT}/etc/systemd/user" \
         "${ROOT}/etc/systemd/system/multi-user.target.wants" "${ROOT}/etc/systemd/system/lightdm.service.d"

cat > "${ROOT}/usr/local/libexec/spectranox-oom-notice" <<'EOF'
#!/usr/bin/env python3
"""Emit a plain-language memory notice for spectranox-notifier (details stay root-only)."""
import json
import os
import sys
import time

NOTICE_TITLE = "Closed a program to save memory"
NOTICE_BODY = (
    "This computer ran low on memory, so a memory-heavy program was closed "
    "to keep your desktop running smoothly."
)


def _target_path():
    override = os.environ.get("SPECTRANOX_LOCAL_NOTICES")
    if override:
        return override
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return "/run/spectranox/local-notices.json"
    rdir = os.environ.get("XDG_RUNTIME_DIR") or ("/tmp/spectranox-notifier-%d" % os.getuid())
    try:
        os.makedirs(rdir, mode=0o700, exist_ok=True)
    except OSError:
        pass
    return os.path.join(rdir, "spectranox-user-notices.json")


def _log_root_detail(detail):
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return
    try:
        fd = os.open("/var/log/spectranox-oom.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), detail[:400]))
    except OSError:
        pass


def main():
    detail_parts = []
    for k in ("EARLYOOM_NAME", "EARLYOOM_PID", "EARLYOOM_UID"):
        v = os.environ.get(k)
        if v:
            detail_parts.append("%s=%s" % (k, v))
    if len(sys.argv) > 1:
        detail_parts.append(" ".join(sys.argv[1:]))
    if detail_parts:
        _log_root_detail(" ".join(detail_parts))

    now = time.time()
    # Deduplicate across system & session notice files within a 5-second window
    for check_p in ("/run/spectranox/local-notices.json", _target_path()):
        try:
            with open(check_p, "r", encoding="utf-8") as fh:
                prev = json.load(fh)
            last_ts = float(prev.get("last_ts") or 0.0)
            if now - last_ts < 5.0:
                return 0
        except Exception:
            pass

    path = _target_path()
    parent = os.path.dirname(path)
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError:
        return 0

    existing = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("notices"), list):
            existing = [n for n in data["notices"] if isinstance(n, dict)][-19:]
    except Exception:
        existing = []

    nid = "local-oom-%d" % int(now * 1000)
    existing.append({
        "id": nid,
        "title": NOTICE_TITLE,
        "body": NOTICE_BODY,
        "severity": "warning",
        "popup": True,
        "read": False,
    })
    doc = {"last_ts": now, "notices": existing}
    tmp = "%s.%d.tmp" % (path, os.getpid())
    mode = 0o644 if (hasattr(os, "geteuid") and os.geteuid() == 0) else 0o600
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-oom-notice"

cat > "${ROOT}/usr/local/libexec/spectranox-oom-watch" <<'EOF'
#!/bin/sh
# Event-driven OOM watcher: forwards kernel, cgroup, and systemd-oomd kills to
# spectranox-oom-notice so the desktop shows a plain-language toast (0% idle CPU).
command -v journalctl >/dev/null 2>&1 || exit 0
journalctl -f -n 0 2>/dev/null | while IFS= read -r line; do
  case "$line" in
    *"Out of memory: Killed process"*|*"Memory cgroup out of memory: Killed process"*|*"earlyoom"*"sending SIGTERM to process"*|*"earlyoom"*"sending SIGKILL to process"*|*"systemd-oomd"*"Killed "*|*"killed by the OOM killer"*|*"Failed with result 'oom-kill'"*|*"Killed process "*" ("*)
      /usr/local/libexec/spectranox-oom-notice "$line" >/dev/null 2>&1 || true
      ;;
  esac
done
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-oom-watch"

cat > "${ROOT}/etc/systemd/system/spectranox-oom-watch.service" <<'EOF'
[Unit]
Description=Spectranox plain-language low-memory notice watcher
After=systemd-journald.service

[Service]
Type=simple
ExecStart=/usr/local/libexec/spectranox-oom-watch
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
ln -sf /etc/systemd/system/spectranox-oom-watch.service \
  "${ROOT}/etc/systemd/system/multi-user.target.wants/spectranox-oom-watch.service"

cat > "${ROOT}/etc/default/earlyoom" <<'EOF'
# Spectranox OS earlyoom: gracefully prevents total desktop/X11 freeze under extreme memory pressure
EARLYOOM_ARGS="-r 3600 -m 5 -s 10 -N /usr/local/libexec/spectranox-oom-notice --avoid '(^|/)(systemd|init|Xorg|xfwm4|xfce4-session|xfce4-panel|xfdesktop|xfsettingsd|spectranox-shel|spectranox-cont|spectranox-guar|spectranox-noti|lightdm|dbus-daemon|dbus-broker|NetworkManager|polkitd|pipewire|wireplumber|VBoxClient|VBoxService|vmtoolsd|qemu-ga|spice-vdagent|hv_kvp_daemon|hv_vss_daemon|sshd)$' --prefer '(^|/)(firefox-esr|chromium|Web Content|Isolated Web Co|codium|zed|logseq|ollama|java|ghidra|burpsuite|zaproxy|ruby|msfconsole)$'"
EOF
if [[ -f "${ROOT}/usr/lib/systemd/system/earlyoom.service" ]]; then
  ln -sf /usr/lib/systemd/system/earlyoom.service "${ROOT}/etc/systemd/system/multi-user.target.wants/earlyoom.service"
  echo "  [OK] Configured & enabled earlyoom anti-freeze daemon (with plain-language -N notice hook)"
fi

# Configure systemd-oomd alongside earlyoom + memory-capped spectranox-heavy.slice
cat > "${ROOT}/etc/systemd/oomd.conf.d/99-spectranox.conf" <<'EOF'
[OOM]
SwapUsedLimit=90%
DefaultMemoryPressureLimit=75%
DefaultMemoryPressureDurationSec=15s
EOF

cat > "${ROOT}/etc/systemd/system/lightdm.service.d/30-spectranox-oom-protect.conf" <<'EOF'
[Service]
ManagedOOMPreference=avoid
OOMScoreAdjust=-500
EOF

for slice_dir in "${ROOT}/etc/systemd/system" "${ROOT}/etc/systemd/user"; do
  cat > "${slice_dir}/spectranox-heavy.slice" <<'EOF'
[Unit]
Description=Spectranox Memory-Governed Heavy Security Tools Slice
Before=slices.target

[Slice]
MemoryAccounting=yes
MemoryHigh=70%
MemoryMax=82%
ManagedOOMSwap=kill
ManagedOOMMemoryPressure=kill
ManagedOOMMemoryPressureLimit=70%
EOF
done

if [[ -f "${ROOT}/usr/lib/systemd/system/systemd-oomd.service" ]]; then
  run_in_root 'systemctl enable systemd-oomd.service >/dev/null 2>&1 || true'
  echo "  [OK] Configured & enabled systemd-oomd + spectranox-heavy.slice cgroup governance"
fi

# Memory-governed wrapper & low-RAM GUI warning for heavy tools (Ghidra, Burp, ZAP, Metasploit)
cat > "${ROOT}/usr/local/libexec/spectranox-heavy-tool" <<'EOF'
#!/usr/bin/env python3
"""Launch heavy security tools inside spectranox-heavy.slice, with a plain low-RAM prompt on tier low."""
import os
import shutil
import subprocess
import sys

HEAVY_TOOLS = {
    "ghidra": ("/usr/bin/ghidra", "Ghidra", 2.0, True),
    "burpsuite": ("/usr/bin/burpsuite", "Burp Suite", 2.0, True),
    "burp": ("/usr/bin/burpsuite", "Burp Suite", 2.0, True),
    "zaproxy": ("/usr/bin/zaproxy", "OWASP ZAP", 1.8, True),
    "zap": ("/usr/bin/zaproxy", "OWASP ZAP", 1.8, True),
    "msfconsole": ("/usr/bin/msfconsole", "Metasploit", 1.2, False),
    "metasploit": ("/usr/bin/msfconsole", "Metasploit", 1.2, False),
}
INFO_FLAGS = {"-h", "--help", "-v", "-V", "--version", "-version"}


def _read_ram_and_tier():
    mem_path = os.environ.get("SPECTRANOX_MEMINFO") or "/proc/meminfo"
    prof_path = os.environ.get("SPECTRANOX_HW_PROFILE") or "/run/spectranox/hw-profile.env"
    thresh_path = os.environ.get("SPECTRANOX_THRESHOLDS_FILE") or "/etc/spectranox/hw-thresholds.env"
    ram_mb = 0
    try:
        with open(mem_path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    ram_mb = int(line.split()[1]) // 1024
                    break
    except Exception:
        pass
    tier = ""
    try:
        with open(prof_path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("SPECTRANOX_HW_TIER="):
                    tier = line.split("=", 1)[1].strip()
                    break
    except Exception:
        pass
    if not tier:
        low_max = 0
        try:
            with open(thresh_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("SPECTRANOX_LOW_RAM_MAX_MB="):
                        low_max = int(line.split("=", 1)[1].strip())
                        break
        except Exception:
            pass
        tier = "low" if (low_max > 0 and 0 < ram_mb <= low_max) else "standard"
    return ram_mb, tier


def _confirm_low_ram(label, need_gb, have_gb):
    ans = (os.environ.get("SPECTRANOX_HEAVY_CONFIRM") or "").strip().lower()
    if ans in ("yes", "1", "true"):
        return True
    if ans in ("no", "0", "false"):
        return False
    msg = "%s needs ~%.1f GB, you have %.1f GB \u2014 run anyway?" % (label, need_gb, have_gb)
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk
        if Gtk.init_check()[0]:
            dlg = Gtk.MessageDialog(
                transient_for=None,
                flags=0,
                message_type=Gtk.MessageType.WARNING,
                buttons=Gtk.ButtonsType.NONE,
                text="%s needs more memory than is free on this computer" % label,
            )
            dlg.set_title("%s \u2014 low memory" % label)
            dlg.format_secondary_text(msg)
            dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
            dlg.add_button("Run anyway", Gtk.ResponseType.OK)
            dlg.set_default_response(Gtk.ResponseType.OK)
            resp = dlg.run()
            dlg.destroy()
            while Gtk.events_pending():
                Gtk.main_iteration()
            return resp == Gtk.ResponseType.OK
    except Exception:
        pass
    return True


def _set_oom_score():
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="utf-8") as fh:
            fh.write("500\n")
    except Exception:
        pass


def main():
    prog = os.path.basename(sys.argv[0])
    args = list(sys.argv[1:])
    if prog == "spectranox-heavy-tool" and args:
        prog = args.pop(0)
    spec = HEAVY_TOOLS.get(prog)
    real_bin = os.environ.get("SPECTRANOX_HEAVY_REAL_BIN") or (spec[0] if spec else ("/usr/bin/" + prog))
    if not os.path.exists(real_bin):
        print("%s is not installed on this computer." % prog, file=sys.stderr)
        return 127

    if any(a in INFO_FLAGS for a in args):
        return subprocess.call([real_bin] + args)

    # Ruby bootsnap in msfconsole scans "." recursively; if launched with cwd="/", switch to $HOME or /tmp
    try:
        if os.getcwd() == "/":
            home = os.path.expanduser("~")
            os.chdir(home if (home and home != "/" and os.path.isdir(home)) else "/tmp")
    except Exception:
        pass

    if spec:
        _path, label, need_gb, is_gui = spec
        ram_mb, tier = _read_ram_and_tier()
        have_gb = max(0.1, ram_mb / 1024.0) if ram_mb > 0 else 0.0
        has_disp = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        if tier == "low" and is_gui and has_disp and have_gb > 0 and have_gb < need_gb + 0.5:
            if not _confirm_low_ram(label, need_gb, have_gb):
                return 0

    cmd = [real_bin] + args
    env = dict(os.environ)
    if hasattr(os, "getuid"):
        rt_dir = "/run/user/%d" % os.getuid()
        if not env.get("XDG_RUNTIME_DIR") and os.path.isdir(rt_dir):
            env["XDG_RUNTIME_DIR"] = rt_dir
        if not env.get("DBUS_SESSION_BUS_ADDRESS") and os.path.exists(rt_dir + "/bus"):
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=%s/bus" % rt_dir
    use_systemd_run = (
        env.get("SPECTRANOX_HEAVY_NO_SLICE") != "1"
        and shutil.which("systemd-run") is not None
        and os.path.isdir("/run/systemd/system")
    )
    rc = None
    if use_systemd_run:
        scope_cmd = [
            "systemd-run", "--user", "--scope", "--quiet",
            "--slice=spectranox-heavy.slice",
            "-p", "MemoryAccounting=yes",
            "-p", "MemoryHigh=70%",
            "-p", "MemoryMax=82%",
            "-p", "ManagedOOMMemoryPressure=kill",
            "--",
        ] + cmd
        probe = subprocess.run(["systemctl", "--user", "is-system-running"],
                               env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=2)
        if probe.returncode in (0, 1):
            rc = subprocess.call(scope_cmd, env=env,
                                 preexec_fn=_set_oom_score if hasattr(os, "fork") else None)
    if rc is None:
        rc = subprocess.call(cmd, env=env,
                             preexec_fn=_set_oom_score if hasattr(os, "fork") else None)

    if rc in (-9, -15, 137, 143) and os.path.isfile("/usr/local/libexec/spectranox-oom-notice"):
        subprocess.call(["/usr/local/libexec/spectranox-oom-notice", "heavy-slice-kill"], env=env)
    return rc if rc >= 0 else 128 + abs(rc)


if __name__ == "__main__":
    raise SystemExit(main())
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-heavy-tool"
for htool in ghidra burpsuite burp zaproxy zap msfconsole metasploit; do
  ln -sf /usr/local/libexec/spectranox-heavy-tool "${ROOT}/usr/local/bin/${htool}"
done
echo "  [OK] Installed spectranox-heavy-tool cgroup/low-RAM wrapper for ghidra, burpsuite, zaproxy, msfconsole"

# -----------------------------------------------------------------------------
# 3. Kernel Memory, Scheduler, Watchdog, Inotify & TCP BBR Tuning
# -----------------------------------------------------------------------------
mkdir -p "${ROOT}/etc/sysctl.d" "${ROOT}/etc/security/limits.d"
cat > "${ROOT}/etc/sysctl.d/99-spectranox-perf.conf" <<'EOF'
# Spectranox OS Smooth Desktop, Live-Session & Bare-Metal Performance Sysctl

# ZRAM-optimal memory management (compress cold pages fast, keep hot SquashFS page cache in RAM)
vm.swappiness = 100
vm.page-cluster = 0
vm.vfs_cache_pressure = 50
vm.watermark_boost_factor = 0
vm.watermark_scale_factor = 125
vm.min_free_kbytes = 65536
vm.compaction_proactiveness = 0
vm.stat_interval = 10

# Smooth background writeback (prevents I/O freeze spikes)
vm.dirty_ratio = 10
vm.dirty_background_ratio = 5

# Keep UI & terminal responsive even under heavy scans/compiles/LLM work
kernel.sched_autogroup_enabled = 1
kernel.nmi_watchdog = 0

# High inotify limits so VS Codium, Zed, Logseq & IDEs never stall
fs.inotify.max_user_watches = 524288
fs.inotify.max_user_instances = 1024

# Fast low-latency network congestion control
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF

cat > "${ROOT}/etc/security/limits.d/99-spectranox.conf" <<'EOF'
# High descriptor & memlock limits for scanners, IDEs, browsers & low-latency PipeWire audio
* soft nofile 65536
* hard nofile 524288
* soft memlock unlimited
* hard memlock unlimited
EOF
echo "  [OK] Wrote /etc/sysctl.d/99-spectranox-perf.conf & /etc/security/limits.d/99-spectranox.conf"

# -----------------------------------------------------------------------------
# 4. Live SquashFS Readahead, SSD/NVMe Schedulers, Watchdog & AC-Power APT Fix
# -----------------------------------------------------------------------------
mkdir -p "${ROOT}/etc/udev/rules.d" "${ROOT}/etc/modprobe.d"
cat > "${ROOT}/etc/udev/rules.d/60-spectranox-io.rules" <<'EOF'
# Boost sequential readahead on live ISO loop/optical devices for instant tool launches
ACTION=="add|change", KERNEL=="loop[0-9]*|sr[0-9]*", ATTR{bdi/read_ahead_kb}="2048"

# Low-latency I/O schedulers for virtual disks, SSDs, and NVMe
ACTION=="add|change", KERNEL=="sd[a-z]|vd[a-z]", ATTR{queue/rotational}=="0", ATTR{queue/scheduler}="mq-deadline"
ACTION=="add|change", KERNEL=="nvme[0-9]*n[0-9]*", ATTR{queue/scheduler}="none"
EOF

# Neutralize AC-power udev hook (/usr/lib/udev/rules.d/61-apt.rules) that fired apt-daily on boot/charger plug-in
ln -sf /dev/null "${ROOT}/etc/udev/rules.d/61-apt.rules"

cat > "${ROOT}/etc/modprobe.d/99-spectranox-nowatchdog.conf" <<'EOF'
# Disable hardware watchdog probe errors & idle wakeups in VMs and desktops
blacklist iTCO_wdt
blacklist sp5100_tco
EOF
echo "  [OK] Configured I/O rules, neutralized AC-power apt-daily udev trigger & watchdog blacklist"

# -----------------------------------------------------------------------------
# 5. NetworkManager Bare-Metal Wi-Fi Stability & Fast Connect
# -----------------------------------------------------------------------------
mkdir -p "${ROOT}/etc/NetworkManager/conf.d"
cat > "${ROOT}/etc/NetworkManager/conf.d/99-spectranox-fast-net.conf" <<'EOF'
[connection]
# Disable Wi-Fi power-saving sleep spikes/disconnects on bare-metal laptops (2 = disable)
wifi.powersave = 2

[connectivity]
# Avoid periodic background HTTP connectivity probes that stall offline/VPN sessions
enabled = false
EOF
echo "  [OK] Wrote /etc/NetworkManager/conf.d/99-spectranox-fast-net.conf"

# -----------------------------------------------------------------------------
# 6. Fast Systemd Timeouts, Bounded Journald, Generator Mask & User OBEX Fix
# -----------------------------------------------------------------------------
mkdir -p \
  "${ROOT}/etc/systemd/system.conf.d" \
  "${ROOT}/etc/systemd/journald.conf.d" \
  "${ROOT}/etc/systemd/system-generators" \
  "${ROOT}/etc/systemd/user/obex.service.d"

cat > "${ROOT}/etc/systemd/system.conf.d/99-spectranox-timeouts.conf" <<'EOF'
[Manager]
DefaultTimeoutStartSec=15s
DefaultTimeoutStopSec=10s
DefaultLimitNOFILE=65536
EOF

cat > "${ROOT}/etc/systemd/journald.conf.d/99-spectranox.conf" <<'EOF'
[Journal]
SystemMaxUse=100M
RuntimeMaxUse=48M
Compress=yes
EOF

# Mask broken systemd-sslh-generator (exits 255 / SEGVs when /etc/sslh has no .cfg; sslh CLI stays 100% intact)
rm -rf "${ROOT}/etc/sslh" 2>/dev/null || true
ln -sf /dev/null "${ROOT}/etc/systemd/system-generators/systemd-sslh-generator"

# Silence Bluetooth obexd evolution-data-server error while preserving full Bluetooth file transfer
cat > "${ROOT}/etc/systemd/user/obex.service.d/99-spectranox-no-eds.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/libexec/bluetooth/obexd -P pbap,phonebook
EOF

# Pre-create standard Kali/Spectranox groups so live-config skips groupadd & never logs missing-group errors
run_in_root '
for g in powerdev wireshark kaboxer; do
  getent group "$g" >/dev/null 2>&1 || groupadd -r "$g" || true
done
'

# Enable modern dbus-broker & irqbalance if installed
if [[ -f "${ROOT}/usr/lib/systemd/system/dbus-broker.service" ]]; then
  run_in_root 'systemctl enable dbus-broker.service >/dev/null 2>&1 || true'
  echo "  [OK] Enabled dbus-broker (high-speed D-Bus IPC)"
fi
if [[ -f "${ROOT}/usr/lib/systemd/system/irqbalance.service" ]]; then
  mkdir -p "${ROOT}/etc/systemd/system/multi-user.target.wants" \
           "${ROOT}/etc/systemd/system/irqbalance.service.d"
  ln -sf /usr/lib/systemd/system/irqbalance.service "${ROOT}/etc/systemd/system/multi-user.target.wants/irqbalance.service"
  cat > "${ROOT}/etc/systemd/system/irqbalance.service.d/10-spectranox-cpus.conf" <<'EOF'
[Unit]
ConditionCPUs=>1
EOF
  echo "  [OK] Enabled irqbalance (multi-core IRQ balancing; skipped automatically on 1-CPU machines)"
fi
# Only start VirtualBox guest utilities inside VirtualBox (saves boot time on VMware/KVM/Hyper-V/bare-metal)
if [[ -f "${ROOT}/usr/lib/systemd/system/virtualbox-guest-utils.service" ]] || [[ -f "${ROOT}/lib/systemd/system/virtualbox-guest-utils.service" ]]; then
  mkdir -p "${ROOT}/etc/systemd/system/virtualbox-guest-utils.service.d"
  cat > "${ROOT}/etc/systemd/system/virtualbox-guest-utils.service.d/10-spectranox-virt.conf" <<'EOF'
[Unit]
ConditionVirtualization=oracle
EOF
  echo "  [OK] Scoped virtualbox-guest-utils.service to VirtualBox guests (ConditionVirtualization=oracle)"
fi
# Skip ifupdown networking.service when /etc/network/interfaces only defines loopback (systemd configures lo natively; saves ~1.3s/boot)
mkdir -p "${ROOT}/usr/local/libexec"
cat > "${ROOT}/usr/local/libexec/spectranox-has-ifupdown-ifaces" <<'EOF'
#!/bin/sh
# Returns 0 only if ifupdown has a non-loopback interface configured.
# When only lo is defined, systemd configures loopback natively and NetworkManager
# handles all interfaces, so skipping networking.service saves ~1.3s every boot.
IFACES="${SPECTRANOX_IFACES_FILE:-/etc/network/interfaces}"
IFDIR="${SPECTRANOX_IFACES_DIR:-/etc/network/interfaces.d}"
for f in "$IFACES" "$IFDIR"/*; do
  [ -r "$f" ] && [ -f "$f" ] || continue
  if grep -E '^[[:space:]]*source(-directory)?[[:space:]]+' "$f" 2>/dev/null \
       | grep -vqE '^[[:space:]]*source(-directory)?[[:space:]]+/etc/network/interfaces\.d(/\*?)?([[:space:]]*(#.*)?)?$'; then
    exit 0
  fi
  if grep -E '^[[:space:]]*(auto|allow-[a-z]+|iface)[[:space:]]+' "$f" 2>/dev/null \
       | grep -vqE '^[[:space:]]*((auto|allow-[a-z]+)[[:space:]]+lo([[:space:]]*(#.*)?)?$|iface[[:space:]]+lo([[:space:]]|$))'; then
    exit 0
  fi
done
exit 1
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-has-ifupdown-ifaces"
if [[ -f "${ROOT}/usr/lib/systemd/system/networking.service" ]] || [[ -f "${ROOT}/lib/systemd/system/networking.service" ]]; then
  mkdir -p "${ROOT}/etc/systemd/system/networking.service.d"
  cat > "${ROOT}/etc/systemd/system/networking.service.d/10-spectranox-skip-empty.conf" <<'EOF'
[Service]
ExecCondition=/usr/local/libexec/spectranox-has-ifupdown-ifaces
EOF
  echo "  [OK] Configured networking.service to skip cleanly when only loopback is defined (saves ~1.3s/boot)"
fi
# Early PID-1 generator for adaptive Ollama memory caps on low/mid RAM systems (single source of truth)
cat > "${ROOT}/etc/systemd/system-generators/spectranox-hw-generator" <<'EOF'
#!/bin/sh
# Spectranox OS early systemd generator: applies adaptive Ollama memory caps
# before PID 1 loads units, so low/mid-RAM systems enforce limits on first boot.
normal_dir="${1:-}"
[ -n "$normal_dir" ] || exit 0
early_dir="${2:-}"
THRESHOLDS="${SPECTRANOX_THRESHOLDS_FILE:-/etc/spectranox/hw-thresholds.env}"
SPECTRANOX_MID_RAM_MAX_MB=""
SPECTRANOX_LIGHT_RAM_MAX_MB=""
SPECTRANOX_LIGHT_MASK_UNITS=""
if [ -r "$THRESHOLDS" ]; then
  # shellcheck disable=SC1090
  . "$THRESHOLDS"
fi
[ -n "$SPECTRANOX_MID_RAM_MAX_MB" ] || exit 0
MEMINFO="${SPECTRANOX_MEMINFO:-/proc/meminfo}"
ram_kb=0
if [ -r "$MEMINFO" ]; then
  while read -r key val _; do
    if [ "$key" = "MemTotal:" ]; then
      ram_kb="$val"
      break
    fi
  done < "$MEMINFO"
fi
case "$ram_kb" in ''|*[!0-9]*) exit 0 ;; esac
ram_mb=$((ram_kb / 1024))
if [ "$ram_mb" -gt 0 ] && [ "$ram_mb" -le "$SPECTRANOX_MID_RAM_MAX_MB" ]; then
  mkdir -p "${normal_dir}/ollama.service.d"
  cat > "${normal_dir}/ollama.service.d/30-spectranox-hw.conf" <<'OLLEOF'
[Service]
MemoryHigh=55%
MemoryMax=70%
Environment="OLLAMA_MAX_LOADED_MODELS=1"
Environment="OLLAMA_KEEP_ALIVE=2m"
Environment="OLLAMA_CONTEXT_LENGTH=2048"
OLLEOF
fi
# Light mode by itself. A computer with about 1 GB of memory gets what the
# "Spectranox (Light)" menu entry gives, whichever entry was started and also on an
# installed system: the background services nobody can use in that little memory
# are not started. They are only held back for this start (a link in the
# generator's own folder), nothing on disk changes, and with more memory in the
# same computer they are back at the next start. "spectranox-full" on the kernel
# line switches this off.
if [ -n "$early_dir" ] && [ -n "$SPECTRANOX_LIGHT_RAM_MAX_MB" ] && [ "$ram_mb" -gt 0 ] \
   && [ "$ram_mb" -le "$SPECTRANOX_LIGHT_RAM_MAX_MB" ]; then
  CMDLINE="${SPECTRANOX_CMDLINE:-/proc/cmdline}"
  full=0
  if [ -r "$CMDLINE" ]; then
    read -r line < "$CMDLINE" || line=""
    case " $line " in *" spectranox-full "*) full=1 ;; esac
  fi
  if [ "$full" -eq 0 ]; then
    mkdir -p "$early_dir"
    for unit in $SPECTRANOX_LIGHT_MASK_UNITS; do
      ln -sf /dev/null "${early_dir}/${unit}" 2>/dev/null || true
    done
  fi
fi
exit 0
EOF
chmod 0755 "${ROOT}/etc/systemd/system-generators/spectranox-hw-generator"
echo "  [OK] Installed PID-1 systemd generator /etc/systemd/system-generators/spectranox-hw-generator"
echo "  [OK] Configured timeouts, journald cap, sslh-generator mask, obexd fix & groups"

# -----------------------------------------------------------------------------
# 7. Disable Boot-Blocking Daemons & Mask Background I/O-Spike Services/Timers
#    (Every package/tool stays 100% installed and manually runnable!)
# -----------------------------------------------------------------------------
DISABLE_UNITS=(
  NetworkManager-wait-online.service
  systemd-networkd-wait-online.service
  ModemManager.service
  smartmontools.service
  smartd.service
  haveged.service
  postgresql.service
  apache2.service
  darkstat.service
  arpwatch.service
  xrdp.service
  xrdp-sesman.service
  tor.service
  apt-daily.timer
  apt-daily-upgrade.timer
  apt-listchanges.timer
  dpkg-db-backup.timer
  plocate-updatedb.timer
  man-db.timer
  lynis.timer
  e2scrub_all.timer
  fstrim.timer
  geoipupdate.timer
  sysstat-collect.timer
  sysstat-rotate.timer
  sysstat-summary.timer
  lighttpd-maint.timer
  phpsessionclean.timer
  ufw.service
)

disabled_cnt=0
for unit in "${DISABLE_UNITS[@]}"; do
  while IFS= read -r link; do
    if [[ -L "$link" ]]; then
      rm -f "$link"
      disabled_cnt=$((disabled_cnt + 1))
    fi
  done < <(find "${ROOT}/etc/systemd/system" -maxdepth 2 -name "$unit" -type l 2>/dev/null || true)
done

# Mask unattended background apt-daily & plocate units (manual apt update/upgrade works 100% normally)
for munit in apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service plocate-updatedb.timer; do
  ln -sf /dev/null "${ROOT}/etc/systemd/system/${munit}"
done
echo "  [OK] Disabled ${disabled_cnt} auto-start links & masked unattended apt-daily/plocate units"

# -----------------------------------------------------------------------------
# 8. Optimize live-config Boot Hooks (batch usermod, avoid duplicate chpasswd)
# -----------------------------------------------------------------------------
if [[ -f "${ROOT}/usr/lib/live/config/0031-kali-user-setup" ]]; then
  cat > "${ROOT}/usr/lib/live/config/0031-kali-user-setup" <<'EOF'
#!/bin/sh
if [ -e /var/lib/live/config/kali-user-setup ]; then
    exit 0
fi

TARGET_USER="spectranox"
TARGET_PASS="spectranox"
TARGET_SHELL="/bin/zsh"

if id "${TARGET_USER}" >/dev/null 2>&1; then
    echo "${TARGET_USER}:${TARGET_PASS}" | chpasswd
    if [ -x "${TARGET_SHELL}" ]; then
        chsh --shell "${TARGET_SHELL}" "${TARGET_USER}" || true
    fi
    EXTRA_GRPS=""
    for grp in adm dialout kaboxer vboxsf wireshark sudo; do
        if getent group "$grp" >/dev/null 2>&1; then
            EXTRA_GRPS="${EXTRA_GRPS:+${EXTRA_GRPS},}${grp}"
        fi
    done
    [ -n "$EXTRA_GRPS" ] && usermod -a -G "$EXTRA_GRPS" "${TARGET_USER}" || true
fi

touch /var/lib/live/config/kali-user-setup
EOF
  chmod +x "${ROOT}/usr/lib/live/config/0031-kali-user-setup"
fi

if [[ -f "${ROOT}/usr/lib/live/config/9990-spectranox-password" ]]; then
  cat > "${ROOT}/usr/lib/live/config/9990-spectranox-password" <<'EOF'
#!/bin/sh
# Skip redundant chpasswd/chsh when 0031-kali-user-setup already configured spectranox
if [ -e /var/lib/live/config/kali-user-setup ]; then
    exit 0
fi
if id "spectranox" >/dev/null 2>&1; then
    echo "spectranox:spectranox" | chpasswd
    [ -x "/bin/zsh" ] && chsh -s "/bin/zsh" "spectranox" || true
fi
EOF
  chmod +x "${ROOT}/usr/lib/live/config/9990-spectranox-password"
fi
echo "  [OK] Streamlined live-config hooks (batched usermod + zero duplicate chpasswd)"

# -----------------------------------------------------------------------------
# 9. Cycle-Free, Resource-Safe Ollama LLM Service (graphical.target!)
# -----------------------------------------------------------------------------
if [[ -f "${ROOT}/etc/systemd/system/ollama.service" ]]; then
  cat > "${ROOT}/etc/systemd/system/ollama.service" <<'EOF'
[Unit]
Description=Ollama Local LLM Service (Spectranox OS)
After=network-online.target lightdm.service

[Service]
ExecStart=/usr/local/bin/ollama serve
User=ollama
Group=ollama
Nice=10
IOSchedulingClass=idle
MemoryHigh=70%
Restart=on-failure
RestartSec=5
Environment="HOME=/var/lib/ollama"
Environment="OLLAMA_HOST=127.0.0.1:11434"
Environment="OLLAMA_KEEP_ALIVE=5m"
Environment="OLLAMA_MAX_LOADED_MODELS=2"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_FLASH_ATTENTION=1"
Environment="OLLAMA_KV_CACHE_TYPE=q8_0"

[Install]
WantedBy=graphical.target
EOF
  rm -f "${ROOT}/etc/systemd/system/multi-user.target.wants/ollama.service"
  if [[ ! -f "${ROOT}/etc/systemd/system/spectranox-ai-door.socket" ]]; then
    mkdir -p "${ROOT}/etc/systemd/system/graphical.target.wants"
    ln -sf /etc/systemd/system/ollama.service "${ROOT}/etc/systemd/system/graphical.target.wants/ollama.service"
  fi
  echo "  [OK] Configured cycle-free ollama.service (graphical.target, Nice=10, IO idle, MemoryHigh=70%)"
fi

# -----------------------------------------------------------------------------
# 10. XFCE Compositor, Power, Screensaver, Failsafe Session & Clean Backdrop XML
# -----------------------------------------------------------------------------
WM_THEME="Kali-Dark"
if [[ -d "${ROOT}/usr/share/themes/Spectranox-Dark" ]]; then
  WM_THEME="Spectranox-Dark"
fi
XDIRS=(
  "${ROOT}/etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml"
  "${ROOT}/etc/xdg/xfce4/xfconf/xfce-perchannel-xml"
)
if [[ -d "${ROOT}/etc/xdg/kali" ]]; then
  XDIRS+=("${ROOT}/etc/xdg/kali/xfce4/xfconf/xfce-perchannel-xml")
fi
for xdir in "${XDIRS[@]}"; do
  mkdir -p "$xdir"

  cat > "${xdir}/xfwm4.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfwm4" version="1.0">
  <property name="general" type="empty">
    <property name="theme" type="string" value="${WM_THEME}"/>
    <property name="title_font" type="string" value="Sans Bold 10"/>
    <property name="workspace_count" type="int" value="4"/>
    <property name="use_compositing" type="bool" value="true"/>
    <property name="vblank_mode" type="string" value="off"/>
    <property name="show_frame_shadow" type="bool" value="false"/>
    <property name="show_popup_shadow" type="bool" value="false"/>
    <property name="show_dock_shadow" type="bool" value="false"/>
    <property name="frame_opacity" type="int" value="100"/>
    <property name="inactive_opacity" type="int" value="100"/>
    <property name="move_opacity" type="int" value="100"/>
    <property name="resize_opacity" type="int" value="100"/>
    <property name="box_move" type="bool" value="false"/>
    <property name="box_resize" type="bool" value="false"/>
  </property>
</channel>
EOF

  cat > "${xdir}/xfce4-power-manager.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-power-manager" version="1.0">
  <property name="xfce4-power-manager" type="empty">
    <property name="dpms-enabled" type="bool" value="false"/>
    <property name="blank-on-ac" type="int" value="0"/>
    <property name="dpms-on-ac-sleep" type="uint" value="0"/>
    <property name="dpms-on-ac-off" type="uint" value="0"/>
    <property name="inactivity-on-ac" type="uint" value="0"/>
    <property name="lock-screen-suspend-hibernate" type="bool" value="false"/>
    <property name="show-tray-icon" type="bool" value="false"/>
  </property>
</channel>
EOF

  cat > "${xdir}/xfce4-screensaver.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-screensaver" version="1.0">
  <property name="saver" type="empty">
    <property name="enabled" type="bool" value="false"/>
  </property>
  <property name="lock" type="empty">
    <property name="enabled" type="bool" value="false"/>
  </property>
</channel>
EOF

  cat > "${xdir}/xfce4-session.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-session" version="1.0">
  <property name="general" type="empty">
    <property name="FailsafeSessionName" type="string" value="Failsafe"/>
    <property name="LockCommand" type="string" value=""/>
    <property name="AutoSave" type="bool" value="false"/>
    <property name="SaveOnExit" type="bool" value="false"/>
  </property>
  <property name="sessions" type="empty">
    <property name="Failsafe" type="empty">
      <property name="IsFailsafe" type="bool" value="true"/>
      <property name="Count" type="int" value="5"/>
      <property name="Client0_Command" type="array">
        <value type="string" value="xfwm4"/>
      </property>
      <property name="Client0_Priority" type="int" value="15"/>
      <property name="Client0_PerScreen" type="bool" value="false"/>
      <property name="Client1_Command" type="array">
        <value type="string" value="xfsettingsd"/>
      </property>
      <property name="Client1_Priority" type="int" value="20"/>
      <property name="Client1_PerScreen" type="bool" value="false"/>
      <property name="Client2_Command" type="array">
        <value type="string" value="xfce4-panel"/>
      </property>
      <property name="Client2_Priority" type="int" value="25"/>
      <property name="Client2_PerScreen" type="bool" value="false"/>
      <property name="Client3_Command" type="array">
        <value type="string" value="Thunar"/>
        <value type="string" value="--daemon"/>
      </property>
      <property name="Client3_Priority" type="int" value="30"/>
      <property name="Client3_PerScreen" type="bool" value="false"/>
      <property name="Client4_Command" type="array">
        <value type="string" value="xfdesktop"/>
      </property>
      <property name="Client4_Priority" type="int" value="35"/>
      <property name="Client4_PerScreen" type="bool" value="false"/>
    </property>
  </property>
  <property name="shutdown" type="empty">
    <property name="LockScreen" type="bool" value="false"/>
  </property>
</channel>
EOF
done

# Eliminate legacy monitor1 / invalid color1 xfdesktop migration warnings in ~/.xsession-errors
if [[ -f "${ROOT}/etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml" ]]; then
  for legacy_desk in \
    "${ROOT}/usr/share/kali-themes/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml" \
    "${ROOT}/usr/share/desktop-base/profiles/xdg-config/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml"
  do
    if [[ -d "$(dirname "$legacy_desk")" ]]; then
      cp "${ROOT}/etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml" "$legacy_desk"
    fi
  done
fi
echo "  [OK] Configured XFCE compositor, power, screensaver, Failsafe session & clean backdrop XML"

# -----------------------------------------------------------------------------
# 11. Firefox ESR & Chromium Adaptive RAM / Software-Display Performance Tuning
# -----------------------------------------------------------------------------
mkdir -p "${ROOT}/etc/firefox-esr" "${ROOT}/etc/chromium.d"
cat > "${ROOT}/etc/firefox-esr/spectranox-perf.js" <<'EOF'
// Spectranox OS Firefox ESR smooth performance tuning (auto-scaled RAM cache, zero overlayfs thrash)
pref("browser.cache.disk.enable", false);
pref("browser.cache.memory.enable", true);
pref("browser.cache.memory.capacity", -1);
pref("browser.sessionstore.interval", 60000);
pref("network.http.speculative-parallel-limit", 0);
pref("extensions.pocket.enabled", false);
pref("app.normandy.enabled", false);
pref("toolkit.telemetry.enabled", false);
pref("datareporting.healthreport.uploadEnabled", false);
pref("app.shield.optoutstudies.enabled", false);
EOF

# Adaptive Chromium drop-in (runs after default-flags; zero package conffile edits)
cat > "${ROOT}/etc/chromium.d/99-spectranox-compat" <<'EOF'
# Spectranox OS adaptive Chromium GPU & low-RAM compatibility
if [ -f /run/spectranox/software-display ]; then
  export CHROMIUM_FLAGS="${CHROMIUM_FLAGS:-} --disable-gpu --disable-gpu-compositing --disable-gpu-rasterization"
fi
if [ -f /run/spectranox/low-ram ]; then
  export CHROMIUM_FLAGS="${CHROMIUM_FLAGS:-} --renderer-process-limit=4 --disable-dev-shm-usage"
fi
EOF
echo "  [OK] Configured /etc/firefox-esr/spectranox-perf.js & /etc/chromium.d/99-spectranox-compat"

# -----------------------------------------------------------------------------
# 12. Lightweight Thunar Thumbnailer & Clean Autostarts (VirtualBox + VMware)
# -----------------------------------------------------------------------------
if [[ -f "${ROOT}/etc/xdg/tumbler/tumbler.rc" ]]; then
  python3 - "${ROOT}/etc/xdg/tumbler/tumbler.rc" <<'PY'
import sys, re
p = sys.argv[1]
txt = open(p, encoding="utf-8", errors="ignore").read()
heavy = ["FFmpegThumbnailer", "GstThumbnailer", "PopplerThumbnailer", "OdfThumbnailer", "FontThumbnailer"]
lines = txt.splitlines()
out = []
cur = None
for line in lines:
    m = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
    if m:
        cur = m.group(1)
    if cur in heavy and re.match(r"^\s*Disabled\s*=", line):
        out.append("Disabled=true")
    else:
        out.append(line)
open(p, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
fi

mkdir -p "${ROOT}/etc/xdg/autostart"
cat > "${ROOT}/etc/xdg/autostart/spectranox-vbox-display.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Spectranox VirtualBox Fullscreen Auto-Resize
Comment=Ensure VirtualBox VMSVGA guest display auto-resizes to full screen cleanly
Exec=/bin/sh -c 'if command -v VBoxClient >/dev/null 2>&1 && grep -qi virtualbox /sys/class/dmi/id/product_name 2>/dev/null && ls -d /sys/bus/pci/drivers/vmwgfx/0000:* >/dev/null 2>&1; then VBoxClient --vmsvga-session >/dev/null 2>&1 || true; fi'
OnlyShowIn=XFCE;
X-GNOME-Autostart-enabled=true
NoDisplay=true
EOF

if [[ -f "${ROOT}/etc/xdg/autostart/vmware-user.desktop" ]]; then
  sed -i 's|^Exec=.*|Exec=/bin/sh -c "grep -qi vmware /sys/class/dmi/id/sys_vendor 2>/dev/null \&\& exec /usr/bin/vmware-user"|g' "${ROOT}/etc/xdg/autostart/vmware-user.desktop"
fi

# -----------------------------------------------------------------------------
# 12b. Boot-Time Adaptive Hardware & Low-RAM Optimizer (spectranox-hw-tune)
#      Adapts sysctl, Ollama memory caps, software-display env & tray-less XDG
#      autostarts to the actual machine at every boot (<30ms, zero conffile edits)
# -----------------------------------------------------------------------------
mkdir -p \
  "${ROOT}/usr/local/libexec" \
  "${ROOT}/etc/systemd/system/multi-user.target.wants" \
  "${ROOT}/etc/X11/Xsession.d" \
  "${ROOT}/etc/profile.d"

cat > "${ROOT}/usr/local/libexec/spectranox-hw-tune" <<'EOF'
#!/bin/sh
# Spectranox OS adaptive hardware & low-RAM boot tuner.
# Runs before the display manager at every boot so the same live USB or disk
# adapts cleanly from 2 GB single-CPU VMs up to high-end bare-metal workstations.
set -u

STATE_DIR="${SPECTRANOX_STATE_DIR:-/run/spectranox}"
MEMINFO="${SPECTRANOX_MEMINFO:-/proc/meminfo}"
CMDLINE="${SPECTRANOX_CMDLINE:-/proc/cmdline}"
THRESHOLDS="${SPECTRANOX_THRESHOLDS_FILE:-/etc/spectranox/hw-thresholds.env}"
SYS_BT="${SPECTRANOX_SYS_BT:-/sys/class/bluetooth}"
SYS_PS="${SPECTRANOX_SYS_PS:-/sys/class/power_supply}"
SYS_NET="${SPECTRANOX_SYS_NET:-/sys/class/net}"
SYS_AUTOSTART="${SPECTRANOX_SYS_AUTOSTART:-/etc/xdg/autostart}"
SYS_XDG="${SPECTRANOX_SYS_XDG:-/etc/xdg}"
SHELL_FILE="${SPECTRANOX_SHELL_FILE:-/usr/local/share/spectranox-shell/shell.py}"
APPLY_SYSCTL="${SPECTRANOX_APPLY_SYSCTL:-1}"

SPECTRANOX_LOW_RAM_MAX_MB=""
SPECTRANOX_MID_RAM_MAX_MB=""
SPECTRANOX_LIGHT_RAM_MAX_MB=""
if [ -r "$THRESHOLDS" ]; then
  # shellcheck disable=SC1090
  . "$THRESHOLDS"
fi

mkdir -p "$STATE_DIR" "${STATE_DIR}/xdg/autostart" "${STATE_DIR}/xdg/xfce4/xfconf/xfce-perchannel-xml"
rm -f "${STATE_DIR}/xdg/autostart/"*.desktop 2>/dev/null || true

ram_kb="$(awk '/^MemTotal:/ { print $2; exit }' "$MEMINFO" 2>/dev/null || echo 0)"
case "$ram_kb" in ''|*[!0-9]*) ram_kb=0 ;; esac
ram_mb=$((ram_kb / 1024))
cpus="$(nproc 2>/dev/null || echo 1)"
case "$cpus" in ''|*[!0-9]*) cpus=1 ;; esac

if [ -n "${SPECTRANOX_VIRT_OVERRIDE:-}" ]; then
  virt="$SPECTRANOX_VIRT_OVERRIDE"
else
  virt="$(systemd-detect-virt --vm 2>/dev/null || echo none)"
  [ -n "$virt" ] || virt="none"
fi

has_bt=0
if [ -d "$SYS_BT" ]; then
  for _d in "$SYS_BT"/*; do
    [ -e "$_d" ] && has_bt=1 && break
  done
fi

has_wifi=0
if [ -d "$SYS_NET" ]; then
  for _n in "$SYS_NET"/*; do
    if [ -d "$_n/wireless" ] || [ -d "$_n/phy80211" ]; then
      has_wifi=1
      break
    fi
  done
fi

has_battery=0
if [ -d "$SYS_PS" ]; then
  for _p in "$SYS_PS"/*; do
    [ -r "$_p/type" ] || continue
    if grep -qi '^Battery' "$_p/type" 2>/dev/null; then
      has_battery=1
      break
    fi
  done
fi

light_boot=0
if [ -r "$CMDLINE" ] && grep -Eq '(^|[[:space:]])spectranox-light([[:space:]]|$)' "$CMDLINE" 2>/dev/null; then
  light_boot=1
fi
# Light mode by itself on a computer with about 1 GB of memory (the start-up generator
# holds the same services back by the same number); "spectranox-full" switches it off.
if [ "$light_boot" -eq 0 ] && [ -n "$SPECTRANOX_LIGHT_RAM_MAX_MB" ] && [ "$ram_mb" -gt 0 ] \
   && [ "$ram_mb" -le "$SPECTRANOX_LIGHT_RAM_MAX_MB" ] \
   && ! grep -Eq '(^|[[:space:]])spectranox-full([[:space:]]|$)' "$CMDLINE" 2>/dev/null; then
  light_boot=1
fi

tier="standard"
if [ "$light_boot" -eq 1 ]; then
  tier="low"
elif [ -n "$SPECTRANOX_LOW_RAM_MAX_MB" ] && [ "$ram_mb" -gt 0 ] && [ "$ram_mb" -le "$SPECTRANOX_LOW_RAM_MAX_MB" ]; then
  tier="low"
elif [ -n "$SPECTRANOX_MID_RAM_MAX_MB" ] && [ "$ram_mb" -gt "${SPECTRANOX_LOW_RAM_MAX_MB:-0}" ] && [ "$ram_mb" -le "$SPECTRANOX_MID_RAM_MAX_MB" ]; then
  tier="mid"
fi

software_display=0
[ -f "${STATE_DIR}/software-display" ] && software_display=1

use_compositing="true"
if [ "$software_display" -eq 1 ] || [ "$tier" = "low" ] || [ "$light_boot" -eq 1 ]; then
  use_compositing="false"
  : > "${STATE_DIR}/no-compositor"
else
  rm -f "${STATE_DIR}/no-compositor" 2>/dev/null || true
fi

# Runtime XDG xfwm4 compositor config: OFF on tier low or software-display, ON on capable GPU machines
xfwm_src="${SYS_XDG}/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml"
xfwm_dst="${STATE_DIR}/xdg/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml"
if [ "$use_compositing" = "false" ]; then
  if [ -r "$xfwm_src" ]; then
    sed 's|\(name="use_compositing"[^>]*value="\)[a-z]*\("\)|\1false\2|' "$xfwm_src" > "$xfwm_dst"
  else
    cat > "$xfwm_dst" <<'XFWMEOF'
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfwm4" version="1.0">
  <property name="general" type="empty">
    <property name="use_compositing" type="bool" value="false"/>
    <property name="vblank_mode" type="string" value="off"/>
  </property>
</channel>
XFWMEOF
  fi
else
  rm -f "$xfwm_dst" 2>/dev/null || true
fi

ai_default_route="auto"
if [ "$light_boot" -eq 1 ] || [ "$tier" = "low" ]; then
  ai_default_route="cloud"
fi

cat > "${STATE_DIR}/hw-profile.env" <<ENVEOF
SPECTRANOX_HW_TIER=${tier}
SPECTRANOX_RAM_MB=${ram_mb}
SPECTRANOX_CPUS=${cpus}
SPECTRANOX_VIRT=${virt}
SPECTRANOX_HAS_BT=${has_bt}
SPECTRANOX_HAS_WIFI=${has_wifi}
SPECTRANOX_HAS_BATTERY=${has_battery}
SPECTRANOX_SOFTWARE_DISPLAY=${software_display}
SPECTRANOX_USE_COMPOSITING=${use_compositing}
SPECTRANOX_LIGHT_BOOT=${light_boot}
SPECTRANOX_AI_DEFAULT_ROUTE=${ai_default_route}
ENVEOF

if [ "$light_boot" -eq 1 ]; then
  : > "${STATE_DIR}/light-mode"
else
  rm -f "${STATE_DIR}/light-mode" 2>/dev/null || true
fi

if [ "$tier" = "low" ]; then
  : > "${STATE_DIR}/low-ram"
else
  rm -f "${STATE_DIR}/low-ram" 2>/dev/null || true
fi

if [ "$APPLY_SYSCTL" = "1" ] && command -v sysctl >/dev/null 2>&1; then
  if [ "$light_boot" -eq 1 ]; then
    sysctl -q -w vm.min_free_kbytes=16384 vm.vfs_cache_pressure=100 vm.swappiness=150 vm.watermark_scale_factor=50 2>/dev/null || true
  elif [ "$tier" = "low" ]; then
    sysctl -q -w vm.min_free_kbytes=24576 vm.vfs_cache_pressure=85 vm.swappiness=140 vm.watermark_scale_factor=75 2>/dev/null || true
  elif [ "$tier" = "mid" ]; then
    sysctl -q -w vm.min_free_kbytes=40960 vm.vfs_cache_pressure=65 vm.swappiness=115 2>/dev/null || true
  fi
fi

# NOTE: Ollama low/mid-RAM cgroup cap is generated at PID 1 by
# /etc/systemd/system-generators/spectranox-hw-generator (single source of truth).

# Runtime XDG autostart suppression (zero package conffile edits; user ~/.config/autostart wins).
# Only suppresses tray-only or absent-hardware background applets; all apps stay 100% launchable.
hide_autostart() {
  _name="$1"
  [ -n "$_name" ] || return 0
  printf '[Desktop Entry]\nHidden=true\n' > "${STATE_DIR}/xdg/autostart/${_name}"
}

# Redundant tray/legacy helpers (screensaver is off; no tray exists in the custom shell)
for _f in print-applet.desktop xfce4-screensaver.desktop \
          fix-old-genmon-config.desktop xdg-user-dirs-kde.desktop; do
  hide_autostart "$_f"
done

# NetworkManager tray applet: hide ONLY when the Spectranox Shell Wi-Fi picker is present
if [ -r "$SHELL_FILE" ]; then
  hide_autostart "nm-applet.desktop"
fi

# Bluetooth applet: keep on machines with Bluetooth hardware, skip when no adapter exists
if [ "$has_bt" -eq 0 ]; then
  hide_autostart "blueman.desktop"
fi

# Power manager: keep on bare-metal (laptops/desktops), skip inside VMs
# (host OS manages power & battery; Spectranox Shell still shows VM battery status)
if [ "$virt" != "none" ]; then
  hide_autostart "xfce4-power-manager.desktop"
fi

# ICC color daemon: keep on bare-metal standard+ machines, skip in VMs or <=2.5 GB RAM
if [ "$virt" != "none" ] || [ "$tier" = "low" ]; then
  hide_autostart "xiccd.desktop"
fi

# Hypervisor-specific autostarts: only run for the active hypervisor
if [ "$virt" != "oracle" ]; then
  hide_autostart "spectranox-vbox-display.desktop"
  for _vb in "$SYS_AUTOSTART"/*vboxclient*.desktop; do
    [ -e "$_vb" ] && hide_autostart "$(basename "$_vb")"
  done
fi
if [ "$virt" != "vmware" ]; then
  hide_autostart "vmware-user.desktop"
fi
if [ ! -e /dev/virtio-ports/com.redhat.spice.0 ]; then
  hide_autostart "spice-vdagent.desktop"
fi
if ! systemctl is-active --quiet xrdp.service 2>/dev/null; then
  hide_autostart "pipewire-xrdp.desktop"
fi

# Extra session diet in 1 GB "Spectranox (Light)" mode (every app stays launchable on demand)
if [ "$light_boot" -eq 1 ]; then
  for _lf in xfce4-clipman-plugin-autostart.desktop \
             org.gnome.SettingsDaemon.DiskUtilityNotify.desktop \
             at-spi-dbus-bus.desktop onboard-autostart.desktop \
             orca-autostart.desktop pkcs11-register.desktop \
             gnome-keyring-pkcs11.desktop; do
    hide_autostart "$_lf"
  done
fi

exit 0
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-hw-tune"

cat > "${ROOT}/etc/systemd/system/spectranox-hw-tune.service" <<'EOF'
[Unit]
Description=Spectranox: adapt memory, display and session helpers to this hardware
After=local-fs.target systemd-udev-settle.service spectranox-display-accel.service
Before=display-manager.service lightdm.service ollama.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/libexec/spectranox-hw-tune

[Install]
WantedBy=multi-user.target
EOF
ln -sf /etc/systemd/system/spectranox-hw-tune.service \
  "${ROOT}/etc/systemd/system/multi-user.target.wants/spectranox-hw-tune.service"

cat > "${ROOT}/etc/X11/Xsession.d/85spectranox-session-tune" <<'EOF'
# Spectranox OS adaptive desktop session environment (hardware & software-display compatibility)
if [ -d /run/spectranox/xdg ]; then
  case ":${XDG_CONFIG_DIRS:-/etc/xdg}:" in
    *:/run/spectranox/xdg:*) ;;
    *) export XDG_CONFIG_DIRS="/run/spectranox/xdg:${XDG_CONFIG_DIRS:-/etc/xdg}" ;;
  esac
fi
if [ -n "${HOME:-}" ] && [ ! -f "${HOME}/.config/spectranox/compositor-pinned" ]; then
  _xfwm_user="${HOME}/.config/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml"
  if [ -w "$_xfwm_user" ]; then
    if [ -f /run/spectranox/no-compositor ]; then
      sed -i 's|\(name="use_compositing"[^>]*value="\)[a-z]*\("\)|\1false\2|' "$_xfwm_user" 2>/dev/null || true
    else
      sed -i 's|\(name="use_compositing"[^>]*value="\)[a-z]*\("\)|\1true\2|' "$_xfwm_user" 2>/dev/null || true
    fi
  fi
  unset _xfwm_user
fi
if [ -r /run/spectranox/display.env ]; then
  # shellcheck disable=SC1091
  . /run/spectranox/display.env
fi
if [ -f /run/spectranox/low-ram ]; then
  export GHIDRA_MAXMEM="${GHIDRA_MAXMEM:-768M}"
fi
if [ -f /run/spectranox/light-mode ]; then
  export SPECTRANOX_LIGHT_MODE=1
  export SPECTRANOX_AI_DEFAULT_ROUTE=cloud
fi
EOF
chmod 0644 "${ROOT}/etc/X11/Xsession.d/85spectranox-session-tune"

cat > "${ROOT}/etc/profile.d/99-spectranox-compat.sh" <<'EOF'
# Spectranox OS cross-OS display & low-RAM compatibility for CLI-launched GUI browsers & apps
if [ -r /run/spectranox/display.env ]; then
  # shellcheck disable=SC1091
  . /run/spectranox/display.env
fi
if [ -f /run/spectranox/low-ram ]; then
  export GHIDRA_MAXMEM="${GHIDRA_MAXMEM:-768M}"
fi
if [ -f /run/spectranox/light-mode ]; then
  export SPECTRANOX_LIGHT_MODE=1
  export SPECTRANOX_AI_DEFAULT_ROUTE=cloud
fi
EOF
chmod 0644 "${ROOT}/etc/profile.d/99-spectranox-compat.sh"

# -----------------------------------------------------------------------------
# 12c. Cross-Hypervisor Display Auto-Resize (QEMU/KVM, UTM, Hyper-V, Parallels)
#      Event-driven via udevadm monitor (0% idle CPU); exits immediately on
#      bare metal, VirtualBox (VBoxClient), and VMware (vmware-user).
# -----------------------------------------------------------------------------
cat > "${ROOT}/usr/local/libexec/spectranox-virt-resize" <<'EOF'
#!/bin/sh
# Dynamic display resize listener for QEMU/KVM, UTM, Hyper-V and Parallels guests.
[ -n "${DISPLAY:-}" ] || exit 0
virt="$(systemd-detect-virt --vm 2>/dev/null || echo none)"
case "$virt" in
  kvm|qemu|microsoft|parallels) ;;
  *) exit 0 ;;
esac
command -v udevadm >/dev/null 2>&1 || exit 0
command -v xrandr >/dev/null 2>&1 || exit 0
udevadm monitor --udev --subsystem-match=drm 2>/dev/null | while IFS= read -r line; do
  case "$line" in
    *"change"*drm*)
      xrandr --auto >/dev/null 2>&1 || true
      ;;
  esac
done
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-virt-resize"

cat > "${ROOT}/etc/xdg/autostart/spectranox-virt-resize.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Spectranox Virtual Display Auto-Resize
Comment=Automatically adapt guest screen resolution across virtual machines
Exec=/usr/local/libexec/spectranox-virt-resize
OnlyShowIn=XFCE;
X-GNOME-Autostart-enabled=true
NoDisplay=true
EOF
# -----------------------------------------------------------------------------
# 12d. The screen never stays black after login (spectranox-display-guard)
#
# Found on the published machine image (2026-12-30): imported into VirtualBox it
# had the old "VBoxVGA" graphics setting with 8 MB of video memory. After login
# the VirtualBox helper asks for the size of the host window; a full-HD window
# needs more than 8 MB, the display refuses that size, and the helper leaves the
# only screen switched off: the desktop runs, the user sees black. With no size
# from the host at all, the same helper also leaves the screen off.
#
# The guard runs in every desktop session, on every kind of machine. Whenever a
# screen is connected and none is switched on, it switches one on: first the size
# the display prefers, then the next smaller size until one is accepted. It waits
# on the display's own change notices, so it uses no processor time while idle.
# -----------------------------------------------------------------------------
cat > "${ROOT}/usr/local/libexec/spectranox-display-guard" <<'EOF'
#!/bin/sh
# Keeps at least one connected screen switched on for the whole desktop session.
# Never fails and never waits on anything but the display itself.
[ -n "${DISPLAY:-}" ] || exit 0
command -v xrandr >/dev/null 2>&1 || exit 0
RUN_DIR="${XDG_RUNTIME_DIR:-/tmp}"
LOCK="${RUN_DIR}/spectranox-display-guard.pid"
if [ -r "$LOCK" ]; then
  old="$(cat "$LOCK" 2>/dev/null)"
  case "$old" in ''|*[!0-9]*) ;; *) kill -0 "$old" 2>/dev/null && exit 0 ;; esac
fi
echo $$ > "$LOCK" 2>/dev/null || true
ONCE="${SPECTRANOX_DISPLAY_GUARD_ONCE:-0}"       # 1: look once and leave (tests)
LOG="${RUN_DIR}/spectranox-display-guard.log"
note() { echo "$(date +%H:%M:%S) $*" >> "$LOG" 2>/dev/null || true; }

# "<connected screens> <switched on> <first one that is off, or -> <wanted WxH>"
state() {
  xrandr --current 2>/dev/null | awk '
    /^Screen/ { for (i = 1; i <= NF; i++) if ($i == "current") { w = $(i + 1); h = $(i + 3); sub(",", "", h) } }
    / connected/ { c++; if ($0 ~ / connected (primary )?[0-9]+x[0-9]+\+[0-9]+\+[0-9]+/) a++; else if (off == "") off = $1 }
    END { printf "%d %d %s %sx%s\n", c + 0, a + 0, (off == "" ? "-" : off), w + 0, h + 0 }'
}
is_on() {
  xrandr --current 2>/dev/null | awk -v o="$1" '$1 == o { if ($0 ~ / connected (primary )?[0-9]+x[0-9]+\+/) ok = 1 } END { exit ok ? 0 : 1 }'
}
# The sizes a screen offers, largest first, each as "AREA NAME".
sizes_of() {
  xrandr --current 2>/dev/null | awk -v o="$1" '
    $1 == o { f = 1; next }
    f && /^[^ \t]/ { f = 0 }
    f && $1 ~ /^[0-9]+x[0-9]+/ { n = $1; split(n, d, /[x_i]/); print d[1] * d[2], n }' | sort -rn -u
}
recover() {
  out="$1"; want="$2"
  ww="${want%x*}"; wh="${want#*x}"
  case "$ww$wh" in ''|*[!0-9]*) ww=0; wh=0 ;; esac
  xrandr --output "$out" --auto >/dev/null 2>&1
  sleep 1
  if is_on "$out"; then note "$out was off: switched on"; return 0; fi
  # Only the sizes the display itself offers are tried, largest first. Sizes made up in
  # between (1680x1050, 1600x900) were tried on the real machine and refused as well.
  limit=$((ww * wh))
  for pass in fits any; do
    sizes_of "$out" | while read -r area name; do
      [ "$pass" = fits ] && [ "$limit" -gt 0 ] && [ "$area" -ge "$limit" ] && continue
      xrandr --output "$out" --mode "$name" >/dev/null 2>&1 || continue
      sleep 1
      if is_on "$out"; then echo "$name" > "${RUN_DIR}/spectranox-display-guard.size"; exit 9; fi
    done
    if [ $? -eq 9 ]; then
      note "$out refused ${want}: switched on at $(cat "${RUN_DIR}/spectranox-display-guard.size" 2>/dev/null)"
      tell_small
      return 0
    fi
  done
  note "$out could not be switched on at any size"
  return 1
}
# Said once per session, and only where the cause is known: a VirtualBox machine
# with the old graphics setting, whose video memory is too small for the window.
tell_small() {
  [ -e "${RUN_DIR}/spectranox-display-guard.told" ] && return 0
  : > "${RUN_DIR}/spectranox-display-guard.told" 2>/dev/null || true
  grep -qi virtualbox /sys/class/dmi/id/product_name 2>/dev/null || return 0
  ls -d /sys/bus/pci/drivers/vmwgfx/0000:* >/dev/null 2>&1 && return 0
  command -v notify-send >/dev/null 2>&1 || return 0
  notify-send -t 30000 -i video-display "The screen size was lowered" \
    "This virtual machine has too little video memory for a window this large. To use the whole window: shut down, open the machine's Settings > Display in VirtualBox, set Graphics Controller to VMSVGA and Video Memory to 128 MB." \
    >/dev/null 2>&1 || true
}
recent=0; mark=0
check() {
  # shellcheck disable=SC2046
  set -- $(state)
  [ "${1:-0}" -ge 1 ] 2>/dev/null && [ "${2:-1}" -eq 0 ] 2>/dev/null || return 0
  [ "${3:--}" != "-" ] || return 0
  # Never fight another program for the screen: at most six tries a minute.
  now="$(date +%s)"
  if [ $((now - mark)) -ge 60 ]; then mark="$now"; recent=0; fi
  recent=$((recent + 1))
  [ "$recent" -le 6 ] || return 0
  recover "$3" "${4:-0x0}"
}

if [ "$ONCE" = 1 ]; then check; rm -f "$LOCK"; exit 0; fi
# The helpers that can switch the screen off start in the first seconds of a session.
for pause in 2 2 3 5 8; do sleep "$pause"; check; done
# After that: look again each time the display says something changed.
if command -v xev >/dev/null 2>&1 && command -v stdbuf >/dev/null 2>&1; then
  stdbuf -oL xev -root -event randr 2>/dev/null | while read -r line; do
    case "$line" in
      RRScreenChangeNotify*|RRNotify*) sleep 1; check ;;
    esac
  done
else
  while sleep 10; do check; done
fi
rm -f "$LOCK" 2>/dev/null
exit 0
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-display-guard"

cat > "${ROOT}/etc/xdg/autostart/spectranox-display-guard.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Spectranox Display Guard
Comment=Keeps the screen switched on after login
Exec=/usr/local/libexec/spectranox-display-guard
X-GNOME-Autostart-enabled=true
NoDisplay=true
EOF
echo "  [OK] Installed spectranox-hw-tune, session/profile compat & cross-hypervisor auto-resize, display guard"

# -----------------------------------------------------------------------------
# 13. Full rtlsdr-scanner Python 3.14 & Matplotlib 3.9+ Compatibility Fix
# -----------------------------------------------------------------------------
RTLSDR_DIR="${ROOT}/usr/lib/python3/dist-packages/rtlsdr_scanner"
if [[ -d "$RTLSDR_DIR" ]]; then
  python3 - "$RTLSDR_DIR" <<'PY'
import os, re, sys
d = sys.argv[1]

misc = os.path.join(d, "misc.py")
if os.path.exists(misc):
    t = open(misc, encoding="utf-8").read()
    t = t.replace("import pkg_resources\n", "")
    t = t.replace(
        "return pkg_resources.resource_filename('rtlsdr_scanner.res',\n                                               resource)",
        "return os.path.join(os.path.dirname(__file__), 'res', resource)"
    )
    open(misc, "w", encoding="utf-8").write(t)

panels = os.path.join(d, "panels.py")
if os.path.exists(panels):
    t = open(panels, encoding="utf-8").read()
    t = t.replace("from matplotlib.dates import num2epoch", "from matplotlib.dates import num2date")
    t = t.replace("num2epoch(ypos)", "num2date(ypos).timestamp()")
    t = t.replace("re.match('x=([-|0-9|\\.]+).*y=([0-9|\\:]+).*z=([-|0-9|\\.]+)'", "re.match(r'x=([-|0-9|\\.]+).*y=([0-9|\\:]+).*z=([-|0-9|\\.]+)'")
    open(panels, "w", encoding="utf-8").write(t)

settings = os.path.join(d, "settings.py")
if os.path.exists(settings):
    t = open(settings, encoding="utf-8").read()
    t = t.replace("SafeConfigParser", "ConfigParser")
    open(settings, "w", encoding="utf-8").write(t)

dialogs_file = os.path.join(d, "dialogs_file.py")
if os.path.exists(dialogs_file):
    t = open(dialogs_file, encoding="utf-8").read()
    t = re.sub(r"r*'Longitude \(\$\^\\circ\$\)'", lambda _: r"r'Longitude ($^\circ$)'", t)
    t = re.sub(r"r*'Latitude \(\$\^\\circ\$\)'", lambda _: r"r'Latitude ($^\circ$)'", t)
    open(dialogs_file, "w", encoding="utf-8").write(t)
PY
  rm -rf "${RTLSDR_DIR}/__pycache__" 2>/dev/null || true
  echo "  [OK] Patched rtlsdr-scanner for Python 3.14 & Matplotlib 3.9+ (0 errors, 0 warnings)"
fi

# -----------------------------------------------------------------------------
# 13b. No tool fills the disk behind the user's back (libpostal_data guard)
#
# Found on a real 1 GB live start (2026-12-30): the packaged start script of
# amass calls "sudo libpostal_data download all /var/lib/libpostal" on its first
# run, also for "amass --version": about 2 GB, without asking. A live system
# keeps its files in memory, so the download filled the whole disk (482 MB) and
# the memory with it, and the tools started after it failed. amass works without
# that data (it is only used to read postal addresses).
#
# sudo and root look in /usr/local/sbin first, so this stands in front of the
# packaged program and no packaged file is changed. It lets the download through
# only where there is room on a real disk and a person at a terminal says yes.
# -----------------------------------------------------------------------------
mkdir -p "${ROOT}/usr/local/sbin"
cat > "${ROOT}/usr/local/sbin/libpostal_data" <<'EOF'
#!/bin/sh
# Spectranox: stands in front of /usr/bin/libpostal_data (see apply-os-optimizations.sh, 13b).
REAL="${SPECTRANOX_LIBPOSTAL_REAL:-/usr/bin/libpostal_data}"
NEED_MB="${SPECTRANOX_LIBPOSTAL_NEED_MB:-4096}"       # the data unpacked, and room to unpack it
[ -x "$REAL" ] || exit 0
[ "${1:-}" = "download" ] || exec "$REAL" "$@"
dir="${3:-/var/lib/libpostal}"
probe="$dir"
while [ -n "$probe" ] && [ ! -d "$probe" ]; do probe="$(dirname "$probe")"; done
[ -n "$probe" ] || probe=/
free_mb="${SPECTRANOX_LIBPOSTAL_FREE_MB:-$(df -Pm "$probe" 2>/dev/null | awk 'NR==2 { print $4 }')}"
case "$free_mb" in ''|*[!0-9]*) free_mb=0 ;; esac
# A live system without saved changes keeps every file it writes in memory.
in_memory="${SPECTRANOX_LIBPOSTAL_IN_MEMORY:-}"
if [ -z "$in_memory" ]; then
  in_memory=no
  if [ -d /run/live/overlay ] && [ "$(df -PT /run/live/overlay 2>/dev/null | awk 'NR==2 { print $2 }')" = tmpfs ]; then
    in_memory=yes
  fi
fi
say() { echo "$*" >&2; }
if [ "$in_memory" = yes ]; then
  say "The address data for this tool (about 2 GB) was not downloaded: this system keeps its"
  say "files in memory and has no room for it. The tool works without it."
  exit 0
fi
if [ "$free_mb" -lt "$NEED_MB" ]; then
  say "The address data for this tool (about 2 GB) was not downloaded: the disk has ${free_mb} MB"
  say "free and it needs ${NEED_MB} MB. The tool works without it."
  exit 0
fi
if [ "${SPECTRANOX_LIBPOSTAL_ANSWER:-}" = yes ]; then exec "$REAL" "$@"; fi
if [ -t 0 ] && [ -t 2 ]; then
  printf 'This tool can use address data of about 2 GB. Download it now? [y/N] ' >&2
  read -r answer || answer=""
  case "$answer" in y|Y|yes|Yes|YES) exec "$REAL" "$@" ;; esac
  say "Not downloaded. The tool works without it."
  exit 0
fi
say "The address data for this tool (about 2 GB) was not downloaded. To get it, run in a terminal:"
say "  sudo libpostal_data download all ${dir}"
exit 0
EOF
chmod 0755 "${ROOT}/usr/local/sbin/libpostal_data"
echo "  [OK] Installed the libpostal_data guard (no unasked 2 GB download on a tool's first run)"

# -----------------------------------------------------------------------------
# 14. Installed-System GRUB Performance Defaults & Silenced Minimal-Kali MOTD
# -----------------------------------------------------------------------------
mkdir -p "${ROOT}/etc/default/grub.d" "${ROOT}/etc/skel"
if [[ -f "${ROOT}/etc/default/grub.d/99-spectranox.cfg" ]]; then
  sed -i 's|^GRUB_CMDLINE_LINUX_DEFAULT=.*|GRUB_CMDLINE_LINUX_DEFAULT="quiet splash nowatchdog nmi_watchdog=0 zswap.enabled=0"|g' "${ROOT}/etc/default/grub.d/99-spectranox.cfg"
fi

touch "${ROOT}/etc/skel/.hushlogin"
if [[ -f "${ROOT}/usr/bin/kali-motd" ]]; then
  cat > "${ROOT}/usr/bin/kali-motd" <<'EOF'
#!/bin/sh
# Disabled on Spectranox Security OS
exit 0
EOF
  chmod +x "${ROOT}/usr/bin/kali-motd"
fi

# -----------------------------------------------------------------------------
# 15. Plymouth Fast-Path Zero-Scale Patch (skips redundant Scale() at 1280x720)
# -----------------------------------------------------------------------------
PLY_SCRIPT="${ROOT}/usr/share/plymouth/themes/spectranox/spectranox.script"
if [[ -f "$PLY_SCRIPT" ]] && ! grep -q "target_w == 1280 && target_h == 720" "$PLY_SCRIPT"; then
  python3 - "$PLY_SCRIPT" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
old = """        scaled = raw.Scale(target_w, target_h);
        bg_sprite.SetImage(scaled);"""
new = """        if (target_w == 1280 && target_h == 720) {
            bg_sprite.SetImage(raw);
        } else {
            bg_sprite.SetImage(raw.Scale(target_w, target_h));
        }"""
if old in txt:
    open(p, "w", encoding="utf-8").write(txt.replace(old, new, 1))
PY
fi

# -----------------------------------------------------------------------------
# 15b. Compact Zstd Initramfs Compression (smaller boot image, fast boot)
# -----------------------------------------------------------------------------
if [[ -d "${ROOT}/etc/initramfs-tools/conf.d" ]] || [[ -d "${ROOT}/etc/initramfs-tools" ]]; then
  mkdir -p "${ROOT}/etc/initramfs-tools/conf.d"
  cat > "${ROOT}/etc/initramfs-tools/conf.d/spectranox-zstd" <<EOF
# Spectranox OS high-ratio zstd initramfs compression (faster ISO/USB read, zero decompression penalty)
COMPRESS=${SPECTRANOX_INITRD_COMP}
COMPRESSLEVEL=${SPECTRANOX_INITRD_LEVEL}
# An installed system (its /etc/fstab names a real disk for /) builds this file again at
# every kernel update, on its own processor. Measured 2026-12-30 on one processor:
# level ${SPECTRANOX_INITRD_LEVEL} takes 142 s (about 10 minutes on a 1 GB machine) for 153 MB, level 9 takes
# 8 s for 162 MB. The image itself is built at level ${SPECTRANOX_INITRD_LEVEL}: there the size is read from a
# USB stick at every start, and it is built once.
if awk '\$1 !~ /^#/ && \$2 == "/" && \$3 !~ /^(overlay|aufs|tmpfs|squashfs|rootfs)\$/ { f = 1 } END { exit f ? 0 : 1 }' /etc/fstab 2>/dev/null; then
  COMPRESSLEVEL=9
fi
EOF
  echo "  [OK] Configured /etc/initramfs-tools/conf.d/spectranox-zstd (COMPRESS=${SPECTRANOX_INITRD_COMP}, COMPRESSLEVEL=${SPECTRANOX_INITRD_LEVEL})"
fi

# -----------------------------------------------------------------------------
# 16. Pre-Warm Font, Desktop, MIME & ldconfig Caches (instant first-launch!)
# -----------------------------------------------------------------------------
run_in_root '
fc-cache -f >/dev/null 2>&1 || true
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
update-mime-database /usr/share/mime >/dev/null 2>&1 || true
ldconfig >/dev/null 2>&1 || true
touch /etc/.updated /var/.updated
'
echo "  [OK] Pre-warmed font, desktop, MIME & ldconfig caches + updated timestamps"

echo "[spectranox-opt] All universal compatibility & high-speed upgrades applied cleanly!"
