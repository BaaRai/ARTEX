#!/bin/sh
# Same measurements on any of the three systems. Prints name=value lines.
export DISPLAY=:0; [ -f "$HOME/.Xauthority" ] && export XAUTHORITY="$HOME/.Xauthority"
export LC_ALL=C
# measure at a fixed moment after the kernel started, the same on every system
while [ "$(cut -d. -f1 /proc/uptime)" -lt "${SETTLE:-150}" ]; do sleep 2; done
echo "clock_start=$(date +%s)"
echo "os=$(. /etc/os-release; echo "$PRETTY_NAME")"; echo "kernel=$(uname -r)"; echo "cmdline=$(cut -c1-90 /proc/cmdline)"
echo "cpus=$(nproc)"; echo "mem_total_mb=$(free -m | awk '/^Mem/{print $2}')"
echo "virt=$(systemd-detect-virt 2>/dev/null)"; echo "video_driver=$(basename "$(readlink -f /sys/class/drm/card0/device/driver 2>/dev/null)")"
echo "renderer=$(glxinfo 2>/dev/null | awk -F: '/OpenGL renderer/{print $2}' | cut -c1-60)"
up=$(cut -d' ' -f1 /proc/uptime | cut -d. -f1)
echo "uptime_at_measure_s=$up"
echo "systemd_analyze=$(systemd-analyze 2>&1 | head -1 | cut -c1-140)"
echo "graphical_target=$(systemd-analyze 2>&1 | sed -n 2p | cut -c1-100)"
for p in spectranox-shell/shell.py xfce4-panel mate-panel plasmashell gnome-shell; do
  pid=$(pgrep -o -f "$p" 2>/dev/null) || continue
  et=$(ps -o etimes= -p "$pid" | tr -d ' '); echo "desktop_panel=$p"; echo "desktop_panel_started_at_s=$((up - et))"; break
done
echo "session_type=${XDG_SESSION_TYPE:-$(loginctl show-session "$(loginctl list-sessions --no-legend | awk '$3!="" && $4=="seat0"{print $1; exit}')" -p Type --value 2>/dev/null)}"
for g in sddm-greeter lightdm-gtk-greeter sddm lightdm; do gp=$(pgrep -o -f "$g" 2>/dev/null) || continue; echo "login_manager=$g started_at_s=$((up - $(ps -o etimes= -p "$gp" | tr -d ' ')))"; break; done
echo "desktop_panel_started_epoch=$(( $(date +%s) - ${et:-0} ))"
xs=$(pgrep -o -x Xorg || pgrep -o -x X || pgrep -o -x kwin_wayland); [ -n "$xs" ] && echo "display_server_started_at_s=$((up - $(ps -o etimes= -p "$xs" | tr -d ' ')))"
echo "desktop=$XDG_CURRENT_DESKTOP $(pgrep -l -x 'xfce4-session|mate-session|plasmashell' | awk '{print $2}' | head -1)"
echo "screen=$(xrandr 2>/dev/null | awk '/\*/{print $1; exit}')"
sleep 5
free -m | awk '/^Mem/{print "mem_used_mb="$3; print "mem_free_mb="$4; print "mem_buffcache_mb="$6; print "mem_available_mb="$7} /^Swap/{print "swap_total_mb="$2; print "swap_used_mb="$3}'
echo "zram=$(cat /sys/block/zram0/disksize 2>/dev/null | awk '{print int($1/1048576)" MB"}')"
echo "processes=$(ps -e --no-headers | wc -l)"; echo "threads=$(ps -eL --no-headers | wc -l)"
echo "services_running=$(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | wc -l)"
echo "failed_units=$(systemctl --failed --no-legend 2>/dev/null | wc -l) $(systemctl --failed --no-legend 2>/dev/null | awk '{print $2}' | xargs)"
echo "boot_errors=$(journalctl -b -p err --no-pager -q 2>/dev/null | wc -l)"
echo "idle_cpu_percent=$(vmstat 5 3 | tail -1 | awk '{print $15}')"
echo "packages=$(dpkg-query -f '.\n' -W 2>/dev/null | wc -l)"
echo "commands_on_path=$(for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do ls "$d" 2>/dev/null; done | sort -u | wc -l)"
echo "root_used=$(df -h / | awk 'NR==2{print $3" of "$2" ("$1")"}')"
echo "top_memory=$(ps -eo rss,comm --sort=-rss --no-headers | head -6 | awk '{printf "%s:%dMB ", $2, $1/1024}')"
# --- program start times: seconds until a new window is on screen ---
# the windows on screen, by their ids. A NEW id is looked for, not a higher count: a dock that hides
# itself when a large window opens would leave the count unchanged.
ids() { xprop -root _NET_CLIENT_LIST 2>/dev/null | sed 's/.*#//' | tr ',' '\n' | tr -d ' ' | grep 0x | sort; }
wins() { ids | wc -l; }
newwin() { ids > /tmp/.w1; [ -n "$(comm -13 /tmp/.w0 /tmp/.w1)" ]; }
start_time() {  # start_time NAME command...
  name=$1; shift; ids > /tmp/.w0; t0=$(date +%s%N)
  ( "$@" >/dev/null 2>&1 & )
  end=$(( $(date +%s) + 120 )); ok=1
  while ! newwin; do sleep 0.1; [ "$(date +%s)" -ge "$end" ] && { ok=0; break; }; done
  t1=$(date +%s%N); if [ $ok = 0 ]; then echo "$name=NO WINDOW in 120 s"; else echo "$name=$(( (t1 - t0) / 1000000 )) ms"; fi
}
command -v xprop >/dev/null || echo "window_timing=not possible (no xprop)"
if command -v xprop >/dev/null && [ "$(wins)" -ge 0 ]; then
  # programs started for timing draw through the X layer, so their windows can be seen by the timer
# on a Wayland session too (Parrot); on the other two this changes nothing
[ "${XDG_SESSION_TYPE:-}" = wayland ] && export GDK_BACKEND=x11 MOZ_ENABLE_WAYLAND=0 QT_QPA_PLATFORM=xcb
  # the terminal the system itself opens: the desktop's own on Plasma (Parrot), else the system default
  if pgrep -x plasmashell >/dev/null; then term=$(command -v konsole); else term=$(readlink -f "$(command -v x-terminal-emulator)"); fi
  [ -x "$term" ] || term=$(command -v qterminal || command -v xfce4-terminal || command -v konsole)
  echo "terminal_program=$(basename "$term")"
  start_time terminal_first_start "$term"; sleep 3
  start_time terminal_second_start "$term"; sleep 3
  ff=$(command -v firefox || command -v firefox-esr)
  start_time firefox_first_start "$ff" about:blank; sleep 12
  free -m | awk '/^Mem/{print "mem_used_with_firefox_mb="$3; print "mem_available_with_firefox_mb="$7}'
  pkill -x firefox-esr; pkill -x firefox; pkill -x firefox-bin; sleep 6
  start_time firefox_second_start "$ff" about:blank; sleep 8; pkill -x firefox-esr; pkill -x firefox; pkill -x firefox-bin; sleep 6
  fm=$(command -v thunar || command -v dolphin || command -v caja || command -v pcmanfm)
  start_time file_manager_start "$fm"; sleep 3
fi
# --- tool start times (help text), three security tools every one of them ships ---
for t in "nmap --version" "msfconsole --version" "sqlmap --version" "python3 -c pass" "wireshark --version" "hydra -h" "john --help" "aircrack-ng --help" "nikto -Version"; do
  n=$(echo "$t" | cut -d' ' -f1); command -v "$n" >/dev/null || { echo "tool_$n=not installed"; continue; }
  t0=$(date +%s%N); timeout 120 $t >/dev/null 2>&1; t1=$(date +%s%N); echo "tool_$n=$(( (t1 - t0) / 1000000 )) ms"
done
# --- disk and processor speed inside the machine (shows the test bed was equal) ---
t0=$(date +%s%N); python3 -c "
import hashlib
h=hashlib.sha256(); b=b'x'*1048576
for i in range(300): h.update(b)" ; t1=$(date +%s%N); echo "cpu_hash_300mb=$(( (t1 - t0) / 1000000 )) ms"
free -m | awk '/^Mem/{print "mem_used_end_mb="$3}'
here=$(dirname "$0"); [ -f "$here/tools25.py" ] && python3 "$here/tools25.py" 2>&1
echo "clock_end=$(date +%s)"; echo "uptime_end_s=$(cut -d. -f1 /proc/uptime)"
echo "bench_done=1"
