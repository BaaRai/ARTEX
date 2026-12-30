#!/usr/bin/env bash
# Pictures of the clock widget (test only). Runs inside the spectranox-clock-test container.
#   shots.sh before|after SIZE
# before: the run 15 image's own shell; after: the fixed source, installed with apply-home-ui.sh.
set -u
MODE="$1"; SIZE="$2"
R=/mnt/root
T="bash /t/test-home-ui.sh"
OUT=/out/pictures
mkdir -p "$OUT"
SH=/usr/local/share/spectranox-shell/shell.py

if [ "$MODE" = before ]; then
  cp /mnt/sq$SH $R$SH
else
  bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-home-ui.sh) $R /workspace/live-build/home-ui >/dev/null
fi
echo "$MODE $SIZE shell sha256: $(sha256sum $R$SH | cut -c1-16)"

HOME_UI_WAIT=18 $T start $R "$SIZE"
geom() {
  $T run $R "echo -n \"clock windows: \$(xwininfo -root -tree | grep -c '\"spectranox-clock\"') \"; xwininfo -name spectranox-clock 2>/dev/null | grep -E 'Absolute upper-left|Width|Height' | tr -s ' ' | tr '\n' ' '"
  echo
}
# 1. the shell as the session starts it, with today's real date
$T shot $R "$OUT/$MODE-$SIZE-today-real-start.png"
echo "  today (real start): $(geom)"

stop_shell() {
  # patterns anchored at the start, so they never match the shell that runs this command
  $T run $R "pkill -f '^/bin/sh /usr/local/bin/spectranox-shell'; sleep 0.5; pkill -f '^python3 (/usr/local/share/spectranox-shell/shell.py|/opt/clocktest/run_shell.py)'; sleep 1.5" >/dev/null 2>&1
}
fixed_clock() {   # name, 'YYYY-MM-DD HH:MM', language
  stop_shell
  $T run $R "LANG=$3 nohup python3 /opt/clocktest/run_shell.py $SH '$2' fixed >/tmp/run_shell-$1.log 2>&1 & sleep 7"
  $T shot $R "$OUT/$MODE-$SIZE-$1.png"
  echo "  $1: $(geom)"
}
demo() {
  stop_shell
  $T run $R "SPECTRANOX_SHELL_DEMO=1 nohup python3 $SH >/tmp/demo.log 2>&1 & sleep 7"
  $T shot $R "$OUT/$MODE-$SIZE-demo.png"
  echo "  demo: $(geom)"
}
demo
fixed_clock today-fixed "2026-12-23 17:42" C.UTF-8
fixed_clock 30-september "2026-09-30 17:42" C.UTF-8
if [ "$MODE" = after ]; then
  fixed_clock greek-20-february "2026-02-20 17:42" el_GR.UTF-8
  fixed_clock polish-30-october "2028-10-30 17:42" pl_PL.UTF-8
fi
for f in /tmp/run_shell-*.log /tmp/demo.log; do
  [ -s "$R$f" ] && { echo "--- $f"; grep -v -i 'warning' "$R$f" | head -5; }
done
$T stop $R
