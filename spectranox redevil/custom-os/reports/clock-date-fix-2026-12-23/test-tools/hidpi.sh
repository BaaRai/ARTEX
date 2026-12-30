#!/usr/bin/env bash
# The fixed shell on a 2x screen (2560x1600 with GDK_SCALE=2) and a 4K screen at 1x (test only).
set -u
R=/mnt/root
T="bash /t/test-home-ui.sh"
OUT=/out/pictures
SH=/usr/local/share/spectranox-shell/shell.py
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-home-ui.sh) $R /workspace/live-build/home-ui >/dev/null
echo "shell sha256: $(sha256sum $R$SH | cut -c1-16)"
for CASE in "2560x1600 2" "3840x2160 1"; do
  set -- $CASE
  HOME_UI_WAIT=18 $T start $R "$1"
  $T run $R "pkill -f '^/bin/sh /usr/local/bin/spectranox-shell'; sleep 0.5; pkill -f '^python3 (/usr/local/share/spectranox-shell/shell.py|/opt/clocktest/run_shell.py)'; sleep 1.5" >/dev/null 2>&1
  $T run $R "GDK_SCALE=$2 nohup python3 /opt/clocktest/run_shell.py $SH '2026-09-30 17:42' fixed >/tmp/hidpi.log 2>&1 & sleep 8"
  $T shot $R "$OUT/after-$1-scale$2-30-september.png"
  echo "$1 scale $2: $($T run $R "echo -n \"clock windows: \$(xwininfo -root -tree | grep -c '\"spectranox-clock\"') \"; xwininfo -name spectranox-clock | grep -E 'Absolute upper-left|Width|Height' | tr -s ' ' | tr '\n' ' '")"
  $T stop $R
done
