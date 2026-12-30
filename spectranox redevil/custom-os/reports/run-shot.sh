#!/usr/bin/env bash
# One-off: render the Settings "Emergency protocols" page from the ISO overlay and screenshot it.
exec >/workspace/reports/shot.log 2>&1
set -x
S=/workspace/live-build/scripts/test-settings-ui.sh
command -v squashfuse || echo "NO squashfuse"
command -v import || echo "NO import"
command -v Xvfb || echo "NO Xvfb"
bash "$S" close || true
bash "$S" open || { echo "OPEN_FAILED"; exit 1; }
bash "$S" install || { echo "INSTALL_FAILED"; bash "$S" close; exit 1; }
bash "$S" start || { echo "START_FAILED"; bash "$S" close; exit 1; }
bash "$S" app protocols security || { echo "APP_FAILED"; bash "$S" close; exit 1; }
bash "$S" shot /workspace/reports/settings-emergency-protocols.png || { echo "SHOT_FAILED"; bash "$S" close; exit 1; }
bash "$S" close
echo DONE_SHOT
