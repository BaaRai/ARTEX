#!/bin/sh
# bbot entrypoint for the sandbox worker.
#
# The venv (/opt/bbot) and the preinstalled module tools (/opt/bbot-home/tools)
# are read-only image content. bbot still expects writable cache/temp/lib dirs,
# so point BBOT_SHARED_DEPS_DIR at the per-task workspace and expose the baked
# tools through a symlink (the image patches the one writability probe in
# helper.py for that case). Scan state stays in `home`, also in the workspace.
# The config seed only provides defaults; the skills pass everything else with -c.
set -e

H="${BBOT_HOME:-/workspace/.bbot}"
D="${BBOT_SHARED_DEPS_DIR:-/workspace/.bbot-deps}"

mkdir -p "$H/logs" "$H/scans" "$H/temp" "$H/cache" "$D/cache" "$D/temp" "$D/lib"
if [ ! -e "$D/tools" ] && [ ! -L "$D/tools" ]; then
    ln -s /opt/bbot-home/tools "$D/tools"
fi
# Seed bbot's dependency bookkeeping from the panel build, otherwise it thinks
# every core dependency is missing and runs the Ansible installer on first run.
if [ ! -f "$D/cache/depsinstaller/setup_status.json" ]; then
    cp -a /opt/bbot-home/cache/. "$D/cache/" 2>/dev/null || true
fi
export BBOT_SHARED_DEPS_DIR="$D"

CFG="${XDG_CONFIG_HOME:-$HOME/.config}/bbot/bbot.yml"
if [ ! -f "$CFG" ]; then
    mkdir -p "$(dirname "$CFG")"
    cp /opt/bbot-home/bbot.yml "$CFG"
fi

exec /opt/bbot/bin/bbot --no-deps -c home="$H" "$@"
