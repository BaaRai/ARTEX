#!/bin/bash
# playwright-cli inside the sandbox worker.
#
# The CLI defaults to the Google Chrome channel (/opt/google/chrome/chrome),
# which this image does not ship: it carries Playwright's own Chromium under
# /opt/ms-playwright. Add `--browser chromium` to `open` unless the caller
# already picked a browser, and leave every other command untouched.
set -e

args=("$@")
open_idx=-1
has_browser=0
for i in "${!args[@]}"; do
    case "${args[$i]}" in
        --browser|--browser=*) has_browser=1 ;;
        open) [ "$open_idx" -lt 0 ] && open_idx=$i ;;
    esac
done

if [ "$open_idx" -ge 0 ] && [ "$has_browser" -eq 0 ]; then
    args=("${args[@]:0:open_idx+1}" "--browser" "chromium" "${args[@]:open_idx+1}")
fi

exec node /usr/local/lib/node_modules/@playwright/cli/playwright-cli.js "${args[@]}"
