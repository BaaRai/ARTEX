#!/usr/bin/env bash
# Calibration report for egress-guard.
#  1) destinations the firewall flagged (would be / were blocked), mapped back to DNS names
#  2) names the ARTEX container resolved that are NOT covered by the allowlist
# Usage: egress-guard/report.sh [since]   (default since: "24 hours ago"; journalctl syntax)
# Reading the kernel log needs the adm/systemd-journal group or sudo.
set -euo pipefail
cd "$(dirname "$0")"
SINCE="${1:-24 hours ago}"
LOG=logs/dnsmasq.log

suffixes() { sed -e 's/#.*//' -e 's/[[:space:]]//g' lists/base-domains.txt lists/scope-domains.txt | tr 'A-Z' 'a-z' | sed -e 's/^\*\.//' -e 's/^\.//' | grep -v '^$' || true; }

declare -A ip2name
if [ -f "$LOG" ]; then
  while read -r name ip; do ip2name[$ip]="$name"; done < <(awk '
    NF >= 4 && $NF ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $(NF-1) == "is" &&
      $(NF-3) ~ /^(reply|cached)$/ {print $(NF-2), $NF}
  ' "$LOG")
fi

echo "=== 1) Connections flagged by the firewall (since: $SINCE) ==="
# --version stops before a journal is opened, so an invalid period is reported without access to it too.
command -v journalctl >/dev/null && journalctl --since "$SINCE" --version >/dev/null
# Without access to the system journal, journalctl may still exit 0 and only hint at it on stderr, unless -q is given.
note=""
if [ -z "$(journalctl -k -n 1 -q --no-pager 2>/dev/null)" ]; then note=$(journalctl -k -n 1 --no-pager 2>&1 >/dev/null || true); fi
if [[ "$note" == *"insufficient permissions"* || "$note" == *"You are currently not seeing messages from"* ]]; then
  echo "(cannot read kernel log: run with sudo or add your user to the adm group)"
else
  # No journalctl -g: it exits 1 both on an error and when nothing matches.
  # lastpipe keeps the row count in this shell, and a failed read stops the script before "(none)".
  shopt -s lastpipe
  rows=0
  journalctl -k --since "$SINCE" -q --no-pager \
    | { grep -oE 'ARTEX-EGRESS-[a-z]+ .*DST=[0-9.]+.*PROTO=[A-Z]+( .*DPT=[0-9]+)?' || [ "$?" -eq 1 ]; } \
    | sed -E 's/^ARTEX-EGRESS-([a-z]+) .*DST=([0-9.]+).*PROTO=([A-Z]+)( .*DPT=([0-9]+))?.*/\1 \2 \3 \5/' \
    | sort | uniq -c | sort -rn \
    | while read -r cnt mode ip proto port; do
        rows=$((rows + 1))
        printf '%6s  %-8s %-16s %-5s %-6s %s\n' "$cnt" "$mode" "$ip" "$proto" "${port:--}" "${ip2name[$ip]:-(no DNS: direct IP)}"
      done
  # A notice such as "No journal files were found." comes with exit 0 and is hidden by -q, so show it here.
  if [ "$rows" -eq 0 ]; then echo "(${note:-none})"; fi
fi

echo
echo "=== 2) Resolved names outside the allowlist (candidates to allow or investigate) ==="
if [ -f "$LOG" ]; then
  mapfile -t sfx < <(suffixes)
  awk '/ query\[(A|AAAA)\] / {for(i=1;i<=NF;i++) if($i ~ /^query\[/){print tolower($(i+1))}}' "$LOG" | sort | uniq -c | sort -rn \
    | while read -r cnt name; do
        ok=0; for s in "${sfx[@]}"; do [[ "$name" == "$s" || "$name" == *".$s" ]] && { ok=1; break; }; done
        if [ $ok -eq 0 ]; then printf '%6s  %s\n' "$cnt" "$name"; fi
      done
else
  echo "(no $LOG yet)"
fi
