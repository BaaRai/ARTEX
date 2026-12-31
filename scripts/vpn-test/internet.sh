#!/bin/sh
# The internet of scripts/test-vpn.sh stack. Its DNS server is the one of the
# user's provider: it answers for every name, so that a leaked lookup would work.
set -eu
device="$(ip -o -4 address show | awk -v net=" $INET." 'index($0, net) {print $2; exit}')"
for host in 80 90 91; do ip address add "$INET.$host/24" dev "$device"; done
dnsmasq --keep-in-foreground --no-resolv --no-hosts --log-queries --log-facility=- --listen-address="$INET.53" \
  --local=/test/ --address="/lab.test/$INET.80" --address="/llm.test/$INET.90" --address="/hook.test/$INET.91" \
  --address="/vpn1.outside.test/$INET.11" --address="/vpn2.outside.test/$INET.12" &
exec python3 -u /test/internet.py
