#!/bin/sh
# The internet of scripts/test-vpn.sh. Its DNS also knows the name that only the
# VPN should be asked for, so that a leaked lookup would succeed.
dnsmasq --keep-in-foreground --no-resolv --no-hosts --log-queries --log-facility=- \
  --address="/vpn.outside.test/$NET4.10" --address="/echo.inside.test/$NET4.53" --address=/probe.test/192.0.2.1 &
exec python3 /test/echo.py
