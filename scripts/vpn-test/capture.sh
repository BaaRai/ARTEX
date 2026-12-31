#!/bin/sh
# Records what leaves the network namespace of artex-vpn on each interface
# except loopback and the tunnel. tcpdump sees packets after the firewall.
for device in $(ip -o link show | sed 's/^[0-9]*: \([^:@]*\).*/\1/'); do
  case "$device" in
    lo | tun*) continue ;;
  esac
  name=clients
  if ip -o -4 address show dev "$device" | grep -qF " $NET4."; then name=egress; fi
  echo "$device" >"/tmp/$name.device"
  tcpdump -i "$device" -Q out -U -s 0 -w "/tmp/$name.pcap" &
done
# The captures end with the interfaces, when artex-vpn stops. They are read after.
exec sleep infinity
