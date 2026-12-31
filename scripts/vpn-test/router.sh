#!/bin/sh
# The user's internet connection in scripts/test-vpn.sh stack. It is the gateway of
# the panel's network and of egress-net, and hides both behind INET.250, "the real
# address". What passes is recorded where it leaves.
set -eu
device_of() { ip -o -4 address show | awk -v net=" $1." 'index($0, net) {print $2; exit}'; }
ip address add "$HOME4.1/24" dev "$(device_of "$HOME4")"
ip address add "$EGRESS4.1/24" dev "$(device_of "$EGRESS4")"
out="$(device_of "$INET")"
nft -f - <<EOF
table inet router {
	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		oifname "$out" accept
	}
	chain postrouting {
		type nat hook postrouting priority srcnat;
		oifname "$out" masquerade
	}
}
EOF
exec tcpdump --immediate-mode -i "$out" -Q out -U -s 0 -w /tmp/router.pcap
