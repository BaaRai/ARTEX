#!/bin/sh
# egress-firewall.sh — close the ArtexPot C2 egress gap at the network layer.
#
# THREAT: ARTEX's egress controls (egress/ package, intercept/ target gate) are
# app-layer and advisory — a tool or an injected loader that opens a raw socket to
# an arbitrary "C2" IP is NOT blocked (the DH handshake that pulls the real implant
# succeeds). This script enforces egress for the tool UID below the Go process, in
# the container's network namespace, so that outbound cannot bypass the proxy.
#
# It is meant to run in a sidecar that shares the artex network namespace:
#   network_mode: "service:artex"  +  cap_add: [NET_ADMIN]
# (see docker-compose.harden-egress.yml). Rules persist in the shared netns after
# this script exits, so the artex container itself keeps cap_drop: [ALL].
#
# Rules are installed for BOTH IPv4 (iptables) and IPv6 (ip6tables) so a loader
# cannot bypass the policy over IPv6. In an enforcing mode, if ip6tables is missing
# we fail closed: disable IPv6 in the netns, or exit non-zero if even that fails.
#
# MODES (env MODE, default "detect"):
#   detect           - BLOCK NOTHING. Log every new non-loopback connection made by
#                      the tool UID (prefix "ARTEX-EGRESS-TOOL"). Zero breakage.
#   enforce-strict   - Tool UID may reach ONLY loopback (the in-container MITM proxy).
#                      All other tool-initiated outbound is dropped. REQUIRES all
#                      legitimate target traffic to go through the proxy.
#   enforce-allowlist- Tool UID may reach loopback + any IP in ipset "artex_scope"
#                      (IPv4) / "artex_scope6" (IPv6). ARTEX must add/remove scope IPs
#                      per approved target.
#
# ENV:
#   TOOL_UID   tool/executor UID to govern (default 10001, = ARTEX DefaultExecUID)
#   PROXY_PORT loopback proxy port kept reachable (default 8788)
set -eu

MODE="${MODE:-detect}"
TOOL_UID="${TOOL_UID:-10001}"
PROXY_PORT="${PROXY_PORT:-8788}"
CHAIN="ARTEX_EGRESS"

have() { command -v "$1" >/dev/null 2>&1; }
have iptables || { echo "egress-firewall: iptables not found in this image" >&2; exit 1; }

# apply_family IPTBIN SCOPESET — install the egress chain for one address family.
apply_family() {
	IPT="$1"
	SCOPESET="$2"

	# Idempotent: wipe our chain and its OUTPUT hook, then rebuild.
	"$IPT" -D OUTPUT -j "$CHAIN" 2>/dev/null || true
	"$IPT" -F "$CHAIN" 2>/dev/null || true
	"$IPT" -N "$CHAIN" 2>/dev/null || true

	# Everyone may use loopback (the proxy, DNS stub, local services).
	"$IPT" -A "$CHAIN" -o lo -j RETURN
	# Let return traffic flow regardless of initiating UID.
	"$IPT" -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

	case "$MODE" in
	  detect)
	    "$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m conntrack --ctstate NEW \
	      -j LOG --log-prefix "ARTEX-EGRESS-TOOL " --log-level 4
	    "$IPT" -A "$CHAIN" -j RETURN
	    ;;
	  enforce-strict)
	    "$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m conntrack --ctstate NEW \
	      -j LOG --log-prefix "ARTEX-EGRESS-DROP " --log-level 4
	    "$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -j DROP
	    "$IPT" -A "$CHAIN" -j RETURN
	    ;;
	  enforce-allowlist)
	    # The loopback proxy (127.0.0.1:$PROXY_PORT / [::1]) is already covered by the
	    # `-o lo -j RETURN` rule above, so no proxy-port rule is needed here — adding one
	    # without a loopback destination would allow the tool UID to reach ANY host on
	    # that port (a C2 egress bypass).
	    "$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m set --match-set "$SCOPESET" dst -j RETURN
	    "$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m conntrack --ctstate NEW \
	      -j LOG --log-prefix "ARTEX-EGRESS-DROP " --log-level 4
	    "$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -j DROP
	    "$IPT" -A "$CHAIN" -j RETURN
	    ;;
	  *)
	    echo "egress-firewall: unknown MODE '$MODE'" >&2; exit 2 ;;
	esac

	"$IPT" -A OUTPUT -j "$CHAIN"
}

enforcing() { [ "$MODE" != "detect" ]; }

# Create ipsets up front for the allowlist mode (one per family).
if [ "$MODE" = "enforce-allowlist" ]; then
	have ipset || { echo "egress-firewall: ipset required for enforce-allowlist" >&2; exit 1; }
	ipset create artex_scope  hash:ip family inet  -exist
	ipset create artex_scope6 hash:ip family inet6 -exist
fi

# IPv4.
apply_family iptables artex_scope

# IPv6: mirror the policy. If ip6tables is unavailable we must not leave an open
# v6 path while v4 is locked down — fail closed.
if have ip6tables; then
	apply_family ip6tables artex_scope6
elif enforcing; then
	echo "egress-firewall: ip6tables missing — disabling IPv6 in netns (fail closed)" >&2
	if sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 \
	   && sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1; then
		echo "egress-firewall: IPv6 disabled"
	else
		echo "egress-firewall: cannot cover or disable IPv6 — refusing to run in $MODE" >&2
		exit 3
	fi
else
	echo "egress-firewall: ip6tables missing — IPv6 not logged (detect mode)" >&2
fi

echo "egress-firewall: mode=$MODE tool_uid=$TOOL_UID proxy_port=$PROXY_PORT rules installed (v4$(have ip6tables && echo +v6))"

# Keep the sidecar alive so `docker compose down` cleanly tears the netns down.
# (Rules live in artex's netns and vanish with it.)
exec tail -f /dev/null
