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
# MODES (env MODE, default "detect"):
#   detect           - BLOCK NOTHING. Log every new non-loopback connection made by
#                      the tool UID (kernel LOG, prefix "ARTEX-EGRESS-TOOL"). Zero
#                      breakage. Feed these logs to cyberdeception/ for C2-beacon
#                      alerting. Start here.
#   enforce-strict   - Tool UID may reach ONLY loopback (the in-container MITM proxy
#                      on 127.0.0.1:8788). All other tool-initiated outbound is
#                      dropped. Collapses the C2 chain to a logged, failed connect.
#                      REQUIRES that all legitimate target traffic is routed through
#                      the proxy (HTTP_PROXY/ALL_PROXY, already set). Direct-socket
#                      tools (e.g. `nmap` straight to a target IP) will NOT reach the
#                      target in this mode.
#   enforce-allowlist- Tool UID may reach loopback + any IP in the ipset "artex_scope".
#                      ARTEX (or an operator hook) must `ipset add artex_scope <ip>`
#                      when a target is approved/pinned and `ipset del` when the
#                      session ends. Lets direct-socket scanners reach in-scope hosts
#                      while still dropping arbitrary C2 egress. Recommended once the
#                      scope hook is wired.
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

# Idempotent: wipe our chain and its OUTPUT hook, then rebuild.
iptables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
iptables -F "$CHAIN" 2>/dev/null || true
iptables -N "$CHAIN" 2>/dev/null || true

# Everyone may use loopback (the proxy, DNS stub, local services).
iptables -A "$CHAIN" -o lo -j RETURN
# Let return traffic flow regardless of initiating UID.
iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

case "$MODE" in
  detect)
    iptables -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m conntrack --ctstate NEW \
      -j LOG --log-prefix "ARTEX-EGRESS-TOOL " --log-level 4
    # detect never drops:
    iptables -A "$CHAIN" -j RETURN
    ;;
  enforce-strict)
    # Tool UID: only loopback (handled above) — everything else logged + dropped.
    iptables -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m conntrack --ctstate NEW \
      -j LOG --log-prefix "ARTEX-EGRESS-DROP " --log-level 4
    iptables -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -j DROP
    iptables -A "$CHAIN" -j RETURN   # server/proxy (other UIDs) unrestricted
    ;;
  enforce-allowlist)
    have ipset || { echo "egress-firewall: ipset required for enforce-allowlist" >&2; exit 1; }
    ipset create artex_scope hash:ip -exist
    iptables -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m set --match-set artex_scope dst -j RETURN
    iptables -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -p tcp --dport "$PROXY_PORT" -d 127.0.0.1 -j RETURN
    iptables -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m conntrack --ctstate NEW \
      -j LOG --log-prefix "ARTEX-EGRESS-DROP " --log-level 4
    iptables -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -j DROP
    iptables -A "$CHAIN" -j RETURN
    ;;
  *)
    echo "egress-firewall: unknown MODE '$MODE'" >&2; exit 2 ;;
esac

iptables -A OUTPUT -j "$CHAIN"
echo "egress-firewall: mode=$MODE tool_uid=$TOOL_UID proxy_port=$PROXY_PORT rules installed"

# Keep the sidecar alive so `docker compose down` cleanly tears the netns down.
# (Rules live in artex's netns and vanish with it.)
exec tail -f /dev/null
