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
# (see docker-compose.harden-egress.yml). The sidecar then WATCHES: if artex is
# recreated (new netns) or the rules are flushed, it re-applies them, so enforcement
# does not silently fail open.
#
# Rules are installed for BOTH IPv4 (iptables) and IPv6 (ip6tables). In an enforcing
# mode, if ip6tables is missing we fail closed (disable IPv6 in the netns, or exit).
#
# In enforcing modes the tool UID's loopback access is narrowed to the MITM proxy
# port only — it does NOT get blanket loopback, so it cannot reach Docker's embedded
# DNS stub (127.0.0.11) to tunnel C2 over DNS. Non-tool UIDs (server/proxy) keep full
# loopback.
#
# MODES (env MODE, default "detect"):
#   detect           - BLOCK NOTHING. Log every new non-loopback connection made by
#                      the tool UID (prefix "ARTEX-EGRESS-TOOL"). Zero breakage.
#   enforce-strict   - Tool UID may reach ONLY the proxy on loopback. All other
#                      tool-initiated outbound (incl. DNS to the stub) is dropped.
#                      REQUIRES all legitimate target traffic through the proxy.
#   enforce-allowlist- Tool UID may reach the proxy + any IP in ipset "artex_scope"
#                      (v4) / "artex_scope6" (v6). ARTEX adds/removes scope IPs per
#                      approved target.
#
# ENV:
#   TOOL_UID    tool/executor UID to govern (default 10001, = ARTEX DefaultExecUID)
#   PROXY_PORT  loopback proxy port kept reachable (default 8788)
#   WATCH_SECS  re-check interval for self-healing (default 10)
set -eu

MODE="${MODE:-detect}"
TOOL_UID="${TOOL_UID:-10001}"
PROXY_PORT="${PROXY_PORT:-8788}"
WATCH_SECS="${WATCH_SECS:-10}"
CHAIN="ARTEX_EGRESS"

have() { command -v "$1" >/dev/null 2>&1; }
have iptables || { echo "egress-firewall: iptables not found in this image" >&2; exit 1; }
enforcing() { [ "$MODE" != "detect" ]; }

# apply_family IPTBIN SCOPESET LOOPADDR — install the egress chain for one family.
apply_family() {
	IPT="$1"
	SCOPESET="$2"
	LOOP="$3"

	# Idempotent: wipe our chain and its OUTPUT hook, then rebuild.
	"$IPT" -D OUTPUT -j "$CHAIN" 2>/dev/null || true
	"$IPT" -F "$CHAIN" 2>/dev/null || true
	"$IPT" -N "$CHAIN" 2>/dev/null || true

	# Return traffic flows for everyone.
	"$IPT" -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

	if ! enforcing; then
		# detect: allow all loopback, observe tool-UID new non-loopback, block nothing.
		"$IPT" -A "$CHAIN" -o lo -j RETURN
		"$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m conntrack --ctstate NEW \
			-j LOG --log-prefix "ARTEX-EGRESS-TOOL " --log-level 4
		"$IPT" -A "$CHAIN" -j RETURN
		"$IPT" -A OUTPUT -j "$CHAIN"
		return
	fi

	# Enforcing: tool UID gets loopback ONLY to the proxy port (no DNS stub, no other
	# loopback). Non-tool UIDs (server/proxy) keep full loopback.
	"$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -o lo -d "$LOOP" -p tcp --dport "$PROXY_PORT" -j RETURN
	"$IPT" -A "$CHAIN" -m owner ! --uid-owner "$TOOL_UID" -o lo -j RETURN

	if [ "$MODE" = "enforce-allowlist" ]; then
		"$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m set --match-set "$SCOPESET" dst -j RETURN
	fi

	"$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -m conntrack --ctstate NEW \
		-j LOG --log-prefix "ARTEX-EGRESS-DROP " --log-level 4
	"$IPT" -A "$CHAIN" -m owner --uid-owner "$TOOL_UID" -j DROP
	"$IPT" -A "$CHAIN" -j RETURN
	"$IPT" -A OUTPUT -j "$CHAIN"
}

install_all() {
	if [ "$MODE" = "enforce-allowlist" ]; then
		have ipset || { echo "egress-firewall: ipset required for enforce-allowlist" >&2; exit 1; }
		ipset create artex_scope  hash:ip family inet  -exist
		ipset create artex_scope6 hash:ip family inet6 -exist
	fi

	apply_family iptables artex_scope 127.0.0.1

	if have ip6tables; then
		apply_family ip6tables artex_scope6 ::1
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
}

install_all

# One-shot mode: install the rules and return, no watch loop. This is how artex's own
# entrypoint should call it (window-free enforcement) — rules then live with artex's
# own netns for the container's lifetime. See HARDENING.md P5.
if [ "${EGRESS_ONESHOT:-0}" = "1" ]; then
	echo "egress-firewall: one-shot install complete"
	exit 0
fi

# Self-heal in place. While we remain in artex's (shared) netns, a flushed chain
# (iptables -C rc=1) is re-applied. Any other iptables error means the shared netns is
# gone — almost always because artex was RE-CREATED, which Docker handles by tearing
# down this sidecar too; we exit non-zero so Compose recreates us re-pinned to artex's
# new netns (docker-compose.harden-egress.yml sets depends_on ... restart: true, which
# makes Compose restart this sidecar whenever artex is restarted/recreated).
#
# We deliberately do NOT compare /proc/self/ns/net against itself — the sidecar's own
# namespace never changes under it, so that check is meaningless. The re-pin is Docker/
# Compose's job, not ours. NOTE: a sidecar still has a startup/recreate window where
# artex can run briefly before the rules exist. For window-free enforcement, run
# egress-firewall.sh from artex's OWN entrypoint before the privilege drop.
while true; do
	sleep "$WATCH_SECS"
	if iptables -C OUTPUT -j "$CHAIN" 2>/dev/null; then
		rc=0
	else
		rc=$?
	fi
	if [ "$rc" -eq 1 ]; then
		echo "egress-firewall: chain missing (flushed?) — re-applying" >&2
		install_all
	elif [ "$rc" -ne 0 ]; then
		echo "egress-firewall: iptables error (rc=$rc) — netns likely gone; exiting for recreate" >&2
		exit 1
	fi
done
