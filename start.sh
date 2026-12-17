#!/bin/sh
# ARTEX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >artex.log 2>&1 &   run persistently in the background
#   ./start.sh -addr :9000           extra arguments are passed through to artex as-is
#
# It does exactly one thing: run artex and, once the process exits, decide by exit code whether to relaunch it.
#
#   0      user stopped normally  -> exit the loop
#   other  crash               -> rerun after backoff (1→2→4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] executable $BIN not found" >&2; exit 1; }

MAX_DELAY=60

child=0
stopping=0

# Forward stop signals to artex itself.
#
# Under Docker this is required: docker stop sends SIGTERM only to PID 1 (this script),
# never to the child. Without forwarding, artex never sees the signal and cannot shut down gracefully; after 10 seconds it gets
# hard-killed by SIGKILL and any running task is cut off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

# --- tun2socks -------------------------------------------------------------
# Routes the exec UID's traffic (raw-socket scanners like nmap -sS / masscan
# that ignore HTTP_PROXY) through the SOCKS5 listener, which in turn honours
# the global egress proxy (System Settings -> Global proxy, e.g.
# socks5://tor:9050). Runs once before the supervisor loop; every failure path
# logs and falls through so artex still starts. Needs cap_add NET_ADMIN +
# /dev/net/tun (see docker-compose.yml). Knobs: ARTEX_TUN_ENABLED/DEVICE/UID/
# SOCKS.
tunpid=0

tun_stop() {
	if [ "$tunpid" -ne 0 ]; then
		kill "$tunpid" 2>/dev/null || true
		tunpid=0
	fi
}
trap tun_stop EXIT

tun_setup() {
	[ "${ARTEX_TUN_ENABLED:-1}" != "0" ] || return 0
	[ -e /dev/net/tun ] || { echo "[tun] /dev/net/tun absent, skipping"; return 0; }
	command -v tun2socks >/dev/null 2>&1 || { echo "[tun] tun2socks binary not found, skipping"; return 0; }
	command -v ip >/dev/null 2>&1 || { echo "[tun] iproute2 (ip) not found, skipping"; return 0; }

	tun_dev="${ARTEX_TUN_DEVICE:-tun0}"
	tun_uid="${ARTEX_TUN_UID:-10001}"
	tun_proxy="${ARTEX_TUN_SOCKS:-socks5://127.0.0.1:1080}"

	# Double-dash flags are required: single-dash (-device) leaves the TUN
	# uncreated on this tun2socks build.
	tun2socks --device "$tun_dev" --proxy "$tun_proxy" --loglevel warn &
	tunpid=$!

	# Wait for the kernel to materialise the interface before configuring it.
	i=0
	while [ "$i" -lt 10 ] && ! ip link show "$tun_dev" >/dev/null 2>&1; do
		i=$((i + 1))
		sleep 1
	done
	if ! ip link show "$tun_dev" >/dev/null 2>&1; then
		echo "[tun] $tun_dev did not appear after tun2socks start, skipping" >&2
		tun_stop
		return 0
	fi

	ip link set "$tun_dev" up || { echo "[tun] could not bring $tun_dev up" >&2; tun_stop; return 0; }
	# 198.18.0.0/15 (RFC 2544 benchmark range) is a safe TUN endpoint space;
	# each container has its own network namespace so the address cannot clash.
	ip addr add 198.18.0.1/31 dev "$tun_dev" 2>/dev/null || true
	# Policy-route only the exec UID; every other UID keeps the default path.
	ip rule add uidrange "${tun_uid}-${tun_uid}" lookup 100 2>/dev/null || true
	ip route add default dev "$tun_dev" table 100 2>/dev/null || true

	# Pinha a subnet docker via eth0 na table 100. Sem isso o dial do próprio
	# listener pro tor:9050 / tor:53 (172.22.0.x) cai no `default dev tun0` e dá
	# loop (listener -> tun0 -> tun2socks -> listener), vazando o egress raw pelo
	# IP real do host. A rota /16 é mais específica que a default, então o listener
	# fala com o tor direto pelo eth0, fora do tun.
	eth_dev="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
	[ -n "$eth_dev" ] || eth_dev="eth0"
	# A rota conectada (proto kernel) dá o prefixo de rede real (172.22.0.0/16),
	# não o endereço-host-com-prefixo (172.22.0.3/16) que o `ip addr` mostra —
	# este último é prefixo inválido pro `ip route add` ("Invalid prefix for
	# given prefix length") e a rota não entrava na table 100.
	eth_net="$(ip -o -4 route show dev "$eth_dev" proto kernel scope link 2>/dev/null | awk '{print $1; exit}')"
	if [ -n "$eth_net" ]; then
		ip route add "$eth_net" dev "$eth_dev" scope link table 100 2>/dev/null || true
		echo "[tun] docker subnet $eth_net via $eth_dev na table 100 (listener -> tor sem loop)"
	fi

	echo "[tun] $tun_dev up; uid $tun_uid traffic routed via $tun_proxy"
}

tun_setup

# --- DNS via Tor -----------------------------------------------------------
# Aponta o resolv.conf do container pro DNSPort do tor (53) e pinha os nomes
# dos serviços docker no /etc/hosts — senão somem quando o DNS passa a só
# responder nomes da rede Tor. Remove o search domain do Tailscale (vaza a rede
# tail733076.ts.net pro resolver externo). Sem isto o DNS do container
# (127.0.0.11 → 8.8.8.8/1.0.0.1 pela conexão real do host) vazava o egress.
# Knob: ARTEX_DNS_TOR=0 mantém o DNS padrão do Docker.
dns_setup() {
	[ "${ARTEX_DNS_TOR:-1}" != "0" ] || return 0
	command -v getent >/dev/null 2>&1 || { echo "[dns] getent ausente, mantendo DNS padrão"; return 0; }

	# apply_dns <tor_ip>: pinha os serviços docker no /etc/hosts (o DSN usa
	# "postgres", o proxy global usa "tor") e regrava o resolv.conf só pro tor,
	# sem o search domain do Tailscale. O sed remove pin anterior do nome antes
	# de append, então um restart do tor (IP novo) não deixa pin stale.
	apply_dns() {
		tor_ip="$1"
		for name in tor postgres db redis; do
			ip="$(getent hosts "$name" 2>/dev/null | awk '{print $1; exit}')"
			[ -n "$ip" ] || continue
			sed -i "/[[:space:]]${name}\$/d" /etc/hosts
			echo "$ip $name" >> /etc/hosts
		done
		printf 'nameserver %s\noptions edns0 trust-ad ndots:0\n' "$tor_ip" > /etc/resolv.conf
		echo "[dns] resolv.conf -> tor ($tor_ip:53); search domain removido; pins docker em /etc/hosts"
	}

	tor_ip="$(getent hosts tor 2>/dev/null | awk '{print $1; exit}')"
	if [ -n "$tor_ip" ]; then
		apply_dns "$tor_ip"
		return 0
	fi

	# tor ainda não resolvível (artex subiu antes do tor): tenta em background
	# para não bloquear o start. Sem o tor, mantém o DNS padrão do Docker.
	(
		for i in $(seq 1 24); do
			sleep 5
			tor_ip="$(getent hosts tor 2>/dev/null | awk '{print $1; exit}')"
			[ -n "$tor_ip" ] && { apply_dns "$tor_ip"; exit 0; }
		done
		echo "[dns] tor não resolvido em 120s, mantendo DNS padrão"
	) &
}

dns_setup

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is still shutting down gracefully;
	# wait must be called once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] exited normally"
			exit 0
			;;
		*)
			echo "[artex] abnormal exit (code=$code), restarting in ${delay}s" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
