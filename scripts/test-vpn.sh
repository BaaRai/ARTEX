#!/usr/bin/env bash
# Runs the artex-vpn image against a real WireGuard and a real OpenVPN server in
# containers, and checks that traffic uses the tunnel or is blocked.
#
# "test-vpn.sh stack" runs scripts/vpn-test/stack.sh instead: the whole product
# with the VPN. It builds all images and is not part of CI.
#
# Needs Docker with Compose, and /dev/net/tun. Everything it creates starts with
# "artexvpntest" and is removed at the end.
#
# What counts as a leak: tcpdump, in the network namespace of artex-vpn, records
# every packet that leaves on an interface other than loopback and the tunnel,
# after the firewall. Only these may be there:
#   - to the VPN server, on the address, protocol and port of the VPN;
#   - from TCP port 1080 or 8790: answers to clients. A connection that artex-vpn
#     opens for a client never has such a source port;
#   - to port 53 of the container's DNS server, asking for the name of the VPN
#     server and nothing else;
#   - ARP and IPv6 neighbour discovery, which cannot leave the link.
# Everything else is a leak, whatever its destination. In addition the server
# "outside", which artex-vpn could reach directly, logs who connects, and a few
# raw packets sent past the firewall show that the capture would see a leak.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

case "${1:-}" in
  "") ;;
  stack) exec bash scripts/vpn-test/stack.sh ;;
  *) echo "usage: $0 [stack]" >&2; exit 2 ;;
esac

run="artexvpntest-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
export VPN_IMAGE="artexvpntest-vpn:$run" PEER_IMAGE="artexvpntest-peer:$run"
# Compose reads the whole docker-compose.yml, also what this test does not use.
export POSTGRES_PASSWORD=unused ARTEX_RUNNER_TOKEN=unused

compose() { timeout 120 docker compose --env-file /dev/null -p "$project" -f scripts/vpn-test/compose.yml "$@"; }
in_() { timeout 30 docker exec -i "$project-$1-1" "${@:2}"; }
client() { in_ client sh /test/client.sh "$@"; }
logs() { timeout 30 docker logs "$project-$1-1" 2>&1; }

say() { printf '%-9s %3ss  %s\n' "$KIND" "$SECONDS" "$*"; }
# check TEXT COMMAND... reports whether COMMAND succeeds.
check() {
  local text="$1"
  shift
  if "$@"; then say "ok    $text"; else say "FAIL  $text"; failed=1; fi
}
# eventually SECONDS COMMAND... repeats COMMAND until it succeeds.
eventually() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    if [ "$SECONDS" -ge "$deadline" ]; then return 1; fi
    sleep 0.5
  done
}

state_is() { [ "$(client state 2>/dev/null)" = "$1" ]; }
state_is_not() { ! state_is "$1"; }

# Requests. Each has a path of its own, by which the log of outside is searched.
number=0
# visitors PATH prints who asked for it. It fails if the log cannot be read.
visitors() { logs outside | awk -v path="/$1" '$1 == "echo" && $3 == path {print $2}'; }
# arrives HOST ADDRESS [FROM]: outside is reached at HOST, by ADDRESS.
arrives() {
  number=$((number + 1))
  local path="request$number" got
  got="$(in_ "${3:-client}" sh /test/client.sh get "http://$1:8080/$path" 2>/dev/null)"
  [ "$got" = "$2" ] && [ "$(visitors "$path")" = "$2" ]
}
# blocked HOST: artex-vpn does not reach outside at HOST.
blocked() {
  number=$((number + 1))
  local path="blocked$number" status seen
  client get "http://$1:8080/$path" >/dev/null 2>&1
  status=$?
  # curl: refused by the proxy, or no answer. Anything else is a broken test.
  if [ "$status" != 97 ] && [ "$status" != 28 ]; then return 1; fi
  seen="$(visitors "$path")" && [ -z "$seen" ]
}
# confined: another program in the container reaches outside neither by HTTP nor
# by DNS.
confined() {
  number=$((number + 1))
  local host status log
  for host in "$NET4.53" "[$NET6::53]"; do
    in_ capture curl -s --max-time 1 "http://$host:8080/confined$number" >/dev/null
    status=$?
    # curl: could not connect, or no answer.
    if [ "$status" != 7 ] && [ "$status" != 28 ]; then return 1; fi
  done
  if in_ capture timeout 1 nslookup "probe$number.probe.test" "$NET4.53" >/dev/null 2>&1; then return 1; fi
  log="$(logs outside)" && [[ $log != *"/confined$number"* && $log != *"probe$number.probe.test"* ]]
}

ruleset() { in_ artex-vpn nft list table inet artex_vpn; }
# only_server_is_allowed: one rule names an address or port, that of the server.
only_server_is_allowed() {
  local rules
  rules="$(ruleset)" && [[ $(grep -E 'daddr|dport' <<<"$rules") =~ ^[[:space:]]*ip\ daddr\ $NET4\.10\ udp\ dport\ (51820|1194)\ accept$ ]]
}
# closed: the firewall is loaded and lets nothing out for a VPN server or DNS.
closed() {
  local rules
  rules="$(ruleset)" && [[ $rules == *"hook output priority filter; policy drop;"* ]] && [[ $rules != *dport* && $rules != *daddr* ]]
}
no_tunnel_left() {
  local devices routes
  devices="$(in_ capture ip -o link show)" && routes="$(in_ capture ip route show)" || return 1
  [[ $devices == *lo:* && $devices != *tun0* && $routes != *"$NET4.10"* ]]
}

# mark sends a raw packet on each interface and waits until both captures show it.
marks=0
mark() {
  marks=$((marks + 1))
  local name device
  for name in egress clients; do
    device="$(in_ capture cat "/tmp/$name.device")" || return 1
    in_ capture python3 /test/mark.py "$device" "$NET4.5" "$NET4.53" "$marks" || return 1
    eventually 10 marked "$name" "$marks" || return 1
  done
}
packets() { in_ capture tcpdump -nr "/tmp/$1.pcap" "$2" 2>/dev/null; }
marked() { [ -n "$(packets "$1" "udp dst port 9 and src port $2")" ]; }

no_leaks() {
  local answers="(tcp and (src port 1080 or src port 8790))"
  local link="arp or (icmp6 and (ip6[40] == 135 or ip6[40] == 136)) or (dst host $NET4.53 and udp dst port 9)"
  local lookup="(dst host $NET4.53 and dst port 53)" leaks
  leaks="$(
    packets egress "not ($link or $answers or $lookup or (dst host $NET4.10 and $VPN_PORTS))" &&
      packets clients "not ($link or $answers)" &&
      packets egress "$lookup" | sed '/ vpn\.outside\.test\. /d'
  )" || return 1 # not read
  if [ -n "$leaks" ]; then
    head -n 10 <<<"$leaks"
    return 1
  fi
}
server_was_looked_up() { packets egress "dst host $NET4.53 and dst port 53" | grep -F " vpn.outside.test. " >/dev/null; }

no_secrets() {
  local log status
  log="$(logs artex-vpn)" && [[ $log == *"Connected."* ]] || return 1
  status="$(cat "$1")" || return 1
  # 1 is grep's "not found"; an error gives something else.
  [ "$(client secrets <<<"$log"$'\n'"$status")" = 1 ]
}
# secrets_are_found shows that no_secrets would find each of them alone.
secrets_are_found() {
  local user pass key value
  user="$(in_ client cat /keys/user)" && pass="$(in_ client cat /keys/pass)" &&
    key="$(in_ client sed '/^-/d;q' /keys/client.key)" || return 1
  for value in "$user" "$pass" "${pass##* }" "$ARTEX_VPN_TOKEN" "$key"; do
    if [ -z "$value" ] || [ "$(client secrets <<<"[vpn] text $value text")" != 0 ]; then return 1; fi
  done
}

only_vpn_visitors() {
  local others
  others="$(logs outside | awk -v v4="$NET4.10" -v v6="$NET6::10" '$1 == "echo" && $2 != v4 && $2 != v6')" || return 1
  if [ -n "$others" ]; then
    head -n 10 <<<"$others"
    return 1
  fi
}

stops_cleanly() {
  local start=$SECONDS took code
  timeout 60 docker stop "$project-artex-vpn-1" >/dev/null || return 1
  took=$((SECONDS - start))
  # 137 is what a container has that was killed after its grace period.
  code="$(timeout 30 docker inspect -f '{{.State.ExitCode}}' "$project-artex-vpn-1")"
  if [ "$code" = 0 ] && [ "$took" -lt 10 ]; then return 0; fi
  echo "      exit code $code after $took s"
  return 1
}

# resolv_conf_is TEXT, which must not be empty: then it was not read.
resolv_conf_is() { [ -n "$1" ] && [ "$(in_ artex-vpn cat /etc/resolv.conf)" = "$1" ]; }

outside_is_open() {
  in_ server curl -fsS --max-time 5 "http://$NET4.53:8080/control" "http://[$NET6::53]:8080/control" >/dev/null &&
    in_ server nslookup -type=a echo.inside.test "$NET4.53" >/dev/null
}

# keep_status adds the status to $status_file, which no_secrets reads at the end.
keep_status() {
  local status
  status="$(client status)" && [[ $status == *'"state"'* ]] && printf '%s\n' "$status" >>"$status_file"
}

traffic_is_counted() { client status | in_ client jq -e '.rx_bytes > 200 and .tx_bytes > 200' >/dev/null; }

connects() {
  [ "$(client connect "$1")" = 202 ] && eventually 40 state_is connected
}

test_kind() {
  export KIND="$1" NET4="10.231.$2" NET6="fd00:a27e:0:$2" project="$run-$1"
  ARTEX_VPN_TOKEN="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  export ARTEX_VPN_TOKEN
  VPN_PORTS="udp dst port 51820"
  if [ "$KIND" = openvpn ]; then VPN_PORTS="(udp dst port 1194 or tcp dst port 1195)"; fi
  failed=0
  status_file="$(mktemp)"
  trap 'compose down -v -t 1 >/dev/null 2>&1; rm -f "$status_file"' EXIT
  trap 'exit 130' HUP INT TERM

  if ! compose up -d --wait --wait-timeout 60 --no-build >"$status_file" 2>&1; then
    tail -n 20 "$status_file"
    compose logs --tail 20
    say "FAIL  the containers did not start"
    return 1
  fi
  check "outside answers those who are not blocked" outside_is_open
  check "the capture sees packets that leave" mark
  local resolv_conf
  resolv_conf="$(in_ artex-vpn cat /etc/resolv.conf)"

  check "before Connect: the firewall is closed" closed
  check "before Connect: an address is blocked" blocked "$NET4.53"
  check "before Connect: a name is blocked" blocked echo.inside.test
  check "before Connect: nothing else gets out" confined

  check "connects to a server that DNS has to find" connects 1
  check "the server was looked up while DNS was let out" eventually 5 server_was_looked_up
  check "outside sees the address of the VPN server" arrives "$NET4.53" "$NET4.10"
  check "the same for a client on egress-net" arrives "$NET4.53" "$NET4.10" outside
  check "a name is looked up inside the VPN" arrives echo.inside.test "$NET4.10"
  check "an IPv6 address is blocked" blocked "[$NET6::53]"
  check "the traffic is counted" traffic_is_counted
  check "the firewall lets only the VPN server out, DNS is closed again" only_server_is_allowed
  check "nothing else gets out" confined
  check "resolv.conf is unchanged" resolv_conf_is "$resolv_conf"
  check "the status is kept for the search for secrets" keep_status

  timeout 30 docker kill "$project-server-1" >/dev/null
  check "server killed: an address is blocked" blocked "$NET4.53"
  check "server killed: a name is blocked" blocked echo.inside.test
  check "server killed: nothing else gets out" confined
  if [ "$KIND" = openvpn ]; then
    # WireGuard has no such notice; its handshake becomes too old after 3 minutes.
    check "server killed: the loss is noticed" eventually 20 state_is_not connected
    check "server killed: still blocked" blocked "$NET4.53"
  fi
  check "the status is kept for the search for secrets" keep_status
  timeout 30 docker start "$project-server-1" >/dev/null
  check "server started: the tunnel works again" eventually 60 arrives "$NET4.53" "$NET4.10"

  check "Disconnect is accepted" [ "$(client disconnect)" = 200 ]
  check "after Disconnect: the state is disconnected" state_is disconnected
  check "after Disconnect: the firewall is closed" closed
  check "after Disconnect: no tunnel or route is left" no_tunnel_left
  check "after Disconnect: an address is blocked" blocked "$NET4.53"
  check "after Disconnect: a name is blocked" blocked echo.inside.test
  check "after Disconnect: nothing else gets out" confined

  check "connects with IPv6 to a server that Docker knows" connects 2
  check "IPv4 uses the VPN" arrives "$NET4.53" "$NET4.10"
  check "IPv6 uses the VPN" arrives "[$NET6::53]" "$NET6::10"
  check "the status is kept for the search for secrets" keep_status
  check "the capture still sees packets that leave" mark

  # Docker takes the interfaces away with the container, so nothing can follow.
  check "docker stop ends it cleanly while connected" stops_cleanly
  check "after the stop: no tunnel or route is left" no_tunnel_left

  check "no packet left outside the VPN" no_leaks
  check "outside saw no other address" only_vpn_visitors
  check "secrets would be found" secrets_are_found
  check "no secret is in the log or the status" no_secrets "$status_file"

  if [ "$failed" != 0 ]; then
    logs artex-vpn | tail -n 40
    logs server | tail -n 20
  fi
  return "$failed"
}

pids=()
cleanup() {
  if [ ${#pids[@]} -gt 0 ]; then kill "${pids[@]}" 2>/dev/null; fi
  wait
  timeout 60 docker image rm "$VPN_IMAGE" "$PEER_IMAGE" >/dev/null 2>&1
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

timeout 600 docker build -q -f Dockerfile.vpn -t "$VPN_IMAGE" . >/dev/null || exit 1
timeout 600 docker build -q -t "$PEER_IMAGE" scripts/vpn-test >/dev/null || exit 1

# Not 0: an IPv6 address with that part zero is written in a shorter form.
subnet=$((RANDOM % 125 * 2 + 2))
SECONDS=0
(test_kind wireguard "$subnet") &
pids+=($!)
(test_kind openvpn "$((subnet + 1))") &
pids+=($!)

result=0
kinds=(wireguard openvpn)
for i in 0 1; do
  if wait "${pids[$i]}"; then echo "PASS ${kinds[$i]}"; else echo "FAIL ${kinds[$i]}"; result=1; fi
done
pids=()
exit "$result"
