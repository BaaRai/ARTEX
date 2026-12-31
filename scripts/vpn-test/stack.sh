#!/usr/bin/env bash
# scripts/test-vpn.sh stack: runs the product as it is shipped, with the VPN, and
# checks from the outside that its traffic never shows the real address.
#
# The panel, runner, artex-vpn, worker and egress proxy are built from this
# checkout and started from its docker-compose.yml with ARTEX_SANDBOX=required;
# stack.yml adds a small internet around them (see the picture there). The test
# uses the HTTP API of the panel, and a model that answers with the tool calls the
# test wants, so each command goes from the panel to the runner to the worker.
#
# Three kinds of traffic are checked each time:
#   - worker: curl in the worker container;
#   - panel tool: RawHTTP, which the panel runs itself;
#   - enrichment: the panel looks up a new name and asks a new site for its title.
# The target logs the address of each request, the DNS servers each name. At the
# end, the router's record of everything that left must hold no packet from the
# real address to the target while the VPN had to hide it.
#
# STACK_IMAGE=NAME uses the images NAME-artex, NAME-runner and so on instead of
# building them. STACK_KEEP=1 leaves everything running at the end.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

project="artexvpntest-stack-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
part=$((RANDOM % 250 + 2))
# Not private and not reserved, as for a real target. Nothing outside is reached:
# the network is internal.
export INET="11.231.$part" HOME4="10.232.$part" EGRESS4="10.233.$part"
real="$INET.250" vpn1="$INET.11" vpn2="$INET.12"

secret() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
build=0
if [ -z "${STACK_IMAGE:-}" ]; then
  STACK_IMAGE="$project"
  build=1
fi
export STACK_IMAGE
POSTGRES_PASSWORD="$(secret)" ARTEX_RUNNER_TOKEN="$(secret)" ARTEX_VPN_TOKEN="$(secret)"
export POSTGRES_PASSWORD ARTEX_RUNNER_TOKEN ARTEX_VPN_TOKEN
export ARTEX_SANDBOX=required COMPOSE_PROFILES=vpn
export ARTEX_WORKER_IMAGE="$STACK_IMAGE-worker" ARTEX_EGRESS_PROXY_IMAGE="$STACK_IMAGE-egress-proxy"
export ARTEX_EGRESS_NET="$project-egress" ARTEX_CAPTURE_NET="$project-capture" ARTEX_TASK_NET_PREFIX="$project-task-"
export ARTEX_TASK_DNS="$INET.53"
# The product keeps its data in directories next to the compose file.
home="$(mktemp -d)"

compose() {
  timeout "${LIMIT:-180}" docker compose --env-file /dev/null -p "$project" --project-directory "$home" \
    -f docker-compose.yml -f scripts/vpn-test/stack.yml "$@"
}
in_() { timeout "${LIMIT:-30}" docker exec -i "$project-$1-1" "${@:2}"; }
logs() { timeout 30 docker logs "$project-$1-1" 2>&1; }

# The runner names what it makes after the task, and marks it with the task.
task=""
task_containers() { timeout 30 docker ps -aq --filter label=artex.managed_by=artex-runner --filter "label=artex.task=$task"; }

cleanup() {
  if [ -n "${STACK_KEEP:-}" ]; then
    echo "left running: project $project, home $home, task $task"
    return
  fi
  timeout 60 docker stop -t 2 "$project-artex-1" "$project-artex-runner-1" >/dev/null 2>&1
  if [ -n "$task" ]; then
    # shellcheck disable=SC2046 # one id per line
    timeout 60 docker rm -fv $(task_containers) >/dev/null 2>&1
    timeout 30 docker network rm "$project-task-$task" >/dev/null 2>&1
  fi
  # Files of the product belong to root and to the worker.
  timeout 60 docker run --rm -v "$home:/home/test" "$STACK_IMAGE-peer" rm -rf /home/test/data /home/test/keys /home/test/skills
  compose down -v -t 2 >/dev/null 2>&1
  rm -f "$home"/{up.log,slow,stream}
  rmdir "$home"
  if [ "$build" = 1 ]; then
    timeout 60 docker image rm "$project"-{artex,runner,vpn,worker,egress-proxy,peer} >/dev/null 2>&1
  fi
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

failed=0
say() { printf '%4ss  %s\n' "$SECONDS" "$*"; }
check() {
  local text="$1"
  shift
  if "$@"; then say "ok    $text"; else say "FAIL  $text"; failed=$((failed + 1)); fi
}
eventually() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    if [ "$SECONDS" -ge "$deadline" ]; then return 1; fi
    sleep 0.5
  done
}
quits() {
  say "FAIL  $1"
  for service in artex artex-runner artex-vpn; do
    echo "--- $service"
    logs "$service" | tail -n 25
  done
  if [ -n "$task" ]; then
    # shellcheck disable=SC2046 # one id per line
    timeout 30 docker inspect -f '{{.Name}} {{.State.Status}} {{.State.Error}}' $(task_containers)
  fi
  exit 1
}

# api METHOD PATH [BODY]: the answer of the panel; fails unless it is a 2xx.
api() {
  LIMIT=70 in_ operator sh -c 'curl -sS --fail-with-body --max-time 60 -X "$1" -H "Authorization: Bearer $(cat /tmp/token 2>/dev/null)" \
    -H "Content-Type: application/json" ${3:+--data-binary "$3"} "http://artex:8787/api/$2"' - "$@"
}
json() { in_ operator jq "$@"; }
status_is() { # FIELD=VALUE...
  local status field got
  status="$(api GET vpn/status)" || return 1
  for field in "$@"; do
    got="$(json -r ".${field%%=*} | tostring" <<<"$status")"
    [ "$got" = "${field#*=}" ] || return 1
  done
}
panel_answers() { in_ operator curl -fsS -m 3 -o /dev/null http://artex:8787/api/ready 2>/dev/null; }
options() { api PUT vpn/options "$1" >/dev/null; }
connect() { api POST "vpn/profiles/$1/connect" >/dev/null; }
disconnect() { api POST vpn/disconnect >/dev/null; }

# order TOOL INPUT [SECONDS]: the task's worker calls the tool; prints the result.
order() {
  json -n --arg tool "$1" --argjson input "$2" --argjson timeout "${3:-60}" '{tool: $tool, input: $input, timeout: $timeout}' |
    LIMIT=$((${3:-60} + 10)) in_ internet curl -sS --fail-with-body --data-binary @- http://127.0.0.1:9000/
}
# After a restart of the panel the task goes on when the claim of the old process has
# expired, which takes more than a minute.
worker_answers() { [[ "$(order Bash '{"command": "echo ready"}' 180)" == *ready* ]]; }
number=0
next() { number=$((number + 1)); }
# visitors WHAT: the addresses that asked the target for WHAT, "HOST /PATH".
visitors() { logs internet | awk -v what="$1" '$1 == "hit" && $3 " " $4 == what {print $2}' | sort -u; }
asked() { logs "$1" | grep -F "query[" | grep -F " $2 from " >/dev/null; } # DNS server, name

# send starts one request of each kind, with new names.
send() {
  next
  worker_said="$(order Bash "{\"command\": \"curl -sS --max-time 8 http://w$number.lab.test/get; echo exit=\$?\"}")" || return 1
  panel_said="$(order RawHTTP "{\"method\": \"GET\", \"url\": \"http://p$number.lab.test/get\"}")" || return 1
  assets_said="$(order insert_assets "{\"assets\": [{\"type\": \"subdomain\", \"domain\": \"d$number.lab.test\"},
    {\"type\": \"service\", \"url\": \"http://e$number.lab.test/\"}]}")" || return 1
}
# seen_only_from WHAT ADDRESS: nobody else has asked for it, and maybe nobody has.
seen_only_from() { [ -z "$(visitors "$1" | grep -vxF "$2")" ]; }
came_from() { [ "$(visitors "$1")" = "$2" ]; }
# arrive ADDRESS DNS: all three reach the target from ADDRESS and use the DNS server
# DNS; the other one must not be asked.
arrive() {
  local host other=internet ok=0
  if [ "$2" = internet ]; then other=vpn1; fi
  send || quits "the worker does not answer"
  for host in w p; do
    came_from "$host$number.lab.test /get" "$1" || { echo "      $host: came from '$(visitors "$host$number.lab.test /get")'"; ok=1; }
  done
  eventually 15 came_from "e$number.lab.test /" "$1" || { echo "      e: came from '$(visitors "e$number.lab.test /")'"; ok=1; }
  eventually 15 asked "$2" "d$number.lab.test" || { echo "      d: not looked up at $2"; ok=1; }
  if logs "$other" | grep -F "$number.lab.test" >/dev/null && [ "$other" = internet ]; then
    if logs "$other" | grep -F "query[" | grep -E " [wped]$number\.lab\.test " | head -n 3; then ok=1; fi
  fi
  if [ $ok != 0 ]; then printf '      worker: %s\n      panel: %s\n' "$worker_said" "$panel_said" | cut -c1-600; fi
  return $ok
}
# blocked: all three were tried and failed, those of the panel because of the VPN, and
# none reached the target or a DNS server on the internet.
blocked() {
  local ok=0
  send || quits "the worker does not answer"
  if ! worker_was_blocked; then echo "      worker: not tried, or not blocked"; ok=1; fi
  if ! panel_was_blocked "$panel_said"; then echo "      panel: not refused by the VPN"; ok=1; fi
  if ! eventually 40 enrichment_was_blocked; then echo "      enrichment: no sign that it tried"; ok=1; fi
  nothing_from "[wped]$number" || ok=1
  if [ $ok != 0 ]; then printf '      worker: %s\n      panel: %s\n      assets: %s\n' "$worker_said" "$panel_said" "$assets_said" | cut -c1-600; fi
  return $ok
}
worker_was_blocked() { [[ $worker_said == *exit=* && $worker_said != *"Blocked by hook"* && $worker_said != *"$INET"* ]]; }
panel_was_blocked() { [[ $1 == *VPN* && $1 != *"Blocked by hook"* && $1 != *"$INET"* ]]; }
# The panel logs a page title lookup which fails before it connects. It says nothing
# of the DNS lookup of the subdomain, which was accepted in the same call.
enrichment_was_blocked() { logs artex | grep -F "[enrich]" | grep -F "http://e$number.lab.test/" | grep -F VPN >/dev/null; }
# The recording proxy of the panel answers 502 for a request that it could not send.
first_was_refused() { [ "$(in_ operator jq -r .status <<<"$first_said")" = 502 ]; }
# first_request sends one request of the panel itself, without the worker, which needs
# more than a minute after a restart.
first_request() { # NAME
  first_said="$(api POST traffic/replay "{\"method\": \"GET\", \"url\": \"http://$1.lab.test/get\"}" 2>&1)"
}
# nothing_from NAMES: no request for these names, and no lookup outside the VPN.
nothing_from() {
  local log
  log="$(logs internet)" || return 1
  ! grep -E "(hit [^ ]+ |\] )$1\.lab\.test " <<<"$log" | head -n 5 | grep .
}

if [ -n "$(timeout 30 docker ps -aq --filter label=artex.managed_by=artex-runner)" ]; then
  # A runner takes over whatever has its label when it starts.
  echo "This Docker engine has containers of another ARTEX runner. Not starting a second one."
  exit 1
fi
if timeout 30 docker ps --format '{{.Names}} {{.Image}} {{.Label "com.docker.compose.service"}}' | grep artex-runner; then
  echo "This Docker engine has a running ARTEX runner. Stop it first: both would take over the containers of the other."
  exit 1
fi
if [ "$build" = 1 ]; then
  for image in artex:Dockerfile runner:Dockerfile.runner vpn:Dockerfile.vpn worker:Dockerfile.worker egress-proxy:Dockerfile.egress-proxy; do
    timeout 3000 docker build -q -f "${image#*:}" -t "$project-${image%%:*}" . >/dev/null || exit 1
  done
fi
timeout 600 docker build -q -t "$STACK_IMAGE-peer" scripts/vpn-test >/dev/null || exit 1
# Docker makes the other directories, as at the first start of an installation.
cp -R skills "$home/skills"
SECONDS=0
if ! compose up -d --wait --wait-timeout 150 --no-build >"$home/up.log" 2>&1; then
  tail -n 20 "$home/up.log"
  rm -f "$home/up.log"
  quits "the stack did not start"
fi
rm -f "$home/up.log"
eventually 120 panel_answers || quits "the panel does not answer"

# The runner names containers after the number of the task. Not the first numbers,
# which another ARTEX on this engine would use too.
in_ postgres psql -q -U artex -d artex -c "select setval(pg_get_serial_sequence('tasks','id'), $((900000 + RANDOM)))" >/dev/null ||
  quits "the database does not answer"

setup="$(logs artex | sed -n 's/.*Setup token for the .* page: \([0-9a-f]*\).*/\1/p' | tail -n 1)"
api POST auth/init "{\"password\": \"Test-$(secret)\", \"setup_token\": \"$setup\"}" |
  in_ operator sh -c 'jq -r .token >/tmp/token' || quits "first-run setup"
profile="$(api POST llm/profiles '{"name": "test", "format": "openai", "base_url": "http://llm.test/v1", "model": "test",
  "api_key": "test", "streaming": false}')" || quits "model profile: $profile"
api POST llm/profiles/active "{\"id\": $(api GET llm/profiles | json -r '.profiles[0].id')}" >/dev/null || quits "model profile"
api PUT settings '{"proxy_check_url": "http://ip.lab.test/ip"}' >/dev/null || quits "settings"
hook="$(api POST notify/channels '{"name": "hook", "kind": "webhook", "enabled": true, "config": {"url": "http://hook.test/hook"}}' | json -r .id)"

upload() { # number, label: prints the id
  in_ operator jq -n --arg label "$2" --rawfile config "/keys$1/client1.conf" --rawfile user "/keys$1/user" --rawfile pass "/keys$1/pass" \
    '{label: $label, config: $config, username: $user, password: $pass}' |
    in_ operator sh -c 'curl -sS --fail-with-body -H "Authorization: Bearer $(cat /tmp/token)" --data-binary @- http://artex:8787/api/vpn/profiles' | json -r .id
}
one="$(upload 1 "one (WireGuard)")" two="$(upload 2 "two (OpenVPN)")"
[ -n "$one" ] && [ -n "$two" ] || quits "the VPN files were not accepted"

created="$(api POST tasks '{"name": "vpn", "description": "Look at http://lab.test/", 
  "goal": "Read the start page of http://lab.test/ and report the address of the client that it shows. Success is that address, quoted from the answer.",
  "seed_first_intent": true, "skip_goal_decomposition": true, "timeout_seconds": 0}')" || quits "task: $created"
task="$(json -r .id <<<"$created")"
api POST "tasks/$task/scope" '{"kind": "root_domain", "value": "lab.test", "reason": "test"}' >/dev/null || quits "scope"
say "started; task $task"

# mark sends a numbered packet the way of the panel's traffic, so that the router's
# record can be divided: what comes before mark 3 was sent before it. The number is
# the length of the packet.
marks=0
mark() {
  marks=$((marks + 1))
  in_ operator python3 -c 'import socket, sys
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"." * int(sys.argv[2]), (sys.argv[1], 9))' "$INET.53" "$marks"
}
# no_leaks: between `protect` or the last no_leaks and now, nothing has left to anybody
# but the VPN servers, the model and the webhook receiver; with "own" not to these two
# either. Two things are let pass, since they tell nobody anything new:
#   - a lookup of the names artex-vpn and artex-runner. While such a container is down,
#     Docker's resolver does not know it and asks the DNS server of the user;
#   - a reset on a connection that the record shows before the last `direct_ends`. The
#     target goes on sending on what Connect has cut, and whoever has the address of
#     the old container by then refuses it. A connection opened later is a leak.
from=0 direct=0
protect() { mark && from=$marks; }
direct_ends() { mark && direct=$marks; }
# judged HOSTS prints what the record holds between the two marks for anybody but
# HOSTS. It fails if it cannot read the record or if one of the marks is not in it.
judged() {
  local record
  record="$(in_ router tcpdump -tt -nr /tmp/router.pcap "ip and not ($1)" 2>/dev/null)" || return 1
  awk -v from="$from" -v to="$marks" -v direct="$direct" -v mark="$INET.53.9:" '
    $5 == mark {at = $NF; seen[at] = 1; next}
    at < direct {before[$3 $5] = 1}
    at < from || at >= to {next}
    $7 == "[R]," && before[$3 $5] {next}
    {print}
    END {if (!seen[from] || !seen[to]) exit 1}' <<<"$record"
}
no_leaks() { # [own]
  local leaks names='artex-vpn|artex-runner|vpn[12]\.outside\.test' hosts="dst host $vpn1 or dst host $vpn2"
  if [ "${1:-}" != own ]; then
    names="$names|llm\\.test|hook\\.test"
    hosts="$hosts or dst host $INET.90 or dst host $INET.91"
  fi
  mark || { echo "      no mark was sent"; return 1; }
  # The record can be a moment behind, or end in the middle of a packet.
  eventually 15 judged "$hosts" >/dev/null && leaks="$(judged "$hosts")" ||
    { echo "      the record cannot be read or lacks a mark"; return 1; }
  from=$marks
  leaks="$(grep -vE "> $INET\.53\.53: .* (A|AAAA)\? ($names)\. " <<<"$leaks" | grep .)"
  if [ -n "$leaks" ]; then
    head -n 8 <<<"$leaks"
    return 1
  fi
}
# recorded PATTERN: the record holds such packets, or no_leaks proves nothing.
recorded() { [ -n "$(in_ router tcpdump -c 1 -nr /tmp/router.pcap "$1" 2>/dev/null)" ]; }

model_address() { logs internet | awk '$1 == "hit" && $3 == "llm.test" {last = $2} END {print last}'; }
hook_from() {
  next
  api POST "notify/channels/$hook/test" >/dev/null 2>&1
  [ "$(logs internet | awk '$1 == "hit" && $3 == "hook.test" {last = $2} END {print last}')" = "$1" ]
}
running() { [ "$(timeout 30 docker inspect -f '{{.State.Running}}' "$project-$1-1")" = true ]; }
restart() { timeout 90 docker restart "$project-$1-1" >/dev/null; }
runner_restarted() { restart artex-runner && eventually 30 in_ artex curl -fsS -m 2 -o /dev/null -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" http://artex-runner:8789/v1/health; }

# stream NAME runs commands in the worker for about SECONDS and asks the target
# again and again meanwhile, in the background. For a picture: the panel stops a
# worker that asks for the same page 25 times.
stream() { # NAME SECONDS
  order Bash "{\"command\": \"end=\$((SECONDS+$2)); while [ \$SECONDS -lt \$end ]; do curl -sS --max-time 3 http://$1.lab.test/stream.png >/dev/null 2>&1; sleep 0.2; done; echo done\", \"timeout\": $((($2 + 30) * 1000))}" $(($2 + 60)) >"$home/stream" &
  streaming=$!
}
# only_from NAME ADDRESSES: each of these has asked for NAME, and nobody else.
only_from() {
  local seen
  seen="$(visitors "$1.lab.test /stream.png")"
  [ "$seen" = "$(tr ' ' '\n' <<<"$2" | sort -u)" ] || { echo "      $1 was asked by: ${seen//$'\n'/ }"; return 1; }
}

echo "--- no VPN"
# Without a working worker all that follows would fail, or pass, for no reason.
worker_answers || quits "the worker does not answer"
check "without a VPN all traffic comes from the real address" arrive "$real" internet
check "the status says so" status_is route=direct state=disconnected blocked=false runner_synced=true available=true enforced=true
check "the model is asked from the real address" [ "$(model_address)" = "$real" ]

echo "--- Connect while a command runs"
order Bash '{"command": "curl -sS --max-time 90 http://lab.test/slow/one; echo exit=$?", "timeout": 100000}' 110 >"$home/slow" &
slow=$!
check "the command reaches the target" eventually 20 came_from "lab.test /slow/one" "$real"
direct_ends
check "Connect is accepted" connect "$one"
check "the status follows" eventually 40 status_is route=vpn state=connected blocked=false runner_synced=true
protect
check "the running curl was cut" eventually 10 grep -qE 'exit=[1-9]' "$home/slow"
wait "$slow"
check "all traffic comes from the VPN" arrive "$vpn1" vpn1
check "the exit address is found" eventually 30 status_is "exit_ip=$vpn1"
check "nothing else left" no_leaks
rm -f "$home/slow"

echo "--- switch the profile while commands run"
stream switch 25
check "the commands reach the target" eventually 20 only_from switch "$vpn1" >/dev/null
check "the other profile connects" connect "$two"
check "the status follows" eventually 40 status_is route=vpn state=connected runner_synced=true
wait "$streaming"
check "the target saw the two VPN addresses and no other" only_from switch "$vpn1 $vpn2"
check "all traffic comes from the second VPN" arrive "$vpn2" vpn2
check "nothing else left" no_leaks

echo "--- the VPN server dies"
timeout 30 docker kill "$project-vpn2-1" >/dev/null
check "all traffic is blocked" blocked
check "the status says so" eventually 40 status_is route=vpn blocked=true runner_synced=true
check "still blocked" blocked
timeout 30 docker start "$project-vpn2-1" >/dev/null
check "it connects again by itself" eventually 90 status_is state=connected blocked=false
check "all traffic comes from the VPN" arrive "$vpn2" vpn2
check "nothing else left" no_leaks

echo "--- artex-vpn restarts"
stream restart 25
check "the commands reach the target" eventually 20 only_from restart "$vpn2" >/dev/null
check "artex-vpn restarts" restart artex-vpn
wait "$streaming"
check "it connects again by itself" eventually 60 status_is state=connected blocked=false runner_synced=true
check "the target saw only the VPN" only_from restart "$vpn2"
check "all traffic comes from the VPN" arrive "$vpn2" vpn2
check "nothing else left" no_leaks

echo "--- the runner restarts"
check "the runner restarts" runner_restarted
check "all traffic comes from the VPN" arrive "$vpn2" vpn2
check "the status says so" eventually 20 status_is route=vpn state=connected runner_synced=true
check "nothing else left" no_leaks

echo "--- model and services"
check "the model and the webhook see the real address" hook_from "$real"
check "both switches turn on" options '{"llm": true, "services": true}'
check "the webhook sees the VPN" eventually 20 hook_from "$vpn2"
check "all traffic comes from the VPN" arrive "$vpn2" vpn2
check "the model sees the VPN" [ "$(model_address)" = "$vpn2" ]
check "nothing else left" no_leaks
protect
check "all traffic comes from the VPN again" arrive "$vpn2" vpn2
check "the webhook too" hook_from "$vpn2"
check "nothing at all left outside the VPN" no_leaks own
check "both switches turn off" options '{"llm": false, "services": false}'

echo "--- the panel restarts"
protect
check "Lockdown turns on" options '{"lockdown": true}'
check "the panel restarts" restart artex
check "the panel is back" eventually 90 panel_answers
first_request early
check "its first request does not show the real address" seen_only_from "early.lab.test /get" "$vpn2"
check "the worker goes on" worker_answers
check "it connects again by itself" eventually 60 status_is route=vpn state=connected runner_synced=true
check "all traffic comes from the VPN" arrive "$vpn2" vpn2
check "Disconnect is accepted" disconnect
check "Lockdown says blocked" eventually 20 status_is route=vpn state=disconnected blocked=true runner_synced=true
check "all traffic is blocked" blocked
check "the panel restarts" restart artex
check "the panel is back" eventually 90 panel_answers
first_request first
check "its first request is refused" first_was_refused
check "and reaches nobody" nothing_from first
check "the worker goes on" worker_answers
check "all traffic is blocked" blocked
check "the status says so" eventually 20 status_is route=vpn state=disconnected blocked=true runner_synced=true
check "nothing left" no_leaks

echo "--- the way back"
check "Lockdown turns off" options '{"lockdown": false}'
check "the status is direct" eventually 20 status_is route=direct blocked=false runner_synced=true
check "all traffic comes from the real address" arrive "$real" internet
first_request control
check "a first request like that can be seen" came_from "control.lab.test /get" "$real"
protect
direct_ends
check "Connect works again" connect "$two"
check "the status follows" eventually 40 status_is state=connected runner_synced=true
check "all traffic comes from the VPN" arrive "$vpn2" vpn2
check "nothing else left" no_leaks
check "Disconnect without Lockdown" disconnect
check "the status is direct" eventually 20 status_is route=direct state=disconnected blocked=false runner_synced=true
check "all traffic comes from the real address" arrive "$real" internet
connect "$two"
check "connected once more" eventually 40 status_is state=connected runner_synced=true
check "the kill switch turns off" options '{"kill_switch": false}'
timeout 30 docker kill "$project-vpn2-1" >/dev/null
check "without the kill switch the status turns direct" eventually 60 status_is route=direct blocked=false runner_synced=true
check "and so does the traffic" arrive "$real" internet

echo "--- the test itself"
check "the record holds direct requests" recorded "src host $real and dst host $INET.80 and tcp port 80"
check "nothing crashed" running artex
check "nor the runner" running artex-runner
check "nor artex-vpn" running artex-vpn
no_secrets() {
  local log part secret
  # Each part must hold what it always holds, or nothing was read.
  log="$(logs artex)" && [[ $log == *"through the VPN true"* ]] || return 1
  part="$(logs artex-runner)" && [[ $part == *"vpn=true"* ]] || return 1
  log+="$part"
  part="$(logs artex-vpn)" && [[ $part == *"Connected."* ]] || return 1
  log+="$part"
  part="$(api GET vpn/status && api GET vpn/profiles)" && [[ $part == *"two (OpenVPN)"* ]] || return 1
  log+="$part"
  for secret in "$ARTEX_VPN_TOKEN" "$(in_ operator cat /keys2/user)" "$(in_ operator sed 's/.* //' /keys2/pass)" \
    "$(in_ operator sed -n 's/^PrivateKey = //p' /keys1/client1.conf)"; do
    if [ -z "$secret" ] || grep -qF -- "$secret" <<<"$log"; then return 1; fi
  done
}
check "no secret is in a log or an answer" no_secrets

if [ "$failed" != 0 ]; then
  for service in artex artex-runner artex-vpn; do
    echo "--- $service"
    logs "$service" | tail -n 40
  done
  echo "FAIL stack: $failed checks"
  exit 1
fi
echo "PASS stack"
