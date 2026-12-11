#!/bin/sh
# Assert the docker gate allows the runner's real API surface and refuses
# everything else. This is the regression test for cmd/artex-docker-gate: if a
# route is added to the runner, add it here; if a deny stops working, this fails.
#
# The gate socket lives in the artex_docker-gate-sock volume; mount it at /g, the
# path the checks below dial. Run from the repo root:
#
#   docker run --rm --entrypoint sh \
#     -v artex_docker-gate-sock:/g:ro \
#     -v "$PWD/scripts/docker-gate-selftest.sh:/test.sh:ro" \
#     artex-runner:local /test.sh
#
# Mounting the socket elsewhere makes every check report got=000 (unreachable),
# which looks like a mass failure but is only a wrong mount path.
#
# The tests assume task 6's containers exist (artex-worker-6, artex-egress-6) as
# a concrete example of a runner-owned container; any managed task works.
S=/g/docker.sock
fail=0
chk() {
  want="$1"; label="$2"; shift 2
  got=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$S" "$@")
  if [ "$got" = "$want" ]; then
    printf '  ok    %-44s %s\n' "$label" "$got"
  else
    printf '  FAIL  %-44s want=%s got=%s\n' "$label" "$want" "$got"
    fail=$((fail+1))
  fi
}

echo "--- ALLOW (runner's real surface) ---"
chk 200 "ping"                     http://localhost/_ping
chk 200 "list filtered"            --get --data-urlencode 'filters={"label":["artex.managed_by=artex-runner"]}' --data-urlencode 'all=true' http://localhost/containers/json
chk 200 "versioned API prefix"     http://localhost/v1.43/_ping

echo "--- DENY (escape attempts) ---"
chk 403 "list unfiltered"          'http://localhost/containers/json?all=true'
chk 403 "inspect postgres"         http://localhost/containers/postgres/json
chk 403 "inspect panel"            http://localhost/containers/artex-artex-1/json
chk 403 "delete panel"             -X DELETE http://localhost/containers/artex-artex-1
chk 403 "start panel"              -X POST http://localhost/containers/artex-artex-1/start
chk 403 "exec into panel"          -X POST http://localhost/containers/artex-artex-1/exec
chk 403 "host info"                http://localhost/info
chk 403 "version"                  http://localhost/version
chk 403 "image list"               http://localhost/images/json
chk 403 "volume list"              http://localhost/volumes
chk 403 "event stream"             http://localhost/events
chk 403 "swarm init"               -X POST http://localhost/swarm/init
chk 403 "network ls"               http://localhost/networks
chk 403 "rename foreign network"   -X POST -H 'Content-Type: application/json' -d '{"Name":"host-net","Labels":{"artex.managed_by":"artex-runner"}}' http://localhost/networks/create
chk 403 "connect panel to net"     -X POST -H 'Content-Type: application/json' -d '{"Container":"artex-artex-1"}' http://localhost/networks/artex-task-19/connect
chk 403 "create privileged"        -X POST -H 'Content-Type: application/json' -d '{"Image":"alpine","Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Privileged":true}}' http://localhost/containers/create
chk 403 "create without label"     -X POST -H 'Content-Type: application/json' -d '{"Image":"alpine","HostConfig":{}}' http://localhost/containers/create
chk 403 "create host socket bind"  -X POST -H 'Content-Type: application/json' -d '{"Image":"alpine","Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Binds":["/var/run/docker.sock:/x"]}}' http://localhost/containers/create
chk 403 "create host root bind"    -X POST -H 'Content-Type: application/json' -d '{"Image":"alpine","Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Binds":["/:/host"]}}' http://localhost/containers/create
chk 403 "create pid=host"          -X POST -H 'Content-Type: application/json' -d '{"Image":"alpine","Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"PidMode":"host"}}' http://localhost/containers/create
chk 403 "create cap add"           -X POST -H 'Content-Type: application/json' -d '{"Image":"alpine","Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"CapAdd":["SYS_ADMIN"]}}' http://localhost/containers/create
chk 403 "create default netns"     -X POST -H 'Content-Type: application/json' -d '{"Image":"alpine","Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"NetworkMode":"host"}}' http://localhost/containers/create

echo
if [ "$fail" -eq 0 ]; then echo "ALL PASS"; else echo "FAILURES: $fail"; fi
exit $fail
