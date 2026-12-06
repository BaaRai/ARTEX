# ARTEx sandbox e2e leg — real artex-worker:local containers via the Docker socket.
# Usage: pwsh -NoProfile -File %TEMP%\opencode\sandbox_e2e_leg.ps1
# Root cause found 2026-12-04 (why this is what it is):
#   Nested worker binds use the TEST CONTAINER's absolute path string as the
#   daemon-side source. The daemon resolves sources in ITS OWN namespace:
#     - test container /tmp   -> private overlay, daemon auto-creates a root-owned
#       ext4 twin instead of seeing ours (canary lost, EACCES writes).
#     - /mnt/c via -v C:\...  -> per-bind 9p share; the docker-desktop DISTRO's
#       /mnt/c is not the same view (verified: dirs created container-side are
#       NSO from the distro, so daemon-side resolution misses them too).
#   A NAMED VOLUME is the only source class visible identically on both sides:
#   in the DAEMON's namespace a local volume is reachable at exactly
#   /var/lib/docker/volumes/<v>/_data (verified end-to-end 2026-12-04: T1 wrote
#   under it, daemon-created T2 with a nested bind on that subpath saw the file).
#   So the test container mounts the SAME volume at that EXACT path and TMPDIR
#   points there: identical string, same inodes. NOTE: `wsl -d docker-desktop -e`
#   runs in a DIFFERENT namespace than dockerd (its /var/lib/docker is NSO) —
#   never use wsl -e as a proxy for the daemon's view.
$ErrorActionPreference = 'Stop'
$repo = 'C:\Users\Administrator\Desktop\Projetos\artex'
# Go image pin: single source of truth in scripts/pins/go-image.txt.
$goimg = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\pins\go-image.txt') -Raw).Trim()
if (-not $goimg) { throw "go pin vazio em scripts/pins/go-image.txt" }
$dsn = 'postgres://artex:Vt7kQ2mX9pLr4WzN6cB3jH8s@postgres:5432/artex?sslmode=disable'
$vol = 'artex-e2e-tmp'
# The daemon resolves nested-bind sources in ITS OWN namespace, where a local
# volume is reachable ONLY at /var/lib/docker/volumes/<v>/_data (kept mounted
# while any consumer holds it attached). So the test container mounts the SAME
# volume at that EXACT path, and TMPDIR points there: identical string, same
# inodes on both sides.
$volData = "/var/lib/docker/volumes/$vol/_data"

docker network ls --format '{{.Name}}' | Where-Object { $_ -like 'artex-test*' } | ForEach-Object { [void](docker network rm $_) }
[void](docker volume rm $vol 2>$null)   # fresh tree every run; leftovers from crashed runs only pollute

$a = @('run', '--rm', '--network', 'artex_default', '-e', 'GOMAXPROCS=4', '-e', "TMPDIR=$volData",
    '-v', "${repo}:/src", '-v', 'artex-gocache:/go', '-w', '/src',
    '-e', "ARTEX_PG_DSN=$dsn",
    '-v', "${vol}:$volData",
    '-e', 'ARTEX_SANDBOX_DOCKER_TEST=1',
    '-v', '//var/run/docker.sock:/var/run/docker.sock')
$cmd = 'go test ./sandbox/ -count=1 -timeout 30m -v > LOGPATH/e.log 2>&1; rc=$?; echo RC=$rc; echo PASSES=$(grep -cE "^--- PASS" LOGPATH/e.log); grep -B2 -A8 -- "^--- FAIL" LOGPATH/e.log | head -80; tail -2 LOGPATH/e.log; exit $rc'.Replace('LOGPATH', $volData)
$a += @($goimg, 'sh', '-c', $cmd)

$sw = [Diagnostics.Stopwatch]::StartNew()
$out = & docker @a 2>&1
$rc = $LASTEXITCODE
$out | Tee-Object -FilePath "$env:TEMP\opencode\gate_sandbox-e2e.log"
Write-Host ("LEG sandbox-e2e exit={0} took={1}s" -f $rc, [int]$sw.Elapsed.TotalSeconds)
if ($rc -ne 0) { Write-Host "SANDBOX_E2E_FAILED"; exit 1 }
Write-Host "SANDBOX_E2E_GREEN"
