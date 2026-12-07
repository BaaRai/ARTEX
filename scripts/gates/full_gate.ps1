# ARTEx full gate — build + vet + all packages + live sandbox e2e leg.
# Usage: pwsh -NoProfile -File scripts\gates\full_gate.ps1   (long; auto-background)
# Regenerated 2026-12-04 after host reboot wiped %TEMP%; checked into the repo
# with onda 6 — this is now the canonical location (no more lost-script policy).
# Lessons baked in:
#   - multi-word docker args MUST be an array splatted (& docker @a) — a single
#     interpolated $base string gets passed as ONE arg (exit 125 gotcha).
#   - GOMAXPROCS=4 caps test containers so the host doesn't OOM-reboot under load.
#   - pwsh: native exit codes get swallowed when piped through cmdlets (Tee).
#     Capture the pipeline into a variable FIRST, then read $LASTEXITCODE.
#   - sandbox e2e: nested worker binds use the TEST CONTAINER's path string as
#     the daemon-side source. Neither /tmp (private overlay) nor /mnt/c (per-bind
#     9p share; the distro's own /mnt/c is NOT the same view) resolves identically
#     on both sides. A NAMED VOLUME is the only source class visible identically:
#     the local driver keeps its _data dir mounted in the daemon namespace while
#     the test container holds the volume attached. TMPDIR points there so the
#     t.TempDir() trees are daemon-visible at worker create time. Verified 2026-12-04.
#   - a compile error can be a stale mount read, not a broken tree: on 2026-12-06
#     buildvet reported "undefined: cvss.HasEnvironmentalMetrics" for a symbol that
#     was in HEAD and in the working copy (a fresh container built ./cvss and
#     ./server clean on the identical tree). When a RED contradicts the tree, spend
#     30s proving the symbol/mount (grep in-container + `go build` on that one
#     package) BEFORE burning another 8-minute leg on it.
#   - `-p 1` on alltests, measured 2026-12-07: every package test connects to the
#     SAME database, and several of them claim an archive job through the FIFO
#     ClaimTaskArchiveJob (ORDER BY requested_at,id over the whole table). With
#     packages running concurrently they steal each other's rows: gate #10 died on
#     db/TestSideTaskArchiveVersions/1 ("archive snapshot identity/state mismatch")
#     while that very test passed 3/3 in isolation and on a fresh database. Serial
#     packages removes the class instead of papering over one test; the same leg
#     also prints the FAILING test names up front — `tail -60` of a grep hid them
#     twice (gates #9 and #10 both lost the culprit to the window).
#   - SKIPS counted next to PASS/FAIL (audit A4, 2026-12-07): the suite carries 104 t.Skip
#     sites, all environment-gated (postgres DSN, root, hard link, python3, FTS5 driver). A
#     green gate used to say nothing about HOW MUCH actually ran, so both legs now print the
#     skip count — an uncounted skip is indistinguishable from a missing test.
$ErrorActionPreference = 'Stop'
$repo = if ($env:ARTEX_REPO) { $env:ARTEX_REPO } else { Split-Path (Split-Path $PSScriptRoot) -Parent }
# Go image pin: single source of truth in scripts/pins/go-image.txt (guarded by
# server/repo_hygiene_test.go — a hand-copied digest in 8 files always drifts).
$goimg = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\pins\go-image.txt') -Raw).Trim()
if (-not $goimg) { throw "go pin vazio em scripts/pins/go-image.txt" }
$dsn = 'postgres://artex:Vt7kQ2mX9pLr4WzN6cB3jH8s@postgres:5432/artex?sslmode=disable'
$vol = 'artex-e2e-tmp'
# Daemon-resolvable shared tree for the e2e nested binds (see header lesson):
# the test container mounts this volume at its daemon-canonical path.
$volData = "/var/lib/docker/volumes/$vol/_data"

function Invoke-GateLeg {
    param([string]$Name, [string]$Cmd, [string[]]$ExtraEnv = @(), [string[]]$ExtraMounts = @())
    Write-Host "== LEG $Name =="
    $a = @('run', '--rm', '--network', 'artex_default', '-e', 'GOMAXPROCS=4',
        '-v', "${repo}:/src", '-v', 'artex-gocache:/go', '-w', '/src',
        '-e', "ARTEX_PG_DSN=$dsn")
    foreach ($e in $ExtraEnv) { $a += @('-e', $e) }
    foreach ($m in $ExtraMounts) { $a += @('-v', $m) }
    $a += @($goimg, 'sh', '-c', $Cmd)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $out = & docker @a 2>&1
    $rc = $LASTEXITCODE
    $out | Tee-Object -FilePath "$env:TEMP\opencode\gate_$Name.log" | Select-Object -Last 20
    Write-Host ("LEG {0} exit={1} took={2}s" -f $Name, $rc, [int]$sw.Elapsed.TotalSeconds)
    if ($rc -ne 0) { Write-Host "FULL_GATE_RED $Name"; exit 1 }
}

Invoke-GateLeg -Name 'buildvet' -Cmd 'go build ./... && echo BUILD_OK && go vet ./... && echo VET_OK'

Invoke-GateLeg -Name 'alltests' -Cmd 'go test ./... -count=1 -timeout 45m -p 1 > /tmp/at.log 2>&1; rc=$?; echo "--- failing tests ---"; grep -E "^(--- FAIL|    --- FAIL|FAIL[[:space:]])" /tmp/at.log | head -30; echo "--- first failure context ---"; grep -A8 -- "^--- FAIL" /tmp/at.log | head -60; grep -E "^(ok  |FAIL)" /tmp/at.log | tail -30; echo SKIPPED_TESTS=$(grep -cE "^(--- SKIP|    --- SKIP)" /tmp/at.log); echo ALLTESTS_RC=$rc; tail -2 /tmp/at.log; exit $rc'

# Live sandbox e2e leg (real artex-worker:local containers via the Docker socket).
docker network ls --format '{{.Name}}' | Where-Object { $_ -like 'artex-test*' } | ForEach-Object { [void](docker network rm $_) }
[void](docker volume rm $vol 2>$null)
$e2ecmd = 'go test ./sandbox/ -count=1 -timeout 30m -v > LOGPATH/e.log 2>&1; rc=$?; echo RC=$rc; echo PASSES=$(grep -cE "^--- PASS" LOGPATH/e.log); echo SKIPS=$(grep -cE "^--- SKIP|^    --- SKIP" LOGPATH/e.log); grep -B2 -A8 -- "^--- FAIL" LOGPATH/e.log | head -80; tail -2 LOGPATH/e.log; exit $rc'.Replace('LOGPATH', $volData)
Invoke-GateLeg -Name 'sandboxe2e' -Cmd $e2ecmd `
    -ExtraEnv @('ARTEX_SANDBOX_DOCKER_TEST=1', "TMPDIR=$volData") `
    -ExtraMounts @('//var/run/docker.sock:/var/run/docker.sock', "${vol}:$volData")

Write-Host 'FULL_GATE_GREEN'
