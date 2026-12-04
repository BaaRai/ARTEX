# build+vet on an EXT4 copy of the repo (drvfs/9p mount is the bottleneck).
# Safe to run concurrently with the 9p leg (gocache is concurrency-safe).
param([string]$Repo = '')
if (-not $Repo) { if ($env:ARTEX_REPO) { $Repo = $env:ARTEX_REPO } else { $Repo = Split-Path (Split-Path $PSScriptRoot) -Parent } }
$goimg = 'golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52'
[void](docker volume rm artex-srccopy 2>$null)
$a = @('run', '--rm', '-e', 'GOMAXPROCS=4', '-v', "${Repo}:/in:ro", '-v', 'artex-srccopy:/src', '-v', 'artex-gocache:/go', '-w', '/src',
    $goimg, 'sh', '-c', 'echo PHASE_CP; tar -C /in --exclude=.git -cf - . | tar -C /src -xf - && cd /src && echo PHASE_BUILD && go build ./... && echo BUILD_OK && echo PHASE_VET && go vet ./... && echo VET_OK')
$out = & docker @a 2>&1
$rc = $LASTEXITCODE
$out | Select-Object -Last 6
Write-Host "FINAL_BUILDVET_EXT4 exit=$rc"
