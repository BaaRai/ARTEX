# build+vet on an EXT4 copy of the repo (drvfs/9p mount is the bottleneck).
# Safe to run concurrently with the 9p leg (gocache is concurrency-safe).
param([string]$Repo = '')
if (-not $Repo) { if ($env:ARTEX_REPO) { $Repo = $env:ARTEX_REPO } else { $Repo = Split-Path (Split-Path $PSScriptRoot) -Parent } }
# Go image pin: single source of truth in scripts/pins/go-image.txt.
$goimg = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\pins\go-image.txt') -Raw).Trim()
if (-not $goimg) { throw "go pin vazio em scripts/pins/go-image.txt" }
[void](docker volume rm artex-srccopy 2>$null)
$a = @('run', '--rm', '-e', 'GOMAXPROCS=4', '-v', "${Repo}:/in:ro", '-v', 'artex-srccopy:/src', '-v', 'artex-gocache:/go', '-w', '/src',
    $goimg, 'sh', '-c', 'echo PHASE_CP; tar -C /in --exclude=.git -cf - . | tar -C /src -xf - && cd /src && echo PHASE_BUILD && go build ./... && echo BUILD_OK && echo PHASE_VET && go vet ./... && echo VET_OK')
$out = & docker @a 2>&1
$rc = $LASTEXITCODE
$out | Select-Object -Last 6
Write-Host "FINAL_BUILDVET_EXT4 exit=$rc"
