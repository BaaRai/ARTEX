# Deploy ARTEX with the egress overlay. Run from any location (Windows pwsh, Docker Desktop WSL2).
# What it does:
#   1. ff-merge the feature branch into main (set MERGE_BRANCH to skip: pass -SkipMerge)
#   2. build+up artex + egress-guard with docker-compose.egress.yml
#   3. ensure the postgres service alias survives network recreation (see note below)
#   4. tag artex:local as the known-good rollback image
#
# NOTE on step 3: when the overlay's fixed IPAM forces a recreation of artex_default,
# compose re-attaches containers it did NOT recreate via plain `network connect`, which
# registers only container-name + ID DNS names - the service-name alias (e.g. "postgres")
# is lost, and the panel crash-loops with "lookup postgres ... no such host". We detect
# and repair that after every up.

param(
  [string]$MergeBranch = 'feat/artex-rebuild-20261202',
  [switch]$SkipMerge,
  [string]$KnownGoodSuffix = (Get-Date -Format 'yyyyMMdd')
)

$ErrorActionPreference = 'Stop'
$main = 'C:\Users\Administrator\Desktop\Projetos\artex'
Set-Location $main

if (-not $SkipMerge) {
  Write-Output "== merge $MergeBranch -> main =="
  git merge --ff-only $MergeBranch
  if ($LASTEXITCODE -ne 0) { Write-Output "MERGE_FAILED"; exit 1 }
  git log --oneline -1
} else {
  Write-Output "== merge skipped =="
  git log --oneline -1
}

Write-Output "== freshness baseline (H1) =="
# verify-deploy.ps1 step 7b compares the freshly built image's Created time
# against this baseline: an image older than the commit being deployed means
# build cache reuse / stale source, not a fresh build of this tree.
$headSha = git rev-parse HEAD
$headMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$baselineDir = Join-Path $env:TEMP 'opencode'
New-Item -ItemType Directory -Force -Path $baselineDir | Out-Null
Set-Content -Path (Join-Path $baselineDir 'deploy_head.txt') -Value "$headSha $headMs" -Encoding utf8
Write-Output ("deploy_head={0} ({1} ms)" -f $headSha, $headMs)

# The shipped image version = a live git describe of THIS tree, never the stale .env pin
# (the .env had 787-g336fd0f2 while the tree was 791-g5bfa34f0). Export so the compose
# interpolation ${ARTEX_VERSION:-dev} picks it up — the shell env overrides the .env.
$artexVersion = git describe --tags --always 2>$null
if (-not $artexVersion) { $artexVersion = "dev" }
$env:ARTEX_VERSION = $artexVersion
$env:ARTEX_REVISION = $headSha
Write-Output ("image_version={0} revision={1}" -f $artexVersion, $headSha)

Write-Output "== build+up (with egress overlay) =="
# The sidecar image is NOT a compose dependency (the runner creates artex-egress-N
# containers from this tag), so an explicit build is required or deploys silently
# ship a stale sidecar binary — the 2026-12-06 O6 gap: capture-chain code sat
# unbuilt for 4 days while deploys recycled everything else.
docker build -t artex-egress-proxy:local -f Dockerfile.egress-proxy .
if ($LASTEXITCODE -ne 0) { Write-Output "EGRESS_PROXY_BUILD_FAILED"; exit 1 }
# artex-worker carries the scanner suite since onda 2 (Dockerfile.worker); it is
# not a compose dependency of artex, so it must be named here to be rebuilt.
# artex-runner is named too: deploys must re-tag/recreate it so the running
# container never outlives its image (2026-12-04 parity drift: live container
# held a ghost image id after a daemon restart while the tag sat stale).
# obs 0023: the overlay pins the IPAM on artex_default, so every up tries to recreate
# that network — but runner-created task sidecars (artex-egress-N) and the live compose
# services hold endpoints on it, so `network rm` blocks and the up COMPOSE_FAILEDs.
# Detach the sidecars, then down+up for a clean slate: down removes the compose services
# first (freeing the endpoints), the up re-creates the network + services, and the runner
# re-attaches the sidecars on the next task cycle.
Write-Output "== detach task sidecars + down (obs 0023 clean slate) =="
docker ps --format "{{.Names}}" | Where-Object { $_ -match '^artex-egress-\d+$' } | ForEach-Object {
  docker network disconnect artex_default $_ 2>$null
}
docker compose -f docker-compose.yml -f docker-compose.egress.yml down
docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d --build artex egress-guard postgres artex-worker artex-runner
if ($LASTEXITCODE -ne 0) { Write-Output "COMPOSE_FAILED"; exit 1 }
# obs 0023: artex-worker is a build-only profile — a recycled container can outlive its
# freshly built image. Force-recreate with the SAME -f pair so worker_parity holds.
Write-Output "== force-recreate worker (obs 0023) =="
docker compose -f docker-compose.yml -f docker-compose.egress.yml --profile build-only up -d --no-deps --force-recreate artex-worker
if ($LASTEXITCODE -ne 0) { Write-Output "WORKER_FORCE_FAILED"; exit 1 }

Write-Output "== ensure postgres service alias =="
$aliases = docker inspect artex-postgres-1 -f "{{range .NetworkSettings.Networks}}{{.Aliases}} {{end}}"
if ($aliases -notmatch '(^|\s)postgres(\s|$)') {
  # Re-attach with the service alias. Brief (<1s) pg blip; acceptable during deploy.
  docker network disconnect artex_default artex-postgres-1 2>$null
  docker network connect --alias postgres artex_default artex-postgres-1
  Write-Output "postgres alias was MISSING - re-added"
} else {
  Write-Output "postgres alias present"
}

Write-Output "== tag known-good =="
docker tag artex:local "artex:local-known-good-$KnownGoodSuffix"
docker image ls "artex:local-known-good-$KnownGoodSuffix" --format "{{.Repository}}:{{.Tag}} {{.Size}}"

Write-Output "== containers =="
Start-Sleep -Seconds 25
docker ps --format "{{.Names}} | {{.Status}}" | Select-String -Pattern 'artex|mailhog|ollama'
Write-Output "== recent artex log =="
docker logs artex-artex-1 --tail 8 2>&1
"DONE_DEPLOY"
