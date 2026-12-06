# Onda-4 post-deploy smoke: apply the config.json mount (deploy raced ahead of
# the compose edit), verify identity loads, then refusals/stats + runner parity
# + worker-image freshness.
$ErrorActionPreference = 'Continue'
Set-Location C:\Users\Administrator\Desktop\Projetos\artex
docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d artex 2>&1 | Select-Object -Last 3
Start-Sleep -Seconds 12
"--- container view ---"
docker exec artex-artex-1 sh -c 'ls -la /app/config.json 2>&1; head -c 200 /app/config.json 2>&1'
"--- boot log (config/identity lines) ---"
docker logs artex-artex-1 --since 3m 2>&1 | Select-String -Pattern 'config\] snapshot|task_user_agents|identity|ignores entries|ERROR|panic' | Select-Object -Last 6 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(230, $_.Line.Length)) }
"--- canary/recovery ---"
docker logs artex-artex-1 --since 3m 2>&1 | Select-String -Pattern 'canary|budget\] task' | Select-Object -Last 4 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(160, $_.Line.Length)) }
"--- smokes ---"
$t = (Get-Content "$env:TEMP\opencode\artex_token.txt" -Raw).Trim()
try { $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/refusals/stats' -Headers @{ Authorization = "Bearer $t" } -UseBasicParsing; "refusals_stats=HTTP$($r.StatusCode)" } catch { "refusals_stats=FALHA $($_.Exception.Message)" }
$runImg = (docker inspect artex-artex-runner-1 --format '{{.Image}}')
$tagImg = docker image inspect artex-runner:local --format '{{.Id}}'
if ($runImg -eq $tagImg) { "runner_parity=OK" } else { "runner_parity=DRIFT $runImg vs $tagImg" }
$wkRun = (docker inspect artex-artex-worker-1 --format '{{.Image}}')
$wkTag = docker image inspect artex-worker:local --format '{{.Id}}'
if ($wkRun -eq $wkTag) { "worker_parity=OK" } else { "worker_parity=DRIFT $($wkRun.Substring(0,19)) vs $($wkTag.Substring(0,19))" }
