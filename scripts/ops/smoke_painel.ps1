# Onda-4 post-deploy smoke: apply the config.json mount (deploy raced ahead of
# the compose edit), verify identity loads, then refusals/stats + runner parity
# + worker-image freshness.
# NOME: smoke_painel.ps1 — renomeado na onda 18 (era smoke_onda4.ps1, âncora
# histórica numa onda cuja substância já saiu). Este é a suíte ÚNICA de smoke do
# painel vivo: os blocos das ondas 4, 14 e 17 seguem marcados "--- onda N ---"
# no corpo; o nome antigo sobrevive apenas em referências históricas dos docs
# (ex.: docs/audit-20261206-pos-onda10.md:293).
# 2026-12-07 (onda 14): += os quatro artefatos de export na rota viva, o manifesto
# do pacote-do-cliente, o refusal playbook e a presença dos clientes de banco no
# worker — tudo medido no painel depois do deploy #6.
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
"--- onda 14 ---"
foreach ($f in @('csv','sarif','html','pdf')) {
  try { $r = Invoke-WebRequest -Uri "http://127.0.0.1:8787/api/exploration/findings/export?scope=filtered&task_id=12&format=$f" -Headers @{ Authorization = "Bearer $t" } -UseBasicParsing -TimeoutSec 90; "export_${f}=HTTP$($r.StatusCode) bytes=$($r.RawContentLength)" } catch { "export_${f}=FALHA $($_.Exception.Message)" }
}
try { $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/tasks/12/package' -Headers @{ Authorization = "Bearer $t" } -UseBasicParsing -TimeoutSec 60; $pkg = $r.Content | ConvertFrom-Json; "task_package=HTTP$($r.StatusCode) findings=$($pkg.summary.findings_total) cvss_scored=$($pkg.summary.cvss.scored) artifacts=$($pkg.artifacts.Count)" } catch { "task_package=FALHA $($_.Exception.Message)" }
try { $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/refusals/playbook?since=168h' -Headers @{ Authorization = "Bearer $t" } -UseBasicParsing -TimeoutSec 60; $pb = $r.Content | ConvertFrom-Json; "refusals_playbook=HTTP$($r.StatusCode) since=$($pb.since) entries=$($pb.entries.Count) burned=$($pb.totals.burned_tokens)" } catch { "refusals_playbook=FALHA $($_.Exception.Message)" }
# POSIX `command -v` takes ONE operand — the combined form silently reported only
# psql on 2026-12-07 (measured: `command -v psql mysql redis-cli` printed a single
# path with rc=0), which would have shipped a false "clients missing" alarm.
$wkTools = @()
foreach ($tool in @('psql','mysql','redis-cli')) {
  $p = ((docker exec artex-artex-worker-1 sh -c "command -v $tool" 2>&1 | Out-String) -replace "`n", '').Trim()
  if (-not $p) { $p = 'MISSING' }
  $wkTools += "$tool=$p"
}
"worker_clients=$($wkTools -join ' ')"
# Producer visibility: the CVSS producer ships in the image and passes its tests,
# but 0/102 live findings carry a vector (measured 2026-12-07) because no agent run
# happened since onda 13. Print the ratio so "the producer works" stays a claim with
# a number next to it instead of a vibe.
$cvss = (docker exec artex-postgres-1 psql -U artex -d artex -tA -c "select count(*) filter (where cvss_vector is not null and cvss_vector <> '')||'/'||count(*) from findings" 2>&1 | Out-String).Trim()
"cvss_vectors_scored=$cvss (scored/total)"
# 2026-12-08 (onda 17): o endpoint de métricas vivo (ADR-004), a linha de boot
# prune com as janelas novas (A2) e a restart policy do worker (ela era a causa
# do Exited(255) permanente após restart de daemon).
"--- onda 17 ---"
try { $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/metrics' -Headers @{ Authorization = "Bearer $t" } -UseBasicParsing -TimeoutSec 60; $ln = $r.Content -split "`n"; $fams = @($ln | Where-Object { $_ -like '# TYPE *' }).Count; $samp = @($ln | Where-Object { $_ -notmatch '^#' -and $_ -ne '' }).Count; "metrics=HTTP$($r.StatusCode) families=$fams samples=$samp" } catch { "metrics=FALHA $($_.Exception.Message)" }
docker logs artex-artex-1 --since 40m 2>&1 | Select-String '\[retention\] boot prune' | Select-Object -Last 1 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(230, $_.Line.Length)) }
$wRestart = (docker inspect artex-artex-worker-1 --format '{{.HostConfig.RestartPolicy.Name}}' 2>&1 | Out-String).Trim()
"worker_restart_policy=$wRestart"
