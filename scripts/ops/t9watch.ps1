# t9watch v6 - regenerated 2026-12-03 (lost-script policy: format preserved from .log history)
$ErrorActionPreference = 'Stop'
$base = 'http://localhost:8787'
$tokenFile = Join-Path $env:TEMP 'opencode\artex_token.txt'

function Get-Token {
    if (Test-Path $tokenFile) { return (Get-Content $tokenFile -Raw).Trim() }
    return ''
}
function Login {
    $body = '{"username":"ARTEX","password":"K9vT#mQ2xWpL!4zR7cBn"}'
    $r = Invoke-RestMethod -Method Post -Uri "$base/api/auth/login" -ContentType 'application/json' -Body $body
    ($r.token) | Set-Content $tokenFile -NoNewline
    return $r.token
}
function Get-task12([string]$Tok) {
    try {
        return Invoke-RestMethod -Uri "$base/api/tasks/12" -Headers @{ Authorization = "Bearer $Tok" }
    } catch {
        if ($_.Exception.Response -and $_.Exception.Response.StatusCode.value__ -eq 401) { return $null }
        throw
    }
}

$token = Get-Token
$task = Get-task12 $token
if ($null -eq $task) { $token = Login; $task = Get-task12 $token }
if ($null -eq $task) { Write-Output 'FALHA - task12 unreachable'; exit 1 }

# LADDER lines(3h)
$ladder = @()
try { $ladder = @(docker logs artex-artex-1 --since 3h 2>&1 | Select-String 'ladder:' | ForEach-Object { $_.Line }) } catch {}
Write-Output ("LADDER lines(3h)=" + $ladder.Count)
if ($ladder.Count -gt 0) { Write-Output ("  | " + $ladder[-1]) }

# CORPUS refusals(2h) - same predicate as db.RecentRefusals
$sr = '"stop_reason"'
$sql = "select count(*) from llm_records where position('$sr' in coalesce(response_body,'')) > 0 and (response_body::jsonb)->>'stop_reason' in ('refusal','content_filter') and ts >= now() - interval '2 hours'"
try {
    $corpus = (& docker exec artex-postgres-1 psql -U artex -d artex -tAc $sql).Trim()
} catch { $corpus = '?' }
Write-Output ("CORPUS refusals(2h)=" + $corpus)

# task12 — parado é estado DESEJADO enquanto o operador troca de alvo: o marcador
# %TEMP%\opencode\t9watch_expect_paused silencia o ALERTA para 'created'/'paused'.
# failed/timeout seguem gritando mesmo com marcador (não passam branco) — a caixa
# viva é a task 12 e um travamento ali não é ruído, é evento. Sem marcador, qualquer
# status fora de running grita.
$expectPaused = Test-Path (Join-Path $env:TEMP 'opencode\t9watch_expect_paused')
if ($task.status -ne 'running') {
    $parkedOnPurpose = $expectPaused -and (@('created', 'paused') -contains [string]$task.status)
    if ($parkedOnPurpose) {
        Write-Output ("INFO - task12 parada como esperado (status=" + $task.status + " paused=" + $task.paused + ")")
    } else {
        Write-Output ("ALERTA - task12 status=" + $task.status + " paused=" + $task.paused)
    }
}
$maxNode = ''
try { $maxNode = (& docker exec artex-postgres-1 psql -U artex -d artex -tAc "select max(id) from exploration_nodes where exploration_id=12").Trim() } catch { $maxNode = '?' }
$inflight = 0
if ($null -ne $task.in_flight) { $inflight = [int]$task.in_flight }
Write-Output ("task12 status=" + $task.status + " paused=" + $task.paused + " in_flight=" + $inflight + " goals=" + $task.goals_met + "/" + $task.goals_total + " max_node=" + $maxNode)
Write-Output 'T9WATCH_DONE'
