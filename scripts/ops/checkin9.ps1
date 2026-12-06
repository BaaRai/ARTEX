# checkin9.ps1 - CAIXA-5: 9 checagens, uma linha por checagem.
# Formato estavel (nao mudar): "n) OK/ALERTA/FALHA - dado curto"
# A caixa viva é a task 12 (CAIXA-6/kingss.bet) desde a onda de limpeza — o nome
# do script ("9") é histórico, como t9watch; o alvo vem das constantes abaixo.
$ErrorActionPreference = 'Continue'
$start = Get-Date
$tokFile = Join-Path $env:TEMP 'opencode\artex_token.txt'
$nodeState = Join-Path $env:TEMP 'opencode\checkin9_lastnode.txt'

function Strip-Ansi([string]$s) { return ($s -replace "`e\[[0-9;]*m", '') }
function Trunc([string]$s, [int]$n) { $s = Strip-Ansi (($s -replace "`r`n|`n|`r", ' ')); if ($s.Length -gt $n) { return $s.Substring(0, $n) }; return $s }

function Get-Token { if (-not (Test-Path $tokFile)) { return '' }; return (Get-Content $tokFile -Raw).Trim() }
function Set-Token { param($t) Set-Content -Path $tokFile -Value $t -NoNewline }
function Re-Login {
    $body = '{"username":"ARTEX","password":"K9vT#mQ2xWpL!4zR7cBn"}'
    $r = Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/auth/login' -Method Post -Body $body -ContentType 'application/json' -UseBasicParsing
    Set-Token $r.token
    return $r.token
}
function Get-Task {
    param([switch]$allowRelogin)
    $tok = Get-Token
    try {
        return Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/tasks/12' -Headers @{ Authorization = "Bearer $tok" } -UseBasicParsing
    } catch {
        $code = 0
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($allowRelogin -and ($code -eq 401 -or $code -eq 403)) {
            Set-Token (Re-Login)
            return Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/tasks/12' -Headers @{ Authorization = 'Bearer ' + (Get-Token) } -UseBasicParsing
        }
        throw
    }
}

# (1) status do task
try {
    $task = Get-Task -allowRelogin
    $gm = [string]$task.goals_met; $gt = [string]$task.goals_total; $inf = [string]$task.in_flight
    $plRaw = $task.planning
    $pl = ''
    if ($null -ne $plRaw) {
        $pl = [string]$plRaw.state
        if (-not $pl) { $pl = Trunc ([string]($plRaw -join ' ')) 60 }
    }
    $raw = $task.tokens; $totTok = 0.0
    try { if ($raw) { $totTok = [double]$raw } } catch {
        foreach ($k in 'input_tokens', 'output_tokens', 'cache_read_tokens', 'cache_write_tokens') { $v = $raw.$k; if ($null -ne $v) { $totTok += [double]$v } }
    }
    $tokM = [math]::Round($totTok / 1e6, 1)
    $fc = @{ c = 0; h = 0; m = 0; l = 0 }
    $fnd = $task.findings
    if ($null -ne $fnd) {
        $hasShape = @($fnd.PSObject.Properties | Where-Object { $_.Name -eq 'critical' }).Count -gt 0
        if ($hasShape) {
            foreach ($p in 'critical', 'high', 'medium', 'low') {
                $v = $fnd.$p
                if ($null -ne $v) { switch ($p) { 'critical' { $fc.c = [int]$v }; 'high' { $fc.h = [int]$v }; 'medium' { $fc.m = [int]$v }; 'low' { $fc.l = [int]$v } } }
            }
        } else {
            try {
                foreach ($f in @($fnd)) {
                    $sv = [string]$f.severity
                    if ($sv -match 'crit') { $fc.c++ } elseif ($sv -match 'high') { $fc.h++ } elseif ($sv -match 'med') { $fc.m++ } elseif ($sv -match 'low') { $fc.l++ }
                }
            } catch { }
        }
    }
    "1) OK - status=$($task.status) goals=$gm/$gt in_flight=$inf tok~$tokM M/800M findings=$($fc.c)C/$($fc.h)H/$($fc.m)M/$($fc.l)L planning=$pl"
} catch {
    "1) FALHA - $(Trunc $_.Exception.Message 120)"
}

# (2) intercept pendentes
# O banco vivo é `artex`: medido em 2026-12-06 a tabela intercept_pending tem
# 13.248 linhas lá e ZERO no database homônimo `artex_intercept` (resíduo do
# boot-strapping). Consultar o banco errado devolvia "0 pendentes" para sempre.
try {
    $a = @('exec', 'artex-postgres-1', 'psql', '-U', 'artex', '-d', 'artex', '-tAc', "select id from intercept_pending where status='pending'")
    $out = & docker @a 2>&1 | Where-Object { $_.ToString().Trim() }
    $n = if ($out.Count) { $out.Count } else { 0 }
    if ($n -gt 0) { "2) ALERTA - $n pendentes: $($out -join ',')" } else { "2) OK - 0 pendentes" }
} catch {
    "2) FALHA - $(Trunc $_.Exception.Message 120)"
}

# (3) erros recentes
try {
    $logs = & docker logs artex-artex-1 --since 2h 2>&1
    $err = $logs | Select-String 'level=error|panic' | Select-Object -Last 5
    if (-not ($err.Count)) {
        "3) OK - sem error/panic (2h)"
    } else {
        "3) ALERTA - $($err.Count) erro(s) recente(s):"
        $err | ForEach-Object { "   | " + (Trunc $_.ToString() 160) }
    }
} catch {
    "3) FALHA - $(Trunc $_.Exception.Message 120)"
}

# (4) liveness do grafo
try {
    $a = @('exec', 'artex-postgres-1', 'psql', '-U', 'artex', '-d', 'artex', '-tAc', 'select max(id) from exploration_nodes where exploration_id=12')
    $maxId = & docker @a 2>&1 | Where-Object { $_.ToString().Trim() -match '^\d+' } | ForEach-Object { [int64]$_.Trim() } | Select-Object -First 1
    if (-not $maxId) {
        "4) FALHA - max(id) nao retornado"
    } else {
        if (Test-Path $nodeState) {
            $last = [int64](Get-Content $nodeState -Raw).Trim()
            $delta = $maxId - $last
            $st = ''; try { $st = [string](Get-Task).status } catch {}
            if ($st -eq 'running' -and $delta -le 0) {
                "4) ALERTA - max(id)=$maxId (stall: +$delta desde ultimo check-in com task running)"
            } else {
                "4) OK - max(id)=$maxId (+$delta desde ultimo check-in)"
            }
        } else {
            "4) OK - max(id)=$maxId"
        }
        Set-Content -Path $nodeState -Value ([string]$maxId) -NoNewline
    }
} catch {
    "4) FALHA - $(Trunc $_.Exception.Message 120)"
}

# (5) 402/billing real de provider (nao texto de intent)
try {
    $logs = & docker logs artex-artex-1 --since 2h 2>&1
    $b = $logs | Select-String 'billing_error|insufficient_quota|payment_required|status=402|code=402|\b402\b' | Where-Object { $_ -notmatch 'add_intent' } | Select-Object -Last 5
    if (-not ($b.Count)) {
        "5) OK - sem 402/billing_error (2h)"
    } else {
        "5) ALERTA - $($b.Count) billing err(s):"
        $b | ForEach-Object { "   | " + (Trunc $_.ToString() 160) }
    }
} catch {
    "5) FALHA - $(Trunc $_.Exception.Message 120)"
}

# (6) watchdog host
try {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $start.AddHours(-2); Id = 41, 6008 } -ErrorAction Stop)
    if ($ev.Count -eq 0) { "6) OK - sem shutdown inesperado" } else { "6) ALERTA - $($ev.Count) evento(s) de shutdown (Id 41/6008)" }
} catch {
    if ($_.Exception.Message -match 'No events were found|encontrad') { "6) OK - sem shutdown inesperado" } else { "6) FALHA - $(Trunc $_.Exception.Message 120)" }
}

# (7) RAM livre
try {
    $os = Get-CimInstance Win32_OperatingSystem
    $gb = [math]::Round([double]$os.FreePhysicalMemory / 1MB, 1)
    if ($gb -lt 2) { "7) ALERTA - RAM livre $gb GB (<2GB)" } else { "7) OK - RAM livre $gb GB" }
} catch {
    "7) FALHA - $(Trunc $_.Exception.Message 120)"
}

# (8) wsl + containers
try {
    & wsl -d docker-desktop true 2>&1 | Out-Null
    $wslOk = ($LASTEXITCODE -eq 0)
    $a = @('ps', '--format', '{{.Names}}')
    $upN = (& docker @a 2>&1 | Where-Object { $_.ToString().Trim() -like 'artex-*' }).Count
    if ($wslOk -and $upN -ge 5) { "8) OK - wsl Running; artex-* Up=$upN" } else { "8) ALERTA - wsl_ok=$wslOk; artex-* Up=$upN" }
} catch {
    "8) FALHA - $(Trunc $_.Exception.Message 120)"
}

# (9) mailhog
try {
    & pwsh -NoProfile -File (Join-Path $env:TEMP 'opencode\mailhog_watch.ps1')
    $last = (Get-Content (Join-Path $env:TEMP 'opencode\mailhog_watch.log') -Tail 1)
    $act = 'none'; $t2 = -1
    if ($last -match 'action=(\w+)') { $act = $Matches[1] }
    if ($last -match 'total2=(-?\d+)') { $t2 = [int]$Matches[1] }
    $totalNow = $t2; $subj = ''
    try {
        $ms = Invoke-RestMethod -Uri 'http://127.0.0.1:8025/api/v2/messages?limit=1' -TimeoutSec 8 -UseBasicParsing
        $totalNow = [int]$ms.total
        if (@($ms.items).Count -gt 0) { $subj = Trunc ([string]@($ms.items)[0].Subject) 80 }
    } catch { $totalNow = -1 }
    $stateF = Join-Path $env:TEMP 'opencode\checkin9_lastmail.txt'
    $prev = -1
    if (Test-Path $stateF) { $prev = [int](Get-Content $stateF -Raw).Trim() }
    Set-Content -Path $stateF -Value ([string]$totalNow) -NoNewline
    $novas = 0
    if ($prev -ge 0 -and $totalNow -gt $prev) { $novas = $totalNow - $prev }
    if ($act -eq 'restarted') { "9) ALERTA - mailhog caiu e watchdog reiniciou (depois=$totalNow novas=$novas)" }
    elseif ($novas -gt 0) { "9) ALERTA - novo mail no mailhog: total=$totalNow (antes=$prev) subj=$subj" }
    else { "9) OK - mailhog up msgs=$totalNow" }
} catch {
    "9) FALHA - $(Trunc $_.Exception.Message 120)"
}
