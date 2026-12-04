# Resume task 9 after reboot auto-pause (paused since 2026-12-03 21:37 UTC).
# Sequence per plan: resume_planning -> resume -> verify canary log + egress-9.
$ErrorActionPreference = 'Stop'
$tokFile = Join-Path $env:TEMP 'opencode\artex_token.txt'
function Invoke-Control($what) {
    $body = '{"action":"' + $what + '"}'
    try {
        $tok = (Get-Content $tokFile -Raw).Trim()
        return Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/tasks/9/control' -Method Post -Headers @{ Authorization = "Bearer $tok" } -ContentType 'application/json' -Body $body -UseBasicParsing
    } catch {
        $code = 0
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($code -eq 401 -or $code -eq 403) {
            $lb = '{"username":"ARTEX","password":"K9vT#mQ2xWpL!4zR7cBn"}'
            $r = Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/auth/login' -Method Post -Body $lb -ContentType 'application/json' -UseBasicParsing
            Set-Content -Path $tokFile -Value $r.token -NoNewline
            $tok = $r.token
            return Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/tasks/9/control' -Method Post -Headers @{ Authorization = "Bearer $tok" } -ContentType 'application/json' -Body $body -UseBasicParsing
        }
        throw
    }
}
[void](Invoke-Control 'resume_planning'); Write-Host 'resume_planning ok'
Start-Sleep -Seconds 3
[void](Invoke-Control 'resume'); Write-Host 'resume ok'
Start-Sleep -Seconds 25
$logs = & docker logs artex-artex-1 --since 2m 2>&1
$canary = @($logs | Select-String 'canary')
if ($canary.Count) { Write-Host ('CANARY: ' + (($canary | Select-Object -First 2 | ForEach-Object { ($_.Line.Trim() -replace "`r|`n", ' ') }) -join ' | ') -replace '.*', { param($x) if ($x.Length -gt 160) { $x.Substring(0,160) } else { $x } }) } else { Write-Host 'CANARY_NOT_SEEN_YET' }
$tok = (Get-Content $tokFile -Raw).Trim()
$task = Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/tasks/9' -Headers @{ Authorization = "Bearer $tok" } -UseBasicParsing
Write-Host "task9 status=$($task.status) goals=$($task.goals_met)/$($task.goals_total) in_flight=$($task.in_flight)"
docker ps --filter name=artex --format '{{.Names}} | {{.Status}}'
