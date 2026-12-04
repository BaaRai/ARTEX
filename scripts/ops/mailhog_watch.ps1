# mailhog_watch.ps1 — watchdog do Mailhog (rodo no CAIXA-5 item 9 e na automacao 15min)
# Formato de linha de log (estavel, nao mudar):
#   YYYY-MM-DD HH:MM:SS up1=<bool> total1=<n> action=<none|restarted> up2=<bool> total2=<n>
$api = 'http://127.0.0.1:8025/api/v2/messages?limit=1'
$log = Join-Path $env:TEMP 'opencode\mailhog_watch.log'

function Get-MailhogTotal {
    # total = numero total de mensagens (campo `total` do envelope v2); -1 = fora do ar
    try {
        $j = Invoke-RestMethod -Uri $api -TimeoutSec 8 -UseBasicParsing
        return [int]$j.total
    } catch {
        return -1
    }
}

$t1 = Get-MailhogTotal
$up1 = $t1 -ge 0

$action = 'none'
if (-not $up1) {
    & docker restart mailhog *> $null
    for ($i = 0; $i -lt 6; $i++) {
        Start-Sleep -Seconds 5
        if ((Get-MailhogTotal) -ge 0) { break }
    }
    $action = 'restarted'
}

$t2 = Get-MailhogTotal
$up2 = $t2 -ge 0

$line = '{0:yyyy-MM-dd HH:mm:ss} up1={1} total1={2} action={3} up2={4} total2={5}' -f (Get-Date), $up1, $t1, $action, $up2, $t2
Add-Content -Path $log -Value $line
# mantem o log enxuto
$lines = Get-Content $log
if ($lines.Count -gt 200) { $lines[-200..(-1)] | Set-Content $log }
