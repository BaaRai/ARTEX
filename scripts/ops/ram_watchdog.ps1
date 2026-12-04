# Silent RAM watchdog (onda 6 H2) — two-strike golang kill.
# Runs from an OpenCode automation every 10 minutes (action type shell, no send).
# Why: this host OOM-reboots under Go build load (2026-12-03, Id 41+6008, unconfirmed).
# Anonymous test legs (golang:1.26.11-bookworm containers) are the usual hog and are
# sacrificial; compose services (artex/postgres/runner/guard) are NEVER touched.
# Rules (spec 2026-12-04 builder-check #4):
#   free >= 1.0 GB            -> OK, state cleared
#   0.5 <= free < 1.0 GB      -> LOW event, previous state KEPT (a 0.7GB run does
#                                not cancel an open sub-0.5GB strike)
#   free < 0.5 GB, no strike  -> first strike: record lowSince, log
#   free < 0.5 GB, strike open-> KILL containers whose image starts with "golang", reset
# One line of output per run (automation stays silent). State + log under %TEMP%\opencode.
# Test hook: -ForceFreeMB simulates the reading; -NoKill logs WOULD_KILL and
# keeps the strike open instead of killing (safe alongside live golang legs).
param([long]$ForceFreeMB = -1, [switch]$NoKill)

$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:TEMP 'opencode'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$stateFile = Join-Path $dir 'ram_watch.state'
$logFile = Join-Path $dir 'ram_watch.log'

function Read-GB([long]$mb) { [math]::Round($mb / 1024.0, 2) }
function Write-State([string]$lowSince) {
    $json = if ($lowSince) { @{ lowSince = $lowSince } } else { @{ lowSince = $null } }
    Set-Content -Path $stateFile -Value ($json | ConvertTo-Json -Compress) -Encoding utf8
}
function Read-State {
    if (-not (Test-Path $stateFile)) { return $null }
    try { (Get-Content $stateFile -Raw | ConvertFrom-Json).lowSince } catch { $null }
}
function Add-Log([string]$line) {
    Add-Content -Path $logFile -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $line) -Encoding utf8
}

if ($ForceFreeMB -ge 0) {
    $freeMB = $ForceFreeMB
} else {
    $os = Get-CimInstance Win32_OperatingSystem
    $freeMB = [long]($os.FreePhysicalMemory / 1024)
}
$freeGB = Read-GB $freeMB
$prevStrike = Read-State

$line = if ($freeMB -ge 1024) {
    Write-State $null
    "OK free=$freeGB GB"
} elseif ($freeMB -ge 512) {
    "LOW free=$freeGB GB (0.5-1.0 zone, state kept)"
} else {
    if ([string]::IsNullOrEmpty($prevStrike)) {
        Write-State ((Get-Date).ToString('o'))
        "LOW free=$freeGB GB (first sub-0.5 strike, next run decides)"
    } else {
        $targets = @()
        foreach ($c in (docker ps --format '{{.ID}} {{.Image}}')) {
            $parts = $c -split ' ', 2
            if ($parts.Count -eq 2 -and $parts[1] -like 'golang*') { $targets += $parts[0] }
        }
        if ($NoKill) {
            # drill mode: report the decision, keep the strike open for a real run
            "WOULD_KILL free=$freeGB GB targets=$($targets.Count) $($targets -join ',')"
        } else {
            foreach ($id in $targets) { [void](docker rm -f $id 2>$null) }
            Write-State $null
            "KILL free=$freeGB GB targets=$($targets.Count) $($targets -join ',')"
        }
    }
}
Add-Log $line
$line
