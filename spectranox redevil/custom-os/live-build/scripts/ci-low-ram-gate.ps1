<#
.SYNOPSIS
    Spectranox OS — Automated CI Low-RAM & Multi-Tier Boot Gate (VirtualBox).
.DESCRIPTION
    Boots a baked Spectranox OS ISO at 1.0 GB (Spectranox Light entry),
    1.5 GB (Normal entry), and 2.0 GB (Normal entry) — plus optional 8.0 GB —
    using launch-spectranox.ps1 (Hyper-V NEM safe vCPU configuration) and fails
    with a non-zero exit code on any desktop-render, failed-unit, Guard-manifest,
    compositing, available-RAM, or boot-time regression.
#>
[CmdletBinding()]
param(
    [string]$IsoPath = "F:\SpectranoxOS-Images\run36\spectranox-1.0-amd64.iso",
    [string]$VmName = "sx-ci-lowram-gate",
    [string]$BaseFolder = "D:\SpectranoxOS-Images\ci-gate-vm",
    [string]$ScreenshotDir = "D:\SpectranoxOS-Images\ag-bench-shots",
    [int]$MinAvail1024LightMB = 350,
    [int]$MinAvail1536MB = 750,
    [int]$MinAvail2048MB = 1200,
    [int]$MinAvail8192MB = 6000,
    [double]$MaxBootSeconds = 45.0,
    [switch]$Skip1GBLight,
    [switch]$Include8GB,
    [switch]$KeepVm
)

$ErrorActionPreference = "Continue"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if (-not (Test-Path $vbox)) {
    throw "VirtualBox VBoxManage.exe not found at $vbox"
}
if (-not (Test-Path $IsoPath)) {
    throw "Target ISO not found: $IsoPath"
}

$launcher = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) "launch-spectranox.ps1"
if (-not (Test-Path $launcher)) {
    throw "launch-spectranox.ps1 not found at $launcher"
}
New-Item -ItemType Directory -Force $ScreenshotDir | Out-Null

function Stop-GateVm {
    $running = & $vbox list runningvms 2>$null
    if ($running | Select-String ('"' + [regex]::Escape($VmName) + '"')) {
        & $vbox controlvm $VmName poweroff 2>&1 | Out-Null
        Start-Sleep -Seconds 3
    }
}

$cases = @()
if (-not $Skip1GBLight) {
    $cases += @{
        Label = "1.0GB-Light"
        RamMB = 1024
        Cpus = 1
        Profile = "low-end"
        DownPresses = 1
        AppendCmd = " spectranox-noactivate"
        MinAvailMB = $MinAvail1024LightMB
        ExpectedTier = "low"
        ExpectCompositing = "false"
    }
}
$cases += @{
    Label = "1.5GB-Normal"
    RamMB = 1536
    Cpus = 1
    Profile = "low-end"
    DownPresses = 0
    AppendCmd = " spectranox-noactivate"
    MinAvailMB = $MinAvail1536MB
    ExpectedTier = "low"
    ExpectCompositing = "false"
}
$cases += @{
    Label = "2.0GB-Normal"
    RamMB = 2048
    Cpus = 1
    Profile = "low-end"
    DownPresses = 0
    AppendCmd = " spectranox-noactivate"
    MinAvailMB = $MinAvail2048MB
    ExpectedTier = "low"
    ExpectCompositing = "false"
}
if ($Include8GB) {
    $cases += @{
        Label = "8.0GB-Standard"
        RamMB = 8192
        Cpus = 3
        Profile = "standard"
        DownPresses = 0
        AppendCmd = " spectranox-noactivate maxcpus=2"
        MinAvailMB = $MinAvail8192MB
        ExpectedTier = "standard"
        ExpectCompositing = ""
    }
}

$results = @()
try {
    foreach ($c in $cases) {
        Write-Host ""
        Write-Host "=== [CI GATE] Booting $($c.Label) ($($c.RamMB) MB, min avail >= $($c.MinAvailMB) MB, max boot <= ${MaxBootSeconds}s) ==="
        Stop-GateVm
        powershell -ExecutionPolicy Bypass -File $launcher `
            -IsoPath $IsoPath -Profile $c.Profile -Firmware bios -VmName $VmName `
            -BaseFolder $BaseFolder -RamMB $c.RamMB -Cpus $c.Cpus -Headless
        if ($LASTEXITCODE -ne 0) {
            throw "[CI GATE FAIL] $($c.Label): launch-spectranox.ps1 exited with code $LASTEXITCODE"
        }
        Start-Sleep -Seconds 3

        for ($d = 0; $d -lt $c.DownPresses; $d++) {
            & $vbox controlvm $VmName keyboardputscancode e0 50 e0 d0
            Start-Sleep -Milliseconds 400
        }
        & $vbox controlvm $VmName keyboardputscancode 0f 8f
        Start-Sleep -Milliseconds 600
        & $vbox controlvm $VmName keyboardputstring $c.AppendCmd
        Start-Sleep -Milliseconds 400
        & $vbox controlvm $VmName keyboardputscancode 1c 9c

        $ready = $false
        for ($i = 0; $i -lt 32; $i++) {
            Start-Sleep -Seconds 5
            $chk = & $vbox guestcontrol $VmName run --username spectranox --password spectranox --exe /bin/sh -- -c "DISPLAY=:0 XAUTHORITY=/home/spectranox/.Xauthority xwininfo -root -tree 2>/dev/null | grep -q spectranox-topbar && echo READY" 2>$null
            if ($chk -match "READY") { $ready = $true; break }
        }
        if (-not $ready) {
            throw "[CI GATE FAIL] $($c.Label): desktop (spectranox-topbar) did not render within timeout"
        }

        Start-Sleep -Seconds 3
        $shotPath = Join-Path $ScreenshotDir ("ci-gate-" + $c.Label.ToLower() + ".png")
        & $vbox controlvm $VmName screenshotpng $shotPath

        $probe = @'
set -e
. /run/spectranox/hw-profile.env
AVAIL_MB="$(awk '/^MemAvailable:/ {printf "%d", $2/1024}' /proc/meminfo)"
USED_MB="$(free -m | awk '/^Mem:/ {print $3}')"
TOTAL_MB="$(free -m | awk '/^Mem:/ {print $2}')"
SWAP_USED_MB="$(free -m | awk '/^Swap:/ {print $3}')"
FAILED_CNT="$(systemctl --failed --no-legend | wc -l)"
BOOT_LINE="$(systemd-analyze | head -n 1)"
BOOT_SEC="$(echo "$BOOT_LINE" | sed -n 's/.*= \([0-9.]*\)s.*/\1/p')"
if [ -z "$BOOT_SEC" ]; then
  # If a slow background oneshot is still settling, read graphical.target time
  BOOT_SEC="$(systemd-analyze | sed -n 's/.*graphical.target reached after \([0-9.]*\)s.*/\1/p')"
fi
GUARD_OK="no"
if spectranox-guard verify 2>&1 | grep -q "original and unchanged"; then
  GUARD_OK="yes"
fi
COMP_NOW="$(DISPLAY=:0 XAUTHORITY=/home/spectranox/.Xauthority DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u)/bus" xfconf-query -c xfwm4 -p /general/use_compositing 2>/dev/null || echo unknown)"
printf 'TIER=%s\nTOTAL_MB=%s\nUSED_MB=%s\nAVAIL_MB=%s\nSWAP_USED_MB=%s\nBOOT_SEC=%s\nFAILED_CNT=%s\nGUARD_OK=%s\nUSE_COMPOSITING=%s\n' \
  "$SPECTRANOX_HW_TIER" "$TOTAL_MB" "$USED_MB" "$AVAIL_MB" "$SWAP_USED_MB" "${BOOT_SEC:-999}" "$FAILED_CNT" "$GUARD_OK" "$COMP_NOW"
'@
        $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($probe -replace "`r","")))
        $rawOut = (& $vbox guestcontrol $VmName run --username spectranox --password spectranox --exe /bin/sh -- -c "echo $b64 | base64 -d | bash") -join "`n"
        Write-Host $rawOut

        $kv = @{}
        foreach ($line in ($rawOut -split "`n")) {
            if ($line -match "^([A-Z0-9_]+)=(.*)$") {
                $kv[$Matches[1]] = $Matches[2].Trim()
            }
        }

        $avail = [int]($kv["AVAIL_MB"])
        $bootSec = [double]($kv["BOOT_SEC"])
        $failed = [int]($kv["FAILED_CNT"])
        $tier = $kv["TIER"]
        $guardOk = $kv["GUARD_OK"]
        $comp = $kv["USE_COMPOSITING"]

        if ($tier -ne $c.ExpectedTier) {
            throw "[CI GATE FAIL] $($c.Label): expected tier '$($c.ExpectedTier)', got '$tier'"
        }
        if ($failed -ne 0) {
            throw "[CI GATE FAIL] $($c.Label): $failed failed systemd unit(s)"
        }
        if ($guardOk -ne "yes") {
            throw "[CI GATE FAIL] $($c.Label): Spectranox Guard manifest verification failed"
        }
        if ($c.ExpectCompositing -and ($comp -ne $c.ExpectCompositing)) {
            throw "[CI GATE FAIL] $($c.Label): expected xfwm4 use_compositing=$($c.ExpectCompositing), got $comp"
        }
        if ($avail -lt $c.MinAvailMB) {
            throw "[CI GATE FAIL] $($c.Label): available RAM regression ($avail MB < $($c.MinAvailMB) MB floor)"
        }
        if ($bootSec -gt $MaxBootSeconds) {
            throw "[CI GATE FAIL] $($c.Label): boot-time regression (${bootSec}s > ${MaxBootSeconds}s ceiling)"
        }

        $results += [pscustomobject]@{
            Case          = $c.Label
            Tier          = $tier
            MemTotalMB    = $kv["TOTAL_MB"]
            UsedMB        = $kv["USED_MB"]
            AvailMB       = $avail
            FloorMB       = $c.MinAvailMB
            BootSec       = $bootSec
            MaxBootSec    = $MaxBootSeconds
            Compositing   = $comp
            Guard         = $guardOk
            Status        = "PASS"
        }
    }
} finally {
    Stop-GateVm
    if (-not $KeepVm) {
        if (& $vbox list vms 2>$null | Select-String ('"' + [regex]::Escape($VmName) + '"')) {
            & $vbox storageattach $VmName --storagectl SATA --port 0 --device 0 --type dvddrive --medium emptydrive 2>&1 | Out-Null
            & $vbox unregistervm $VmName --delete 2>&1 | Out-Null
        }
    }
}

Write-Host ""
Write-Host "=== [CI LOW-RAM BOOT GATE: ALL TIERS PASSED] ==="
$results | Format-Table -AutoSize
