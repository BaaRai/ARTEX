<#
.SYNOPSIS
  Universal Windows launcher for Spectranox Security OS 1.0 (VirtualBox, VMware, Hyper-V).
.DESCRIPTION
  Creates and boots a properly tuned VM across low-end (2 GB RAM / 1 CPU) and standard
  workstations, with automatic protection against the Windows Hyper-V NEM 2-CPU VirtualBox
  freeze bug.
.EXAMPLE
  .\launch-spectranox.ps1 -IsoPath "F:\SpectranoxOS-Images\run34\spectranox-1.0-amd64.iso" -Profile low-end
  .\launch-spectranox.ps1 -IsoPath "F:\SpectranoxOS-Images\run34\spectranox-1.0-amd64.iso" -Profile standard -Firmware efi
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$IsoPath,

    [ValidateSet("virtualbox", "vmware", "hyperv")]
    [string]$Hypervisor = "virtualbox",

    [ValidateSet("low-end", "standard", "high")]
    [string]$Profile = "standard",

    [ValidateSet("bios", "efi")]
    [string]$Firmware = "efi",

    [string]$VmName = "Spectranox-Security-OS",
    [string]$BaseFolder = "",

    [int]$RamMB = 0,
    [int]$Cpus = 0,
    [int]$VramMB = 0,
    [int]$DiskGB = 40,
    [switch]$Headless,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $IsoPath)) {
    throw "ISO file not found: $IsoPath"
}
$IsoFull = (Resolve-Path -LiteralPath $IsoPath).Path

# Detect Windows Hyper-V / WSL2 / Core Isolation NEM presence
$HyperVActive = $false
try {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    if ($cs -and $cs.HypervisorPresent) { $HyperVActive = $true }
} catch {}

# Choose hardware tier defaults
switch ($Profile) {
    "low-end" {
        if ($RamMB -le 0)  { $RamMB = 2048 }
        if ($Cpus -le 0)   { $Cpus = 1 }
        if ($VramMB -le 0) { $VramMB = 32 }
    }
    "standard" {
        if ($RamMB -le 0)  { $RamMB = 4096 }
        if ($Cpus -le 0)   { $Cpus = if ($Hypervisor -eq "virtualbox" -and $HyperVActive) { 3 } else { 2 } }
        if ($VramMB -le 0) { $VramMB = 64 }
    }
    "high" {
        if ($RamMB -le 0)  { $RamMB = 8192 }
        if ($Cpus -le 0)   { $Cpus = 4 }
        if ($VramMB -le 0) { $VramMB = 128 }
    }
}

# Load single-source hardware tier RAM thresholds from live-build/scripts/hw-thresholds.env
$LowRamMaxMB = 0
$threshFile = Join-Path $PSScriptRoot "live-build\scripts\hw-thresholds.env"
if (Test-Path -LiteralPath $threshFile) {
    foreach ($ln in Get-Content -LiteralPath $threshFile) {
        if ($ln -match '^\s*SPECTRANOX_LOW_RAM_MAX_MB\s*=\s*(\d+)\s*$') {
            $LowRamMaxMB = [int]$Matches[1]
        }
    }
}
if ($LowRamMaxMB -le 0) { throw "Missing SPECTRANOX_LOW_RAM_MAX_MB in $threshFile" }

# Guard against VirtualBox Windows Hyper-V NEM 2-CPU freeze bug
if ($Hypervisor -eq "virtualbox" -and $HyperVActive -and $Cpus -eq 2) {
    Write-Warning "Windows Hyper-V/WSL2 NEM is active: VirtualBox with exactly 2 vCPUs can freeze under NEM."
    Write-Warning "Adjusting vCPUs to 1 (low-end safe) or pass -Cpus 3 / 4 for multi-core."
    $Cpus = if ($RamMB -le $LowRamMaxMB) { 1 } else { 3 }
}

Write-Host "[spectranox] Hypervisor : $Hypervisor"
Write-Host "[spectranox] Profile    : $Profile (${RamMB} MB RAM, ${Cpus} vCPU, ${VramMB} MB VRAM, firmware=${Firmware})"
Write-Host "[spectranox] ISO        : $IsoFull"
if ($HyperVActive) {
    Write-Host "[spectranox] Host note  : Windows Hypervisor (WSL2/Hyper-V/Core Isolation) detected — NEM-safe CPU config applied."
}

if ($Hypervisor -eq "virtualbox") {
    $vbox = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $vbox) {
        $cand = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
        if (Test-Path $cand) { $vbox = $cand }
    }
    if (-not $vbox) { throw "VirtualBox (VBoxManage.exe) not found." }

    $createArgs = @("createvm", "--name", $VmName, "--ostype", "Debian_64")
    if ($BaseFolder) { $createArgs += @("--basefolder", $BaseFolder) }
    $createArgs += "--register"
    $cmds = @(
        $createArgs,
        @("modifyvm", $VmName, "--memory", "$RamMB", "--cpus", "$Cpus", "--vram", "$VramMB",
          "--graphicscontroller", "vmsvga", "--accelerate3d", "off",
          "--firmware", $Firmware, "--ioapic", "on", "--pae", "on", "--hpet", "on",
          "--rtcuseutc", "on", "--nic1", "nat", "--nictype1", "82540EM",
          "--audio-enabled", "on", "--audio-controller", "hda",
          "--clipboard-mode", "bidirectional", "--draganddrop", "bidirectional",
          "--usb-xhci", "on", "--mouse", "usbtablet", "--boot1", "dvd", "--boot2", "disk"),
        @("storagectl", $VmName, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci", "--portcount", "2", "--bootable", "on"),
        @("storageattach", $VmName, "--storagectl", "SATA", "--port", "0", "--device", "0", "--type", "dvddrive", "--medium", $IsoFull)
    )
    if ($DryRun) {
        foreach ($c in $cmds) { Write-Host "DRY-RUN: $vbox $($c -join ' ')" }
        exit 0
    }
    $exists = (& $vbox list vms 2>$null) -match ('"' + [regex]::Escape($VmName) + '"')
    if (-not $exists) {
        foreach ($c in $cmds) {
            & $vbox @c
            if ($LASTEXITCODE -ne 0) { throw "VBoxManage failed: $($c -join ' ')" }
        }
    } else {
        Write-Host "[spectranox] Reusing existing VM '$VmName' (attaching ISO and applying ${RamMB} MB / ${Cpus} vCPU)..."
        & $vbox modifyvm $VmName --memory $RamMB --cpus $Cpus --vram $VramMB --firmware $Firmware --accelerate3d off
        & $vbox storageattach $VmName --storagectl SATA --port 0 --device 0 --type dvddrive --medium $IsoFull
    }
    $startType = if ($Headless) { "headless" } else { "gui" }
    & $vbox startvm $VmName --type $startType
    exit $LASTEXITCODE
}

if ($Hypervisor -eq "vmware") {
    $vmDir = Join-Path $env:USERPROFILE ("Documents\Virtual Machines\" + $VmName)
    $vmxPath = Join-Path $vmDir ($VmName + ".vmx")
    $vmx = @"
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "$VmName"
guestOS = "debian12-64"
memsize = "$RamMB"
numvcpus = "$Cpus"
firmware = "$Firmware"
svga.present = "TRUE"
svga.vramSize = "$($VramMB * 1048576)"
mks.enable3d = "FALSE"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "cdrom-image"
sata0:0.fileName = "$IsoFull"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "e1000"
sound.present = "TRUE"
sound.virtualDev = "hdaudio"
usb_xhci.present = "TRUE"
"@
    if ($DryRun) {
        Write-Host "DRY-RUN: would write $vmxPath"
        Write-Host $vmx
        exit 0
    }
    New-Item -ItemType Directory -Force -Path $vmDir | Out-Null
    Set-Content -Path $vmxPath -Value $vmx -Encoding ASCII
    Write-Host "[spectranox] Created VMware profile: $vmxPath"
    $vmrun = Get-Command vmrun.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if ($vmrun) {
        $mode = if ($Headless) { "nogui" } else { "gui" }
        & $vmrun start $vmxPath $mode
    } else {
        Write-Host "[spectranox] Open $vmxPath in VMware Workstation / Player."
    }
    exit 0
}

if ($Hypervisor -eq "hyperv") {
    $gen = if ($Firmware -eq "efi") { 2 } else { 1 }
    if ($DryRun) {
        Write-Host "DRY-RUN: New-VM -Name $VmName -MemoryStartupBytes $($RamMB)MB -Generation $gen (SecureBoot=Off, ISO=$IsoFull)"
        exit 0
    }
    New-VM -Name $VmName -MemoryStartupBytes ($RamMB * 1MB) -Generation $gen -NoVHD | Out-Null
    Set-VMProcessor -VMName $VmName -Count $Cpus
    Set-VMMemory -VMName $VmName -DynamicMemoryEnabled $false
    if ($gen -eq 2) {
        Set-VMFirmware -VMName $VmName -EnableSecureBoot Off
        $dvd = Add-VMDvdDrive -VMName $VmName -Path $IsoFull -Passthru
        Set-VMFirmware -VMName $VmName -FirstBootDevice $dvd
    } else {
        Set-VMDvdDrive -VMName $VmName -Path $IsoFull
    }
    Start-VM -Name $VmName
    Write-Host "[spectranox] Started Hyper-V Generation $gen VM '$VmName'."
}
