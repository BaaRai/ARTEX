# =============================================================================
# shrink-docker-disk.ps1: give drive C: back the space Docker's disk no longer uses
# -----------------------------------------------------------------------------
# Docker Desktop keeps everything (images, containers, volumes, the ISO work
# volume) in one file, docker_data.vhdx. The file grows as needed but never
# shrinks by itself, even after the data in it is deleted. This script compacts
# it, which is the only way that space returns to drive C:.
#
# Run it from PowerShell opened with "Run as administrator":
#     powershell -ExecutionPolicy Bypass -File "<this file>"
#
# It stops Docker Desktop and WSL for a few minutes. EVERY container on this PC
# stops while it runs (ARTEX, the CTF platform, Ollama, the ISO builder); the
# ones set to restart come back when Docker Desktop starts again.
# Nothing inside the disk is changed or deleted: compacting only removes the
# empty space.
# =============================================================================
$ErrorActionPreference = "Stop"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host "This must run in PowerShell opened with 'Run as administrator'." -ForegroundColor Red
    exit 1
}

$vhdx = Join-Path $env:LOCALAPPDATA "Docker\wsl\disk\docker_data.vhdx"
if (-not (Test-Path $vhdx)) {
    Write-Host "Docker's disk was not found at $vhdx" -ForegroundColor Red
    exit 1
}

function Show-Size($label) {
    $file = Get-Item $vhdx
    $drive = Get-PSDrive C
    "{0}: Docker's disk is {1:N1} GB, drive C: has {2:N1} GB free" -f $label, ($file.Length / 1GB), ($drive.Free / 1GB)
}

Show-Size "Before"

Write-Host "1/5  Marking deleted space inside the disk as free..."
try {
    docker exec spectranox-kali-builder fstrim -v /lb-work
} catch {
    Write-Host "     (skipped: the builder container is not running; space freed earlier still counts)"
}

Write-Host "2/5  Stopping Docker Desktop..."
try { docker desktop stop } catch { Write-Host "     (Docker Desktop was not running)" }

Write-Host "3/5  Stopping WSL..."
wsl --shutdown
Start-Sleep -Seconds 8

Write-Host "4/5  Compacting (this is the slow part; several minutes)..."
$commands = @(
    "select vdisk file=""$vhdx""",
    "attach vdisk readonly",
    "compact vdisk",
    "detach vdisk"
)
$commands | diskpart
if ($LASTEXITCODE -ne 0) {
    Write-Host "diskpart reported a problem (see above). Docker's disk was not changed." -ForegroundColor Red
}

Write-Host "5/5  Starting Docker Desktop again..."
try { docker desktop start } catch {
    Start-Process "C:\Program Files\Docker\Docker\Docker Desktop.exe"
}

Show-Size "After"
