# Benchmark rig for a live image that has no remote-command helper (Parrot): the same bench.sh,
# read from a small extra disc, started from the system's own terminal by typed keys, results
# written out through a serial port.   run-typed.ps1 -Name parrot-r1 -Iso X.iso -MemoryMB 2048
param([string]$Name, [string]$Iso, [int]$MemoryMB = 2048, [int]$LoginAt = 110, [int]$Settle = 240, [switch]$KeepRunning,
      [string]$Kind = "live", [string]$Disk = "", [string]$LoginText = "", [switch]$NoEnter)
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$vm = "sx-bench"; $out = "D:\SpectranoxOS-Images\bench\out"; $tag = "$Name-$Kind-$MemoryMB"; $ser = "$out\$tag-serial.txt"
if ((& $vb showvminfo $vm --machinereadable | Select-String '^VMState=').Line -match 'running') { & $vb controlvm $vm poweroff 2>$null; Start-Sleep 6 }
Remove-Item $ser -ErrorAction SilentlyContinue
& $vb modifyvm $vm --memory $MemoryMB --cpus 1 --graphicscontroller vmsvga --vram 64 --firmware bios --nic1 nat --cableconnected1 off --audio-driver none --rtcuseutc on --uart1 0x3F8 4 --uartmode1 file $ser
& $vb storageattach $vm --storagectl SATA --port 0 --type dvddrive --medium none 2>$null
& $vb storageattach $vm --storagectl SATA --port 1 --medium none 2>$null
if ($Disk) { & $vb storageattach $vm --storagectl SATA --port 1 --type hdd --medium $Disk; & $vb storageattach $vm --storagectl SATA --port 0 --type dvddrive --medium D:\SpectranoxOS-Images\bench\bench.iso; & $vb modifyvm $vm --boot1 disk --boot2 none }
else { & $vb storageattach $vm --storagectl SATA --port 0 --type dvddrive --medium $Iso; & $vb storageattach $vm --storagectl SATA --port 1 --type dvddrive --medium D:\SpectranoxOS-Images\bench\bench.iso; & $vb modifyvm $vm --boot1 dvd --boot2 none }
& $vb startvm $vm --type headless | Out-Null
if (-not $NoEnter) { Start-Sleep 7; & $vb controlvm $vm keyboardputscancode 1c 9c }
$enter = Get-Date
Start-Sleep $LoginAt
& $vb controlvm $vm screenshotpng "$out\$tag-login-screen.png"
if ($LoginText) { & $vb controlvm $vm keyboardputstring $LoginText; Start-Sleep 1 }
& $vb controlvm $vm keyboardputscancode 1c 9c
$loginEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
"host_login_pressed_epoch=$loginEpoch" | Out-File "$out\$tag.txt" -Encoding utf8
"host_login_pressed_after_s=$([int]((Get-Date) - $enter).TotalSeconds)" | Out-File "$out\$tag.txt" -Append -Encoding utf8
Start-Sleep 45
& $vb controlvm $vm screenshotpng "$out\$tag-desktop.png"
& $vb controlvm $vm keyboardputscancode 1d 38 14 94 b8 9d      # Ctrl+Alt+T: the desktop's own terminal
Start-Sleep 12
& $vb controlvm $vm keyboardputstring "sudo mount /dev/disk/by-label/BENCH /mnt; (SETTLE=$Settle setsid sh /mnt/bench.sh 2>&1 | sudo tee /dev/ttyS0 >/dev/null &) ; sleep 2; exit"
Start-Sleep 1; & $vb controlvm $vm screenshotpng "$out\$tag-typed.png"
& $vb controlvm $vm keyboardputscancode 1c 9c
$h0 = Get-Date; $done = $false
while (((Get-Date) - $h0).TotalSeconds -lt 2700) {
  Start-Sleep 20
  if ((Test-Path $ser) -and (Select-String -Path $ser -Pattern "bench_done=1" -Quiet)) { $done = $true; break }
}
"host_seconds_for_measurements=$([int]((Get-Date) - $h0).TotalSeconds) done=$done" | Out-File "$out\$tag.txt" -Append -Encoding utf8
if (Test-Path $ser) { Get-Content $ser | ForEach-Object { $_.TrimEnd("`r") } | Out-File "$out\$tag.txt" -Append -Encoding utf8 }
& $vb controlvm $vm screenshotpng "$out\$tag-after.png"
if (-not $KeepRunning) { & $vb controlvm $vm poweroff 2>$null; Start-Sleep 4 }
& $vb modifyvm $vm --uart1 off 2>$null
