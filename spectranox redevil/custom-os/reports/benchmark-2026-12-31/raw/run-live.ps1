# Benchmark rig: start an image's default live entry (or an installed disk) in a fixed test machine
# and run bench.sh inside.
#   run-live.ps1 -Name kali -Iso X.iso -User kali -Pass kali -MemoryMB 2048 [-Type "text typed on the boot line"]
#   run-live.ps1 -Name kali -Kind installed -Disk X.vdi -User ... (starts from the disk, no key presses)
# The measuring script runs on its own inside the machine (no remote-command session is open while
# it measures, because such a session uses processor time in the machine); results are fetched after.
param([string]$Name, [string]$Iso, [string]$User, [string]$Pass, [int]$MemoryMB = 2048, [string]$Type = "", [string]$Fw = "bios",
      [int]$Settle = 240, [string]$Script = "D:\SpectranoxOS-Images\bench\bench.sh", [switch]$KeepRunning, [int]$MaxWait = 420,
      [string]$Kind = "live", [string]$Disk = "", [switch]$NoEnter,
      [switch]$GrubEdit, [int]$Downs = 15, [string]$LoginUser = "", [string]$LoginPass = "", [int]$LoginAt = 100)
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$vm = "sx-bench"; $out = "D:\SpectranoxOS-Images\bench\out"; $tag = "$Name-$Kind-$MemoryMB"
if (-not (& $vb list vms | Select-String "`"$vm`"")) {
  & $vb createvm --name $vm --ostype Debian_64 --register --basefolder D:\SpectranoxOS-Images\bench\vm | Out-Null
  & $vb storagectl $vm --name SATA --add sata --portcount 2
}
if ((& $vb showvminfo $vm --machinereadable | Select-String '^VMState=').Line -match 'running') { & $vb controlvm $vm poweroff 2>$null; Start-Sleep 6 }
& $vb modifyvm $vm --memory $MemoryMB --cpus 1 --graphicscontroller vmsvga --vram 64 --firmware $Fw --nic1 nat --cableconnected1 off --audio-driver none --rtcuseutc on --uart1 off
& $vb storageattach $vm --storagectl SATA --port 0 --type dvddrive --medium none 2>$null
& $vb storageattach $vm --storagectl SATA --port 1 --medium none 2>$null
if ($Disk) { & $vb storageattach $vm --storagectl SATA --port 1 --type hdd --medium $Disk; & $vb modifyvm $vm --boot1 disk --boot2 none }
else { & $vb storageattach $vm --storagectl SATA --port 0 --type dvddrive --medium $Iso; & $vb modifyvm $vm --boot1 dvd --boot2 none }
& $vb startvm $vm --type headless | Out-Null
if ($GrubEdit) {
  # installed Spectranox: stop the menu, edit the first entry, add the one-start switch that skips the licence step
  1..10 | ForEach-Object { Start-Sleep -Milliseconds 800; & $vb controlvm $vm keyboardputscancode e0 50 e0 d0 2>$null; Start-Sleep -Milliseconds 250; & $vb controlvm $vm keyboardputscancode e0 48 e0 c8 2>$null }
  & $vb controlvm $vm keyboardputscancode 12 92; Start-Sleep 2
  1..$Downs | ForEach-Object { & $vb controlvm $vm keyboardputscancode e0 50 e0 d0; Start-Sleep -Milliseconds 120 }
  & $vb controlvm $vm keyboardputscancode e0 4f e0 cf; Start-Sleep -Milliseconds 300
  & $vb controlvm $vm keyboardputstring $Type; Start-Sleep 1
  & $vb controlvm $vm screenshotpng "$out\$tag-grub-edit.png"
  & $vb controlvm $vm keyboardputscancode 44 c4
} elseif (-not $NoEnter) {
  Start-Sleep 7
  if ($Type) { & $vb controlvm $vm keyboardputscancode 0f 8f; Start-Sleep 1; & $vb controlvm $vm keyboardputstring $Type; Start-Sleep 1 }
  & $vb controlvm $vm keyboardputscancode 1c 9c
}
$enter = Get-Date
$ready = $null
while (((Get-Date) - $enter).TotalSeconds -lt $MaxWait) {
  Start-Sleep 5
  $null = & $vb guestcontrol $vm run --timeout 8000 --username $User --password $Pass --exe /bin/true 2>&1
  if ($LASTEXITCODE -eq 0) { $ready = [int]((Get-Date) - $enter).TotalSeconds; break }
}
"host_seconds_until_commands_run=$ready" | Out-File "$out\$tag.txt" -Encoding utf8
if (-not $ready) {
  & $vb controlvm $vm screenshotpng "$out\$tag-NOT-READY.png"; "NOT READY after $MaxWait s"
  if (-not $KeepRunning) { & $vb controlvm $vm poweroff 2>$null }
  exit 1
}
if ($LoginUser) {
  # an installed system stops at its login screen: log in as a person does
  $w = $LoginAt - [int]((Get-Date) - $enter).TotalSeconds; if ($w -gt 0) { Start-Sleep $w }
  & $vb controlvm $vm screenshotpng "$out\$tag-login-screen.png"
  & $vb controlvm $vm keyboardputstring $LoginUser; Start-Sleep -Milliseconds 600
  & $vb controlvm $vm keyboardputscancode 1c 9c; Start-Sleep 2
  & $vb controlvm $vm keyboardputstring $LoginPass; Start-Sleep -Milliseconds 600
  & $vb controlvm $vm keyboardputscancode 1c 9c
  "host_login_typed_epoch=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())" | Out-File "$out\$tag.txt" -Append -Encoding utf8
  Start-Sleep 20
}
& $vb guestcontrol $vm copyto --username $User --password $Pass --target-directory /tmp/ $Script D:\SpectranoxOS-Images\bench\start.sh D:\SpectranoxOS-Images\bench\tools25.py 2>&1 | Select-Object -First 1
$h0 = Get-Date
& $vb guestcontrol $vm run --timeout 20000 --username $User --password $Pass --exe /bin/sh -- /tmp/start.sh 2>&1 | Select-Object -First 1
Start-Sleep ([math]::Max(30, $Settle - [int]((Get-Date) - $enter).TotalSeconds))
& $vb controlvm $vm screenshotpng "$out\$tag-desktop.png"
Start-Sleep 150
$done = $false
while (((Get-Date) - $h0).TotalSeconds -lt 2700) {
  $r = & $vb guestcontrol $vm run --timeout 15000 --username $User --password $Pass --exe /bin/grep -- -c bench_done /tmp/bench.out 2>$null
  if ("$r".Trim() -eq "1") { $done = $true; break }
  Start-Sleep 30
}
"host_seconds_for_measurements=$([int]((Get-Date) - $h0).TotalSeconds) done=$done" | Out-File "$out\$tag.txt" -Append -Encoding utf8
& $vb guestcontrol $vm run --timeout 30000 --username $User --password $Pass --exe /bin/cat -- /tmp/bench.out 2>&1 | ForEach-Object { "$_" } | Out-File "$out\$tag.txt" -Append -Encoding utf8
& $vb controlvm $vm screenshotpng "$out\$tag-after.png"
if (-not $KeepRunning) { & $vb controlvm $vm poweroff 2>$null; Start-Sleep 4 }

