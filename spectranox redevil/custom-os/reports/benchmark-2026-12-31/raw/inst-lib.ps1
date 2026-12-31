# Helpers for the timed installations. Dot-source:  . D:\SpectranoxOS-Images\bench\inst-lib.ps1 ; $vm = "name"
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$map = @{ up = "e0 48 e0 c8"; down = "e0 50 e0 d0"; enter = "1c 9c"; tab = "0f 8f"; space = "39 b9"; left = "e0 4b e0 cb"; right = "e0 4d e0 cd" }
function Keys($k) { foreach ($x in ($k -split " " | Where-Object { $_ })) { & $vb controlvm $vm keyboardputscancode ($map[$x] -split " "); Start-Sleep -Milliseconds 300 } }
function Text($t) { & $vb controlvm $vm keyboardputstring $t; Start-Sleep -Milliseconds 500 }
function Shot($n) { $p = "D:\SpectranoxOS-Images\bench\inst\$vm-$n.png"; Remove-Item $p -ErrorAction SilentlyContinue; & $vb controlvm $vm screenshotpng $p 2>$null; if (Test-Path $p) { (Get-Item $p).Length } else { 0 } }
function Log($t) { "$(Get-Date -Format HH:mm:ss) $t" | Add-Content "D:\SpectranoxOS-Images\bench\inst\$vm.log"; "$(Get-Date -Format HH:mm:ss) $t" }
# Wait while the screen keeps changing (a progress bar); return when it has stood still for $Still polls of $Every s.
function WaitStill([string]$n, [int]$Every = 15, [int]$Still = 20, [int]$Max = 9000) {
  $t0 = Get-Date; $last = ""; $same = 0; $lastChange = Get-Date
  while (((Get-Date) - $t0).TotalSeconds -lt $Max) {
    Start-Sleep $Every; $null = Shot $n
    $h = (Get-FileHash "D:\SpectranoxOS-Images\bench\inst\$vm-$n.png" -Algorithm MD5).Hash
    if ($h -eq $last) { $same++ } else { $same = 0; $lastChange = Get-Date }
    $last = $h
    if ($same -ge $Still) { break }
  }
  Log "$n : last change on screen at $($lastChange.ToString('HH:mm:ss'))"
}
function NewInstallVm([string]$iso, [int]$MemMB = 2048, [int]$DiskMB = 51200) {
  New-Item -ItemType Directory -Force D:\SpectranoxOS-Images\bench\inst | Out-Null
  & $vb createvm --name $vm --ostype Debian_64 --basefolder D:\SpectranoxOS-Images\bench\vm --register | Out-Null
  & $vb modifyvm $vm --memory $MemMB --cpus 1 --graphicscontroller vmsvga --vram 64 --firmware bios --ioapic on --rtcuseutc on --nic1 nat --cableconnected1 off --boot1 dvd --boot2 disk --audio-driver none
  & $vb createmedium disk --filename "D:\SpectranoxOS-Images\bench\vm\$vm\install.vdi" --size $DiskMB --variant Standard | Out-Null
  & $vb storagectl $vm --name SATA --add sata --portcount 2
  & $vb storageattach $vm --storagectl SATA --port 0 --type hdd --medium "D:\SpectranoxOS-Images\bench\vm\$vm\install.vdi"
  & $vb storageattach $vm --storagectl SATA --port 1 --type dvddrive --medium $iso
}
