param([string]$Only = '')

$root = 'D:\artex'
$tc = Join-Path $root '_toolchain'
$bin = Join-Path $tc 'bin'
$dl = Join-Path $tc 'dl'
$opt = Join-Path $tc 'opt'
$jars = Join-Path $tc 'jars'
foreach ($d in @($bin, $dl, $opt, $jars)) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }
$logRoot = Join-Path $root '_logs'
if (-not (Test-Path $logRoot)) { New-Item -ItemType Directory -Force -Path $logRoot | Out-Null }
$log = Join-Path $logRoot ("install-binaries-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))

function Get-ReleaseInfo {
    param([string]$Repo)
    $r = Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest" -UseBasicParsing -MaximumRedirection 8 -TimeoutSec 60
    $final = $r.BaseResponse.ResponseUri
    $path = $final.AbsolutePath
    $m = [regex]::Match($path, '^/([^/]+/[^/]+)/releases/tag/(.+)$')
    if (-not $m.Success) { throw "cannot resolve release for $Repo" }
    $realRepo = $m.Groups[1].Value
    $tag = $m.Groups[2].Value
    $a = Invoke-WebRequest -Uri "https://github.com/$realRepo/releases/expanded_assets/$tag" -UseBasicParsing -TimeoutSec 60
    $links = [regex]::Matches($a.Content, 'href="([^"]+releases/download/[^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
    [pscustomobject]@{ Repo = $realRepo; Tag = $tag; Assets = $links }
}

function Save-Asset {
    param([string]$Tool, [string]$Url)
    $name = ($Url -split '/')[-1]
    $dir = Join-Path $dl $Tool
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $file = Join-Path $dir $name
    if (-not (Test-Path $file)) {
        Invoke-WebRequest -Uri ("https://github.com" + $Url) -OutFile $file -UseBasicParsing -TimeoutSec 900
    }
    $file
}

function Install-Archive {
    param([string]$Tool, [string]$Repo, [string]$Pattern, [string]$ExeFilter = '')
    $info = Get-ReleaseInfo -Repo $Repo
    $asset = $info.Assets | Where-Object { $_ -match $Pattern -and $_ -notmatch 'sha256|\.sig|\.asc|\.pem|\.sbom|\.json$' } | Select-Object -First 1
    if (-not $asset) { throw "no asset matching '$Pattern' in $($info.Repo) $($info.Tag)" }
    $file = Save-Asset -Tool $Tool -Url $asset
    $dest = Join-Path $opt $Tool
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    if ($file -match '\.zip$') { Expand-Archive -Path $file -DestinationPath $dest -Force }
    elseif ($file -match '\.(tar\.gz|tgz)$') { & tar.exe -xzf $file -C $dest }
    elseif ($file -match '\.jar$') { Copy-Item $file (Join-Path $jars ($file -split '\\')[-1]) -Force }
    elseif ($file -match '\.exe$') { Copy-Item $file (Join-Path $bin (($file -split '\\')[-1])) -Force }
    if ($ExeFilter) {
        $exe = Get-ChildItem $dest -Recurse -File -Filter $ExeFilter -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($exe) { Copy-Item $exe.FullName (Join-Path $bin $exe.Name) -Force; return $exe.Name }
        return "(no $ExeFilter in archive)"
    }
    "extracted to $dest"
}

$raw = @'
trivy|aquasecurity/trivy|trivy_.*_windows-64bit\.zip|trivy.exe
grype|anchore/grype|grype_.*_windows_amd64\.zip|grype.exe
syft|anchore/syft|syft_.*_windows_amd64\.zip|syft.exe
feroxbuster|epi052/feroxbuster|x86_64-windows-feroxbuster\.exe\.zip|feroxbuster.exe
rustscan|RustScan/RustScan|.*windows.*\.zip|rustscan.exe
kubescape|kubescape/kubescape|kubescape_.*windows_amd64\.exe$|kubescape.exe
kics|Checkmarx/kics|kics_.*_windows_x86_64\.zip|kics.exe
bearer|bearer/bearer|bearer_.*windows.*(zip|tar\.gz)|bearer.exe
horusec|ZupIT/horusec|horusec_win_amd64\.exe$|horusec.exe
jadx|skylot/jadx|jadx-.*\.zip|
radare2|radareorg/radare2|radare2-.*w64\.zip|radare2.exe
rizin|rizinorg/rizin|rizin.*windows.*\.zip|rizin.exe
apktool|iBotPeaches/Apktool|apktool_.*\.jar|
mimikatz|gentilkiwi/mimikatz|mimikatz_trunk\.zip|
gophish|gophish/gophish|gophish-v.*windows-64bit\.zip|
ghidra|NationalSecurityAgency/ghidra|ghidra_.*_PUBLIC_.*\.zip|
zap|zaproxy/zaproxy|ZAP_.*crossplatform\.zip|
kube-hunter|aquasecurity/kube-hunter|.*windows.*\.exe|
amass|owasp-amass/amass|amass_windows_amd64\.tar\.gz|amass.exe
terrascan|tenable/terrascan|terrascan_.*Windows_x86_64\.zip|terrascan.exe
sslscan|rbsec/sslscan|sslscan.*win.*\.zip|sslscan.exe
masscan|robertdavidgraham/masscan|.*win.*\.zip|masscan.exe
aircrack-ng|aircrack-ng/aircrack-ng|aircrack-ng-.*win\.zip|
ysoserial|frohoff/ysoserial|ysoserial.*\.jar|
john|openwall/john|.*win64.*\.zip|
'@

$items = $raw -split "`r?`n" | Where-Object { $_ -match '\S' } | ForEach-Object {
    $p = $_ -split '\|'
    [pscustomobject]@{ Tool = $p[0]; Repo = $p[1]; Pattern = $p[2]; Exe = $(if ($p.Count -ge 4) { $p[3] } else { '' }) }
}
if ($Only) { $items = @($items | Where-Object { $Only -split ',' -contains $_.Tool }) }

"=== Binary tools $(Get-Date -Format s) count=$($items.Count) ===" | Tee-Object -FilePath $log -Append | Out-Null
foreach ($t in $items) {
    if ($t.Exe -and (Test-Path (Join-Path $bin $t.Exe))) { "SKIP $($t.Tool) (present)" | Tee-Object -FilePath $log -Append; continue }
    if (-not $t.Exe -and (Test-Path (Join-Path $opt $t.Tool))) { "SKIP $($t.Tool) (dir present)" | Tee-Object -FilePath $log -Append; continue }
    try {
        $r = Install-Archive -Tool $t.Tool -Repo $t.Repo -Pattern $t.Pattern -ExeFilter $t.Exe
        "OK   $($t.Tool) :: $r" | Tee-Object -FilePath $log -Append
    } catch {
        "FAIL $($t.Tool) :: $($_.Exception.Message)" | Tee-Object -FilePath $log -Append
    }
}

# nmap portable (nmap.org dist listing)
try {
    $r = Invoke-WebRequest -Uri 'https://nmap.org/dist/' -UseBasicParsing -TimeoutSec 60
    $zips = [regex]::Matches($r.Content, 'nmap-[0-9.]+-win32\.zip') | ForEach-Object { $_.Value } | Select-Object -Unique
    $best = $zips | Sort-Object { [version](($_ -replace '^nmap-','') -replace '-win32\.zip$','') } -Descending | Select-Object -First 1
    if (-not $best) { throw 'no win32 zip found' }
    $dir = Join-Path $dl 'nmap'; New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $file = Join-Path $dir $best
    if (-not (Test-Path $file)) { Invoke-WebRequest -Uri ("https://nmap.org/dist/" + $best) -OutFile $file -UseBasicParsing -TimeoutSec 600 }
    $dest = Join-Path $opt 'nmap'
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -Path $file -DestinationPath $dest -Force
    "OK   nmap :: $best" | Tee-Object -FilePath $log -Append
} catch { "FAIL nmap :: $($_.Exception.Message)" | Tee-Object -FilePath $log -Append }

# 7zr + hashcat
try {
    $sz = Join-Path $bin '7zr.exe'
    if (-not (Test-Path $sz)) { Invoke-WebRequest -Uri 'https://www.7-zip.org/a/7zr.exe' -OutFile $sz -UseBasicParsing -TimeoutSec 300 }
    $info = Get-ReleaseInfo -Repo 'hashcat/hashcat'
    $asset = $info.Assets | Where-Object { $_ -match 'hashcat-.*\.7z$' } | Select-Object -First 1
    if (-not $asset) { throw "no 7z asset in $($info.Tag)" }
    $file = Save-Asset -Tool 'hashcat' -Url $asset
    $dest = Join-Path $opt 'hashcat'
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    & $sz x $file ("-o" + $dest) -y | Out-Null
    "OK   hashcat :: $($info.Tag)" | Tee-Object -FilePath $log -Append
} catch { "FAIL hashcat :: $($_.Exception.Message)" | Tee-Object -FilePath $log -Append }

"=== done $(Get-Date -Format s) ===" | Tee-Object -FilePath $log -Append
Get-Content $log | Where-Object { $_ -match '^(OK|FAIL|SKIP)' }