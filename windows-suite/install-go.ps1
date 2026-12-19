param(
    [int]$Parallel = 3,
    [string]$Only = ''
)

$root = 'D:\artex'
$tc = Join-Path $root '_toolchain'
$goroot = Join-Path $tc 'go'
$gopath = Join-Path $tc 'gopath'
$gobin = Join-Path $tc 'gobin'
foreach ($d in @($tc, $gopath, $gobin)) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }
$logRoot = Join-Path $root '_logs'
if (-not (Test-Path $logRoot)) { New-Item -ItemType Directory -Force -Path $logRoot | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$log = Join-Path $logRoot "install-go-$stamp.log"

if (-not (Test-Path (Join-Path $goroot 'bin\go.exe'))) {
    "Downloading Go toolchain..." | Tee-Object -FilePath $log -Append | Out-Null
    $rel = Invoke-RestMethod -Uri 'https://go.dev/dl/?mode=json' -UseBasicParsing -TimeoutSec 60
    $ver = $rel[0].version
    $zip = Join-Path $tc "$ver.windows-amd64.zip"
    if (-not (Test-Path $zip)) {
        Invoke-WebRequest -Uri "https://go.dev/dl/$ver.windows-amd64.zip" -OutFile $zip -UseBasicParsing
    }
    if (Test-Path $goroot) { Remove-Item -Recurse -Force $goroot }
    Expand-Archive -Path $zip -DestinationPath $tc -Force
    "Go $ver installed at $goroot" | Tee-Object -FilePath $log -Append | Out-Null
}

$env:GOROOT = $goroot
$env:GOPATH = $gopath
$env:GOBIN = $gobin
$env:CGO_ENABLED = '0'
$env:PATH = "$goroot\bin;$gobin;$env:PATH"

$raw = @'
nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
subfinder|github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
httpx|github.com/projectdiscovery/httpx/cmd/httpx@latest
naabu|github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
katana|github.com/projectdiscovery/katana/cmd/katana@latest
dnsx|github.com/projectdiscovery/dnsx/cmd/dnsx@latest
shuffledns|github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest
cdncheck|github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
notify|github.com/projectdiscovery/notify/cmd/notify@latest
interactsh-client|github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
uncover|github.com/projectdiscovery/uncover/cmd/uncover@latest
alterx|github.com/projectdiscovery/alterx/cmd/alterx@latest
asnmap|github.com/projectdiscovery/asnmap/cmd/asnmap@latest
mapcidr|github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest
tlsx|github.com/projectdiscovery/tlsx/cmd/tlsx@latest
proxify|github.com/projectdiscovery/proxify/cmd/proxify@latest
ffuf|github.com/ffuf/ffuf/v2@latest
gobuster|github.com/OJ/gobuster/v3@latest
hakrawler|github.com/hakluke/hakrawler@latest
kiterunner|github.com/assetnote/kiterunner/cmd/kr@latest
waybackurls|github.com/tomnomnom/waybackurls@latest
gf|github.com/tomnomnom/gf@latest
assetfinder|github.com/tomnomnom/assetfinder@latest
windapsearch|github.com/ropnop/windapsearch@latest
kerbrute|github.com/ropnop/kerbrute@latest
cloudfox|github.com/BishopFox/cloudfox@latest
kube-bench|github.com/aquasecurity/kube-bench@latest
gosec|github.com/securego/gosec/v2/cmd/gosec@latest
gitleaks|github.com/gitleaks/gitleaks/v8@latest
trufflehog|github.com/trufflesecurity/trufflehog/v3@latest
evilginx2|github.com/kgretzky/evilginx2@latest
'@

$tools = $raw -split "`r?`n" | Where-Object { $_ -match '\S' } | ForEach-Object {
    $p = $_ -split '\|'
    [pscustomobject]@{ Name = $p[0].Trim(); Mod = $p[1].Trim() }
}
if ($Only) { $tools = @($tools | Where-Object { $Only -split ',' -contains $_.Name }) }

"=== Go tools $(Get-Date -Format s) count=$($tools.Count) ===" | Tee-Object -FilePath $log -Append | Out-Null
$ok = 0; $fail = 0; $i = 0
while ($i -lt $tools.Count) {
    $end = [Math]::Min($i + $Parallel - 1, $tools.Count - 1)
    $batch = @($tools[$i..$end]); $i += $batch.Count
    $jobs = foreach ($t in $batch) {
        Start-Job -ScriptBlock {
            param($name, $mod, $gr, $gp, $gb)
            $env:GOROOT = $gr; $env:GOPATH = $gp; $env:GOBIN = $gb; $env:CGO_ENABLED = '0'
            $env:PATH = "$gr\bin;$gb;$env:PATH"
            $out = & "$gr\bin\go.exe" install $mod 2>&1
            $code = $LASTEXITCODE
            [pscustomobject]@{ Name = $name; Code = $code; Msg = (($out | Select-Object -Last 4) -join ' | ') }
        } -ArgumentList $t.Name, $t.Mod, $goroot, $gopath, $gobin
    }
    $res = $jobs | Wait-Job | Receive-Job
    $jobs | Remove-Job -Force
    foreach ($r in @($res)) {
        if ($r -and $r.Code -eq 0) { $ok++; $line = "OK   $($r.Name)" }
        else { $fail++; $line = "FAIL $($r.Name) :: $($r.Msg)" }
        $line | Tee-Object -FilePath $log -Append
    }
    "  progress $i/$($tools.Count)" | Out-Null
}
"Done. ok=$ok fail=$fail" | Tee-Object -FilePath $log -Append
"Done. ok=$ok fail=$fail"