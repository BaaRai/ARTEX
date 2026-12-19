param(
    [int]$Parallel = 3,
    [string]$Only = ''
)

$root = 'D:\artex'
$tc = Join-Path $root '_toolchain'
$pipxHome = Join-Path $tc 'pipx'
$pipxBin = Join-Path $tc 'bin'
if (-not (Test-Path $pipxHome)) { New-Item -ItemType Directory -Force -Path $pipxHome | Out-Null }
if (-not (Test-Path $pipxBin)) { New-Item -ItemType Directory -Force -Path $pipxBin | Out-Null }
$logRoot = Join-Path $root '_logs'
if (-not (Test-Path $logRoot)) { New-Item -ItemType Directory -Force -Path $logRoot | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$log = Join-Path $logRoot "install-python-$stamp.log"

# name|spec
$raw = @'
wafw00f|wafw00f
wpscan? no|skip
dirsearch|D:\artex\web\dirsearch
arjun|arjun
paramspider|D:\artex\web\ParamSpider
wapiti|D:\artex\web\wapiti
inql|inql
clairvoyance|clairvoyance
droopescan|droopescan
sslyze|sslyze
mitmproxy|mitmproxy
impacket|impacket
netexec|D:\artex\ad\netexec
certipy-ad|certipy-ad
adidnsdump|adidnsdump
ldapdomaindump|ldapdomaindump
prowler|prowler
scoutsuite|ScoutSuite
pmapper|pmapper
kube-hunter|kube-hunter
spiderfoot|D:\artex\osint\spiderfoot
sherlock|sherlock-project
holehe|holehe
ghunt|ghunt
recon-ng|recon-ng
theharvester|theHarvester
sublist3r|sublist3r
dnsrecon|dnsrecon
pacu|pacu
pwntools|pwntools
angr|angr
boofuzz|boofuzz
semgrep|semgrep
bandit|bandit
safety|safety
pip-audit|pip-audit
detect-secrets|detect-secrets
checkov|checkov
frida-tools|frida-tools
objection|objection
drozer|D:\artex\mobile\drozer
patator|patator
'@

$tools = $raw -split "`r?`n" | Where-Object { $_ -match '\S' -and $_ -notmatch '\? no' } | ForEach-Object {
    $p = $_ -split '\|'
    [pscustomobject]@{ Name = $p[0].Trim(); Spec = $p[1].Trim() }
}
if ($Only) { $tools = @($tools | Where-Object { $Only -split ',' -contains $_.Name }) }

$env:PIPX_HOME = $pipxHome
$env:PIPX_BIN_DIR = $pipxBin
$env:PIPX_DEFAULT_PYTHON = (Get-Command python).Source
$env:PIP_DISABLE_PIP_VERSION_CHECK = '1'

"=== Python tools via pipx $(Get-Date -Format s) count=$($tools.Count) ===" | Tee-Object -FilePath $log -Append | Out-Null

$ok = 0; $fail = 0; $i = 0
while ($i -lt $tools.Count) {
    $end = [Math]::Min($i + $Parallel - 1, $tools.Count - 1)
    $batch = @($tools[$i..$end]); $i += $batch.Count
    $jobs = foreach ($t in $batch) {
        Start-Job -Name $t.Name -ScriptBlock {
            param($name, $spec, $ph, $bin, $py)
            $env:PIPX_HOME = $ph; $env:PIPX_BIN_DIR = $bin; $env:PIPX_DEFAULT_PYTHON = $py
            $env:PIP_DISABLE_PIP_VERSION_CHECK = '1'
            $out = & python -m pipx install $spec --quiet --pip-args="--timeout 30 --retries 2" 2>&1
            $code = $LASTEXITCODE
            [pscustomobject]@{ Name = $name; Code = $code; Msg = (($out | Select-Object -Last 3) -join ' | ') }
        } -ArgumentList $t.Name, $t.Spec, $pipxHome, $pipxBin, $env:PIPX_DEFAULT_PYTHON
    }
    $done = $jobs | Wait-Job -Timeout 1500
    $res = @($done | Receive-Job)
    foreach ($j in @($jobs | Where-Object { $done -notcontains $_ })) { Stop-Job $j -ErrorAction SilentlyContinue; $res += [pscustomobject]@{ Name = $j.Name; Code = 124; Msg = 'timeout' } }
    $jobs | Remove-Job -Force
    foreach ($r in @($res)) {
        if ($r -and $r.Code -eq 0) { $ok++; $line = "OK   $($r.Name)" }
        elseif ($r -and $r.Msg -match 'already installed|already seems') { $ok++; $line = "OK   $($r.Name) (already installed)" }
        else { $fail++; $line = "FAIL $($r.Name) :: $($r.Msg)" }
        $line | Tee-Object -FilePath $log -Append
    }
    "  progress $i/$($tools.Count)" | Out-Null
}

"Done. ok=$ok fail=$fail" | Tee-Object -FilePath $log -Append
"Done. ok=$ok fail=$fail"