param(
    [string[]]$Group = @('all'),
    [int]$Parallel = 5,
    [switch]$SkipLarge
)

$root = 'D:\artex'
$logRoot = Join-Path $root '_logs'
if (-not (Test-Path $logRoot)) { New-Item -ItemType Directory -Path $logRoot | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$log = Join-Path $logRoot ("clone-{0}-{1}.log" -f (($Group -join '-') -replace '[^a-zA-Z0-9\-]', ''), $stamp)

$raw = @'
# format: group|name|repo-url[|L for large]
web|zaproxy|https://github.com/zaproxy/zaproxy
web|nikto|https://github.com/sullo/nikto
web|sqlmap|https://github.com/sqlmapproject/sqlmap
web|wpscan|https://github.com/wpscanteam/wpscan
web|wapiti|https://github.com/wapiti-scanner/wapiti
web|arachni|https://github.com/Arachni/arachni
web|w3af|https://github.com/andresriancho/w3af
web|dirsearch|https://github.com/maurosoria/dirsearch
web|gobuster|https://github.com/OJ/gobuster
web|ffuf|https://github.com/ffuf/ffuf
web|feroxbuster|https://github.com/epi052/feroxbuster
web|whatweb|https://github.com/urbanadventurer/WhatWeb
web|wafw00f|https://github.com/enablesecurity/wafw00f
web|cmseek|https://github.com/Tuhinshubhra/CMSeeK
web|joomscan|https://github.com/OWASP/joomscan
web|droopescan|https://github.com/droope/droopescan
web|magescan|https://github.com/steverobbins/magescan
web|commix|https://github.com/commixproject/commix
web|tplmap|https://github.com/epinna/tplmap
web|xsstrike|https://github.com/s0md3v/XSStrike
web|dalfox|https://github.com/hahwul/dalfox
web|arjun|https://github.com/s0md3v/Arjun
web|paramspider|https://github.com/devanshbatham/ParamSpider
web|kiterunner|https://github.com/assetnote/kiterunner
web|jwt_tool|https://github.com/ticarpi/jwt_tool
web|ssrfmap|https://github.com/swisskyrepo/SSRFmap
web|gopherus|https://github.com/tarunkant/Gopherus
web|graphqlmap|https://github.com/swisskyrepo/GraphQLmap
web|clairvoyance|https://github.com/nikitastupin/clairvoyance
web|inql|https://github.com/doyensec/inql
web|hakrawler|https://github.com/hakluke/hakrawler
recon|nuclei|https://github.com/projectdiscovery/nuclei
recon|subfinder|https://github.com/projectdiscovery/subfinder
recon|httpx|https://github.com/projectdiscovery/httpx
recon|naabu|https://github.com/projectdiscovery/naabu
recon|katana|https://github.com/projectdiscovery/katana
recon|dnsx|https://github.com/projectdiscovery/dnsx
recon|shuffledns|https://github.com/projectdiscovery/shuffledns
recon|cdncheck|https://github.com/projectdiscovery/cdncheck
recon|notify|https://github.com/projectdiscovery/notify
recon|interactsh|https://github.com/projectdiscovery/interactsh
recon|uncover|https://github.com/projectdiscovery/uncover
recon|alterx|https://github.com/projectdiscovery/alterx
recon|asnmap|https://github.com/projectdiscovery/asnmap
recon|mapcidr|https://github.com/projectdiscovery/mapcidr
recon|tlsx|https://github.com/projectdiscovery/tlsx
recon|proxify|https://github.com/projectdiscovery/proxify
recon|amass|https://github.com/OWASP/Amass
recon|sublist3r|https://github.com/aboul3la/Sublist3r
recon|theharvester|https://github.com/laramies/theHarvester
recon|dnsrecon|https://github.com/darkoperator/dnsrecon
recon|waybackurls|https://github.com/tomnomnom/waybackurls
recon|gf|https://github.com/tomnomnom/gf
recon|assetfinder|https://github.com/tomnomnom/assetfinder
osint|spiderfoot|https://github.com/smicallef/spiderfoot
osint|osint-framework|https://github.com/lockfale/OSINT-Framework
osint|recon-ng|https://github.com/lanmaster53/recon-ng
osint|sherlock|https://github.com/sherlock-project/sherlock
osint|holehe|https://github.com/megadose/holehe
osint|ghunt|https://github.com/mxrch/GHunt
osint|reconftw|https://github.com/six2dez/reconftw
osint|osmedeus|https://github.com/j3ssie/Osmedeus
osint|rengine|https://github.com/yogeshojha/rengine
tls|testssl.sh|https://github.com/drwetter/testssl.sh
tls|sslyze|https://github.com/nabla-c0d3/sslyze
tls|sslscan|https://github.com/rbsec/sslscan
network|nmap|https://github.com/nmap/nmap
network|masscan|https://github.com/robertdavidgraham/masscan
network|rustscan|https://github.com/rustscan/rustscan
network|zmap|https://github.com/zmap/zmap
network|arp-scan|https://github.com/royhills/arp-scan
network|netdiscover|https://github.com/netdiscover-scanner/netdiscover
network|wireshark|https://github.com/wireshark/wireshark|L
network|bettercap|https://github.com/bettercap/bettercap
network|mitmproxy|https://github.com/mitmproxy/mitmproxy
network|thc-hydra|https://github.com/vanhauser-thc/thc-hydra
network|medusa|https://github.com/jmk-foofus/medusa
network|patator|https://github.com/lanjelot/patator
network|john|https://github.com/openwall/john
network|hashcat|https://github.com/hashcat/hashcat
wireless|aircrack-ng|https://github.com/aircrack-ng/aircrack-ng
wireless|wifite2|https://github.com/derv82/wifite2
wireless|wifiphisher|https://github.com/wifiphisher/wifiphisher
wireless|eaphammer|https://github.com/s0lst1c3/eaphammer
wireless|fluxion|https://github.com/FluxionNetwork/fluxion
wireless|hcxtools|https://github.com/ZerBea/hcxtools
wireless|hcxdumptool|https://github.com/ZerBea/hcxdumptool
wireless|gophish|https://github.com/gophish/gophish
wireless|evilginx2|https://github.com/kgretzky/evilginx2
wireless|socialfish|https://github.com/UndeadSec/SocialFish
wireless|king-phisher|https://github.com/securestate/king-phisher
ad|impacket|https://github.com/fortra/impacket
ad|bloodhound|https://github.com/SpecterOps/BloodHound
ad|netexec|https://github.com/Pennyw0rth/NetExec
ad|responder|https://github.com/lgandx/Responder
ad|rubeus|https://github.com/GhostPack/Rubeus
ad|certipy|https://github.com/ly4k/Certipy
ad|adidnsdump|https://github.com/dirkjanm/adidnsdump
ad|ldapdomaindump|https://github.com/dirkjanm/ldapdomaindump
ad|windapsearch|https://github.com/ropnop/windapsearch
ad|kerbrute|https://github.com/ropnop/kerbrute
ad|powersploit|https://github.com/PowerShellMafia/PowerSploit
ad|inveigh|https://github.com/Kevin-Robertson/Inveigh
ad|nishang|https://github.com/samratashok/nishang
ad|mimikatz|https://github.com/gentilkiwi/mimikatz
exploit|metasploit-framework|https://github.com/rapid7/metasploit-framework|L
exploit|exploitdb|https://github.com/offensive-security/exploitdb|L
exploit|payloadsallthethings|https://github.com/swisskyrepo/PayloadsAllTheThings|L
exploit|ysoserial|https://github.com/frohoff/ysoserial
exploit|ysoserial.net|https://github.com/pwntester/ysoserial.net
exploit|pwntools|https://github.com/Gallopsled/pwntools
exploit|ghidra|https://github.com/NationalSecurityAgency/ghidra|L
exploit|radare2|https://github.com/radareorg/radare2
exploit|rizin|https://github.com/rizinorg/rizin
exploit|cutter|https://github.com/rizinorg/cutter
exploit|aflplusplus|https://github.com/AFLplusplus/AFLplusplus
exploit|boofuzz|https://github.com/jtpereyda/boofuzz
exploit|gef|https://github.com/hugsy/gef
exploit|peda|https://github.com/longld/peda
exploit|pwndbg|https://github.com/pwndbg/pwndbg
exploit|angr|https://github.com/angr/angr
cloud|prowler|https://github.com/prowler-cloud/prowler
cloud|scoutsuite|https://github.com/nccgroup/ScoutSuite
cloud|cloudfox|https://github.com/BishopFox/cloudfox
cloud|enumerate-iam|https://github.com/andresriancho/enumerate-iam
cloud|pacu|https://github.com/RhinoSecurityLabs/pacu
cloud|pmapper|https://github.com/nccgroup/PMapper
cloud|cloud_enum|https://github.com/initstring/cloud_enum
cloud|microburst|https://github.com/NetSPI/MicroBurst
cloud|kube-bench|https://github.com/aquasecurity/kube-bench
cloud|kube-hunter|https://github.com/aquasecurity/kube-hunter
cloud|kubescape|https://github.com/kubescape/kubescape
cloud|clair|https://github.com/quay/clair
cloud|trivy|https://github.com/aquasecurity/trivy
cloud|grype|https://github.com/anchore/grype
cloud|syft|https://github.com/anchore/syft
sast|semgrep|https://github.com/semgrep/semgrep
sast|bandit|https://github.com/PyCQA/bandit
sast|joern|https://github.com/joernio/joern
sast|nodejsscan|https://github.com/ajinabraham/nodejsscan
sast|gosec|https://github.com/securego/gosec
sast|bearer|https://github.com/bearer/bearer
sast|brakeman|https://github.com/presidentbeef/brakeman
sast|dependency-check|https://github.com/jeremylong/DependencyCheck
sast|safety|https://github.com/pyupio/safety
sast|pip-audit|https://github.com/pypa/pip-audit
sast|osv-scanner|https://github.com/google/osv-scanner
sast|gitleaks|https://github.com/gitleaks/gitleaks
sast|trufflehog|https://github.com/trufflesecurity/trufflehog
sast|detect-secrets|https://github.com/Yelp/detect-secrets
sast|checkov|https://github.com/bridgecrewio/checkov
sast|tfsec|https://github.com/aquasecurity/tfsec
sast|terrascan|https://github.com/tenable/terrascan
sast|kics|https://github.com/Checkmarx/kics
sast|horusec|https://github.com/ZupIT/horusec
mobile|mobsf|https://github.com/MobSF/Mobile-Security-Framework-MobSF
mobile|apktool|https://github.com/iBotPeaches/Apktool
mobile|jadx|https://github.com/skylot/jadx
mobile|frida|https://github.com/frida/frida
mobile|objection|https://github.com/sensepost/objection
mobile|drozer|https://github.com/withsecurelabs/drozer
platforms|defectdojo|https://github.com/DefectDojo/django-DefectDojo
platforms|faraday|https://github.com/infobyte/faraday
platforms|dradis-ce|https://github.com/dradis/dradis-ce
platforms|openvas-scanner|https://github.com/greenbone/openvas-scanner
platforms|gvmd|https://github.com/greenbone/gvmd
platforms|gsa|https://github.com/greenbone/gsa
platforms|openvas-smb|https://github.com/greenbone/openvas-smb
wordlists|seclists|https://github.com/danielmiessler/SecLists|L
wordlists|fuzzdb|https://github.com/fuzzdb-project/fuzzdb|L
'@

$tools = $raw -split "`r?`n" | Where-Object { $_ -match '\S' -and -not $_.TrimStart().StartsWith('#') } | ForEach-Object {
    $p = $_ -split '\|'
    [pscustomobject]@{
        Group = $p[0].Trim()
        Name  = $p[1].Trim()
        Url   = $p[2].Trim()
        Large = ($p.Count -ge 4 -and $p[3].Trim() -eq 'L')
        Dir   = Join-Path (Join-Path $root $p[0].Trim()) $p[1].Trim()
    }
}

$Group = @($Group | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$known = @('web','recon','osint','tls','network','wireless','ad','exploit','cloud','sast','mobile','platforms','wordlists')
$bad = @($Group | Where-Object { $_ -ne 'all' -and $known -notcontains $_ })
if ($bad.Count -gt 0) { throw "Unknown group(s): $($bad -join ', '). Valid: all,$($known -join ',')" }

$seen = @{}
$selected = @()
foreach ($t in $tools) {
    if (($Group -notcontains 'all') -and ($Group -notcontains $t.Group)) { continue }
    if ($SkipLarge -and $t.Large) { continue }
    if ($seen.ContainsKey($t.Url)) { continue }
    $seen[$t.Url] = $true
    $selected += $t
}

$queue = New-Object System.Collections.ArrayList
$skipped = 0
foreach ($t in $selected) {
    if (Test-Path $t.Dir) {
        if (Test-Path (Join-Path $t.Dir '.git')) { $skipped++; continue }
        Remove-Item -LiteralPath $t.Dir -Recurse -Force -ErrorAction SilentlyContinue
    }
    [void]$queue.Add($t)
}

$start = Get-Date
$summary = New-Object System.Collections.ArrayList
"=== VAPT clone run $(Get-Date -Format s) groups=$($Group -join ',') parallel=$Parallel skipLarge=$SkipLarge ===" | Tee-Object -FilePath $log -Append | Out-Null
"Selected: $($selected.Count) (already present: $skipped, to clone: $($queue.Count))" | Tee-Object -FilePath $log -Append | Out-Null

$okCount = 0; $failCount = 0; $i = 0
while ($i -lt $queue.Count) {
    $end = [Math]::Min($i + $Parallel - 1, $queue.Count - 1)
    $batch = @($queue[$i..$end])
    $i += $batch.Count
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $jobs = foreach ($t in $batch) {
        Start-Job -ScriptBlock {
            param($name, $url, $dir)
            $env:GIT_TERMINAL_PROMPT = '0'
            New-Item -ItemType Directory -Force -Path (Split-Path $dir -Parent) | Out-Null
            $out = & git -c http.lowSpeedLimit=8000 -c http.lowSpeedTime=180 clone --depth 1 --single-branch --quiet $url $dir 2>&1
            $ok = Test-Path (Join-Path $dir '.git')
            [pscustomobject]@{
                Name = $name
                Ok   = $ok
                Msg  = (($out | Select-Object -Last 2) -join ' | ')
            }
        } -ArgumentList $t.Name, $t.Url, $t.Dir
    }
    $batchResults = $jobs | Wait-Job | Receive-Job
    $jobs | Remove-Job -Force

    foreach ($r in @($batchResults)) {
        if ($r -and $r.Name) {
            $status = if ($r.Ok) { 'OK'; $okCount++ } else { 'FAIL'; $failCount++ }
            $msg = if ($r.Ok) { '' } else { " :: $($r.Msg)" }
            $line = "{0} {1}{2}" -f $status, $r.Name, $msg
        } else {
            $line = "FAIL (no result from job)"
            $failCount++
        }
        $line | Tee-Object -FilePath $log -Append
        [void]$summary.Add($line)
    }
    "  batch $($i)/$($queue.Count) in $([Math]::Round($sw.Elapsed.TotalSeconds,1))s" | Tee-Object -FilePath $log -Append
}

$elapsed = (Get-Date) - $start
$result = "Done. ok=$okCount fail=$failCount skipped=$skipped elapsed=$([Math]::Round($elapsed.TotalMinutes,1))m"
"" | Tee-Object -FilePath $log -Append
$result | Tee-Object -FilePath $log -Append
$summaryFile = Join-Path $logRoot ("summary-{0}-{1}.txt" -f (($Group -join '-') -replace '[^a-zA-Z0-9\-]', ''), $stamp)
$result | Set-Content -Path $summaryFile
Get-ChildItem -Path (Join-Path $root $known[0]) -ErrorAction SilentlyContinue | Out-Null
$result