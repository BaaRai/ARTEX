param([string]$Only = '')

$root = 'D:\artex'
$tc = Join-Path $root '_toolchain'
$bin = Join-Path $tc 'bin'
$venvs = Join-Path $tc 'venvs'
$logRoot = Join-Path $root '_logs'
foreach ($d in @($bin, $venvs, $logRoot)) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }
$log = Join-Path $logRoot ("wrappers-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$py312 = 'C:\Users\ACER\AppData\Local\Programs\Python\Python312\python.exe'
$perl = 'C:\Program Files\Git\usr\bin\perl.exe'
$bash = 'C:\Program Files\Git\bin\bash.exe'
$jdk = Join-Path $tc 'jdk21'

function Log($m) { $m | Tee-Object -FilePath $log -Append | Out-Null }
function Write-Cmd($name, $lines) {
    $path = Join-Path $bin ($name + '.cmd')
    $txt = "@echo off`r`n" + ($lines -join "`r`n") + "`r`n"
    Set-Content -Path $path -Value $txt -Encoding ASCII
    Log "WRAP $name.cmd"
}
function New-Venv($name, $repo, $reqName, $fallback) {
    $vp = Join-Path $venvs $name
    $vpy = Join-Path $vp 'Scripts\python.exe'
    if (-not (Test-Path $vpy)) {
        & $py312 -m venv $vp
        if (-not (Test-Path $vpy)) { throw "venv creation failed" }
        & $vpy -m pip install --disable-pip-version-check --no-input --upgrade pip setuptools wheel 2>&1 | Out-Null
    }
    $req = $null
    if ($reqName) { $cand = Join-Path $repo $reqName; if (Test-Path $cand) { $req = $cand } }
    if (-not $req -and $repo) {
        foreach ($n in @('requirements.txt', 'REQUIREMENTS', 'requirements-dev.txt')) {
            $c = Join-Path $repo $n; if (Test-Path $c) { $req = $c; break }
        }
    }
    if ($req) {
        & $vpy -m pip install --disable-pip-version-check --no-input -r $req 2>&1 | Tee-Object -FilePath $log -Append | Out-Null
    } elseif ($fallback) {
        & $vpy -m pip install --disable-pip-version-check --no-input $fallback 2>&1 | Tee-Object -FilePath $log -Append | Out-Null
    }
    $vpy
}

$onlySet = @()
if ($Only) { $onlySet = $Only -split ',' }
function Should($n) { return ($onlySet.Count -eq 0 -or $onlySet -contains $n) }

# ---------- python venv tools ----------
if (Should 'xsstrike') {
    try { $p = New-Venv 'xsstrike' (Join-Path $root 'web\xsstrike') 'requirements.txt' $null
        Write-Cmd 'xsstrike' @('setlocal', "`"$p`" `"$root\web\xsstrike\xsstrike.py`" %*", 'endlocal')
        Log 'OK xsstrike wrapper' } catch { Log "FAIL xsstrike :: $($_.Exception.Message)" }
}
if (Should 'ssrfmap') {
    try { $p = New-Venv 'ssrfmap' (Join-Path $root 'web\ssrfmap') $null 'requests'
        Write-Cmd 'ssrfmap' @('setlocal', "`"$p`" `"$root\web\ssrfmap\ssrfmap.py`" %*", 'endlocal')
        Log 'OK ssrfmap wrapper' } catch { Log "FAIL ssrfmap :: $($_.Exception.Message)" }
}
if (Should 'graphqlmap') {
    try { $p = New-Venv 'graphqlmap' (Join-Path $root 'web\graphqlmap') 'requirements.txt' 'graphql-core requests websocket-client'
        Write-Cmd 'graphqlmap' @('setlocal', "`"$p`" `"$root\web\graphqlmap\graphqlmap.py`" %*", 'endlocal')
        Log 'OK graphqlmap wrapper' } catch { Log "FAIL graphqlmap :: $($_.Exception.Message)" }
}
if (Should 'jwt_tool') {
    try { $p = New-Venv 'jwt_tool' (Join-Path $root 'web\jwt_tool') 'requirements.txt' 'pyjwt requests termcolor colorama'
        Write-Cmd 'jwt_tool' @('setlocal', "`"$p`" `"$root\web\jwt_tool\jwt_tool.py`" %*", 'endlocal')
        Log 'OK jwt_tool wrapper' } catch { Log "FAIL jwt_tool :: $($_.Exception.Message)" }
}
if (Should 'socialfish') {
    try { $p = New-Venv 'socialfish' (Join-Path $root 'wireless\socialfish') 'requirements.txt' 'flask requests beautifulsoup4'
        Write-Cmd 'socialfish' @('setlocal', "pushd `"$root\wireless\socialfish`"", "`"$p`" `"$root\wireless\socialfish\SocialFish.py`" %*", 'popd', 'endlocal')
        Log 'OK socialfish wrapper' } catch { Log "FAIL socialfish :: $($_.Exception.Message)" }
}
if (Should 'enumerate-iam') {
    try { $p = New-Venv 'enumerate-iam' (Join-Path $root 'cloud\enumerate-iam') 'requirements.txt' 'boto3 requests'
        Write-Cmd 'enumerate-iam' @('setlocal', "`"$p`" `"$root\cloud\enumerate-iam\enumerate-iam.py`" %*", 'endlocal')
        Log 'OK enumerate-iam wrapper' } catch { Log "FAIL enumerate-iam :: $($_.Exception.Message)" }
}
if (Should 'cloud_enum') {
    try { $p = New-Venv 'cloud_enum' (Join-Path $root 'cloud\cloud_enum') $null 'requests dnspython'
        Write-Cmd 'cloud_enum' @('setlocal', "`"$p`" `"$root\cloud\cloud_enum\cloud_enum.py`" %*", 'endlocal')
        Log 'OK cloud_enum wrapper' } catch { Log "FAIL cloud_enum :: $($_.Exception.Message)" }
}
if (Should 'windapsearch') {
    try { $p = New-Venv 'windapsearch' (Join-Path $root 'ad\windapsearch') 'requirements.txt' 'ldap3'
        Write-Cmd 'windapsearch' @('setlocal', "`"$p`" `"$root\ad\windapsearch\windapsearch.py`" %*", 'endlocal')
        Log 'OK windapsearch wrapper' } catch { Log "FAIL windapsearch :: $($_.Exception.Message)" }
}
if (Should 'paramspider') {
    try { $p = New-Venv 'paramspider' (Join-Path $root 'web\paramspider') $null 'requests urllib3 colorama'
        Write-Cmd 'paramspider' @('setlocal', "pushd `"$root\web\paramspider`"", "`"$p`" -c `"from paramspider.main import main; main()`" %*", 'popd', 'endlocal')
        Log 'OK paramspider wrapper' } catch { Log "FAIL paramspider :: $($_.Exception.Message)" }
}
if (Should 'spiderfoot') {
    try { $p = New-Venv 'spiderfoot' (Join-Path $root 'osint\spiderfoot') 'requirements.txt' $null
        Write-Cmd 'spiderfoot' @('setlocal', "pushd `"$root\osint\spiderfoot`"", "`"$p`" `"$root\osint\spiderfoot\sf.py`" %*", 'popd', 'endlocal')
        Log 'OK spiderfoot wrapper' } catch { Log "FAIL spiderfoot :: $($_.Exception.Message)" }
}
if (Should 'recon-ng') {
    try { $p = New-Venv 'recon-ng' (Join-Path $root 'osint\recon-ng') 'REQUIREMENTS' $null
        Write-Cmd 'recon-ng' @('setlocal', "pushd `"$root\osint\recon-ng`"", "`"$p`" `"$root\osint\recon-ng\recon-ng`" %*", 'popd', 'endlocal')
        Log 'OK recon-ng wrapper' } catch { Log "FAIL recon-ng :: $($_.Exception.Message)" }
}
if (Should 'commix') {
    try { $p = New-Venv 'commix' (Join-Path $root 'web\commix') $null 'requests'
        Write-Cmd 'commix' @('setlocal', "`"$p`" `"$root\web\commix\commix.py`" %*", 'endlocal')
        Log 'OK commix wrapper' } catch { Log "FAIL commix :: $($_.Exception.Message)" }
}
if (Should 'sqlmap') {
    try {
        Write-Cmd 'sqlmap' @('setlocal', "`"$py312`" `"$root\web\sqlmap\sqlmap.py`" %*", 'endlocal')
        Log 'OK sqlmap wrapper'
    } catch { Log "FAIL sqlmap :: $($_.Exception.Message)" }
}

# ---------- perl / bash tools ----------
if (Should 'nikto') {
    Write-Cmd 'nikto' @('setlocal', "pushd `"$root\web\nikto`"", "`"$perl`" `"$root\web\nikto\nikto.pl`" %*", 'popd', 'endlocal')
    Log 'OK nikto wrapper'
}
if (Should 'joomscan') {
    Write-Cmd 'joomscan' @('setlocal', "pushd `"$root\web\joomscan`"", "`"$perl`" `"$root\web\joomscan\joomscan.pl`" %*", 'popd', 'endlocal')
    Log 'OK joomscan wrapper'
}
if (Should 'testssl') {
    Write-Cmd 'testssl' @('setlocal', "`"$bash`" `"D:/artex/tls/testssl.sh/testssl.sh`" %*", 'endlocal')
    Log 'OK testssl wrapper'
}

# ---------- java / native bundles ----------
if (Should 'jadx') {
    Write-Cmd 'jadx' @('setlocal', "set `"JAVA_HOME=$jdk`"", "call `"$tc\opt\jadx\bin\jadx.bat`" %*", 'endlocal')
    Log 'OK jadx wrapper'
}
if (Should 'apktool') {
    $jar = Get-ChildItem (Join-Path $tc 'jars') -Filter 'apktool_*.jar' | Select-Object -First 1
    if ($jar) {
        Write-Cmd 'apktool' @('setlocal', "set `"JAVA_HOME=$jdk`"", "`"$jdk\bin\java.exe`" -jar `"$($jar.FullName)`" %*", 'endlocal')
        Log 'OK apktool wrapper'
    }
}
if (Should 'ysoserial') {
    $jar = Join-Path $tc 'jars\ysoserial-all.jar'
    if (Test-Path $jar) {
        Write-Cmd 'ysoserial' @('setlocal', "set `"JAVA_HOME=$jdk`"", "`"$jdk\bin\java.exe`" -jar `"$jar`" %*", 'endlocal')
        Log 'OK ysoserial wrapper'
    }
}
if (Should 'zap') {
    $zapBat = Get-ChildItem (Join-Path $tc 'opt\zap') -Recurse -Filter 'zap.bat' | Select-Object -First 1
    if ($zapBat) {
        Write-Cmd 'zap' @('setlocal', "set `"JAVA_HOME=$jdk`"", "pushd `"$($zapBat.DirectoryName)`"", "call `"$($zapBat.FullName)`" %*", 'popd', 'endlocal')
        Log 'OK zap wrapper'
    } else { Log 'FAIL zap :: zap.bat not found' }
}
if (Should 'ghidra') {
    $gr = Get-ChildItem (Join-Path $tc 'opt\ghidra') -Recurse -Filter 'ghidraRun.bat' | Select-Object -First 1
    if ($gr) {
        Write-Cmd 'ghidra' @('setlocal', "set `"JAVA_HOME=$jdk`"", "pushd `"$($gr.DirectoryName)`"", "call `"$($gr.FullName)`" %*", 'popd', 'endlocal')
        Log 'OK ghidra wrapper'
    } else { Log 'FAIL ghidra :: ghidraRun.bat not found' }
}
if (Should 'nmap') {
    $nm = Get-ChildItem (Join-Path $tc 'opt\nmap') -Recurse -Filter 'nmap.exe' | Select-Object -First 1
    if ($nm) { Write-Cmd 'nmap' @('setlocal', "`"$($nm.FullName)`" %*", 'endlocal'); Log 'OK nmap wrapper' }
}
if (Should 'hashcat') {
    $hc = Get-ChildItem (Join-Path $tc 'opt\hashcat') -Recurse -Filter 'hashcat.exe' | Select-Object -First 1
    if ($hc) { Write-Cmd 'hashcat' @('setlocal', "`"$($hc.FullName)`" %*", 'endlocal'); Log 'OK hashcat wrapper' }
}
if (Should 'gophish') {
    $gp = Get-ChildItem (Join-Path $tc 'opt\gophish') -Recurse -Filter 'gophish.exe' | Select-Object -First 1
    if ($gp) { Write-Cmd 'gophish' @('setlocal', "pushd `"$($gp.DirectoryName)`"", "`"$($gp.FullName)`" %*", 'popd', 'endlocal'); Log 'OK gophish wrapper' }
}
if (Should 'bearer') {
    try {
        $npmDir = Join-Path $tc 'npm'
        if (-not (Test-Path $npmDir)) { New-Item -ItemType Directory -Force -Path $npmDir | Out-Null }
        & npm install -g --prefix $npmDir '@bearer/cli' 2>&1 | Tee-Object -FilePath $log -Append | Out-Null
        if (Test-Path (Join-Path $npmDir 'bearer.cmd')) {
            Write-Cmd 'bearer' @('setlocal', "call `"$npmDir\bearer.cmd`" %*", 'endlocal')
            Log 'OK bearer wrapper'
        } else { Log 'FAIL bearer :: npm install produced no bearer.cmd' }
    } catch { Log "FAIL bearer :: $($_.Exception.Message)" }
}

# ---------- fix kiterunner shortcut ----------
if (Test-Path (Join-Path $tc 'gobin\kr.exe')) { Log 'OK kr.exe present' } else { Log 'FAIL kr.exe missing' }

Log "=== wrappers done $(Get-Date -Format s) ==="