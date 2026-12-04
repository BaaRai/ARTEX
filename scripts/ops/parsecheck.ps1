param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Files)
foreach ($f in $Files) {
    $t = $null; $e = $null
    [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e) | Out-Null
    if ($e) { foreach ($x in $e) { Write-Output "ERR ${f} line $($x.Extent.StartLineNumber): $($x.Message)" } }
    else { Write-Output "PARSE_OK $f" }
}
