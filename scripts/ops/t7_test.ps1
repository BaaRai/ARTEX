# Onda-7 runner — alvos parametrizáveis via $args[0] (default: ./db/ pins de visibilidade).
$repo = 'C:\Users\Administrator\Desktop\Projetos\artex'
# Single source of truth for the Go build image (audit: the digest was pinned by
# hand in 8 places, so a bump meant 8 coordinated edits). server/repo_hygiene_test.go
# fails when any Dockerfile/compose/script drifts from this file.
$goimg = (Get-Content -LiteralPath (Join-Path (Split-Path $PSScriptRoot -Parent) 'pins\go-image.txt') -Raw).Trim()
if (-not $goimg) { throw "go pin vazio em scripts/pins/go-image.txt" }
$dsn = 'postgres://artex:Vt7kQ2mX9pLr4WzN6cB3jH8s@postgres:5432/artex?sslmode=disable'
$targets = if ($args.Count -gt 0) { $args[0] } else { './db/' }
$runFilter = if ($args.Count -gt 1) { $args[1] } else { 'SkillVisibility|SeededVisible' }
$a = @('run', '--rm', '--network', 'artex_default', '-e', 'GOMAXPROCS=4',
    '-v', "${repo}:/src", '-v', 'artex-gocache:/go', '-w', '/src',
    '-e', "ARTEX_PG_DSN=$dsn",
    $goimg, 'sh', '-c',
    "go test $targets -count=1 -run '$runFilter' 2>&1 | tail -12")
$out = & docker @a 2>&1
$rc = $LASTEXITCODE
$out | Select-Object -Last 14
Write-Host "T7_TEST exit=$rc targets=$targets filter=$runFilter"