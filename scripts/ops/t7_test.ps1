# Onda-7 runner — alvos parametrizáveis via $args[0] (default: ./db/ pins de visibilidade).
$repo = 'C:\Users\Administrator\Desktop\Projetos\artex'
$goimg = 'golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52'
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