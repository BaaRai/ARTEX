# Post-deploy verification for ARTEX + egress overlay. Prints status lines; review each expectation inline.
$ErrorActionPreference = 'Stop'
$tokenFile = Join-Path $env:TEMP 'opencode\artex_token.txt'

# 1) Panel API alive (fresh login, cache token for follow-up work)
$body = '{"username":"ARTEX","password":"K9vT#mQ2xWpL!4zR7cBn"}'
$r = Invoke-RestMethod -Uri 'http://localhost:8787/api/auth/login' -Method Post -Body $body -ContentType 'application/json'
Set-Content -Path $tokenFile -Value $r.token -NoNewline
$h = @{ Authorization = "Bearer " + $r.token }
"login=OK"

# 2) Live task healthy and progressing (was task 9/CAIXA-5 until the 2026-12-06
# archive wave; task 12/CAIXA-6 is the current one — keep this in sync when the
# caixa rotates, or point it at any live task id).
$t = Invoke-RestMethod -Uri 'http://localhost:8787/api/tasks/12' -Headers $h
"task12 status=" + $t.status + " paused=" + $t.paused + " in_flight=" + $t.in_flight

# 3) T4 decision ledger endpoint (rebuild feature; table created by migration 0027)
try {
  $d = Invoke-RestMethod -Uri 'http://localhost:8787/api/intercept/decisions?limit=5' -Headers $h
  "decisions_ledger=HTTP200 count=" + @($d.decisions).Count
} catch {
  "decisions_ledger=ERR " + $_.Exception.Message
}

# 4) Pending intercept queue (should stay low; approve money-path / deny destructive per standing rules)
$p = Invoke-RestMethod -Uri 'http://localhost:8787/api/intercept/pending?limit=20' -Headers $h
"pending_intercepts=" + @($p.pending).Count
@($p.pending) | ForEach-Object { "  #" + $_.id + " t" + $_.task_id + " " + $_.tool_name + " " + $_.agent_name }

# 5) Direct egress enforcement (bypass the residential proxy env so iptables is what's tested):
#    base domain reachable, fleet target reachable, outside-scope domain rejected.
$deep = docker exec artex-artex-1 sh -c "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; curl -sk -m 15 -o /dev/null -w '%{http_code}' https://api.deepseek.com/"
"direct_base_domain_deepseek=$deep (expect an HTTP code like 401, not 000)"
$outside = docker exec artex-artex-1 sh -c "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; curl -s -m 8 -o /dev/null -w '%{http_code}' http://example.com/"
"direct_outside_scope_example=$outside (expect 000 under enforce)"
$fleet = docker exec artex-artex-1 sh -c "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; curl -sk -m 15 -o /dev/null -w '%{http_code}' https://bet065.bet/api/config"
"direct_fleet_bet065=$fleet (expect 200)"

# 6) Guard state
$guard = docker logs artex-egress-guard-1 2>&1 | Select-Object -Last 12
"--- egress-guard logs ---"
$guard | ForEach-Object { $_ }

# 7) Runner image parity: the running container must use the tagged build, or a
#    later recreate (host reboot / forced deploy) silently starts a different binary.
$runImg = docker inspect artex-artex-runner-1 --format '{{.Image}}'
$tagImg = docker image inspect artex-runner:local --format '{{.Id}}'
if ($runImg -eq $tagImg) {
  "runner_image_parity=OK"
} else {
  "runner_image_parity=DRIFT running=$runImg tagged=$tagImg (fix: docker compose up -d --no-deps --force-recreate artex-runner)"
}

# 7c) Egress-guard image parity (auditoria runtime 08/12, A2): o guard roda por
#     10 h com imagem ÓRFÃ (container segurava imgid que já não tinha tag) e a
#     tag atual era pré-fix do merge — o passo 7 só olhava o runner e o passo 6
#     só lia logs. Linux-only: sem container, a checagem é informativa.
$guardContainer = docker ps -a --filter name=artex-egress-guard-1 --format '{{.Names}}'
if ($guardContainer) {
  $gRunImg = docker inspect artex-egress-guard-1 --format '{{.Image}}'
  $gTagImg = docker image inspect artex-egress-guard:local --format '{{.Id}}' 2>$null
  if (-not $gTagImg) {
    "egress_guard_parity=NO_TAG (docker compose -f docker-compose.yml -f docker-compose.egress.yml build egress-guard)"
  } elseif ($gRunImg -eq $gTagImg) {
    "egress_guard_parity=OK"
  } else {
    "egress_guard_parity=DRIFT running=$gRunImg tagged=$gTagImg (fix: docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d --no-deps --force-recreate egress-guard)"
  }
} else {
  "egress_guard_parity=SKIP (container ausente — overlay Linux-only)"
}

# 7b) Freshness baseline (H1): the deployed image must be built FROM THIS deploy —
#     its Created time must be at/after the baseline deploy.ps1 wrote (sha + ts)
#     before building. An older image means cache reuse of a pre-deploy build.
#     Missing baseline = informational only (never STALE): first deploys before
#     the baseline existed can't be judged.
$baselineFile = Join-Path $env:TEMP 'opencode\deploy_head.txt'
if (Test-Path $baselineFile) {
  $parts = (Get-Content $baselineFile -Raw).Trim() -split '\s+'
  $baseSha = $parts[0]
  $baseMs = [long]$parts[1]
  $imgCreated = [DateTimeOffset]::Parse((docker image inspect artex:local --format '{{.Created}}')).ToUnixTimeMilliseconds()
  $ageSec = [int](([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - $imgCreated) / 1000)
  if ($imgCreated -ge ($baseMs - 60000)) {
    "freshness=OK image_age=${ageSec}s baseline=$baseSha"
  } else {
    "freshness=STALE image older than baseline (baseline=$baseSha $baseMs ms; verify docker compose --build actually rebuilt artex. NOTE: a FULLY CACHED build is harmless here - BuildKit reuses the prior image object (old Created) when every input is unchanged; content-addressed layers prove the content matches HEAD. Real staleness shows up as runner_image_parity=DRIFT or a failed gate.)"
  }
} else {
  "freshness=NO_BASELINE (deploy.ps1 ran before H1 landed, or manual build — informational only)"
}

# 8) Panel health signals
$log = docker logs artex-artex-1 --since 30m 2>&1 | Select-String 'listening|open stores|abnormal exit|panic' | Select-Object -Last 8
"--- recent artex log ---"
$log | ForEach-Object { $_.Line }

# 9) Refusal corpus (onda 1): recording switch on + informational 24h refusal count
$rec = docker exec artex-postgres-1 psql -U artex -d artex -t -A -c "SELECT value FROM public.settings WHERE key='llm_record';"
$refs = docker exec artex-postgres-1 psql -U artex -d artex -t -A -c "SELECT count(*) FROM llm_records WHERE ts >= now() - interval '24 hours' AND position('""stop_reason""' in COALESCE(response_body,'')) > 0 AND (response_body::jsonb)->>'stop_reason' IN ('refusal','content_filter');"
"llm_record=$rec (expect true) refusals_last_24h=$refs (informational)"

# 10) Onda-12 perms + retention: payloads/egress-audit group-shared (0770
#     root:artex-exec), not world-writable; the in-panel retention ticker owns
#     pruning now (boot prune log, then daily ticks).
$perm = docker exec artex-artex-1 sh -c 'stat -c "%a %U:%G %n" /app/data/payloads /app/data/egress-audit 2>/dev/null'
"m1_perms=" + (($perm | Out-String).Trim() -replace "`r`n", " | ") + " (expect 770 root:artex-exec)"
$ret = docker logs artex-artex-1 --since 40m 2>&1 | Select-String '\[retention\]' | Select-Object -Last 3
if ($ret) { $ret | ForEach-Object { "retention_log=" + $_.Line } } else { "retention_log=(none in window — check after first boot/tick)" }

# 11) Onda-13 parity: egress mode reaches the panel container, and the built-in
#     money rule is the row the boot sync owns (not a divergent stale copy).
$em = docker inspect artex-artex-1 --format '{{range .Config.Env}}{{println .}}{{end}}' | Select-String '^EGRESS_MODE='
if ($em) { "egress_mode_env=" + ($em | Out-String).Trim() + " (expect enforce)" } else { "egress_mode_env=MISSING — panel boots printing 'EGRESS ENFORCEMENT IS OFF'" }
$off = @(docker logs artex-artex-1 --since 40m 2>&1 | Select-String 'ENFORCEMENT IS OFF').Count
"boot_off_warning=$off (expect 0)"
$money = docker exec artex-postgres-1 psql -U artex -d artex -t -A -c "SELECT count(*) FROM intercept_rules WHERE name='[built-in] money write';"
$stamp = docker exec artex-postgres-1 psql -U artex -d artex -t -A -c "SELECT coalesce((SELECT value FROM settings WHERE key='intercept_money_write_pattern'),'<unset>');"
$patLen = docker exec artex-postgres-1 psql -U artex -d artex -t -A -c "SELECT length(pattern) FROM intercept_rules WHERE name='[built-in] money write';"
"money_rule_rows=$money (expect 1) pattern_len=$patLen stamp=$stamp (stale stamp => operator edit wins; <unset> => refreshed on next boot)"
