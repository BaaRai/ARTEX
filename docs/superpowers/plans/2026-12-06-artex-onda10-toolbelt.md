# Plano — Onda 10 (E4): Toolbelt visível no sandbox do worker

Spec: `docs/superpowers/specs/2026-12-06-artex-onda10-toolbelt.md` · Base `ca9796d`

## Task 1 — Toolbelt stage no Dockerfile.worker + e2e asserts (G1+G6a)

- [x] RED: estender `sandbox/docker_e2e_test.go` com um caso que roda
      `bash -lc 'hydra -vv || true; john --version 2>&1 | head -1; hashcat --version | head -1; ncrack --version 2>&1 | head -1; sshpass -V | head -1; playwright-cli --version'`
      e assera presença de cada bin (regex por versão/nome). Fails hoje.
- [x] GREEN: novo stage/apt no `Dockerfile.worker` espelhando a linha da
      imagem principal (hydra john hashcat ncrack sshpass) + node 22 pinado
      (tarball+sha256 como Dockerfile:196-213) + `npm i -g @playwright/cli`
      + `playwright install chromium --with-deps`; assert de build no estilo
      existente (`nuclei -version` etc.) junto dos :142-148.
- [x] Suite `./sandbox/` (docker e2e leg) verde → commit.

## Task 2 — Inventário Go + seed idempotente de rows shell (G3+G6b)

- [x] RED: teste de surfacing — após o seed, a tabela `tools` tem rows
      kind="shell" para cada bin do inventário bound worker; a nota anexada à
      descrição do Bash lista os nomes (chamar o builder da nota direto, sem
      subir server). Fails (nenhum seed existe).
- [x] GREEN: `server/toolbelt_inventory.go` (lista nome→versão pin, espelho
      dos ARGs/asserts do Dockerfile) + seed idempotente no caminho de startup
      (mesmo padrão de `traffic.SeedToolMetas()`/wireTools, assembly.go:304-321)
      + nota reutilizando o texto já pronto em assembly.go:388.
- [x] Suite `./server/ ./agent/` filtrada verde → commit.

## Task 3 — Visibilidade da skill playwright-cli (G4)

- [x] RED: teste/pin de que a skill `playwright-cli` nasce visível ao worker
      (default em db/db.go:408-429 vira visível; agente a descobre sem clique).
- [x] GREEN: flip do default + ajuste do comentário; suite db/server verde.
- [x] Commit.

## Task 4 — Docs sem drift (G5)

- [x] SANDBOX.md: contrato do worker = 2 GiB/2 CPU (docker.go:584-585); 256 MiB
      é o proxy de egress (:528) — corrigir as três menções.
- [x] Dockerfile.worker header + docs/bin-identity-flags.md ganham hydra/john/
      hashcat/ncrack/sshpass/playwright-cli; audit :97 (item 4) recebe nota
      "fechado pela onda 10".
- [x] Commit docs.

## Task 5 — Fechamento da wave

- [x] Checkboxes + ledger com hashes reais.
- [x] FULL_GATE (timeout 2h) → deploy `-SkipMerge` (imagem worker REBUILDA —
      expect force-recreate runner/worker se DRIFT) → verify limpo.
- [x] Smoke: container worker novo responde; boot limpo; task 12 segue vivo
      (não perturbá-lo — sidecars sobrevivem ao recreate? verificar).
- [x] Reviewer subagente range `ca9796d..HEAD` → rulings → fix pass → ledger
      final + resposta ao usuário.

## Gotchas baked-in

- Bind mount LIVE: não editar Go durante suite (container compila no start).
- `t7_test.ps1 <targets> <filter>` — exit code mascarado; sinal = ok/FAIL.
- docker e2e paga o build da imagem worker: primeira rodada lenta (~layers).
- Seed idempotente: ON CONFLICT/idempotent upsert — segunda boot não duplica.
- Playwright no worker: `PLAYWRIGHT_BROWSERS_PATH` precisa apontar pro caminho
  gravado na imagem (espelhar Dockerfile:296).
