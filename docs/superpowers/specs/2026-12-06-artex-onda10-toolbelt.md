# Onda 10 — E4: Toolbelt visível no sandbox do worker

Data: 2026-12-06 · Branch: main · Base: ca9796d (onda 9 selada)

## Problema

O worker em `ARTEX_SANDBOX=required` executa dentro da imagem `artex-worker`
(Dockerfile.worker). Hoje essa imagem tem a suíte PD (nuclei/httpx/subfinder/
katana/ffuf/dalfox/sqlmap) + bbot, mas:

1. **hydra/john/hashcat/ncrack/sshpass existem só na imagem principal** — o
   agente precisa pede via `ask_operator` (worker.go:327-329) o que já estava
   instalado do lado de fora.
2. **Playwright/SPA não roda no worker**: sem node/npm, a skill
   `playwright-cli` (invisível por default, db/db.go:408-429) nunca dispara;
   pós-login de SPA continua sandbox-off (gap nomeado no audit :97).
3. **O mecanismo de inventário está vazio**: rows `kind="shell"` na tabela
   `tools` viram nota appended na descrição do Bash (server/assembly.go:378-395)
   — mechanism pronto, zero seeds (só nascem por clique manual na UI).
4. **Drift de docs**: SANDBOX.md/Dockerfile.worker dizem "256 MiB / 500M" mas
   sandbox/docker.go:584-585 dá **2 GiB / 2 CPU** ao worker (256 MiB é o proxy
   de egress, :528). bin-identity-flags.md não cita os bins novos.

## Objetivo (E4 done = o agente SABE e USA o toolbelt dentro do sandbox)

- **G1 Toolbelt stage no Dockerfile.worker**: hydra, john, hashcat, ncrack,
  sshpass via apt (espelhando a lista da imagem principal, Dockerfile stage-3)
  + assert de disponibilidade/versão junto dos asserts existentes.
- **G2 Lane Playwright no worker**: node 22 pinado (tarball+sha como a imagem
  principal faz) + `@playwright/cli` global + chromium instalado via
  playwright; uso pelo agente é **via Bash** (MCP stdio é pulado sob sandbox
  obrigatório — assembly.go:124-127).
- **G3 Inventário único em Go + seed idempotente de rows `kind="shell"`** para
  cada bin pinado, bound `["worker"]`: a nota cai no canal já pronto (descrição
  do Bash). Sem seção nova de system prompt — a nota vira parte da descrição da
  tool (cache-prefix friendly). Ruling: um canal só, evita duplicação.
- **G4 Skill `playwright-cli` visível ao worker** (flip do default em
  db/db.go) — só faz sentido depois de G2.
- **G5 Docs alinhados**: SANDBOX.md (2 GiB/2 CPU no contrato do worker),
  Dockerfile.worker header, bin-identity-flags.md ganha os bins novos, audit
  item 4 fechado com nota.
- **G6 Testes**: sandbox e2e asserindo `command -v` + versão de cada bin do
  toolbelt (contra o inventário Go); teste de surfacing (seed cria as rows e a
  nota do Bash lista os nomes); pin da visibilidade da skill.

## Não-objetivos

- Shell interativo dentro do sandbox (segue one-shot Bash).
- Browser MCP no worker (stdio pulado; CLI via Bash cobre).
- Pins de versão além do que apt/tarball dão (assert de formato, não de hash
  de binário de apt).

## Critérios de aceite

- [x] `sandbox/docker_e2e_test.go` verifica hydra/john/hashcat/ncrack/sshpass/
      playwright-cli dentro do container worker (comandos + versões). (feito: 2bd034e9 — docker_e2e_test.go:101-117 assera os 6 bins + playwright-cli open)
- [x] Seed idempotente: segunda boot não duplica rows; `SetToolResolve` entrega
      a nota nas tools do worker; teste cobre. (feito: fd0ec9b1 — seedToolbelt idempotente bound worker chamado no wiring (server/assembly.go:327); nota via canal shell-hints (assembly.go:389); surfacing coberto em tools_wire_test.go)
- [x] Skill playwright-cli visível ao worker sem clique. (feito: 5f4fe1c6 — builtinSkillVisibility["playwright-cli"]={"pentest","worker"} em db/db.go + pin em skill_visibility_test.go)
- [x] Docs sem contradição de números; audit item 4 referenciado como fechado. (feito: d2ddf94d + 3a08a85a — SANDBOX.md contrato 2 GiB/2 CPU, bin-identity-flags.md c/ os bins novos, audit-20261205 item 4 "Fechado pela onda 10")
- [x] FULL_GATE_GREEN + deploy (imagem worker reconstruída → parity runner/worker)
      + reviewer SHIP. (feito: Task 5 do plano fechada — gate/deploy/verify/smoke; rulings do reviewer resolvidos no fix pass cba3430a; onda 10 no main)

## Riscos

- Build do worker mais lento (~node+chromium): aceitável (layers cacheadas;
  docker_e2e já paga o mesmo na imagem principal).
- Disco: +~600MB na imagem worker; host tem folga (8.5GB a imagem principal).
- Apt sem pin de versão → assert de `--version` pega downgrade silencioso.