# Flags de identidade por bin — pesquisa da onda 8 (T1)

Evidência: `--help`/`-h` reais dentro de `artex-artex-worker-1` (versões pinadas do Dockerfile.worker), grep 2026-12-05. A tabela alimenta o rewrite de argv no `artex-exec-wrap` (T3) e o contrato de env (T2).

## Mecanismo universal

**`-H "Name: Value"` repetível cobre UA E headers em 5 dos 7 bins.** Bins sem flag dedicada de UA recebem o UA via `-H "User-Agent: …"`; injeção = APPEND no fim do argv (exec direto, sem shell → sem quoting risk; fim do argv é aceito por todos os 6).

| Bin (pin) | UA | Headers | Observações (evidência do help) |
|---|---|---|---|
| nuclei v3.11.1 | `-H "User-Agent: <ua>"` | `-H, -header string[]` ("header:value format (cli, file)") | sem flag `-ua` dedicada no help v3.11 |
| httpx v1.12.0 | `-H "User-Agent: <ua>"` | `-H, -header string[]` | **`-random-agent` default TRUE** — smoke T5 confirma que o -H explícito vence; fallback documentado: `-random-agent=false` |
| subfinder v2.17.0 | — | — | ferramenta DNS/enum, zero flags HTTP no help → **passthrough** |
| katana v1.8.0 | `-H "User-Agent: <ua>"` | `-H, -headers string[]` ("header:value format (file)") | mesma família PD que nuclei/httpx |
| ffuf v2.3.0 | `-H "User-Agent: <ua>"` | `-H` ("Multiple -H flags are accepted") | UA default do ffuf é sobrescrito pelo -H ✓ |
| dalfox v3.2.4 | `--user-agent <UA>` | `-H, --headers <HEADERS>` (multiple) | ÚNICO com flag dedicada de UA; subcomando `dalfox scan TARGET …` — append no fim funciona |
| sqlmap 1.9.9 | — (só `--random-agent`) | — (`--cookie` não serve) | grep exaustivo do help: nenhum knob de UA/headers custom → **passthrough** (UA fica sqlmap/1.9.9, documentado) |

## Regras do rewrite (D2/D3 da spec, refinadas pela pesquisa)

1. Bin conhecido na tabela → injeta; desconhecido → passthrough total.
2. UA explícito já no argv (qualquer `-H` com nome canônico User-Agent, ou `--user-agent`) → **não injeta UA**; headers pinados seguem set-if-absent por nome canônico.
3. Gate por origin: tokens com `://` no argv (ou linhas de um arquivo `-l` pequeno ≤64KB) precisam bater com `AllowsOrigin`; host pelado sem esquema não conta; zero URLs reconhecíveis → passthrough.
4. Headers do env = base64url(JSON{name:value}); ordem de inserção determinística (sort.Strings sobre a grafia cravada dos nomes — face byte-idêntica entre execuções; a forma canônica só entra na comparação set-if-absent).
5. sqlmap/subfinder: entrada na tabela com "sem suporte" — o wrap os reconhece (bin conhecido) mas nada injeta; isso mantém o gate de origin observável em log futuro sem mudar o argv.

## Riscos residuais

- httpx `-random-agent=true` default pode brigar com o `-H` (resolução no smoke T5; fallback pronto).
- `nuclei -l hosts.txt` com origins fora do escopo: gate conservador lê o arquivo só quando cabe numa heurística simples (senão passthrough) — nunca pisar na cara do engajamento.

## Toolbelt da onda 10 — passthrough declarado

Os bins novos do sandbox do worker (**hydra, john, hashcat, ncrack, sshpass,
node, npm, playwright-cli**) NÃO estão no `binTable` do exec-wrap: passthrough
total pela regra 1 acima. Consequência honesta: brute-force/offline-cracking e
a lane Playwright não carregam a face do engajamento (UA/headers pinados) —
cada um fala o próprio protocolo (hydra/ncrack falam SSH/form-direct; chromium
traz o UA default do browser). Se um dia hydra `http-form*` ou o lane browser
precisarem da identidade do assessment, entram na tabela com o flag REAL
verificado no `--help` pinado — mesmo ritual das 7 linhas acima.

Onde a lista vive: `server/toolbelt_inventory.go` (fonte Go única) → rows
`kind="shell"` semeadas bound em worker → nota appended na descrição do Bash
(canal shell-hints de `server/assembly.go`). O docker e2e
(`sandbox/docker_e2e_test.go`) assera os mesmos nomes dentro do container real
e o teste de drift no pacote server pinça inventário↔Dockerfile.worker.
- Conservacionismo a mais (deliberado, reviewer onda 8 #6): QUALQUER token do argv com `://` fora do escopo — até um valor de `Referer:` — fecha o gate inteiro. Sem shed parcial em argv, o conservador é o passthrough.