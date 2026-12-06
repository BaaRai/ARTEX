# CONTRACT.md — stub de migração (onda 10)

O código do sandbox referencia `CONTRACT.md §§1-6` em 14 pontos
(`Dockerfile.worker`, `sandbox/docker.go`, `agent/sandbox.go`, `types.go`,
`validate.go`, `policy.go`, `runner.go`, …) mas o arquivo **nunca foi commitado**
— as seções viviam na cabeça do design da onda 2. Este stub registra para onde
cada promessa mora hoje; quem renomear de verdade, que aponte os 14 sítios.

| Seção citada | Conteúdo real hoje |
|---|---|
| §1-§2 topology/runner | `docs/SANDBOX.md` (arranjo runner/worker/proxy) + `Dockerfile.runner` |
| §3 env pinado/validação | `sandbox/types.go` + `sandbox/validate.go` (allowlist ARTEX_*, *_KEY…) |
| §4 imagem do worker | `Dockerfile.worker` (+ toolbelt da onda 10) e contrato de recursos em `sandbox/docker.go` (**2 GiB / 2 CPU** pro worker; 256 MiB é o sidecar de egress) |
| §5 egress proxy/audit | `Dockerfile.egress-proxy` + `sandbox/policy.go` (allowlist, SOCKS5, `egress.jsonl`) |
| §6 seleção/ARTEX_SANDBOX | `server/sandbox.go` + `agent/sandbox.go` (required → runner) |

Regra viva que este stub cristaliza: **um canal só de surfacing** (rows
`kind="shell"` → nota na descrição do Bash), bins fora do `binTable` do
exec-wrap são passthrough declarado (`docs/bin-identity-flags.md`).