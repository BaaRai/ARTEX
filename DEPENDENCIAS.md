# Inventário de dependências — ARTEX-BaaRai

**Data do levantamento:** 2026-11-26
**Projeto:** `/home/test/Downloads/Github/AresRedteam1/ARTEX-BaaRai/`
**Revisão:** `3cb0638` (git)
**Módulo Go:** `github.com/Autumn-27/artex` — `go 1.26.11` em `go.mod`
**Frontend:** `artex-web@2.2.0` — `web/package.json` / `web/package-lock.json`
**Escopo:** todas as dependências declaradas e o que delas já existe neste laptop. Nenhum pacote foi instalado, modificado ou removido durante o levantamento.

**Atualização de runtime (validada depois deste levantamento):** Ollama está ativo no host em
`127.0.0.1:11434` com `qwen2.5-coder:7b` (Q4_K_M) em CUDA/GTX 1060 6 GB; ARTEX, PostgreSQL e o
alvo OWASP FINBOT estão rodando em Podman. O perfil LLM ativo é
`ollama / qwen2.5-coder:7b @ http://host.containers.internal:11434/v1`. A CLI OpenCode usa
`opencode.artex.jsonc` com o provider `ollama-local`. Para modelos remotos no engine, use
`ARTEX_OPENCODE_CONSOLE_API_KEY` (ver `docs/ai-model-local-cuda.md`); o token da conta CLI não
configura o ARTEX. WebFetch deve usar `http://finbot-target-app:8000/`, não loopback.

---

## 1. Resumo executivo

| Camada | Estado no laptop | Evidência |
|---|---|---|
| Toolchain Go | **OK** | Go `1.27.4` (supera o mínimo `1.26.11`), `GOTOOLCHAIN=auto` |
| Módulos Go | **OK / completo** | 21 diretas + 51 indiretas em cache (630 MB); `go mod verify` → `all modules verified` |
| Compilação do backend | **OK** | `CGO_ENABLED=0 GOPROXY=off go build ./cmd/artex` terminou com exit 0 |
| Toolchain Node | **Parcial** | Node `v24.22.1` presente; `npm` **fora do PATH**, mas `corepack` expõe npm `12.2.3` (a versão fixada no Dockerfile) |
| Pacotes npm do frontend | **OK / completo** | `web/node_modules` (920 MB, 671 entradas no lock), `corepack npm ls --depth=0 --offline` sem erros |
| Build estático do UI | **Pendente** | `web/.next` existe (245 MB), mas `server/webui/dist` não existe → build `embedui` ainda não foi feito |
| PostgreSQL | **Pendente** | Nenhum `postgres`/`psql` instalado, nada escutando na porta 5432 |
| Docker / Compose | **Parcial** | `podman 4.9.3` + shim `docker`; `docker-compose` **v1.29.2** (sem plugin Compose v2); `buildx` resolve para `buildah 1.33.7` |
| Ferramentas de scanner | **Maioria ausente** | `nuclei`, `subfinder`, `katana`, `ffuf`, `dalfox`, `sqlmap`, `bbot`, `nmap`, `hydra`, `john`, `ncrack` etc. não instalados |
| Playwright / navegador | **Parcial** | Python `playwright 1.63.0` + Chromium em cache + `/usr/bin/google-chrome`; faltam `@playwright/mcp`, `@playwright/cli`, `playwright@1.64.1` (Node) |
| LLM | **Externo** | `.env` com chaves/provedor configurados (valores não inspecionados); CLI `ollama` presente, servidor parado |
| Dados locais | **Vazios** | `data/` e `keys/` vazios; `config.json` ausente (o projeto usa `.env`/env vars) |

**Conclusão:** o laptop já consegue compilar o backend **offline** e tem todas as bibliotecas Go e npm necessárias. Para rodar a aplicação completa faltam, na prática: (1) PostgreSQL, (2) o build estático do frontend para gerar `server/webui/dist`, (3) Docker Engine + Compose v2 + BuildKit se a opção escolhida for a via container, e (4) as ferramentas de scanner, que vêm pré-instaladas apenas na imagem Docker.

---

## 2. Ambiente do laptop

| Item | Valor observado |
|---|---|
| Sistema | Ubuntu 24.04, kernel `7.0.0-44-generic`, `x86_64` |
| CPU / memória | 8 vCPUs, 62 GiB RAM (55 GiB disponíveis) |
| Disco | 892 GiB, 205 GiB livres (77% usado) |
| Go | `go1.27.4 linux/amd64` em `/home/test/.local/bin/go` |
| Go env | `GOPATH=/home/test/go`, `GOMODCACHE=/home/test/go/pkg/mod`, `GOCACHE=/home/test/.cache/go-build`, `GOTOOLCHAIN=auto`, `CGO_ENABLED=1`, `GOPROXY=https://proxy.golang.org,direct` |
| Node | `v24.22.1` em `/usr/lib/chatgpt/resources/cua_node/bin/node` (binário emulado/CUA) |
| npm | ausente no PATH; `corepack 0.36.0` no mesmo diretório fornece `npm 12.2.3` |
| Node apt | `nodejs 18.19.1` instalado via apt, mas não é o `node` do PATH |
| Python | `3.14.6` (Anaconda em `/home/test/anaconda3`) |
| Git | `2.43.0` |
| Container | `podman 4.9.3` (crun), `podman-docker` (shim), `buildah 1.33.7`, `docker-compose 1.29.2` |
| Presentes | `make`, `gcc`, `clang`, `rsync`, `zip`, `unzip`, `curl`, `wget`, `jq`, `sqlite3`, `ripgrep (rg)`, `vim`, `xz`, `xxd`, `ssh`, `telnet`, `dig`, `host`, `nc`, `ping`, `tcpdump`, `hashcat`, `file`, `sha256sum` |
| Ausentes | `npm` (PATH), `upx`, `docker compose` v2, `docker buildx` real, `psql`/`postgres`, `redis-server`, `net-tools` (`ifconfig`/`netstat`), `whois` |

> Observação importante: `docker --version` e `docker buildx version` neste laptop são aliases de Podman/Buildah. O `Dockerfile` usa recursos específicos do BuildKit (`--platform=$BUILDPLATFORM`, estágios com `--from=...`), por isso a via Docker funciona melhor com o Docker Engine real.

---

## 3. Backend Go — dependências declaradas

### 3.1 Dependências diretas (21)

Todas estão no cache de módulos nas versões exatas declaradas.

| Módulo | Versão | Função provável no projeto |
|---|---|---|
| `github.com/Autumn-27/norma` | `v0.4.11` | Substituída por `github.com/BaaRai/Norma v0.4.11` via `replace` em `go.mod:83` |
| `github.com/aws/aws-sdk-go-v2` | `v1.47.5` | Base do SDK AWS (Bedrock gateway / S3) |
| `github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream` | `v1.7.25` | Stream de eventos (respostas streaming de modelos) |
| `github.com/aws/aws-sdk-go-v2/config` | `v1.33.13` | Carregamento de config/credenciais AWS |
| `github.com/aws/aws-sdk-go-v2/credentials` | `v1.20.13` | Credenciais estáticas AWS |
| `github.com/aws/aws-sdk-go-v2/feature/s3/manager` | `v1.23.19` | Upload/download S3 (arquivamento) |
| `github.com/aws/aws-sdk-go-v2/service/s3` | `v1.114.6` | Cliente S3 |
| `github.com/golang-jwt/jwt/v5` | `v5.3.1` | Tokens JWT de autenticação |
| `github.com/google/uuid` | `v1.6.0` | Identificadores únicos |
| `github.com/gorilla/websocket` | `v1.5.4-0.20240701034025-d67f41855da4` | WebSocket da UI e proxies MCP |
| `github.com/jackc/pgx/v5` | `v5.10.0` | Driver PostgreSQL (persistência + migrações) |
| `github.com/klauspost/compress` | `v1.20.2` | Compressão (HAR, arquivos de tarefa) |
| `github.com/lqqyt2423/go-mitmproxy` | `v1.9.2` | Proxy MITM de tráfego HTTP(S) |
| `github.com/miekg/dns` | `v1.1.72` | Consultas/manipulação DNS |
| `github.com/projectdiscovery/dnsx` | `v1.2.3` | Resolução DNS usada em recon |
| `golang.org/x/crypto` | `v0.59.0` | Primitivas criptográficas (senhas/chaves) |
| `golang.org/x/net` | `v0.62.0` | HTTP/2, html, utilitários de rede |
| `golang.org/x/text` | `v0.44.0` | Codificação de texto |
| `modernc.org/sqlite` | `v1.52.0` | SQLite puro Go (índice de tráfego/evidências) |
| `mvdan.cc/sh/v3` | `v3.14.1` | Interpretador/analisador shell (hooks, Bash do agente) |
| `gopkg.in/yaml.v3` | `v3.0.1` | YAML de skills, catálogos e configurações |

### 3.2 Dependências indiretas (51)

| Módulo | Versão |
|---|---|
| `github.com/andybalholm/brotli` | `v1.2.7` |
| `github.com/asaskevich/govalidator` | `v0.0.0-20230301143203-a9d515a09cc2` |
| `github.com/aws/aws-sdk-go-v2/feature/ec2/imds` | `v1.20.5` |
| `github.com/aws/aws-sdk-go-v2/internal/configsources` | `v1.5.8` |
| `github.com/aws/aws-sdk-go-v2/internal/endpoints/v2` | `v2.8.8` |
| `github.com/aws/aws-sdk-go-v2/internal/v4a` | `v1.5.8` |
| `github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding` | `v1.13.23` |
| `github.com/aws/aws-sdk-go-v2/service/internal/checksum` | `v1.11.9` |
| `github.com/aws/aws-sdk-go-v2/service/internal/presigned-url` | `v1.14.8` |
| `github.com/aws/aws-sdk-go-v2/service/internal/s3shared` | `v1.20.8` |
| `github.com/aws/aws-sdk-go-v2/service/signin` | `v1.12.1` |
| `github.com/aws/aws-sdk-go-v2/service/sso` | `v1.39.1` |
| `github.com/aws/aws-sdk-go-v2/service/ssooidc` | `v1.44.1` |
| `github.com/aws/aws-sdk-go-v2/service/sts` | `v1.51.6` |
| `github.com/aws/smithy-go` | `v1.28.7` |
| `github.com/aymerick/douceur` | `v0.2.0` |
| `github.com/creack/pty` | `v1.1.24` |
| `github.com/dustin/go-humanize` | `v1.0.1` |
| `github.com/gaissmai/bart` | `v0.26.0` |
| `github.com/golang/groupcache` | `v0.0.0-20210331224755-41bb18bfe9da` |
| `github.com/gorilla/css` | `v1.0.1` |
| `github.com/hinshun/vt10x` | `v0.0.0-20220301184237-5011da428d02` |
| `github.com/jackc/pgpassfile` | `v1.0.0` |
| `github.com/jackc/pgservicefile` | `v0.0.0-20240606120523-5a60cdf6a761` |
| `github.com/jackc/puddle/v2` | `v2.2.2` |
| `github.com/mattn/go-isatty` | `v0.0.20` |
| `github.com/microcosm-cc/bluemonday` | `v1.0.27` |
| `github.com/ncruces/go-strftime` | `v1.0.0` |
| `github.com/pkg/errors` | `v0.9.1` |
| `github.com/projectdiscovery/blackrock` | `v0.0.1` |
| `github.com/projectdiscovery/cdncheck` | `v1.2.13` |
| `github.com/projectdiscovery/retryabledns` | `v1.0.111` |
| `github.com/projectdiscovery/utils` | `v0.7.3` |
| `github.com/remyoudompheng/bigfft` | `v0.0.0-20230129092748-24d4a6f8daec` |
| `github.com/saintfish/chardet` | `v0.0.0-20230101081208-5e3ef4b5456d` |
| `github.com/satori/go.uuid` | `v1.2.0` |
| `github.com/sirupsen/logrus` | `v1.9.4` |
| `github.com/tidwall/gjson` | `v1.18.0` |
| `github.com/tidwall/match` | `v1.2.0` |
| `github.com/tidwall/pretty` | `v1.2.1` |
| `github.com/weppos/publicsuffix-go` | `v0.40.3-0.20250408071509-6074bbe7fd39` |
| `go.uber.org/atomic` | `v1.11.0` |
| `go.uber.org/multierr` | `v1.11.0` |
| `golang.org/x/exp` | `v0.0.0-20250106191152-7588d65b2ba8` |
| `golang.org/x/mod` | `v0.42.0` |
| `golang.org/x/sync` | `v0.25.0` |
| `golang.org/x/sys` | `v0.50.0` |
| `golang.org/x/tools` | `v0.52.0` |
| `modernc.org/libc` | `v1.72.3` |
| `modernc.org/mathutil` | `v1.7.1` |
| `modernc.org/memory` | `v1.11.0` |

### 3.3 Verificação feita

| Comando | Resultado |
|---|---|
| `go mod verify` | `all modules verified` |
| `GOPROXY=off go list -m all` | listagem completa obtida sem rede |
| `CGO_ENABLED=0 GOPROXY=off go build -o /tmp/opencode/artex-smoke ./cmd/artex` | exit `0` |
| Cache do `replace` | presente em `/home/test/go/pkg/mod/github.com/!baa!rai/!norma@v0.4.11` |

---

## 4. Frontend Node / Next.js

**Estado:** todos os pacotes declarados estão instalados e resolvidos offline. `web/package-lock.json` contém **671** entradas `node_modules/*`; `web/node_modules` ocupa **920 MB** e o cache npm do usuário, **6.4 GB**.

### 4.1 Dependências de runtime (22)

| Pacote | Declarado | Instalado | Status |
|---|---|---|---|
| `@antv/g6` | `^5.1.1` | `5.1.1` | OK |
| `@base-ui/react` | `^1.6.0` | `1.6.0` | OK |
| `@dnd-kit/core` | `^6.3.1` | `6.3.1` | OK |
| `@xyflow/react` | `^12.3.0` | `12.11.1` | OK (semver) |
| `class-variance-authority` | `^0.7.1` | `0.7.1` | OK |
| `clsx` | `^2.1.1` | `2.1.1` | OK |
| `cmdk` | `^1.1.1` | `1.1.1` | OK |
| `geist` | `^1.7.2` | `1.7.2` | OK |
| `lucide-react` | `^1.22.0` | `1.22.0` | OK |
| `next` | `^16.4.6` | `16.4.6` | OK |
| `next-themes` | `^0.4.6` | `0.4.6` | OK |
| `radix-ui` | `^1.6.0` | `1.6.0` | OK |
| `react` | `^19.2.7` | `19.2.7` | OK |
| `react-dom` | `^19.2.7` | `19.2.7` | OK |
| `react-is` | `^19.2.7` | `19.2.7` | OK |
| `react-markdown` | `^10.1.0` | `10.1.0` | OK |
| `react-resizable-panels` | `^4.12.0` | `4.12.0` | OK |
| `recharts` | `^3.8.0` | `3.8.0` | OK |
| `remark-gfm` | `^4.0.1` | `4.0.1` | OK |
| `sonner` | `^2.0.7` | `2.0.7` | OK |
| `tailwind-merge` | `^3.6.0` | `3.6.0` | OK |
| `vaul` | `^1.1.2` | `1.1.2` | OK |
| `zustand` | `^5.0.14` | `5.0.14` | OK |

### 4.2 Dependências de desenvolvimento (14)

| Pacote | Declarado | Instalado | Status |
|---|---|---|---|
| `@biomejs/biome` | `^2.5.1` | `2.5.1` | OK |
| `@tailwindcss/postcss` | `^4.3.2` | `4.3.2` | OK |
| `@types/node` | `^22.20.0` | `22.20.0` | OK |
| `@types/react` | `^19.2.17` | `19.2.17` | OK |
| `@types/react-dom` | `^19.2.3` | `19.2.3` | OK |
| `babel-plugin-react-compiler` | `^1.0.0` | `1.0.0` | OK |
| `husky` | `^9.1.7` | `9.1.7` | OK |
| `lint-staged` | `^16.4.0` | `16.4.0` | OK |
| `postcss` | `^8.5.16` | `8.5.23` | OK (semver) |
| `shadcn` | `^4.12.0` | `4.12.0` | OK |
| `tailwindcss` | `^4.1.5` | `4.3.2` | OK (semver) |
| `ts-node` | `^10.9.2` | `10.9.2` | OK |
| `tw-animate-css` | `^1.4.0` | `1.4.0` | OK |
| `typescript` | `^5.9.3` | `5.9.3` | OK |

### 4.3 Particularidades

- `npm` **não está no PATH**. Use o `corepack` do próprio Node: `/usr/lib/chatgpt/resources/cua_node/bin/corepack npm ...` (versão `12.2.3`, idêntica à fixada no `Dockerfile:20`).
- CI e Dockerfile usam Node `22`; o laptop tem Node `24` — compatível, mas não idêntico.
- `web/.next` (245 MB) é um build de desenvolvimento prévio. Para o binário único é necessário `NEXT_EXPORT=1 npm run build:static`, que gera `web/out/`; depois `build.sh`/`install.sh` copiam para `server/webui/dist`. Esse diretório **não existe atualmente**.
- Scripts de teste do frontend usam apenas `node --test` (sem framework adicional).

---

## 5. Python

O repositório **não tem** `requirements.txt` nem `pyproject.toml`. Os scripts em `scripts/` usam somente a biblioteca padrão (`argparse`, `json`, `urllib`, `hashlib`, `hmac`, `uuid`, `unittest`, `mock`, `pathlib`, `subprocess`, `tempfile`, `time`, `math`), além dos módulos locais `run_bench` e `drost`.

| Item | Versão/estado no laptop | Observação |
|---|---|---|
| Python | `3.14.6` (Anaconda) | Docker usa `python:3.12-slim-bookworm` |
| `playwright` (Python) | `1.63.0` | OK |
| Navegadores Playwright | revisões `1223`, `1243`, `1248` + ffmpeg `1011`, `1013` em `~/.cache/ms-playwright` | OK |
| Google Chrome | `/usr/bin/google-chrome` | OK |
| `httpx` (Python) | `0.28.1` | Cliente HTTP Python — **não** é o binário `httpx` da ProjectDiscovery |
| `requests` | `2.34.2` | OK |
| `impacket`, `paramiko`, `scapy` | instalados | Equivalem aos pacotes apt `python3-impacket`, `python3-paramiko`, `python3-scapy` da imagem |
| `PyYAML`, `websockets` | instalados | OK |
| `bbot` | **ausente** | Na imagem: `bbot==3.0.2` em venv dedicado `/opt/bbot` com `bbot -y --install-all-deps` |
| `sqlmap` (Python) | **ausente** | Na imagem: checkout `1.9.9`, commit `cceda39208b5aad478de2c3f731df4239d9881f6` |
| `@playwright/mcp` | **ausente** | Na imagem: `0.0.83` (global npm) |
| `@playwright/cli` | **ausente** | Na imagem: `0.1.22` (global npm) |
| `playwright` (npm) | **ausente** | Na imagem: `1.64.1` (global npm) + Chromium instalado com `--with-deps` |

Os módulos `playwright-cli` (`187` referências) e `bbot` (`22`) nos arquivos `skills/*/SKILL.md` dependem desses binários; sem eles, essas skills não funcionam fora do container.

---

## 6. Ferramentas de sistema e scanner

### 6.1 Binários third-party fixados no `Dockerfile` (todos **ausentes** no laptop)

| Ferramenta | Versão exigida | Digest SHA-256 (amd64) conferido no build | Referência |
|---|---|---|---|
| `nuclei` | `v3.11.1` | `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6` | `Dockerfile:72-74`, `:119-120` |
| `httpx` (ProjectDiscovery) | `v1.12.0` | `9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76` | `Dockerfile:75-77`, `:121-122` |
| `subfinder` | `v2.17.0` | `a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37` | `Dockerfile:78-80`, `:123-124` |
| `katana` | `v1.8.0` | `cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2` | `Dockerfile:81-83`, `:125-126` |
| `ffuf` | `v2.3.0` | `b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb` | `Dockerfile:84-86`, `:127-128` |
| `dalfox` | `v3.2.4` | `c11cfd2f8261973f0a2a2a1eba5a147ce77712a29acfa6343f9847fb8bb7eca2` | `Dockerfile:87-89`, `:129-130` |
| `sqlmap` | `1.9.9` | commit `cceda39208b5aad478de2c3f731df4239d9881f6` | `Dockerfile:90-91`, `:131-134` |
| `nuclei-templates` | `v10.5.1` | commit `79fb682760ab3d5b0e22afbb44709353cbebf023`, >10.000 YAML | `Dockerfile:148-158` |
| `bbot` | `3.0.2` | venv `/opt/bbot` + dependências de módulos | `Dockerfile:223-243` |

O `Dockerfile` também fixa digests arm64 para todos os binários acima, além de Node `22.23.4` (digests amd64/arm64), npm `12.2.3`, `NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates` e `DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true`.

### 6.2 Pacotes apt da imagem runtime

| Pacote | Estado local |
|---|---|
| `ca-certificates`, `curl`, `git`, `unzip` | OK |
| `ripgrep` (`rg`), `wget`, `vim`, `jq`, `xz-utils`, `sqlite3`, `xxd` | OK |
| `dnsutils` (`dig`, `host`), `iputils-ping`, `netcat-openbsd` (`nc`), `inetutils-telnet`, `openssh-client` | OK |
| `python3-impacket`, `python3-paramiko`, `python3-scapy` | OK (via Anaconda) |
| `hashcat` | OK (`6.2.6`) |
| `libpq5` / `libpq-dev` | OK (`16.15`) |
| `net-tools` (`ifconfig`, `netstat`) | **ausente** (há `ss`) |
| `whois` | **ausente** |
| `nmap` | **ausente** |
| `arp-scan`, `arping`, `fping`, `netdiscover`, `iproute2` parcial | **ausentes** |
| `rpcbind`, `nfs-common` | **ausentes** |
| `hydra`, `john`, `ncrack` | **ausentes** |
| `ssh-audit`, `sshpass` | **ausentes** |
| `upx` (opcional, `build.sh --upx`) | **ausente** (compressão desligada por padrão) |

---

## 7. Containers, serviços e portas

### 7.1 Imagens e serviços declarados

| Serviço | Definição | Estado local |
|---|---|---|
| `postgres` | `postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d` | imagem não identificada; nenhum container em execução |
| `artex` | build local (`artex:local`) via `Dockerfile` 4 estágios: `node:22-bookworm-slim` → `golang:1.26.11-bookworm` → `debian:bookworm-slim` (tools) → `python:3.12-slim-bookworm` | imagens *dangling* (`<none>`) presentes no storage do Podman; nenhum container ativo |
| Alternativa GHCR | `ghcr.io/baarai/artex:${ARTEX_IMAGE_TAG:-latest}` em `docker-compose.ghcr.yml` | não baixada |
| Benchmark | `docker-compose.bench.yml` referencia `Dockerfile.bench` e `bench/.env` | **ausentes** no checkout — esse compose não é utilizável |
| Portas | `8787` (UI/API) e `8788` (proxy), publicadas em `127.0.0.1` | livres no laptop |
| Volumes | `pgdata`, `./data → /app/data`, `./keys → /app/keys`, `./skills → /app/skills` | diretórios locais `data/` e `keys/` vazios |

### 7.2 Observações sobre o ambiente de container atual

- `docker compose -f docker-compose.yml config` terminou com exit `0`, mas foi executado pelo provider externo `docker-compose` **v1.29.2**; não é o plugin Compose v2.
- `docker buildx version` retorna `buildah 1.33.7`. A sintaxe do `Dockerfile` (BuildKit, `--platform=$BUILDPLATFORM`, `COPY --from=tools`) não é suportada integralmente pelo Buildah.
- `install.sh` exige `docker compose version` e `docker buildx version` verdadeiros (`ensure_docker`, `ensure_buildx`); com o shim atual, o caminho "All-Docker" pode falhar.
- Não há Redis na arquitetura (o projeto usa PostgreSQL + SQLite embutido para índice de tráfego). `redis-server` não é necessário.

---

## 8. Configuração e serviços externos

### 8.1 Arquivos de configuração

| Arquivo | Estado | Conteúdo relevante |
|---|---|---|
| `.env` | **presente** | Chaves presentes (nomes apenas, valores não lidos): `ARTEX_BIND_ADDR`, `ARTEX_TRUSTED_PROXIES`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `ARTEX_LLM_PROVIDER`, `ARTEX_LLM_MODEL`, `ARTEX_LLM_BASE_URL`, `ARTEX_LLM_PROXY`, `ARTEX_LLM_PRIVATE_ENDPOINTS` |
| `.env.example` | presente | Modelo com variáveis opcionais de QUARTEX, budgets, ruído, untrusted boundary, update check |
| `config.json` | **ausente** | `install.sh` gera este arquivo no modo "local build"; alternativas: `ARTEX_PG_DSN` ou variáveis `ARTEX_PG_*` |
| `keys/` | vazio | `jwt.key` e `secret.key` são gerados no primeiro start |
| `data/` | vazio | índice de tráfego, arquivos de tarefa e transcrições |

Precedência de banco documentada: `ARTEX_PG_DSN` > `ARTEX_PG_*` > `database` em `config.json`.

### 8.2 Provedores externos

| Dependência externa | Finalidade | Estado |
|---|---|---|
| Anthropic API | provedor LLM primário | chave configurada no `.env` (valor não verificado) |
| OpenAI API / endpoint compatível | provedor LLM alternativo | chave configurada no `.env` (valor não verificado) |
| `bedrock-gateway` | LLMs via AWS Bedrock | depende de credenciais AWS/endpoint configurados na UI |
| Ollama | LLM local keyless (`http://127.0.0.1:11434/v1`) | CLI `ollama` presente, **servidor parado** (`ollama list` falha ao conectar) |
| QUARTEX (`ibm-quantum`, `azure-quantum`, `aws-braket`, `dwave`, `qiskit-aer`, `qai-gateway`) | backend quântico opcional | credenciais opcionais via `ARTEX_QAI_*`; não configuradas no `.env` |
| GitHub Releases API | banner de atualização opcional (`ARTEX_UPDATE_CHECK=1`) | desligado por padrão |
| `nuclei-templates` repo | templates de scan | não clonado localmente; na imagem é fixado em `/opt/nuclei-templates` |

### 8.3 Datasets embarcados (presentes no repositório, não precisam ser baixados)

`mitreattack/data/{enterprise-attack,ics-attack,mobile-attack}.json`, `capec/`, `d3fend/`, `emb3d/`, `fight/data/fight.yaml`, `atlas/` — usados para mapeamento de técnicas, táticas e defesas.

---

## 9. Como completar a instalação (comandos sugeridos, não executados)

### Caminho A — local (o mais próximo do funcionamento imediato)

```bash
# 1) disponibilizar npm (o PATH atual não contém npm)
export PATH=/usr/lib/chatgpt/resources/cua_node/bin:$PATH
corepack npm --version          # 12.2.3

# 2) gerar os assets estáticos do frontend
cd web
corepack npm ci --ignore-scripts --offline   # node_modules e cache já existem
NEXT_EXPORT=1 corepack npm run build:static
cd ..
mkdir -p server/webui/dist && rsync -a --delete web/out/ server/webui/dist/

# 3) PostgreSQL (escolher um)
#    (a) externo/já existente: preencher config.json ou ARTEX_PG_*
#    (b) container: podman run -d --name artex-pg -p 5432:5432 \
#        -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=... -e POSTGRES_DB=artex \
#        -v artex-pg:/var/lib/postgresql/data postgres:16-alpine

# 4) compilar e executar
CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
./artex -addr :8787 -proxy 127.0.0.1:8788
```

### Caminho B — Docker/Compose (recomendado para ter o toolchain completo)

Instalar Docker Engine real com os plugins `docker-compose-plugin` e `docker-buildx-plugin` (o laptop hoje tem Podman + Compose v1). Depois:

```bash
cp .env.example .env        # .env já existe — não sobrescrever
docker compose up -d --build
# UI: http://127.0.0.1:8787  →  token em: docker compose logs artex | grep "Setup token"
```

A imagem já contém: Node 22.23.4 + npm 12.2.3, UI estática, binário Go, `nuclei`/`httpx`/`subfinder`/`katana`/`ffuf`/`dalfox`/`sqlmap`, `nuclei-templates`, `bbot`, Playwright MCP/CLI + Chromium e os pacotes apt de pentest listados na seção 6.

### Caminho C — completar ferramentas no laptop

```bash
# pacotes apt (Ubuntu 24.04), quando não se usa a imagem
sudo apt-get install -y nmap whois arp-scan arping fping netdiscover net-tools \
  rpcbind nfs-common hydra john ncrack sshpass   # ssh-audit: pip install ssh-audit

# scanner binaries: baixar as versões/digests da seção 6.1 (ver Dockerfile:118-134)
# bbot 3.0.2:  python3 -m venv /opt/bbot && /opt/bbot/bin/pip install bbot==3.0.2
# playwright MCP/CLI: corepack npm i -g @playwright/mcp@0.0.83 @playwright/cli@0.1.22 playwright@1.64.1
```

---

## 10. Comandos de verificação executados no levantamento

| Comando | Resultado |
|---|---|
| `go version` | `go1.27.4 linux/amd64` |
| `go mod verify` | `all modules verified` |
| `GOPROXY=off go list -m all` | lista completa de módulos resolvida |
| `CGO_ENABLED=0 GOPROXY=off go build ./cmd/artex` | exit `0` |
| `corepack npm --version` | `12.2.3` |
| `corepack npm ls --depth=0 --offline` (em `web/`) | todos os pacotes declarados presentes |
| `du -sh web/node_modules web/.next ~/.npm $(go env GOMODCACHE)` | `920M`, `245M`, `6.4G`, `630M` |
| `docker compose -f docker-compose.yml config` | exit `0` via provider `docker-compose` v1 |
| `docker buildx version` | `buildah 1.33.7` (não é BuildKit) |
| `ss -ltnp` | nada em `8787`, `8788`, `5432` ou `11434` |
| `ollama list` | `could not connect to ollama server` |
| `python3 -c "import importlib.util ..."` | `playwright`, `httpx`, `impacket`, `paramiko`, `scapy`, `yaml`, `websockets` OK; `bbot`, `sqlmap` ausentes |

---

### Nota final

Este relatório é um inventário passivo: **nenhuma dependência foi instalada**. Os comandos da seção 9 são sugestões para concluir a instalação, com as versões e digests que o próprio repositório fixa.
