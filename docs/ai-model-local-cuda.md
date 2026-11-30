# Modelos de IA locais (CUDA) e remotos (OpenCode Console) no ARTEX

Este documento descreve a feature de inferência local com GPU NVIDIA e o uso de modelos remotos
via chave de API do OpenCode Console, além de corrigir o endereço do alvo local OWASP FINBOT
usado pelo WebFetch.

## Diagnóstico do WebFetch com OWASP FINBOT

O trecho `{"name": "WebFetch", "arguments": {"url": "http://127.0.0.1:8000/"}}` é a chamada da
tool, não a mensagem de erro em si. A falha acontece porque o WebFetch roda **dentro do container
`artex`**: para ele, `127.0.0.1:8000` é o próprio ARTEX, que não escuta nessa porta. O FINBOT está
em outro container (`finbot-target-app`) na rede `artex-net`.

Use o alias da rede:

```text
http://finbot-target-app:8000/
```

Também funciona `http://host.containers.internal:8000/`, pois a porta 8000 está publicada no host.
Se o target gate da tarefa estiver ativado, approve `finbot-target-app:8000` (ou
`host.containers.internal:8000`) antes de repetir a chamada. Regras `allow` de asset não satisfazem
o gate; é necessário um pin/aprovação de target.

Validação rápida a partir do container do ARTEX:

```bash
podman exec artex curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/
# 000 / connection refused

podman exec artex curl -sS -o /dev/null -w '%{http_code}\n' http://finbot-target-app:8000/
# 200
```

Registre o alvo no texto da tarefa com o alias, não com loopback. O seed de target do ARTEX extrai
URLs do texto e cria os assets; ele não reescreve `127.0.0.1` para o host.

## Feature: inferência local via CUDA (GTX 1060 6 GB)

O ARTEX não usa CUDA diretamente. O processo do Ollama no host possui o runtime CUDA e o contexto
GPU; o ARTEX envia requisições HTTP compatíveis com OpenAI de dentro do container:

```text
planner / worker / main agent
  -> config global ou perfil LLM "ollama"
  -> http://host.containers.internal:11434/v1
  -> Ollama no host
  -> NVIDIA GeForce GTX 1060 6 GB via CUDA
```

Estado validado neste ambiente:

- GPU: `NVIDIA GeForce GTX 1060`, `6144 MiB` (`nvidia-smi`).
- Ollama no host: `http://127.0.0.1:11434/api/tags` → `qwen2.5-coder:7b` (`Q4_K_M`, ~4,7 GB).
- Container ARTEX: `http://host.containers.internal:11434/v1/models` → HTTP 200.
- Config global do engine: `ollama / qwen2.5-coder:7b @ http://host.containers.internal:11434/v1`.
- `opencode.artex.jsonc`: provider `ollama-local` aponta para o mesmo endpoint.

Variáveis recomendadas (já presentes no `.env.example`):

```text
ARTEX_LLM_PROVIDER=ollama
ARTEX_LLM_MODEL=qwen2.5-coder:7b
ARTEX_LLM_BASE_URL=http://host.containers.internal:11434/v1
ARTEX_LLM_PRIVATE_ENDPOINTS=host.containers.internal:11434
```

`ARTEX_LLM_PRIVATE_ENDPOINTS` é uma allowlist **somente para `POST /api/llm/models`** (botão ↻ da
UI). Use `host:port` exato, sem scheme; `http://host:11434` é ignorado. A inferência não depende
dessa allowlist.

Os dois compose files agora declaram `extra_hosts` para `host.docker.internal` e
`host.containers.internal` apontando para `host-gateway`, o que torna o caminho acima portátil em
Docker Desktop e Linux; em Podman o alias `host.containers.internal` também funciona por padrão.

### Dimensionamento para 6 GB de VRAM

A GTX 1060 não tem Tensor cores. Prefira modelos 7B quantizados em 4 bits (`Q4_K_M`), contexto
moderado (32K no modelo validado) e uma única instância por GPU. Modelos 13B/14B exigem offload
para CPU e não são recomendados. O comando `ollama show qwen2.5-coder:7b` reporta
`quantization_level=Q4_K_M` e `context_length=32768`.

Comandos de verificação:

```bash
nvidia-smi --query-gpu=name,memory.total,memory.used --format=csv,noheader
curl -sS http://127.0.0.1:11434/api/tags
podman exec artex curl -sS http://host.containers.internal:11434/v1/models
ollama show qwen2.5-coder:7b
```

## Feature: modelos remotos via OpenCode Console

Existem duas credenciais distintas:

| Credencial | Onde é usada | Efeito no ARTEX |
| --- | --- | --- |
| Access token da conta OpenCode (`ARTEX_OPENCODE_ACCESS_TOKEN`) | CLI OpenCode, para listar/chamar `opencode/*` e `opencode-go/*` | Nenhum: apenas semeia o SQLite da CLI no startup |
| API key do Console (`oc_sk_...`, em `ARTEX_OPENCODE_CONSOLE_API_KEY`) | Endpoint HTTP de inferência | Cria e ativa o perfil LLM `opencode-console` no ARTEX |

A API key da conta não é uma API key de inferência. Para usar modelos remotos no engine do ARTEX,
configure:

```text
ARTEX_OPENCODE_CONSOLE_API_KEY=oc_sk_...
ARTEX_OPENCODE_CONSOLE_PLAN=payg        # ou go
ARTEX_OPENCODE_CONSOLE_MODEL=gpt-6-luna # padrão quando omitido
```

No startup, o ARTEX cria (ou atualiza de forma idempotente) o perfil `opencode-console`, cifra a
chave no PostgreSQL e o ativa:

- `payg`: base URL `https://opencode.ai/inference/openai/v1`, cobrança por token.
- `go`: base URL `https://opencode.ai/inference/go/openai/v1`, assinatura, com header
  `x-opencode-session` preenchido automaticamente pelo ARTEX a cada conversa/worker.
- Formato: `openai` (Chat Completions). Use o ID puro do modelo, sem o prefixo `opencode/` ou
  `opencode-go/`.
- User-Agent: `artex/1.0`, conforme exigido pelo Console para clientes externos.
- Modelos free-tier só funcionam dentro da CLI OpenCode; outros harnesses recebem HTTP 403. Use um
  modelo pago ou um modelo da assinatura Go.

Se um perfil ativo já existir, a presença da chave substitui a seleção atual pelo perfil
`opencode-console`; removendo a variável depois, o perfil continua salvo e ativo até você trocar em
`System → LLM`. A chave é removida do ambiente antes de qualquer processo filho ser iniciado.

Para configurar manualmente pela UI, use `System → LLM`, formato `openai`, base URL conforme a
tabela acima, modelo puro, chave do Console e, no plano Go, `Session header key =
x-opencode-session`. O botão ↻ lista os modelos a partir de `<base>/models`.

### Bootstrap da CLI OpenCode

O `start.sh` semeia a conta da CLI em `~/.local/share/opencode/opencode.db` quando
`ARTEX_OPENCODE_ACCOUNT_ID` está definido, e **depois** aquece o catálogo com
`opencode models --pure`. Se algum campo obrigatório estiver faltando, o bootstrap é ignorado com
um aviso; o ARTEX continua subindo. Todos os valores são propagados pelos compose files.

Validação:

```bash
podman exec artex sh -c 'opencode models --pure | head'
```

A saída deve conter `ollama-local/qwen2.5-coder:7b` e, com a conta semeada, `opencode/...` ou
`opencode-go/...`.

## Checklist de sincronização

1. Manter o Ollama no host com a GPU visível e o modelo 7B Q4_K_M baixado.
2. Manter `ARTEX_LLM_PRIVATE_ENDPOINTS` em `host:port` exato.
3. Usar aliases de rede (`finbot-target-app:8000`, `host.containers.internal:11434`) em vez de
   `127.0.0.1` dentro do container.
4. Recriar o container após alterar compose/env.
5. Validar health do ARTEX, listagem de modelos locais, uma inferência, chamada WebFetch ao alias
   do FINBOT e o perfil `opencode-console` em `System → LLM`.
