---
name: web-content-enum
description: Enumera conteúdo e diretórios com ffuf e varre vulnerabilidade HTTP com nuclei (JSON).
quando_usar: Alvo web com superfície desconhecida; antes de qualquer teste de parâmetro ou lógica.
pre_requisitos: ffuf e nuclei no PATH; wordlist local; egress liberado para o host alvo.
ferramentas: ffuf, nuclei, curl
saida: <out>/evidence.json, <out>/evidence.txt, <out>/ffuf.json, <out>/nuclei.jsonl
risco: medium
exit: 0 ok, 2 args, 3 ferramenta ausente, 4 ferramenta falhou
---

# Enumeração de conteúdo web

## Procedimento
1. Rode `scripts/enum_content.py --target <url> --out <dir>`. O script aborta com exit 3 se `ffuf`, `nuclei` ou `curl` faltarem.
2. O script faz um pré-voo de soft-404: requisita um caminho aleatório e, se vier 200, aplica `-fs` com o tamanho da página de erro. Se vier 401/403, marca `soft_401` na evidência.
3. Leia `evidence.txt`: `routes`, `protected_routes` e achados nuclei ficam em seções separadas, com `ffuf_ok`/`nuclei_ok` no cabeçalho.
4. Cada rota de `routes` vira fato com o status e o tamanho observados. Só é finding depois de reproduzida e com tráfego vinculado.
5. `protected_routes` (401/403) são candidatas a bypass de auth, não rotas confirmadas. Trate como lead.
6. Achado nuclei é lead, não finding. Reproduza à mão antes de registrar.

## Regras
- Um host por execução. Não suba `--rate-limit` para cumprir prazo.
- 429/503: reduza `--rate-limit` pela metade e repita.
- `routes` usa `-mc` de existência (200,204,301,302,307,308). `protected_routes` usa 401,403 — o `-mc` é unificado, o split é pós-processamento.
- Várias wordlists: repita `--wordlist`; o script roda um ffuf por lista e funde os resultados em `ffuf.json`.
- Wordlist grande em worker de 2 GiB: prefira `common.txt` e `api.txt`.
- `ffuf_ok: false` com `nuclei_ok: true` ainda retorna exit 4: `routes: []` sem flag é ambíguo entre "nada achado" e "ferramenta quebrou".
- TLS self-signed é coberto por `-k`/`-insecure`.

## Falhas comuns
- ffuf devolvendo tudo 200 com `-fs` aplicado: a página de erro tem tamanho variável. Meça 3 respostas aleatórias e use `-fs` só se o tamanho for estável; senão filtre por palavras ou `-fr`.
- ffuf devolvendo tudo 401: auth default no host inteiro. O `protected_routes` infla; reduza o escopo ou trate como soft-404 de auth.
- nuclei sem template: confirme `$NUCLEI_TEMPLATES_DIR`; não baixe template pela rede em worker fechado.
