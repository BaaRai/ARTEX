---
name: sqli-discovery
description: Descobre e valida SQLi com sonda manual mínima e sqlmap só depois da confirmação.
quando_usar: Parâmetro ou formulário com resposta variável a aspas; antes de escalar para dump.
pre_requisitos: sqlmap e curl no PATH; alvo autorizado; método HTTP e parâmetro identificados.
ferramentas: curl, sqlmap
saida: <out>/evidence.json, <out>/evidence.txt, <out>/sqlmap/
risco: medium
exit: 0 ok (com ou sem sinal), 2 baseline instável/args, 3 ferramenta ausente
---

# Descoberta e validação de SQLi

## Procedimento
1. `scripts/validate_sqli.py --target <url> --param <nome> --out <dir> [--method GET|POST] [--data <body>]`.
2. O script remove o parâmetro da query, guarda o valor original e usa esse valor na baseline. Depois roda a sonda manual: aspas simples, aspas dupla, `')` e `'-- -`.
3. Sem sinal, ele **não** roda sqlmap. Sinais: assinatura de erro SQL, ou mudança de status para 5xx com delta de corpo > 50 bytes, ou (só com `--time-based`) atraso > 2,5 s sobre a baseline.
4. Só com sinal confirmado ele roda `sqlmap --batch --risk=1 --level=1`. Escalar nível só depois do manual confirmar.
5. Finding exige a troca capturada da sonda manual, não a saída do sqlmap.

## Regras
- `--risk=1 --level=1` primeiro. Cada nível acima multiplica requisições.
- `--method POST`: o parâmetro vai **só no body**, nunca na query — senão o sqlmap injeta no lugar que o backend ignora. Passe `--data` com o corpo real quando houver outros campos; o script substitui o valor do parâmetro e preserva o resto.
- `--form` passa `--forms` ao sqlmap e ignora `--param`; use só em formulário HTML, nunca em API.
- `--header` (repetível) para cookie/token de sessão. Sem isso, alvo autenticado devolve 302 na baseline e a sonda é inútil.
- Baseline com status 5xx não conta como sinal de mudança de status.
- Parâmetro que muda de valor sozinho (token, timestamp) invalida a comparação: fixe ou descarte.
- Confirme com um payload que produza diferença estável, não com um único 500.

## Falhas comuns
- Baseline instável: o script repete 3x e depois mais 3x; se continuar instável, sai com 2 sem rodar sqlmap. Instabilidade real costuma ser sessão expirada ou WAF.
- WAF devolvendo 403 para aspas: teste `"` e `')` antes de desistir — já estão na lista, mas o 403 sozinho não confirma nada.
- Time-based só com `--time-based`: `'` puro raramente atrasa, e medir tempo sem payload de sono gera falso positivo em alvo lento.
- sqlmap em timeout: `sqlmap_rc: "timeout"` na evidência. As probes manuais continuam gravadas — o sinal vale, o dump não saiu.
