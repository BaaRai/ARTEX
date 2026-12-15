# Tor com suporte a bridges obfs4.
#
# O dperson/torproxy puro não tem obfs4proxy (a base é Alpine 3.12, velha
# demais para o pacote do repositório community) nem um jeito de injetar
# linhas "Bridge ..." (o loop de envs TOR_* do entrypoint quebra valores com
# espaço). Este image compila o obfs4proxy do源码 em estágio separado (multi-
# stage, não toca nos pacotes da base) e troca o comando final do entrypoint
# por tor-bridges.sh, que anexa as diretivas de bridge no torrc quando
# ARTEX_TOR_BRIDGES está definido (linhas separadas por ';'). Sem a env, o
# comportamento é idêntico ao dperson/torproxy puro.
FROM golang:1.24-alpine AS builder

# A variante alpine do golang não traz git; o módulo declara path
# "gitlab.com/yawning/obfs4.git" (com sufixo), o que quebra o
# `go install <caminho>@latest` — clone+raste build evita o problema.
RUN apk add --no-cache git \
    && git clone --depth 1 https://gitlab.com/yawning/obfs4.git /src \
    && cd /src/obfs4proxy \
    && go build -o /obfs4proxy .

FROM dperson/torproxy

COPY --from=builder /obfs4proxy /usr/bin/obfs4proxy

COPY tor-bridges.sh /usr/local/bin/tor-bridges.sh
RUN chmod +x /usr/local/bin/tor-bridges.sh