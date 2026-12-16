# Tor com suporte a bridges obfs4.
#
# O dperson/torproxy puro não tem obfs4proxy (a base é Alpine 3.12, velha
# demais para o pacote do repositório community) nem um jeito de injetar
# linhas "Bridge ..." (o loop de envs TOR_* do entrypoint quebra valores com
# espaço). Este image compila o obfs4proxy do código-fonte em estágio separado
# (multi-stage, não toca nos pacotes da base) e troca o comando final do
# entrypoint por tor-bridges.sh, que anexa as diretivas de bridge no torrc
# quando ARTEX_TOR_BRIDGES está definido (linhas separadas por ';'). Sem a
# env, o comportamento é idêntico ao dperson/torproxy puro.
#
# O healthcheck (cmd/tor-healthcheck) reusa torctl e exige bootstrap 100% no
# control port — mais forte que "nc -z 9050", que passa assim que o tor abre
# a porta SOCKS, antes de existir circuito.
#
# Build context: raiz do repo (see docker-compose.override.yml):
#   docker compose --profile tor build tor
FROM golang:1.27-alpine AS builder

# A variante alpine do golang não traz git; o módulo declara path
# "gitlab.com/yawning/obfs4.git" (com sufixo), o que quebra o
# `go install <caminho>@latest` — clone+build evita o problema.
RUN apk add --no-cache git \
    && git clone --depth 1 https://gitlab.com/yawning/obfs4.git /src \
    && cd /src/obfs4proxy \
    && go build -o /obfs4proxy .

# O healthcheck só usa stdlib via torctl; copiar go.mod/go.sum + os dois
# pacotes mantém o grafo de dependências mínimo (see cmd/tor-healthcheck).
COPY go.mod go.sum /src/artex/
COPY torctl/ /src/artex/torctl/
COPY cmd/tor-healthcheck/ /src/artex/cmd/tor-healthcheck/
RUN cd /src/artex && go build -o /tor-healthcheck ./cmd/tor-healthcheck

FROM dperson/torproxy

COPY --from=builder /obfs4proxy /usr/bin/obfs4proxy
COPY --from=builder /tor-healthcheck /usr/local/bin/tor-healthcheck

COPY docker/tor/tor-bridges.sh /usr/local/bin/tor-bridges.sh
COPY docker/tor/test-tor-bridges.sh /usr/local/bin/test-tor-bridges.sh
RUN chmod +x /usr/local/bin/tor-bridges.sh /usr/local/bin/test-tor-bridges.sh \
    && /usr/local/bin/test-tor-bridges.sh