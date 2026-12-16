#!/bin/bash
# Anexa diretivas de bridge obfs4 no /etc/tor/torrc e executa o tor.
#
# É o command do serviço tor no docker-compose.override.yml: o entrypoint do
# dperson/torproxy processa as envs TOR_* (ControlPort, EXITNODE) e, no fim,
# executa este script no lugar do "privoxy + tor" original. O privoxy (HTTP
# 8118) não é usado pelo ARTEX — só o SOCKS5 9050 — então pode ser omitido.
#
# ARTEX_TOR_BRIDGES: linhas obfs4 separadas por ';', ex.:
#   obfs4 1.2.3.4:443 FINGERPRINT cert=xxxx iat-mode=0;obfs4 5.6.7.8:9001 ...
# Vazio ou ausente = conexão direta (comportamento do dperson/torproxy puro).
#
# Variáveis de teste (ver test-tor-bridges.sh):
#   ARTEX_TOR_TORRC          usa outro arquivo torrc (default /etc/tor/torrc)
#   ARTEX_TOR_BRIDGES_DRYRUN=1  só reescreve o torrc, não executa o tor
set -u

torrc="${ARTEX_TOR_TORRC:-/etc/tor/torrc}"

# Limpa configurações anteriores sempre (o container pode recriar com ou sem
# a env; sem isto, bridges de uma execução anterior sobrevivem num restart).
sed -i '/^UseBridges /d; /^ClientTransportPlugin obfs4 /d; /^Bridge /d' "$torrc"

if [[ -n "${ARTEX_TOR_BRIDGES:-}" ]]; then
    {
        echo "UseBridges 1"
        echo "ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy"
        IFS=';' read -ra bridges <<< "$ARTEX_TOR_BRIDGES"
        for bridge in "${bridges[@]}"; do
            # trim de espaços nas pontas sem quebrar o miolo da linha
            trimmed="$(printf '%s' "$bridge" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
            [[ -n "$trimmed" ]] && echo "Bridge $trimmed"
        done
    } >> "$torrc"
    echo "[tor-bridges] $(grep -c '^Bridge ' "$torrc") bridge(s) obfs4 configurada(s)"
else
    echo "[tor-bridges] ARTEX_TOR_BRIDGES vazio — conexão direta (sem bridges)"
fi

# Modo de teste (ver test-tor-bridges.sh): reescreve o torrc e para.
if [[ "${ARTEX_TOR_BRIDGES_DRYRUN:-}" == "1" ]]; then
    exit 0
fi

exec /usr/bin/tor