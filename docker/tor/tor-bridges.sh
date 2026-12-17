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

# DNS via Tor: expõe o DNSPort em 0.0.0.0:53 para o container artex apontar o
# resolv.conf aqui (see start.sh dns_setup). Sem isto o DNS do container
# (Docker 127.0.0.11 → 8.8.8.8/1.0.0.1 pela conexão real do host) vazava o
# egress. A diretiva "User tor" do torrc padrão do dperson é removida: sem ela
# o tor (executado como root pelo entrypoint) continua root e consegue bindar a
# porta privilegiada 53 — a imagem alpine não tem setcap para cap_net_bind_service.
sed -i '/^DNSPort /d; /^User /d; /^RunAsRoot /d' "$torrc"
echo "DNSPort 0.0.0.0:53" >> "$torrc"
echo "[tor-bridges] DNSPort 0.0.0.0:53 (tor root) — DNS do artex rota pelo Tor"

# tor roda como root agora (para bindar a 53). O diretório do control socket
# (/etc/tor/run, volume tor-control compartilhado com o artex) foi criado pelo
# usuário "tor" em execuções anteriores; o tor recusa criar o socket de controle
# num diretório de outro usuário. Repassa a posse para root.
mkdir -p /etc/tor/run
chown -R root:root /etc/tor/run /var/lib/tor 2>/dev/null || true
chmod 700 /etc/tor/run

# Modo de teste (ver test-tor-bridges.sh): reescreve o torrc e para.
if [[ "${ARTEX_TOR_BRIDGES_DRYRUN:-}" == "1" ]]; then
    exit 0
fi

exec /usr/bin/tor