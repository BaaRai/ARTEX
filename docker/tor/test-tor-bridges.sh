#!/bin/bash
# Testes do tor-bridges.sh: roda o script em modo dry-run contra um torrc
# descartável e confere as diretivas geradas.
#
# Uso: bash test-tor-bridges.sh   (também roda como teste de build no
# Dockerfile — falhar aqui quebra a imagem.)
set -u

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/tor-bridges.sh"
pass=0
fail=0

check() { # nome, comando...
    local name="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "ok   - $name"
        pass=$((pass + 1))
    else
        echo "FAIL - $name"
        fail=$((fail + 1))
    fi
}

run_bridges() { # [VAR=valor ...] — roda o script com o ambiente dado
    env ARTEX_TOR_TORRC="$torrc" ARTEX_TOR_BRIDGES_DRYRUN=1 "$@" \
        bash "$script" >/dev/null 2>&1
}

torrc="$(mktemp)"
trap 'rm -f "$torrc"' EXIT

# 1. sem env: torrc fica sem nenhuma diretiva de bridge
run_bridges
check "sem env: 0 linhas Bridge" test "$(grep -c '^Bridge ' "$torrc")" -eq 0
check "sem env: sem UseBridges" test "$(grep -c '^UseBridges' "$torrc")" -eq 0
check "sem env: sem ClientTransportPlugin" test "$(grep -c '^ClientTransportPlugin' "$torrc")" -eq 0

# 2. duas bridges: UseBridges + plugin + 2 linhas Bridge
run_bridges ARTEX_TOR_BRIDGES="obfs4 1.2.3.4:443 AA cert=xx iat-mode=0;obfs4 5.6.7.8:9001 BB cert=yy iat-mode=0"
check "duas bridges: UseBridges 1" test "$(grep -c '^UseBridges 1$' "$torrc")" -eq 1
check "duas bridges: linha do plugin" test "$(grep -c '^ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy$' "$torrc")" -eq 1
check "duas bridges: 2 linhas Bridge" test "$(grep -c '^Bridge ' "$torrc")" -eq 2

# 3. run seguinte sem env remove as diretivas antigas (regressão já vista)
run_bridges
check "cleanup: bridges velhas removidas" test "$(grep -c '^Bridge ' "$torrc")" -eq 0
check "cleanup: UseBridges removido" test "$(grep -c '^UseBridges' "$torrc")" -eq 0

# 4. trim dos espaços em torno do ';' (linhas .env often com espaço extra)
run_bridges ARTEX_TOR_BRIDGES=" obfs4 9.9.9.9:1 CC cert=zz iat-mode=0 ; obfs4 8.8.8.8:2 DD cert=ww iat-mode=0 "
check "trim: primeira linha exata" grep -q '^Bridge obfs4 9.9.9.9:1 CC cert=zz iat-mode=0$' "$torrc"
check "trim: segunda linha exata" grep -q '^Bridge obfs4 8.8.8.8:2 DD cert=ww iat-mode=0$' "$torrc"

# 5. entrada só com espaços não gera linha Bridge
run_bridges ARTEX_TOR_BRIDGES="   "
check "só espaços: 0 linhas Bridge" test "$(grep -c '^Bridge ' "$torrc")" -eq 0

echo
echo "$pass passou, $fail falhou"
[[ $fail -eq 0 ]]