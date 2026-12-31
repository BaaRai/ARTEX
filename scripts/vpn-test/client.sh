#!/bin/sh
# Requests to artex-vpn, with the token of the environment. It is passed on
# standard input, so that no command line holds it.
api() {
  path="$1"
  shift
  printf 'header = "Authorization: Bearer %s"\n' "$ARTEX_VPN_TOKEN" |
    curl -sS --max-time 15 -K - "$@" "http://artex-vpn:8790/v1/$path"
}

case "$1" in
  connect) # profile number; prints the HTTP status
    jq -n --rawfile config "/keys/client$2.conf" --rawfile user /keys/user --rawfile pass /keys/pass \
      '{profile_id: 7, config: $config, username: $user, password: $pass}' >/tmp/request.json
    api connect --data-binary @/tmp/request.json -o /dev/null -w '%{http_code}'
    ;;
  disconnect) api disconnect -X POST -o /dev/null -w '%{http_code}' ;;
  status) api status ;;
  state) api status | jq -r .state ;;
  get) # URL, relayed by artex-vpn; prints the answer
    printf 'proxy = "socks5h://artex-vpn:1080"\nproxy-user = "artex:%s"\n' "$ARTEX_VPN_TOKEN" |
      curl -sS --fail --max-time 5 -K - "$2"
    ;;
  secrets) # looks for a secret or text of a VPN file in standard input; prints grep's status
    { cat /keys/secrets; printf '%s\n' "$ARTEX_VPN_TOKEN"; } >/tmp/secrets
    grep -F -f /tmp/secrets >/dev/null
    echo "$?"
    ;;
esac
