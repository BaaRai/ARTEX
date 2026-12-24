#!/bin/sh
set -e
until nslookup corp.local >/dev/null 2>&1; do
  echo "aguardando DNS do DC"
  sleep 3
done
if ! net ads testjoin >/dev/null 2>&1; then
  echo "entrando no dominio"
  net ads join -U "Administrator%${DOMAINPASS}"
fi
exec smbd --foreground --no-process-group --debug-stdout
