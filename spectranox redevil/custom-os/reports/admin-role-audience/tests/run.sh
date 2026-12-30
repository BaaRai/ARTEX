#!/bin/bash
# Everything from nothing, in Git Bash: own MariaDB (3399), Apache (8197), stand-in licence database (8198),
# php -S for the connected mode (8196) and a door before a throwaway Admin Center (8195). Working data:
# F:/tmp-os-audience-test, removed at the start and at the end. Copies the api without *.local.php.
#   t1, t2 = the website sign-in tests; t3 = role, offers, prices, messages; t4 = connected to an Admin Center
#   t5 = the number of computers of a licence (os-device.php, removing one)
#   upgrade_test.sh = a database of schema 2026-12-26.2, made with ../website-before, brought up to date,
#   then the same with schema 2026-12-27.1 (../website-before-limit)
here="$(cd "$(dirname "$0")" && pwd)"; T=/f/tmp-os-audience-test; W=F:/tmp-os-audience-test
stop(){ for p in $(powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { \$_.CommandLine -match 'tmp-os-audience-test' -and \$_.Name -match '^(mysqld|httpd|python|py)' } | ForEach-Object { \$_.ProcessId }" | tr -d '\r'); do taskkill //F //PID $p >/dev/null 2>&1; done; sleep 2; cd /; rm -rf $T; }
[ "$1" = stop ] && { stop; exit; }
[ -e $T ] && stop
mkdir -p $T/{logs,ostests,site/api-old/uploads,site/api-old/data,site/api-old/usersdp}; cp "$here"/{env.sh,sync.sh,fresh.sh,upgrade_test.sh,upgrade_test_limit.sh,httpd.conf,fakefb.py} $T/; cp "$here"/{t,t1,t2,t3,t4,t5}.py "$here/seed.php" $T/ostests/; cd $T
bash sync.sh; cp site/api/*.php site/api/.htaccess site/api-old/; cp "$here"/../website-before/*.php site/api-old/; rm site/api-old/_os_audience.php site/api-old/os-audience.php; sed 's#site/api#site/api-old#' ostests/seed.php > ostests/seed-old.php; mkdir -p site/api-mid/{uploads,data,usersdp}; cp site/api/.htaccess "$here"/../website-before-limit/*.php site/api-mid/; sed "s#site/api#site/api-mid#" ostests/seed.php > ostests/seed-mid.php
/c/xampp/mysql/bin/mysql_install_db.exe --datadir='F:\tmp-os-audience-test\db' >/dev/null 2>&1
/c/xampp/mysql/bin/mysqld.exe --defaults-file=$W/db/my.ini --port=3399 --bind-address=127.0.0.1 --console > logs/mysqld.log 2>&1 &
py $W/fakefb.py > logs/fb.log 2>&1 &
sleep 6; bash upgrade_test.sh; bash upgrade_test_limit.sh; . ./env.sh
cp site/api-old/licence-vault.local.php site/api/   # made by the seed for this run, for the stand-in only
/c/xampp/apache/bin/httpd.exe -f $W/httpd.conf > logs/httpd.out 2>&1 &
sleep 4; cd ostests
for t in t1 t2 t3 t5; do [ $t = t2 ] || bash ../fresh.sh; echo "== $t"; py $t.py 2>&1 | grep -v "^PASS\|^--"; done
bash ../fresh.sh; echo "== t4"; py -W ignore t4.py 2>&1 | tail -30
stop
