here="$(cd "$(dirname "$0")/tests" && pwd)"; T=/f/tmp-os-audience-test; W=F:/tmp-os-audience-test
stop(){ for p in $(powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { \$_.CommandLine -match 'tmp-os-audience-test' -and \$_.Name -match '^(mysqld|httpd|python|py)' } | ForEach-Object { \$_.ProcessId }" | tr -d '\r'); do taskkill //F //PID $p >/dev/null 2>&1; done; sleep 2; cd /; rm -rf $T; }
[ "$1" = stop ] && { stop; exit; }
[ -e $T ] && stop
mkdir -p $T/{logs,ostests,site/api-old/uploads,site/api-old/data,site/api-old/usersdp}; cp "$here"/{env.sh,sync.sh,fresh.sh,upgrade_test.sh,upgrade_test_limit.sh,httpd.conf,fakefb.py} $T/; cp "$here"/{t,t1,t2,t3,t4,t5}.py "$here/seed.php" $T/ostests/; cd $T
bash sync.sh; cp site/api/*.php site/api/.htaccess site/api-old/; cp "$here"/../website-before/*.php site/api-old/; rm site/api-old/_os_audience.php site/api-old/os-audience.php; sed 's#site/api#site/api-old#' ostests/seed.php > ostests/seed-old.php; mkdir -p site/api-mid/{uploads,data,usersdp}; cp site/api/.htaccess "$here"/../website-before-limit/*.php site/api-mid/; sed "s#site/api#site/api-mid#" ostests/seed.php > ostests/seed-mid.php
/c/xampp/mysql/bin/mysql_install_db.exe --datadir='F:\tmp-os-audience-test\db' >/dev/null 2>&1
/c/xampp/mysql/bin/mysqld.exe --defaults-file=$W/db/my.ini --port=3399 --bind-address=127.0.0.1 --console > logs/mysqld.log 2>&1 &
py $W/fakefb.py > logs/fb.log 2>&1 &
sleep 6; . ./env.sh

/c/xampp/apache/bin/httpd.exe -f $W/httpd.conf > logs/httpd.out 2>&1 &
sleep 4; bash fresh.sh
