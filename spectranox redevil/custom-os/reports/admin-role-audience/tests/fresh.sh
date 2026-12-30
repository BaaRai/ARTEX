cd /f/tmp-os-audience-test; . ./env.sh; /c/xampp/mysql/bin/mysql.exe -h127.0.0.1 -P3399 -uroot -e "drop database if exists osa_test; create database osa_test character set utf8mb4 collate utf8mb4_unicode_ci"
bash sync.sh; cp site/api-old/licence-vault.local.php site/api/; cd ostests; /c/xampp/php/php.exe seed.php 2>/dev/null | tail -1
