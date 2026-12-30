# Upgrade of a database of schema 2026-12-27.1 (the website before the number of computers was enforced):
# every row stays, and the computers active before keep their place although they are more than allowed.
cd /f/tmp-os-audience-test; . ./env.sh osa_mid; M0="/c/xampp/mysql/bin/mysql.exe -h127.0.0.1 -P3399 -uroot"; M="$M0 osa_mid -N"
$M0 -e "drop database if exists osa_mid; create database osa_mid character set utf8mb4 collate utf8mb4_unicode_ci"
(cd ostests; /c/xampp/php/php.exe seed-mid.php 2>/dev/null | tail -1); cp site/api-mid/licence-vault.local.php site/api/
tables=$($M -e "show tables" | tr -d '\r' | grep -v '^schema_meta$')
# every column the old schema had, of every table
for t in $tables; do echo "select $($M -e "select group_concat(concat('\`',column_name,'\`') order by ordinal_position) from information_schema.columns where table_schema='osa_mid' and table_name='$t'" | tr -d '\r') from \`$t\` order by 1;"; done > mid.sql
$M -e "select meta_value from schema_meta where meta_key='schema_version'"; $M < mid.sql > mid1.txt
cat > mid.php <<'P'
<?php $_SERVER['HTTP_HOST']='localhost:8197'; $_SERVER['REMOTE_ADDR']='127.0.0.1'; $A='F:/tmp-os-audience-test/site/api';
$pdo=require "$A/connection.php"; require_once "$A/_licence_api.php"; require_once "$A/_schema_check.php"; echo sx_schema_complete(sx_schema_missing($pdo)) ? "PASS schema complete\n" : "FAIL ".json_encode(sx_schema_missing($pdo))."\n";
$l=$pdo->query('SELECT hash,key_box FROM licence ORDER BY hash LIMIT 1')->fetch(PDO::FETCH_ASSOC); $p=hash_hmac('sha256','spectranox-account-v1',le_open($l['key_box'],'key:'.$l['hash'])); $tok=le_token($pdo);
$since=$pdo->query('SELECT places_since FROM licence_engine WHERE id=1')->fetchColumn(); echo abs($since-time()*1000)<30000 ? "PASS switched on now\n" : "FAIL since $since\n";
foreach(['c','d'] as $m) le_db('PUT',"activations/{$l['hash']}/".str_repeat($m,24),['machine'=>str_repeat($m,24),'activated'=>le_now(),'seen'=>$since-60000],$tok);
$r=[]; foreach(['a','b','c','d','e'] as $m) $r[]=le_place_ask($pdo,$l['hash'],str_repeat($m,24),$p,true)['ok']; echo json_encode($r)==='[true,true,true,true,false]' ? "PASS four were active, limit 2: all four stay, a fifth is refused\n" : 'FAIL '.json_encode($r)."\n";
P
echo '<?php $_SERVER["HTTP_HOST"]="localhost:8197"; $_SERVER["REMOTE_ADDR"]="127.0.0.1"; require "F:/tmp-os-audience-test/site/api/connection.php";' > mid0.php; /c/xampp/php/php.exe mid0.php 2>/dev/null; $M -e "select meta_value from schema_meta where meta_key='schema_version'"; $M < mid.sql > mid2.txt
diff mid1.txt mid2.txt > mid.diff && echo "PASS rows kept ($(wc -l < mid1.txt))" || { echo "rows that differ:"; cut -c1-200 mid.diff; }
/c/xampp/php/php.exe mid.php 2>/dev/null
