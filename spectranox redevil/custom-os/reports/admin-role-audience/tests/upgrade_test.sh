# Upgrade of a database made by the website as it was (schema 2026-12-26.2): every row stays as it is.
cd /f/tmp-os-audience-test; . ./env.sh osa_up; M0="/c/xampp/mysql/bin/mysql.exe -h127.0.0.1 -P3399 -uroot"; M="$M0 osa_up -N"
$M0 -e "drop database if exists osa_up; create database osa_up character set utf8mb4 collate utf8mb4_unicode_ci"
(cd ostests; /c/xampp/php/php.exe seed-old.php 2>/dev/null | tail -1)
run(){ cat > up_$1.php <<P
<?php \$_SERVER['HTTP_HOST']='localhost:8197'; \$_SERVER['REMOTE_ADDR']='127.0.0.1'; \$A='F:/tmp-os-audience-test/site/$1';
\$pdo=require "\$A/connection.php"; require_once "\$A/_licence_api.php"; require_once "\$A/_licence_orders.php"; echo count(lo_editions(\$pdo))," editions\n"; $2
P
/c/xampp/php/php.exe up_$1.php 2>/dev/null; }
run api-old ""
$M -e "insert into licence_offer (id,edition_id,label,price_paise,starts,ends,scope,devices,licences) values ('old-all','security','Old offer',499900,null,'2030-01-05','all',null,null),('old-one','security','Old one',399900,null,null,'user','[\"$(printf 'a%.0s' {1..24})\"]','[]');
update licence_edition set price_paise=null where edition_id='enterprise'; update licence_edition set price_paise=700000, extras='[\"Phone help\"]' where edition_id='security';
insert into licence_order (ref,user_id,edition_id,edition_label,status,price_paise,list_paise,discount_paise,offer_id,months) values ('SX-OLD1',1,'security','Security Edition','issued',499900,700000,200100,'old-all',12);
insert into licence_coupon (code,kind,value) values ('KEEP10','percent',10)"
snap(){ for t in "select id,edition_id,label,price_paise,starts,ends,scope,devices,licences from licence_offer order by id" "select edition_id,label,price_paise,for_sale,extras,plan from licence_edition order by edition_id" "select hash,user_id,edition_id,key_box,key_hint,created,source from licence order by hash" "select ref,user_id,status,price_paise,list_paise,discount_paise,offer_id,months from licence_order" "select code,kind,value,active from licence_coupon" "select id,email,role,password from users order by id" "select id,free_on,free_daily,service_box from licence_engine"; do $M -e "$t"; done; }
$M -e "select meta_value from schema_meta where meta_key='schema_version'"
snap > before.txt; run api "require_once \"\$A/_schema_check.php\"; echo sx_schema_complete(sx_schema_missing(\$pdo)) ? 'schema complete' : json_encode(sx_schema_missing(\$pdo)), \"\\n\"; echo implode(' ',array_column(le_offers(\$pdo,0,str_repeat('a',24),null)['offers'],'id')), \"\\n\";"
snap > after.txt; diff before.txt after.txt && echo "PASS rows kept ($(wc -l < before.txt))"; $M -e "select meta_value from schema_meta where meta_key='schema_version'"
# one new column lost by hand: put back at the next look
$M -e "alter table licence_offer drop column group_ids; drop table os_notice"; rm -f "$(cygpath -u "$TEMP")"/sx-schema-retry-*; /c/xampp/php/php.exe up_api.php 2>/dev/null; snap > after2.txt; diff before.txt after2.txt && echo "PASS repaired, rows kept"
