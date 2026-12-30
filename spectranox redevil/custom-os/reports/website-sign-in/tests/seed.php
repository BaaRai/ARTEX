<?php
$_SERVER['HTTP_HOST']='localhost:8097'; $_SERVER['REMOTE_ADDR']='127.0.0.1';
$A='D:/newprojects/spectranoxs-7-8-26/spectranox-api/api';
$pdo=require "$A/connection.php"; require_once "$A/_licence_engine.php";
$out=[];
foreach(['asha'=>'client','bela'=>'client','staff'=>'admin','boss'=>'super_admin','extra'=>'client'] as $n=>$r){
  $pdo->prepare("INSERT INTO users (name,email,phone,whatsapp,password,role,contact_verified_at,email_verified_at,privileges) VALUES (?,?,?,?,?,?,NOW(),NOW(),?)")->execute([ucfirst($n).' Oslinktest',"$n.oslinktest@example.com",'+9198123450'.(10+count($out)),'+9198123450'.(10+count($out)),password_hash('Mango-tree-417',PASSWORD_DEFAULT),$r,$n==='extra'?'["leads"]':null]);
  $out[$n]=(int)$pdo->lastInsertId();
}
$k=openssl_pkey_new(['private_key_bits'=>2048,'config'=>'C:/xampp/php/extras/ssl/openssl.cnf']); openssl_pkey_export($k,$pem,null,['config'=>'C:/xampp/php/extras/ssl/openssl.cnf']);
print_r(le_connect($pdo,json_encode(['type'=>'service_account','client_email'=>'t@test','private_key'=>$pem,'token_uri'=>'http://127.0.0.1:8098/token'])));
$pdo->exec("UPDATE licence_edition SET for_sale=1");
$pdo->exec("INSERT INTO licence_pay (id,payee,upi_id) VALUES (1,'Test Payee','test@bank')");
$tok=le_token($pdo);
foreach(['L1'=>'asha','L2'=>'bela'] as $l=>$u){$pdo->beginTransaction();$x=le_issue($pdo,$out[$u],'security',null,'team');$pdo->commit();$out[$l]=$x;
 foreach(['a','b'] as $m){ le_db('PUT','activations/'.$x['hash'].'/'.str_repeat($m,24),['activated'=>le_now(),'version'=>'1'],$tok);} }
file_put_contents('F:/tmp-oslink-test/seed.json',json_encode($out)); echo "ok\n";
