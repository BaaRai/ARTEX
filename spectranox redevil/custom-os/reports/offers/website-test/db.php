<?php
// Test helper for the offers work (local XAMPP database only). Usage: php db.php "<SQL>" [json params]
$_SERVER['HTTP_HOST'] = 'localhost';
$pdo = require 'C:/xampp/htdocs/spectranox/api/connection.php';
$sql = $argv[1];
$st = $pdo->prepare($sql);
$st->execute(isset($argv[2]) ? json_decode($argv[2], true) : []);
if ($st->columnCount() > 0) {
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) { echo json_encode($r, JSON_UNESCAPED_SLASHES), "\n"; }
} else {
    echo "rows: ", $st->rowCount(), "\n";
}
