<?php
/* =============================================================================
   Is the database complete? (2026-12-26)

   connection.php runs its CREATE / ALTER statements once per SX_SCHEMA_VERSION
   and swallows every error. A statement added without a new version number, or
   one the server refused, left the live database without columns the code
   reads: every sign-in answered "Something went wrong" while the same code
   worked on the development PC.

   This file reads the tables and columns connection.php itself creates (from
   its own source, so the list can never fall behind) and tells what is missing.
   connection.php runs its statements again when something is missing, at most
   once a minute, and writes what the server refused to the error log.
   ========================================================================== */

/** [tables => [name, ...], columns => [table => [column => 'ALTER ...'], ...]] that connection.php creates. */
function sx_schema_expected(): array
{
    static $exp = null;
    if ($exp !== null) {
        return $exp;
    }
    $exp = ['tables' => [], 'columns' => []];
    $src = (string) @file_get_contents(__DIR__ . '/connection.php');
    if (preg_match_all('/CREATE TABLE IF NOT EXISTS\s+`?([a-z0-9_]+)`?/i', $src, $m)) {
        $exp['tables'] = array_values(array_unique(array_map('strtolower', $m[1])));
    }
    // "ALTER TABLE t ADD COLUMN c ..." up to the closing quote of the PHP string.
    if (preg_match_all('/"(ALTER TABLE\s+`?([a-z0-9_]+)`?\s+ADD COLUMN\s+`?([a-z0-9_]+)`?[^"]*)"/i', $src, $m, PREG_SET_ORDER)) {
        foreach ($m as $x) {
            $exp['columns'][strtolower($x[2])][strtolower($x[3])] = $x[1];
        }
    }
    // The other form: foreach (["ADD COLUMN c ...", ...] as $clause) { ... "ALTER TABLE t $clause" ... }
    if (preg_match_all('/foreach\s*\(\s*\[(.*?)\]\s*as\s*\$clause\s*\).*?ALTER TABLE\s+`?([a-z0-9_]+)`?\s+\$clause/is', $src, $blocks, PREG_SET_ORDER)) {
        foreach ($blocks as $bl) {
            if (preg_match_all('/"(ADD COLUMN\s+`?([a-z0-9_]+)`?[^"]*)"/i', $bl[1], $cl, PREG_SET_ORDER)) {
                foreach ($cl as $x) {
                    $exp['columns'][strtolower($bl[2])][strtolower($x[2])] = 'ALTER TABLE ' . $bl[2] . ' ' . $x[1];
                }
            }
        }
    }
    return $exp;
}

/** What is missing in this database: ['tables' => [...], 'columns' => [table => [column, ...]]]; empty arrays = complete. */
function sx_schema_missing(PDO $pdo): array
{
    $exp = sx_schema_expected();
    $have = [];
    $q = $pdo->query('SELECT LOWER(TABLE_NAME) t, LOWER(COLUMN_NAME) c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()');
    foreach ($q->fetchAll(PDO::FETCH_NUM) as $r) {
        $have[$r[0]][$r[1]] = true;
    }
    $out = ['tables' => [], 'columns' => []];
    foreach ($exp['tables'] as $t) {
        if (!isset($have[$t])) {
            $out['tables'][] = $t;
        }
    }
    foreach ($exp['columns'] as $t => $cols) {
        if (!isset($have[$t])) {
            continue;                                   // the whole table is missing: listed above, or not ours to make
        }
        foreach ($cols as $c => $sql) {
            if (!isset($have[$t][$c])) {
                $out['columns'][$t][] = $c;
            }
        }
    }
    return $out;
}

/** A `users` table without our `id` column belongs to another website (2026-12-26: Skills Uprise's
    tables were in this site's database). Nothing may be created or altered in such a database. */
function sx_schema_foreign(PDO $pdo): bool
{
    $cols = $pdo->query("SELECT LOWER(COLUMN_NAME) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users'")->fetchAll(PDO::FETCH_COLUMN);
    return $cols && !in_array('id', $cols, true);
}

function sx_schema_complete(array $missing): bool
{
    return !$missing['tables'] && !$missing['columns'];
}

/** Add the missing columns one by one. Returns [ 'table.column' => 'added' | the server's refusal ]. */
function sx_schema_add_columns(PDO $pdo, array $missing): array
{
    $exp = sx_schema_expected();
    $done = [];
    foreach ($missing['columns'] as $t => $cols) {
        foreach ($cols as $c) {
            $sql = $exp['columns'][$t][$c] ?? '';
            if ($sql === '') {
                continue;
            }
            // "AFTER other_column" fails when that column is missing too: the place does not matter.
            $plain = (string) preg_replace('/\s+AFTER\s+`?[a-z0-9_]+`?\s*$/i', '', $sql);
            try {
                $pdo->exec($plain);
                $done["$t.$c"] = 'added';
            } catch (PDOException $e) {
                $done["$t.$c"] = 'refused: ' . substr($e->getMessage(), 0, 160);
            }
        }
    }
    return $done;
}

/** A repair is tried at most once a minute, so a server that refuses does not slow every request. */
function sx_schema_retry_due(): bool
{
    $mark = sys_get_temp_dir() . '/sx-schema-retry-' . substr(hash('sha256', __DIR__), 0, 12);
    $last = (int) @filemtime($mark);
    if ($last > 0 && time() - $last < 60) {
        return false;
    }
    @touch($mark);
    return true;
}
