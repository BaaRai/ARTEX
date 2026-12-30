<?php
declare(strict_types=1);

/* Verification, the team's side (portal, Verification). Privilege "verification".
     GET  ?view=staff|documents|checks &q= &page=   -> { rows, more, counts }
     GET  ?view=people                              -> { people }, for the document form
     POST {action:'save_staff', id?, emp_no, name, role_title, department, kind, joined_on, left_on, shown}
     POST {action:'remove_staff', id}
     POST {action:'save_document', id?, kind, title, person, emp_no, issued_on, valid_until, file_hash?}   file_hash '' removes it
     POST {action:'withdraw', id, note} | {action:'restore', id} | {action:'remove_document', id}
   verify.php is what companies ask. */

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);
header('Cache-Control: no-store, private');

/** YYYY-MM-DD, null when empty, false when it is not a real date. */
function va_date($raw)
{
    $t = trim(guard_str(is_scalar($raw) ? (string) $raw : '', 12));
    if ($t === '') {
        return null;
    }
    $d = DateTime::createFromFormat('!Y-m-d', $t);
    return $d && $d->format('Y-m-d') === $t && $t >= '1990-01-01' && $t <= '2100-12-31' ? $t : false;
}

/** SPX-XXXX-XXXX-XXXX without letters that look alike: 31^12, not guessable. */
function va_code(): string
{
    $abc = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
    $c   = '';
    for ($i = 0; $i < 12; $i++) {
        $c .= $abc[random_int(0, 30)];
    }
    return 'SPX-' . implode('-', str_split($c, 4));
}

try {
    $pdo = require __DIR__ . '/connection.php';
    $me  = guard_require_privilege($pdo, 'verification');
    $by  = (string) ($me['email'] ?? '');

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
        $view = guard_str(is_scalar($_GET['view'] ?? null) ? (string) $_GET['view'] : 'staff', 12);
        if ($view === 'people') {
            guard_ok(['people' => $pdo->query('SELECT emp_no, name FROM staff_record ORDER BY name LIMIT 2000')->fetchAll(PDO::FETCH_ASSOC)]);
        }
        $lists = [
            'staff'     => ['staff_record', ['name', 'emp_no', 'role_title', 'department'], '(left_on IS NOT NULL AND left_on < CURDATE()), name, id'],
            'documents' => ['issued_document', ['person', 'code', 'kind', 'title', 'emp_no'], 'id DESC'],
            'checks'    => ['verify_check', ['ref', 'ip'], 'id DESC'],
        ];
        [$table, $cols, $order] = $lists[$view] ?? guard_fail(400, 'Unknown list.');
        $q    = trim(guard_str(is_scalar($_GET['q'] ?? null) ? (string) $_GET['q'] : '', 80));
        $page = max(0, min(10000, (int) ($_GET['page'] ?? 0)));
        $bind = [];
        $or   = [];
        foreach ($q === '' ? [] : $cols as $i => $c) {
            $or[]          = "$c LIKE :q$i";
            $bind[":q$i"] = '%' . addcslashes($q, '%_\\') . '%';
        }
        $st = $pdo->prepare("SELECT * FROM $table" . ($or ? ' WHERE ' . implode(' OR ', $or) : '') . " ORDER BY $order LIMIT 31 OFFSET " . $page * 30);
        $st->execute($bind);
        $rows = $st->fetchAll(PDO::FETCH_ASSOC);
        $n    = static fn (string $sql) => (int) $pdo->query($sql)->fetchColumn();
        guard_ok(['rows' => array_slice($rows, 0, 30), 'more' => count($rows) > 30, 'today' => date('Y-m-d'), 'counts' => [
            'staff' => $n('SELECT COUNT(*) FROM staff_record'), 'documents' => $n('SELECT COUNT(*) FROM issued_document'), 'checks' => $n('SELECT COUNT(*) FROM verify_check'),
        ]]);
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        guard_fail(405, 'Method not allowed.');
    }

    $in  = guard_body();
    $get = static fn (string $k, int $max) => trim((string) preg_replace('/\s+/u', ' ', guard_str(is_scalar($in[$k] ?? null) ? (string) $in[$k] : '', $max)));
    $id  = (int) (is_scalar($in['id'] ?? null) ? $in['id'] : 0);
    $row = static function (string $table) use ($pdo, $id): array {
        $st = $pdo->prepare("SELECT * FROM $table WHERE id = :i");
        $st->execute([':i' => $id]);
        return $st->fetch(PDO::FETCH_ASSOC) ?: guard_fail(404, 'It is no longer there. Please refresh the page.');
    };
    $log = static fn (string $action, array $target, string $summary, string $level = 'info') => guard_log($pdo, $me, $action, ['category' => 'admin', 'level' => $level, 'target' => $target, 'summary' => $summary]);
    $run = static function (string $sql, array $p, string $twice) use ($pdo): void {
        try {
            $pdo->prepare($sql)->execute($p);
        } catch (PDOException $e) {
            ($e->errorInfo[1] ?? 0) === 1062 ? guard_fail(409, $twice) : throw $e;
        }
    };

    switch ($get('action', 20)) {
        case 'save_staff':
            $p = [':e' => strtoupper($get('emp_no', 24)), ':n' => $get('name', 120), ':r' => $get('role_title', 120), ':d' => $get('department', 80), ':k' => $get('kind', 40),
                ':j' => va_date($in['joined_on'] ?? ''), ':l' => va_date($in['left_on'] ?? ''), ':s' => empty($in['shown']) ? 0 : 1, ':b' => $by];
            if (!preg_match('/^[A-Z0-9][A-Z0-9\/_-]{1,23}$/', $p[':e'])) {
                guard_fail(422, 'The employee ID may have letters, numbers, dashes and slashes, 2 to 24 of them.');
            }
            if (mb_strlen($p[':n']) < 2 || $p[':r'] === '') {
                guard_fail(422, 'Please enter the full name and the role.');
            }
            if (!$p[':j'] || $p[':l'] === false) {
                guard_fail(422, 'Please enter the joining date, and a real leaving date or none.');
            }
            if ($p[':l'] !== null && $p[':l'] < $p[':j']) {
                guard_fail(422, 'The leaving date is before the joining date.');
            }
            if ($id) {
                $old = $row('staff_record');
                $run('UPDATE staff_record SET emp_no = :e, name = :n, role_title = :r, department = :d, kind = :k, joined_on = :j, left_on = :l, shown = :s, updated_by = :b, updated_at = NOW() WHERE id = :i', $p + [':i' => $id], 'Another employee already has this ID.');
                if ($old['emp_no'] !== $p[':e']) {
                    $pdo->prepare('UPDATE issued_document SET emp_no = :n WHERE emp_no = :o')->execute([':n' => $p[':e'], ':o' => $old['emp_no']]);
                }
            } else {
                $run('INSERT INTO staff_record (emp_no, name, role_title, department, kind, joined_on, left_on, shown, updated_by, created_at, updated_at) VALUES (:e, :n, :r, :d, :k, :j, :l, :s, :b, NOW(), NOW())', $p, 'Another employee already has this ID.');
            }
            $log($id ? 'verification.staff_changed' : 'verification.staff_added', ['staff', $p[':e']], ($id ? 'Changed' : 'Added') . ' the verification entry of ' . $p[':n'] . ' (' . $p[':e'] . ')');
            guard_ok(['message' => $id ? 'Saved.' : 'Employee added.']);

        case 'remove_staff':
            $r = $row('staff_record');
            $pdo->prepare('DELETE FROM staff_record WHERE id = :i')->execute([':i' => $id]);
            $log('verification.staff_removed', ['staff', $r['emp_no']], 'Removed the verification entry of ' . $r['name'] . ' (' . $r['emp_no'] . ')', 'warning');
            guard_ok(['message' => 'Employee removed.']);

        case 'save_document':
            $old = $id ? $row('issued_document') : null;
            $p   = [':k' => $get('kind', 60), ':t' => $get('title', 160), ':p' => $get('person', 120), ':e' => strtoupper($get('emp_no', 24)),
                ':o' => va_date($in['issued_on'] ?? ''), ':v' => va_date($in['valid_until'] ?? ''), ':b' => $by,
                ':h' => array_key_exists('file_hash', $in) ? (strtolower($get('file_hash', 64)) ?: null) : ($old['file_hash'] ?? null)];
            if ($p[':k'] === '' || mb_strlen($p[':p']) < 2) {
                guard_fail(422, 'Please choose the kind of document and enter who it is for.');
            }
            if (!$p[':o'] || $p[':v'] === false || ($p[':v'] !== null && $p[':v'] < $p[':o'])) {
                guard_fail(422, 'Please enter the issue date, and an end date after it or none.');
            }
            if ($p[':h'] !== null && !preg_match('/^[0-9a-f]{64}$/', $p[':h'])) {
                guard_fail(422, 'The file could not be read. Please choose it again.');
            }
            $twice = 'This exact file is already registered for another document.';
            if ($old) {
                $code = $old['code'];
                $run('UPDATE issued_document SET kind = :k, title = :t, person = :p, emp_no = :e, issued_on = :o, valid_until = :v, file_hash = :h, updated_by = :b, updated_at = NOW() WHERE id = :i', $p + [':i' => $id], $twice);
            } else {
                $code = va_code();
                $run('INSERT INTO issued_document (code, kind, title, person, emp_no, issued_on, valid_until, file_hash, updated_by, created_at, updated_at) VALUES (:c, :k, :t, :p, :e, :o, :v, :h, :b, NOW(), NOW())', $p + [':c' => $code], $twice);
                $id = (int) $pdo->lastInsertId();
            }
            $log($old ? 'verification.document_changed' : 'verification.document_added', ['document', $code], ($old ? 'Changed' : 'Registered') . ' ' . $p[':k'] . ' for ' . $p[':p'] . ' (' . $code . ')');
            guard_ok(['message' => $old ? 'Saved.' : 'Document registered.', 'id' => $id, 'code' => $code]);

        case 'withdraw':
        case 'restore':
            $r    = $row('issued_document');
            $off  = $get('action', 20) === 'withdraw';
            $note = $off ? $get('note', 300) : '';
            $pdo->prepare('UPDATE issued_document SET withdrawn_at = ' . ($off ? 'COALESCE(withdrawn_at, NOW())' : 'NULL') . ', withdrawn_note = :n, updated_by = :b, updated_at = NOW() WHERE id = :i')->execute([':n' => $note, ':b' => $by, ':i' => $id]);
            $log($off ? 'verification.document_withdrawn' : 'verification.document_restored', ['document', $r['code']], ($off ? 'Withdrew ' : 'Restored ') . $r['kind'] . ' of ' . $r['person'] . ' (' . $r['code'] . ')', 'warning');
            guard_ok(['message' => $off ? 'Withdrawn. Companies now see that it is not valid.' : 'Valid again.']);

        case 'remove_document':
            $r = $row('issued_document');
            $pdo->prepare('DELETE FROM issued_document WHERE id = :i')->execute([':i' => $id]);
            $log('verification.document_removed', ['document', $r['code']], 'Removed ' . $r['kind'] . ' of ' . $r['person'] . ' (' . $r['code'] . ')', 'warning');
            guard_ok(['message' => 'Document removed.']);
    }
    guard_fail(400, 'Unknown action.');
} catch (Throwable $e) {
    guard_fail(500, 'That did not work. Please try again.', $e);
}
