<?php
declare(strict_types=1);

/* Is this person, or this document, really from Spectranox? Public.
     POST {what:'employee', emp_no, name}   both must match; which one was wrong is never said
     POST {what:'document', code}           the code printed on the document
     POST {what:'file', hash}               SHA-256 of a file, worked out in the visitor's browser
   -> { found:false } or { found:true, employee|document:{...} }
   Only what a company needs: no phone, address, salary or reason for leaving. */

require_once __DIR__ . '/_guard.php';
guard_cors(['POST']);
header('Cache-Control: no-store, private');

/** The words of a name, small letters, no dots or commas. */
function vf_words(string $name): array
{
    return array_values(array_unique(preg_split('/[^\p{L}\p{M}\p{N}]+/u', mb_strtolower($name), -1, PREG_SPLIT_NO_EMPTY) ?: []));
}

/** Every typed word is in the name on record, and at least two when it has two. */
function vf_same_person(string $typed, string $record): bool
{
    $t = vf_words($typed);
    $r = vf_words($record);
    return $t && $r && !array_diff($t, $r) && count($t) >= min(2, count($r));
}

try {
    $pdo = require __DIR__ . '/connection.php';
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        guard_fail(405, 'Method not allowed.');
    }
    $in   = guard_body();
    $get  = static fn (string $k, int $max) => trim(guard_str(is_scalar($in[$k] ?? null) ? (string) $in[$k] : '', $max));
    $what = $get('what', 12);
    guard_rate_limit($pdo, 'verify', 20, 600);

    $out = null;
    if ($what === 'employee') {
        $ref  = strtoupper($get('emp_no', 24));
        $name = $get('name', 120);
        if ($ref === '' || $name === '') {
            guard_fail(422, 'Please enter the employee ID and the full name.');
        }
        $st = $pdo->prepare('SELECT * FROM staff_record WHERE emp_no = :e AND shown = 1');
        $st->execute([':e' => $ref]);
        $r = $st->fetch(PDO::FETCH_ASSOC);
        if ($r && vf_same_person($name, (string) $r['name'])) {
            $left = $r['left_on'] !== null && $r['left_on'] < date('Y-m-d');
            $out  = ['employee' => ['name' => $r['name'], 'emp_no' => $r['emp_no'], 'role' => $r['role_title'], 'department' => $r['department'], 'kind' => $r['kind'],
                'joined_on' => $r['joined_on'], 'left_on' => $left ? $r['left_on'] : null, 'working' => !$left && $r['joined_on'] <= date('Y-m-d')]];
        }
    } elseif ($what === 'document' || $what === 'file') {
        if ($what === 'document') {
            // Typed by hand: spaces, dashes and small letters do not matter.
            $raw = strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', $get('code', 60)));
            $raw = str_starts_with($raw, 'SPX') ? substr($raw, 3) : $raw;
            if ($raw === '') {
                guard_fail(422, 'Please enter the code printed on the document.');
            }
            $ref = 'SPX-' . implode('-', str_split(substr($raw, 0, 16), 4));
        } else {
            $ref = strtolower($get('hash', 64));
            if (!preg_match('/^[0-9a-f]{64}$/', $ref)) {
                guard_fail(422, 'This file could not be read.');
            }
        }
        $st = $pdo->prepare('SELECT * FROM issued_document WHERE ' . ($what === 'file' ? 'file_hash' : 'code') . ' = :r');
        $st->execute([':r' => $ref]);
        $r = $st->fetch(PDO::FETCH_ASSOC);
        if ($r) {
            $state = $r['withdrawn_at'] !== null ? 'withdrawn' : ($r['valid_until'] !== null && $r['valid_until'] < date('Y-m-d') ? 'expired' : 'valid');
            $out   = ['document' => ['code' => $r['code'], 'kind' => $r['kind'], 'title' => $r['title'], 'person' => $r['person'], 'issued_on' => $r['issued_on'],
                'valid_until' => $r['valid_until'], 'state' => $state, 'withdrawn_on' => $r['withdrawn_at'] !== null ? substr((string) $r['withdrawn_at'], 0, 10) : null, 'file' => $what === 'file']];
            $ref   = $r['code'];
        }
    } else {
        guard_fail(400, 'What should be checked?');
    }

    $pdo->prepare('INSERT INTO verify_check (at, kind, ref, found, ip) VALUES (NOW(), :k, :r, :f, :i)')
        ->execute([':k' => $what, ':r' => mb_substr($ref, 0, 80), ':f' => $out ? 1 : 0, ':i' => guard_ip_key(guard_client_ip())]);
    guard_ok(['found' => $out !== null] + ($out ?? []));
} catch (Throwable $e) {
    guard_fail(500, 'The check did not work. Please try again.', $e);
}
