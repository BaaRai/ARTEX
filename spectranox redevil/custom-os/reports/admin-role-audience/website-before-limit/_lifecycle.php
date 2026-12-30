<?php
/**
 * Spectranox — project lifecycle helpers.
 *
 * Shared by the client and admin endpoints so both sides move a project
 * through the same states, write the same event log, and compute money the
 * same way. Anything that changes a project's state should go through here
 * rather than issuing its own UPDATE.
 */

declare(strict_types=1);

/* Include only. api/.htaccess used to refuse direct requests to this file, but
   the live host (Hostinger hws) does not read .htaccess, so refuse them here. */
if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}


/* --------------------------------------------------------------------------
   Status model

   The order matters: it is what the progress bar and the "can this transition
   happen" check are both derived from.
-------------------------------------------------------------------------- */
const LC_STAGES = [
    'pending'             => ['label' => 'Quote requested',   'step' => 1],
    'quoted'              => ['label' => 'Quote sent',        'step' => 2],
    'quote_declined'      => ['label' => 'Quote declined',    'step' => 2],
    'accepted'            => ['label' => 'Quote accepted',    'step' => 3],
    'payment_submitted'   => ['label' => 'Payment submitted', 'step' => 4],
    'payment_verified'    => ['label' => 'Payment verified',  'step' => 5],
    'agreement_submitted' => ['label' => 'Agreement signed',  'step' => 6],
    'on_track'            => ['label' => 'In build',          'step' => 7],
    'at_risk'             => ['label' => 'At risk',           'step' => 7],
    'live'                => ['label' => 'Live',              'step' => 8],
    'completed'           => ['label' => 'Delivered',         'step' => 9],
    'maintenance'         => ['label' => 'In maintenance',    'step' => 10],
    'cancelled'           => ['label' => 'Cancelled',         'step' => 0],
];

function lc_stage_label(string $status): string
{
    return LC_STAGES[$status]['label'] ?? ucfirst(str_replace('_', ' ', $status));
}

function lc_progress(string $status): int
{
    $step = LC_STAGES[$status]['step'] ?? 0;
    $max  = 10;
    return (int) round(($step / $max) * 100);
}

/* --------------------------------------------------------------------------
   Money

   Stored and computed in paise. Formatting happens at the edge; arithmetic
   never touches a float.
-------------------------------------------------------------------------- */
function lc_to_paise($rupees): int
{
    return (int) round(((float) $rupees) * 100);
}

function lc_totals(array $items, float $taxPercent): array
{
    $subtotal = 0;
    foreach ($items as $it) {
        $subtotal += (int) $it['amount_paise'];
    }
    $tax = (int) round($subtotal * ($taxPercent / 100));
    return ['subtotal_paise' => $subtotal, 'tax_paise' => $tax, 'total_paise' => $subtotal + $tax];
}

/* --------------------------------------------------------------------------
   Event log

   Append only. Every state change writes one, so the timeline on both sides
   is the same list read from the same table.
-------------------------------------------------------------------------- */
function lc_log(
    PDO $pdo,
    int $projectId,
    array $actor,
    string $type,
    string $summary,
    array $meta = [],
    bool $visibleToClient = true
): void {
    try {
        $st = $pdo->prepare(
            "INSERT INTO project_event
                (project_id, actor_email, actor_name, actor_role, type, summary, meta, visible_to_client)
             VALUES (:p, :em, :nm, :ro, :ty, :su, :me, :vis)"
        );
        $st->execute([
            ':p'   => $projectId,
            ':em'  => $actor['email'] ?? null,
            ':nm'  => $actor['name'] ?? null,
            ':ro'  => $actor['role'] ?? null,
            ':ty'  => $type,
            ':su'  => mb_substr($summary, 0, 255),
            ':me'  => $meta ? json_encode($meta) : null,
            ':vis' => $visibleToClient ? 1 : 0,
        ]);
    } catch (Throwable $e) {
        // A failed log line must not roll back the thing it was describing,
        // but it must be visible in the server log.
        error_log('[spectranox] event log failed for project ' . $projectId . ': ' . $e->getMessage());
    }
}

/**
 * Move a project to a new status and record it. Returns false without
 * touching anything if the status is not one the model knows.
 */
function lc_set_status(PDO $pdo, int $projectId, string $status, array $actor, string $note = ''): bool
{
    if (!isset(LC_STAGES[$status])) {
        return false;
    }
    $cur = $pdo->prepare("SELECT status FROM portal_projects WHERE id = :id");
    $cur->execute([':id' => $projectId]);
    $from = (string) ($cur->fetchColumn() ?: '');

    if ($from === $status) {
        return true;
    }

    $pdo->prepare("UPDATE portal_projects SET status = :s WHERE id = :id")
        ->execute([':s' => $status, ':id' => $projectId]);

    if (in_array($status, ['completed', 'cancelled'], true)) {
        $pdo->prepare("UPDATE portal_projects SET closed_at = CURRENT_TIMESTAMP WHERE id = :id AND closed_at IS NULL")
            ->execute([':id' => $projectId]);
    }

    lc_log(
        $pdo,
        $projectId,
        $actor,
        'status',
        ($from !== '' ? lc_stage_label($from) . ' → ' : '') . lc_stage_label($status) . ($note !== '' ? ' · ' . $note : ''),
        ['from' => $from, 'to' => $status]
    );
    return true;
}

/* --------------------------------------------------------------------------
   Ownership

   Every endpoint that touches a project calls this. A client only ever sees
   their own; staff see any. Returns null when the caller may not.
-------------------------------------------------------------------------- */
function lc_project_for(PDO $pdo, int $projectId, array $user): ?array
{
    $st = $pdo->prepare("SELECT * FROM portal_projects WHERE id = :id LIMIT 1");
    $st->execute([':id' => $projectId]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        return null;
    }
    $isStaff = guard_can($user, 'projects');
    if (!$isStaff && strcasecmp((string) $row['user_email'], (string) $user['email']) !== 0) {
        return null;
    }
    return $row;
}

function lc_is_staff(array $user): bool
{
    return guard_can($user, 'projects');
}

/* --------------------------------------------------------------------------
   Reads
-------------------------------------------------------------------------- */
function lc_quote_with_items(PDO $pdo, int $quoteId): ?array
{
    $st = $pdo->prepare("SELECT * FROM project_quote WHERE id = :id");
    $st->execute([':id' => $quoteId]);
    $q = $st->fetch(PDO::FETCH_ASSOC);
    if (!$q) {
        return null;
    }
    $it = $pdo->prepare("SELECT * FROM project_quote_item WHERE quote_id = :id ORDER BY sort_order ASC, id ASC");
    $it->execute([':id' => $quoteId]);
    $q['items'] = $it->fetchAll(PDO::FETCH_ASSOC);
    return $q;
}

/** Next invoice number, sequential per calendar year: INV-2026-0001. */
function lc_next_invoice_number(PDO $pdo): string
{
    $year   = date('Y');
    $prefix = 'INV-' . $year . '-';
    $st = $pdo->prepare("SELECT number FROM project_invoice WHERE number LIKE :p ORDER BY id DESC LIMIT 1");
    $st->execute([':p' => $prefix . '%']);
    $last = (string) ($st->fetchColumn() ?: '');
    $n = $last !== '' ? ((int) substr($last, strlen($prefix))) + 1 : 1;
    return $prefix . str_pad((string) $n, 4, '0', STR_PAD_LEFT);
}

/* --------------------------------------------------------------------------
   Project files (2026-12-11)

   Files added to a project after the quote request, by the team or the
   client, live in project_file. Every upload goes through the guard helpers:
   extension whitelist, size limit, a content check on the bytes, and a stored
   name generated here, never the one the browser sent.
-------------------------------------------------------------------------- */
const LC_FILE_MAX = 10 * 1024 * 1024;

/**
 * Store one uploaded file from $_FILES[$key] in api/uploads/. Stops the
 * request with 422 (nothing sent), 413 (too large) or 415 (wrong type or
 * content) when it cannot be stored. Returns path, original name and size.
 */
function lc_store_upload(string $key, array $allowedExt, string $prefix): array
{
    $file = $_FILES[$key] ?? null;
    if (!is_array($file) || is_array($file['name'] ?? null) || (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
        guard_fail(422, 'Attach the file first.');
    }
    guard_upload_require($file, $allowedExt, LC_FILE_MAX);

    /* Client documents go to the private folder under a random name and are
       read through file.php (2026-12-11). $prefix is no longer part of the
       name: a guessable name is what made the old files public. */
    global $pdo;
    $rel = guard_private_dir($pdo);
    $dir = __DIR__ . '/' . $rel . '/';
    $original = substr(basename(str_replace('\\', '/', (string) $file['name'])), 0, 190);
    $name = guard_private_name($original, $allowedExt);
    if ($name === null) {
        guard_upload_refuse($original, $allowedExt);
    }
    if (!move_uploaded_file((string) $file['tmp_name'], $dir . $name)) {
        guard_fail(500, 'The file could not be saved. Please try again.');
    }
    return [
        'path' => 'api/' . $rel . '/' . $name,
        'name' => $original,
        'size' => (int) @filesize($dir . $name),
    ];
}

/** Files added to the given projects, newest first. */
/** Project history without the places where private files lie. */
function lc_clean_events(array $events): array
{
    foreach ($events as &$e) {
        if (is_string($e['meta'] ?? null)) {
            $e['meta'] = preg_replace('#[^"]*uploads(?:\\\\)?/private-[^"/\\\\]*(?:\\\\)?/#', '', $e['meta']);
        }
    }
    return $events;
}

function lc_files_for(PDO $pdo, array $projectIds, ?array $user = null): array
{
    $ids = array_values(array_unique(array_map('intval', $projectIds)));
    if (!$ids) {
        return [];
    }
    $in = implode(',', array_fill(0, count($ids), '?'));
    $st = $pdo->prepare(
        "SELECT id, project_id, path, original_name, label, size_bytes, uploaded_by, uploader_name, created_at
         FROM project_file WHERE project_id IN ($in) ORDER BY created_at DESC, id DESC"
    );
    $st->execute($ids);
    $rows = $st->fetchAll(PDO::FETCH_ASSOC);
    if ($user !== null) {
        // Signed file.php link next to the stored path (2026-12-11).
        foreach ($rows as &$r) {
            $r['url'] = guard_file_url($pdo, $user, 'project_file', (int) $r['id']);
            $r['path'] = guard_hide_path($r['path']);
        }
        unset($r);
    }
    return $rows;
}
