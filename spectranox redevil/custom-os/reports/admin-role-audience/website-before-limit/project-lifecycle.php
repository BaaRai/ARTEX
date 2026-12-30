<?php
/**
 * Spectranox — project lifecycle.
 *
 * One endpoint for the whole engagement record, used by both the client
 * portal and the admin screens. Which actions are permitted is decided by the
 * caller's role, never by the request.
 *
 * GET  ?project_id=N              full record: project, quotes, milestones,
 *                                 change requests, invoices, event timeline
 * GET  ?list=1                    projects visible to the caller
 * GET  ?overview=1                projects + quotes, milestones, changes,
 *                                 invoices, files and the last 100 events
 *                                 across every project visible to the caller
 *
 * POST action=…
 *   Client:  accept_quote, decline_quote, raise_change, submit_payment_ref,
 *            decide_change (change_id, decision approve|reject, optional note;
 *            only while the change is 'quoted')
 *   Both:    add_file (multipart: project_id, file, optional label)
 *   Staff:   save_quote, send_quote, set_status, save_milestones,
 *            respond_change, create_invoice, mark_invoice_paid, void_invoice,
 *            share_agreement (multipart: project_id, agreement, optional message)
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

$pdo = require __DIR__ . '/connection.php';
require_once __DIR__ . '/_lifecycle.php';

$user    = guard_require_session($pdo);
$isStaff = lc_is_staff($user);
$actor   = ['email' => $user['email'], 'name' => $user['name'], 'role' => $user['role']];

// ============================================================== GET =========
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET') {
    try {
        /* Everything the portal's cross-project screens need in one request:
           a client gets their own projects only, staff get all. Drafts and
           staff-only events are left out for a client exactly as in the
           single-project record below. */
        if (isset($_GET['overview'])) {
            if ($isStaff) {
                $rows = $pdo->query(
                    "SELECT p.*, u.name AS client_name
                     FROM portal_projects p
                     LEFT JOIN users u ON u.email = p.user_email
                     ORDER BY p.created_at DESC, p.id DESC"
                )->fetchAll(PDO::FETCH_ASSOC);
            } else {
                $st = $pdo->prepare(
                    "SELECT * FROM portal_projects WHERE user_email = :em ORDER BY created_at DESC, id DESC"
                );
                $st->execute([':em' => $user['email']]);
                $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            }
            foreach ($rows as &$r) {
                $r['stage_label'] = lc_stage_label((string) $r['status']);
                $r['progress']    = lc_progress((string) $r['status']);
                $r = guard_project_file_urls($pdo, $user, $r);
            }
            unset($r);

            $ids = array_map(static fn ($r) => (int) $r['id'], $rows);
            $out = ['quotes' => [], 'milestones' => [], 'changes' => [], 'invoices' => [], 'events' => [], 'files' => []];
            if ($ids) {
                $in = implode(',', $ids); // integers from the database, cast above
                $hideDraft = $isStaff ? '' : " AND status <> 'draft'";

                $quotes = $pdo->query("SELECT * FROM project_quote WHERE project_id IN ($in)$hideDraft ORDER BY project_id, version DESC, id DESC")
                    ->fetchAll(PDO::FETCH_ASSOC);
                $itemsBy = [];
                if ($quotes) {
                    $qin = implode(',', array_map(static fn ($q) => (int) $q['id'], $quotes));
                    foreach ($pdo->query("SELECT * FROM project_quote_item WHERE quote_id IN ($qin) ORDER BY sort_order ASC, id ASC")
                                 ->fetchAll(PDO::FETCH_ASSOC) as $it) {
                        $itemsBy[(int) $it['quote_id']][] = $it;
                    }
                }
                foreach ($quotes as &$q) {
                    $q['items'] = $itemsBy[(int) $q['id']] ?? [];
                }
                unset($q);
                $out['quotes'] = $quotes;

                $out['milestones'] = $pdo->query("SELECT * FROM project_milestone WHERE project_id IN ($in) ORDER BY project_id, sort_order ASC, id ASC")
                    ->fetchAll(PDO::FETCH_ASSOC);
                $out['changes'] = $pdo->query("SELECT * FROM project_change_request WHERE project_id IN ($in) ORDER BY created_at DESC, id DESC")
                    ->fetchAll(PDO::FETCH_ASSOC);
                $out['invoices'] = $pdo->query("SELECT * FROM project_invoice WHERE project_id IN ($in)$hideDraft ORDER BY created_at DESC, id DESC")
                    ->fetchAll(PDO::FETCH_ASSOC);
                $out['events'] = $pdo->query(
                    "SELECT e.*, p.project_name FROM project_event e JOIN portal_projects p ON p.id = e.project_id
                     WHERE e.project_id IN ($in)" . ($isStaff ? '' : ' AND e.visible_to_client = 1')
                    . " ORDER BY e.created_at DESC, e.id DESC LIMIT 100"
                )->fetchAll(PDO::FETCH_ASSOC);
                $out['events'] = lc_clean_events($out['events']);
                $out['files'] = lc_files_for($pdo, $ids, $user);
            }
            guard_ok(['is_staff' => $isStaff, 'projects' => $rows] + $out);
        }

        if (isset($_GET['list'])) {
            if ($isStaff) {
                $st = $pdo->query(
                    "SELECT p.*, u.name AS client_name
                     FROM portal_projects p
                     LEFT JOIN users u ON u.email = p.user_email
                     ORDER BY p.created_at DESC, p.id DESC"
                );
                $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            } else {
                $st = $pdo->prepare(
                    "SELECT * FROM portal_projects WHERE user_email = :em ORDER BY created_at DESC, id DESC"
                );
                $st->execute([':em' => $user['email']]);
                $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            }
            foreach ($rows as &$r) {
                $r['stage_label'] = lc_stage_label((string) $r['status']);
                $r['progress']    = lc_progress((string) $r['status']);
                $r = guard_project_file_urls($pdo, $user, $r);
            }
            unset($r);
            guard_ok(['projects' => $rows]);
        }

        $projectId = (int) ($_GET['project_id'] ?? 0);
        $project = lc_project_for($pdo, $projectId, $user);
        if (!$project) {
            guard_fail(404, 'That project could not be found.');
        }

        $project['stage_label'] = lc_stage_label((string) $project['status']);
        $project['progress']    = lc_progress((string) $project['status']);
        $project = guard_project_file_urls($pdo, $user, $project);

        // Quotes. A client never sees one still in draft.
        $qSql = "SELECT * FROM project_quote WHERE project_id = :p"
              . ($isStaff ? '' : " AND status <> 'draft'")
              . " ORDER BY version DESC, id DESC";
        $qs = $pdo->prepare($qSql);
        $qs->execute([':p' => $projectId]);
        $quotes = $qs->fetchAll(PDO::FETCH_ASSOC);
        foreach ($quotes as &$q) {
            $it = $pdo->prepare("SELECT * FROM project_quote_item WHERE quote_id = :id ORDER BY sort_order ASC, id ASC");
            $it->execute([':id' => (int) $q['id']]);
            $q['items'] = $it->fetchAll(PDO::FETCH_ASSOC);
        }
        unset($q);

        $ms = $pdo->prepare("SELECT * FROM project_milestone WHERE project_id = :p ORDER BY sort_order ASC, id ASC");
        $ms->execute([':p' => $projectId]);

        $cr = $pdo->prepare("SELECT * FROM project_change_request WHERE project_id = :p ORDER BY created_at DESC, id DESC");
        $cr->execute([':p' => $projectId]);

        // Drafts are staff-only; a client sees an invoice once it is issued.
        $iSql = "SELECT * FROM project_invoice WHERE project_id = :p"
              . ($isStaff ? '' : " AND status <> 'draft'")
              . " ORDER BY created_at DESC, id DESC";
        $iv = $pdo->prepare($iSql);
        $iv->execute([':p' => $projectId]);

        $evSql = "SELECT * FROM project_event WHERE project_id = :p"
               . ($isStaff ? '' : ' AND visible_to_client = 1')
               . " ORDER BY created_at DESC, id DESC LIMIT 200";
        $ev = $pdo->prepare($evSql);
        $ev->execute([':p' => $projectId]);

        guard_ok([
            'project'    => $project,
            'quotes'     => $quotes,
            'milestones' => $ms->fetchAll(PDO::FETCH_ASSOC),
            'changes'    => $cr->fetchAll(PDO::FETCH_ASSOC),
            'invoices'   => $iv->fetchAll(PDO::FETCH_ASSOC),
            'events'     => lc_clean_events($ev->fetchAll(PDO::FETCH_ASSOC)),
            'files'      => lc_files_for($pdo, [$projectId], $user),
            'is_staff'   => $isStaff,
        ]);
    } catch (Throwable $e) {
        guard_fail(500, 'Could not load this project.', $e);
    }
}

// ============================================================= POST =========
$body      = guard_body();
$action    = guard_str($body['action'] ?? '', 40);
$projectId = (int) ($body['project_id'] ?? 0);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}

$project = lc_project_for($pdo, $projectId, $user);
if (!$project) {
    guard_fail(404, 'That project could not be found.');
}

guard_rate_limit($pdo, 'lifecycle-write', 60, 60);

/** A real calendar date as Y-m-d, or null. Anything else used to reach MySQL and fail the request. */
function lc_date_or_null($v): ?string
{
    $v = trim((string) ($v ?? ''));
    if ($v === '') {
        return null;
    }
    $d = DateTime::createFromFormat('!Y-m-d', $v);
    return ($d && $d->format('Y-m-d') === $v) ? $v : null;
}

/** Tax between 0 and 100 percent; a negative or 1000% tax was accepted before. */
function lc_tax($v): float
{
    $t = is_numeric($v) ? (float) $v : 18.0;
    return max(0.0, min(100.0, round($t, 2)));
}

/** One activity-log line for a lifecycle action. */
$plog = static function (string $action, string $summary, array $meta = [], string $level = 'info') use ($pdo, $user, $projectId, $project): void {
    guard_log($pdo, $user, $action, [
        'category' => 'project',
        'level'    => $level,
        'target'   => ['project', $projectId],
        'summary'  => $summary . ' — project #' . $projectId . ' (' . ($project['project_name'] ?? '') . ')',
        'meta'     => $meta,
    ]);
};

foreach (['valid_until', 'due_date'] as $dateField) {
    if (isset($body[$dateField]) && trim((string) $body[$dateField]) !== '' && lc_date_or_null($body[$dateField]) === null) {
        guard_fail(422, 'Dates must be real dates in the form YYYY-MM-DD.');
    }
}

/** Actions only staff may take. */
$STAFF_ONLY = [
    'save_quote', 'send_quote', 'set_status', 'save_milestones',
    'respond_change', 'create_invoice', 'mark_invoice_paid', 'void_invoice',
    'share_agreement',
];
if (in_array($action, $STAFF_ONLY, true) && !$isStaff) {
    guard_log($pdo, $user, 'access_denied', [
        'category' => 'security', 'level' => 'warning', 'target' => ['project', $projectId],
        'summary'  => 'Client tried a staff-only project action (' . $action . ')',
    ]);
    guard_fail(403, 'You do not have access to this.');
}

try {
    switch ($action) {

        /* ---------------------------------------------------- staff: quote */
        case 'save_quote': {
            $items = is_array($body['items'] ?? null) ? $body['items'] : [];
            if (!$items) {
                guard_fail(422, 'A quote needs at least one deliverable.');
            }

            $tax  = lc_tax($body['tax_percent'] ?? 18);
            $rows = [];
            foreach ($items as $i => $raw) {
                // Checked first: a non-array row used to reach $raw['title'] and fail the request with a 500.
                if (!is_array($raw)) {
                    continue;
                }
                $title = guard_str($raw['title'] ?? '', 190);
                if ($title === '') {
                    continue;
                }
                $qty  = max(0.0, min(100000.0, (float) ($raw['qty'] ?? 1)));
                $unit = max(0, lc_to_paise($raw['unit'] ?? 0));
                $rows[] = [
                    'title'        => $title,
                    'detail'       => guard_str($raw['detail'] ?? '', 2000),
                    'qty'          => $qty,
                    'unit_paise'   => $unit,
                    'amount_paise' => (int) round($qty * $unit),
                    'sort_order'   => $i,
                ];
            }
            if (!$rows) {
                guard_fail(422, 'A quote needs at least one deliverable with a title.');
            }
            $t = lc_totals($rows, $tax);

            // Editing an unsent draft replaces it; otherwise a new version is
            // raised, so a quote the client has already seen is never rewritten.
            $existingId = (int) ($body['quote_id'] ?? 0);
            $pdo->beginTransaction();

            if ($existingId > 0) {
                $chk = $pdo->prepare("SELECT status FROM project_quote WHERE id = :id AND project_id = :p");
                $chk->execute([':id' => $existingId, ':p' => $projectId]);
                if (($chk->fetchColumn() ?: '') !== 'draft') {
                    $pdo->rollBack();
                    guard_fail(409, 'That quote has already been sent. Create a new version instead.');
                }
                $pdo->prepare("DELETE FROM project_quote_item WHERE quote_id = :id")->execute([':id' => $existingId]);
                $quoteId = $existingId;
                $pdo->prepare(
                    "UPDATE project_quote SET subtotal_paise=:s, tax_percent=:t, total_paise=:tot,
                            timeline_days=:d, starts_note=:sn, terms=:te, notes=:no, valid_until=:vu
                     WHERE id=:id"
                )->execute([
                    ':s' => $t['subtotal_paise'], ':t' => $tax, ':tot' => $t['total_paise'],
                    ':d' => (int) ($body['timeline_days'] ?? 0) ?: null,
                    ':sn' => guard_str($body['starts_note'] ?? '', 190),
                    ':te' => guard_str($body['terms'] ?? '', 8000),
                    ':no' => guard_str($body['notes'] ?? '', 4000),
                    ':vu' => lc_date_or_null($body['valid_until'] ?? ''),
                    ':id' => $quoteId,
                ]);
            } else {
                $v = (int) $pdo->query("SELECT COALESCE(MAX(version),0)+1 FROM project_quote WHERE project_id = " . $projectId)->fetchColumn();
                $pdo->prepare(
                    "INSERT INTO project_quote
                        (project_id, version, subtotal_paise, tax_percent, total_paise,
                         timeline_days, starts_note, terms, notes, valid_until, status, created_by)
                     VALUES (:p,:v,:s,:t,:tot,:d,:sn,:te,:no,:vu,'draft',:cb)"
                )->execute([
                    ':p' => $projectId, ':v' => $v,
                    ':s' => $t['subtotal_paise'], ':t' => $tax, ':tot' => $t['total_paise'],
                    ':d' => (int) ($body['timeline_days'] ?? 0) ?: null,
                    ':sn' => guard_str($body['starts_note'] ?? '', 190),
                    ':te' => guard_str($body['terms'] ?? '', 8000),
                    ':no' => guard_str($body['notes'] ?? '', 4000),
                    ':vu' => lc_date_or_null($body['valid_until'] ?? ''),
                    ':cb' => $user['email'],
                ]);
                $quoteId = (int) $pdo->lastInsertId();
            }

            $ins = $pdo->prepare(
                "INSERT INTO project_quote_item (quote_id,title,detail,qty,unit_paise,amount_paise,sort_order)
                 VALUES (:q,:t,:d,:qty,:u,:a,:so)"
            );
            foreach ($rows as $r) {
                $ins->execute([
                    ':q' => $quoteId, ':t' => $r['title'], ':d' => $r['detail'],
                    ':qty' => $r['qty'], ':u' => $r['unit_paise'],
                    ':a' => $r['amount_paise'], ':so' => $r['sort_order'],
                ]);
            }
            $pdo->commit();

            lc_log($pdo, $projectId, $actor, 'quote_draft', 'Quote draft saved', ['quote_id' => $quoteId], false);
            $plog('quote.save', 'Quote draft #' . $quoteId . ' saved, total ' . number_format($t['total_paise'] / 100, 2) . ' INR',
                ['quote_id' => $quoteId, 'items' => count($rows), 'total_paise' => $t['total_paise']]);
            guard_ok(['quote' => lc_quote_with_items($pdo, $quoteId)]);
        }

        case 'send_quote': {
            $quoteId = (int) ($body['quote_id'] ?? 0);
            $q = lc_quote_with_items($pdo, $quoteId);
            if (!$q || (int) $q['project_id'] !== $projectId) {
                guard_fail(404, 'Quote not found.');
            }
            /* Only a draft (or a re-send of the one already out) can be sent.
               Re-sending an accepted or declined quote used to reopen it and
               pull the project back to "Quote sent". */
            if (!in_array($q['status'], ['draft', 'sent'], true)) {
                guard_fail(409, 'That quote has already been answered. Create a new version instead.');
            }
            if (!$q['items']) {
                guard_fail(422, 'A quote needs at least one deliverable.');
            }
            // Any earlier quote still awaiting an answer is superseded.
            $pdo->prepare("UPDATE project_quote SET status='superseded' WHERE project_id=:p AND status='sent' AND id<>:id")
                ->execute([':p' => $projectId, ':id' => $quoteId]);
            $pdo->prepare("UPDATE project_quote SET status='sent', sent_at=CURRENT_TIMESTAMP WHERE id=:id")
                ->execute([':id' => $quoteId]);

            lc_set_status($pdo, $projectId, 'quoted', $actor);
            lc_log($pdo, $projectId, $actor, 'quote_sent',
                'Quote v' . $q['version'] . ' sent, ' . number_format($q['total_paise'] / 100, 2) . ' ' . $q['currency'],
                ['quote_id' => $quoteId]);
            $plog('quote.send', 'Quote v' . $q['version'] . ' sent to the client, ' . number_format($q['total_paise'] / 100, 2) . ' ' . $q['currency'],
                ['quote_id' => $quoteId]);
            guard_ok(['message' => 'Quote sent to the client.']);
        }

        /* --------------------------------------------------- client: quote */
        case 'accept_quote': {
            $quoteId = (int) ($body['quote_id'] ?? 0);
            $q = lc_quote_with_items($pdo, $quoteId);
            if ($isStaff && strcasecmp((string) $project['user_email'], (string) $user['email']) !== 0) {
                guard_fail(403, 'Only the client can accept a quote.');
            }
            if (!$q || (int) $q['project_id'] !== $projectId || $q['status'] !== 'sent') {
                guard_fail(409, 'That quote is no longer open for a decision.');
            }
            if (!empty($q['valid_until']) && substr((string) $q['valid_until'], 0, 10) < date('Y-m-d')) {
                guard_fail(409, 'This quote has ended. Ask us for a new one.');
            }
            /* Only a project waiting on a quote decision (send_quote sets
               'quoted'). A cancelled or closed project used to be dragged
               back to 'accepted' by an old open quote. */
            if ((string) $project['status'] !== 'quoted') {
                $plog('quote.accept_refused', 'Quote acceptance refused: project is ' . lc_stage_label((string) $project['status']),
                    ['quote_id' => $quoteId, 'status' => $project['status']]);
                guard_fail(409, 'This project is not waiting for a quote decision.');
            }
            $pdo->prepare("UPDATE project_quote SET status='accepted', responded_at=CURRENT_TIMESTAMP WHERE id=:id")
                ->execute([':id' => $quoteId]);
            $pdo->prepare("UPDATE portal_projects SET accepted_quote_id=:q WHERE id=:p")
                ->execute([':q' => $quoteId, ':p' => $projectId]);

            lc_set_status($pdo, $projectId, 'accepted', $actor);
            lc_log($pdo, $projectId, $actor, 'quote_accepted',
                'Quote v' . $q['version'] . ' accepted', ['quote_id' => $quoteId]);
            $plog('quote.accept', 'Quote v' . $q['version'] . ' accepted', ['quote_id' => $quoteId]);
            guard_ok(['message' => 'Quote accepted.']);
        }

        case 'decline_quote': {
            $quoteId = (int) ($body['quote_id'] ?? 0);
            $reason  = guard_str($body['reason'] ?? '', 2000);
            $q = lc_quote_with_items($pdo, $quoteId);
            if ($isStaff && strcasecmp((string) $project['user_email'], (string) $user['email']) !== 0) {
                guard_fail(403, 'Only the client can decline a quote.');
            }
            if (!$q || (int) $q['project_id'] !== $projectId || $q['status'] !== 'sent') {
                guard_fail(409, 'That quote is no longer open for a decision.');
            }
            if ((string) $project['status'] !== 'quoted') {
                guard_fail(409, 'This project is not waiting for a quote decision.');
            }
            $pdo->prepare("UPDATE project_quote SET status='declined', decline_reason=:r, responded_at=CURRENT_TIMESTAMP WHERE id=:id")
                ->execute([':r' => $reason, ':id' => $quoteId]);

            lc_set_status($pdo, $projectId, 'quote_declined', $actor);
            lc_log($pdo, $projectId, $actor, 'quote_declined',
                'Quote v' . $q['version'] . ' declined' . ($reason !== '' ? ': ' . mb_substr($reason, 0, 120) : ''),
                ['quote_id' => $quoteId]);
            $plog('quote.decline', 'Quote v' . $q['version'] . ' declined', ['quote_id' => $quoteId]);
            guard_ok(['message' => 'Quote declined. We will follow up.']);
        }

        /* ------------------------------------------------------- milestones */
        case 'save_milestones': {
            $list = is_array($body['milestones'] ?? null) ? $body['milestones'] : [];

            /* Rows that already exist are updated in place (by id), so a plan
               edit keeps each milestone's completed_at. Before, every save
               deleted and re-inserted the plan and every "Delivered on" date
               became the time of the edit. */
            $cur = $pdo->prepare("SELECT id, status, completed_at FROM project_milestone WHERE project_id = :p");
            $cur->execute([':p' => $projectId]);
            $existing = [];
            foreach ($cur->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $existing[(int) $row['id']] = $row;
            }

            // Validate the whole list before anything is written.
            $clean = [];
            foreach ($list as $m) {
                if (!is_array($m)) { continue; }
                $title = guard_str($m['title'] ?? '', 190);
                if ($title === '') { continue; }
                if (trim((string) ($m['due_date'] ?? '')) !== '' && lc_date_or_null($m['due_date']) === null) {
                    guard_fail(422, 'Milestone "' . $title . '" has a date that is not a real date (use YYYY-MM-DD).');
                }
                // A milestone sent without a status used to fail the whole save (NULL status).
                $status = (string) ($m['status'] ?? 'pending');
                if (!in_array($status, ['pending','in_progress','done','blocked'], true)) {
                    $status = 'pending';
                }
                $id = (int) ($m['id'] ?? 0);
                $clean[] = [
                    'id'     => isset($existing[$id]) ? $id : 0, // an id from another project is treated as new
                    'title'  => $title,
                    'detail' => guard_str($m['detail'] ?? '', 2000),
                    'due'    => lc_date_or_null($m['due_date'] ?? ''),
                    'status' => $status,
                ];
            }

            $pdo->beginTransaction();
            $ins = $pdo->prepare(
                "INSERT INTO project_milestone (project_id,title,detail,due_date,status,sort_order,completed_at)
                 VALUES (:p,:t,:d,:due,:s,:so,:ca)"
            );
            $upd = $pdo->prepare(
                "UPDATE project_milestone SET title=:t, detail=:d, due_date=:due, status=:s, sort_order=:so, completed_at=:ca
                 WHERE id=:id AND project_id=:p"
            );
            // The database clock, like every other timestamp here (PHP's zone can differ from MySQL's).
            $now  = (string) $pdo->query('SELECT NOW()')->fetchColumn();
            $kept = [];
            $i = 0;
            foreach ($clean as $m) {
                if ($m['id'] > 0 && !isset($kept[$m['id']])) {
                    $old = $existing[$m['id']];
                    // Done already: keep the original date. Newly done: now. Not done: none.
                    $ca = $m['status'] === 'done'
                        ? (($old['status'] === 'done' && $old['completed_at']) ? $old['completed_at'] : $now)
                        : null;
                    $upd->execute([
                        ':t' => $m['title'], ':d' => $m['detail'], ':due' => $m['due'], ':s' => $m['status'],
                        ':so' => $i++, ':ca' => $ca, ':id' => $m['id'], ':p' => $projectId,
                    ]);
                    $kept[$m['id']] = true;
                } else {
                    $ins->execute([
                        ':p' => $projectId, ':t' => $m['title'], ':d' => $m['detail'], ':due' => $m['due'],
                        ':s' => $m['status'], ':so' => $i++, ':ca' => $m['status'] === 'done' ? $now : null,
                    ]);
                    $kept[(int) $pdo->lastInsertId()] = true;
                }
            }
            // Rows left out of the list were removed from the plan.
            $removed = array_diff(array_keys($existing), array_keys($kept));
            if ($removed) {
                $pdo->prepare("DELETE FROM project_milestone WHERE project_id = ? AND id IN (" . implode(',', array_fill(0, count($removed), '?')) . ")")
                    ->execute(array_merge([$projectId], array_values($removed)));
            }
            $pdo->commit();
            lc_log($pdo, $projectId, $actor, 'milestones', 'Delivery plan updated (' . $i . ' milestones)');
            $plog('milestones.save', 'Delivery plan saved (' . $i . ' milestones)', ['count' => $i, 'removed' => count($removed)]);

            $ms = $pdo->prepare("SELECT * FROM project_milestone WHERE project_id = :p ORDER BY sort_order ASC, id ASC");
            $ms->execute([':p' => $projectId]);
            guard_ok(['message' => 'Milestones saved.', 'milestones' => $ms->fetchAll(PDO::FETCH_ASSOC)]);
        }

        /* ------------------------------------------------------------ files */
        case 'share_agreement': {
            // Staff only (see $STAFF_ONLY). The client downloads, signs and
            // uploads it back through submit-payment.php.
            $f = lc_store_upload('agreement', array_merge(['pdf', 'doc', 'docx'], GUARD_UPLOAD_IMAGES), 'agreement_team_');
            $message = guard_str($body['message'] ?? '', 4000);
            $hasMessage = array_key_exists('message', $body);
            $pdo->prepare(
                "UPDATE portal_projects SET admin_agreement_file = :f" . ($hasMessage ? ", admin_message = :m" : '') . " WHERE id = :p"
            )->execute(array_merge([':f' => $f['path'], ':p' => $projectId], $hasMessage ? [':m' => $message !== '' ? $message : null] : []));

            lc_log($pdo, $projectId, $actor, 'agreement_shared',
                'Agreement shared by the team: ' . $f['name'],
                ['path' => $f['path'], 'replaced' => $project['admin_agreement_file'] ?: null]);
            $plog('agreement.share', 'Agreement shared with the client (' . $f['name'] . ')',
                ['path' => $f['path'], 'size' => $f['size'], 'replaced' => $project['admin_agreement_file'] ?: null]);
            guard_ok(['message' => 'Agreement shared with the client.', 'admin_agreement_file' => guard_hide_path($f['path']),
                      'admin_agreement_file_url' => guard_file_url($pdo, $user, 'admin_agreement', $projectId),
                      'admin_message' => $hasMessage ? ($message !== '' ? $message : null) : $project['admin_message']]);
        }

        case 'add_file': {
            // Either side, on a project the caller may see (lc_project_for above).
            if (!$isStaff) {
                guard_rate_limit($pdo, 'project-file', 20, 600);
                $have = $pdo->prepare("SELECT COUNT(*) AS n, COALESCE(SUM(f.size_bytes), 0) AS b FROM project_file f JOIN portal_projects p ON p.id = f.project_id
                    WHERE p.user_email = :e AND f.uploaded_by = 'client'");
                $have->execute([':e' => $user['email']]);
                $have = $have->fetch(PDO::FETCH_ASSOC);
                if ((int) $have['n'] >= 200 || (int) $have['b'] >= 500 * 1048576) {
                    guard_fail(413, 'Your projects have reached their file limit (200 files or 500 MB). Write to us and we will make room.');
                }
            }
            $f = lc_store_upload('file', array_merge(GUARD_UPLOAD_DOCUMENTS, GUARD_UPLOAD_IMAGES), 'project_');
            $label = guard_str($body['label'] ?? '', 190);
            $pdo->prepare(
                "INSERT INTO project_file (project_id, path, original_name, label, size_bytes, uploaded_by, uploader_email, uploader_name)
                 VALUES (:p,:path,:on,:l,:sz,:by,:em,:nm)"
            )->execute([
                ':p' => $projectId, ':path' => $f['path'], ':on' => $f['name'], ':l' => $label !== '' ? $label : null,
                ':sz' => $f['size'], ':by' => $isStaff ? 'team' : 'client', ':em' => $user['email'], ':nm' => $user['name'],
            ]);
            $id = (int) $pdo->lastInsertId();
            lc_log($pdo, $projectId, $actor, 'file_added',
                'File added' . ($isStaff ? ' by the team' : '') . ': ' . ($label !== '' ? $label . ' (' . $f['name'] . ')' : $f['name']),
                ['file_id' => $id]);
            $plog('file.add', 'File #' . $id . ' added (' . $f['name'] . ')', ['file_id' => $id, 'size' => $f['size']]);
            $row = $pdo->prepare(
                "SELECT id, project_id, path, original_name, label, size_bytes, uploaded_by, uploader_name, created_at
                 FROM project_file WHERE id = :id"
            );
            $row->execute([':id' => $id]);
            $fileRow = $row->fetch(PDO::FETCH_ASSOC) ?: [];
            if ($fileRow) {
                $fileRow['path'] = guard_hide_path($fileRow['path']);
                $fileRow['url'] = guard_file_url($pdo, $user, 'project_file', $id);
            }
            guard_ok(['message' => 'File added to the project.', 'file' => $fileRow]);
        }

        /* --------------------------------------------------- change requests */
        case 'raise_change': {
            $title  = guard_str($body['title'] ?? '', 190);
            $detail = guard_str($body['detail'] ?? '', 4000);
            if ($title === '' || mb_strlen($detail) < 20) {
                guard_fail(422, 'Give the change a title and a couple of lines of detail.');
            }
            $pdo->prepare(
                "INSERT INTO project_change_request (project_id, raised_by, raised_by_name, title, detail)
                 VALUES (:p,:rb,:rn,:t,:d)"
            )->execute([
                ':p' => $projectId,
                ':rb' => $isStaff ? 'team' : 'client',
                ':rn' => $user['name'],
                ':t' => $title, ':d' => $detail,
            ]);
            $id = (int) $pdo->lastInsertId();
            lc_log($pdo, $projectId, $actor, 'change_raised', 'Change requested: ' . $title, ['change_id' => $id]);
            $plog('change.raise', 'Change request #' . $id . ' raised: ' . $title, ['change_id' => $id]);
            guard_ok(['message' => 'Change request submitted.', 'id' => $id]);
        }

        case 'respond_change': {
            $id     = (int) ($body['change_id'] ?? 0);
            $status = guard_str($body['status'] ?? '', 24);
            if (!in_array($status, ['under_review','quoted','approved','rejected','implemented'], true)) {
                guard_fail(422, 'Unknown change status.');
            }
            $chk = $pdo->prepare("SELECT title FROM project_change_request WHERE id=:id AND project_id=:p");
            $chk->execute([':id' => $id, ':p' => $projectId]);
            $title = (string) ($chk->fetchColumn() ?: '');
            if ($title === '') {
                guard_fail(404, 'Change request not found.');
            }
            $pdo->prepare(
                "UPDATE project_change_request
                    SET status=:s, admin_response=:r, impact_paise=:ip, impact_days=:id2, responded_at=CURRENT_TIMESTAMP
                  WHERE id=:id"
            )->execute([
                ':s' => $status,
                ':r' => guard_str($body['response'] ?? '', 4000),
                ':ip' => isset($body['impact_cost']) && $body['impact_cost'] !== '' ? max(0, lc_to_paise($body['impact_cost'])) : null,
                ':id2' => isset($body['impact_days']) && $body['impact_days'] !== '' ? max(-3650, min(3650, (int) $body['impact_days'])) : null,
                ':id' => $id,
            ]);
            lc_log($pdo, $projectId, $actor, 'change_' . $status, 'Change "' . $title . '" marked ' . str_replace('_', ' ', $status), ['change_id' => $id]);
            $plog('change.respond', 'Change request #' . $id . ' ("' . $title . '") marked ' . str_replace('_', ' ', $status),
                ['change_id' => $id, 'status' => $status]);
            guard_ok(['message' => 'Change request updated.']);
        }

        /* ------------------------------------- client: decide a quoted change
           The team prices a change ('quoted', with cost/days impact); the
           project's client then approves or rejects it. Staff cannot answer
           on the client's behalf. */
        case 'decide_change': {
            if ($isStaff) {
                guard_fail(403, 'Only the client can approve or reject a quoted change.');
            }
            $id       = (int) ($body['change_id'] ?? 0);
            $decision = strtolower(guard_str($body['decision'] ?? '', 16));
            $map      = ['approve' => 'approved', 'accept' => 'approved', 'reject' => 'rejected', 'decline' => 'rejected'];
            if (!isset($map[$decision])) {
                guard_fail(422, 'Choose approve or reject.');
            }
            $newStatus = $map[$decision];
            $note = guard_str($body['note'] ?? '', 2000);
            $chk = $pdo->prepare("SELECT title, status, impact_paise, impact_days FROM project_change_request WHERE id=:id AND project_id=:p");
            $chk->execute([':id' => $id, ':p' => $projectId]);
            $cr = $chk->fetch(PDO::FETCH_ASSOC);
            if (!$cr) {
                guard_fail(404, 'Change request not found.');
            }
            if ((string) $cr['status'] !== 'quoted') {
                guard_fail(409, 'This change is not waiting for your decision.');
            }
            /* Conditional update so a double click or two tabs cannot decide twice. */
            $up = $pdo->prepare("UPDATE project_change_request SET status=:s WHERE id=:id AND status='quoted'");
            $up->execute([':s' => $newStatus, ':id' => $id]);
            if ($up->rowCount() !== 1) {
                guard_fail(409, 'This change is not waiting for your decision.');
            }
            $title = (string) $cr['title'];
            $impact = [];
            if ($cr['impact_paise'] !== null) { $impact[] = '₹' . number_format(((int) $cr['impact_paise']) / 100, 2); }
            if ($cr['impact_days'] !== null)  { $impact[] = ((int) $cr['impact_days'] >= 0 ? '+' : '') . (int) $cr['impact_days'] . (abs((int) $cr['impact_days']) === 1 ? ' day' : ' days'); }
            $verb = $newStatus === 'approved' ? 'approved' : 'rejected';
            lc_log($pdo, $projectId, $actor, 'change_client_' . $verb,
                'Client ' . $verb . ' change "' . $title . '"' . ($impact ? ' (' . implode(', ', $impact) . ')' : '')
                    . ($note !== '' ? ': ' . mb_substr($note, 0, 120) : ''),
                ['change_id' => $id, 'decision' => $newStatus] + ($note !== '' ? ['note' => $note] : []));
            $plog('change.client_' . ($newStatus === 'approved' ? 'approve' : 'reject'),
                'Client ' . $verb . ' quoted change request #' . $id . ' ("' . $title . '")',
                ['change_id' => $id, 'decision' => $newStatus], 'notice');
            guard_ok([
                'message' => $newStatus === 'approved'
                    ? 'Change approved. The team will schedule it.'
                    : 'Change rejected. Nothing will be changed.',
                'status'  => $newStatus,
            ]);
        }

        /* ------------------------------------------------------- invoicing */
        case 'create_invoice': {
            $title = guard_str($body['title'] ?? '', 190);
            $amt   = lc_to_paise($body['amount'] ?? 0);
            if ($title === '' || $amt <= 0) {
                guard_fail(422, 'An invoice needs a description and an amount.');
            }
            $tax   = lc_tax($body['tax_percent'] ?? 18);
            $total = $amt + (int) round($amt * ($tax / 100));
            $num   = lc_next_invoice_number($pdo);
            $issue = !empty($body['issue_now']);

            $pdo->prepare(
                "INSERT INTO project_invoice
                    (project_id, number, title, detail, subtotal_paise, tax_percent, total_paise,
                     due_date, status, issued_at)
                 VALUES (:p,:n,:t,:d,:s,:tx,:tot,:due,:st,:iss)"
            )->execute([
                ':p' => $projectId, ':n' => $num, ':t' => $title,
                ':d' => guard_str($body['detail'] ?? '', 4000),
                ':s' => $amt, ':tx' => $tax, ':tot' => $total,
                ':due' => lc_date_or_null($body['due_date'] ?? ''),
                ':st' => $issue ? 'sent' : 'draft',
                ':iss' => $issue ? (string) $pdo->query('SELECT NOW()')->fetchColumn() : null, // database clock, as paid_at/sent_at
            ]);
            $id = (int) $pdo->lastInsertId();
            lc_log($pdo, $projectId, $actor,
                $issue ? 'invoice_issued' : 'invoice_draft',
                ($issue ? 'Invoice ' . $num . ' issued, ' : 'Invoice ' . $num . ' drafted, ')
                . number_format($total / 100, 2) . ' INR',
                ['invoice_id' => $id], $issue);
            $plog($issue ? 'invoice.issue' : 'invoice.draft',
                'Invoice ' . $num . ($issue ? ' issued, ' : ' drafted, ') . number_format($total / 100, 2) . ' INR',
                ['invoice_id' => $id, 'number' => $num, 'total_paise' => $total]);
            guard_ok(['message' => $issue ? 'Invoice issued.' : 'Invoice saved as draft.', 'id' => $id, 'number' => $num]);
        }

        case 'mark_invoice_paid': {
            $id = (int) ($body['invoice_id'] ?? 0);
            $chk = $pdo->prepare("SELECT number,total_paise,status FROM project_invoice WHERE id=:id AND project_id=:p");
            $chk->execute([':id' => $id, ':p' => $projectId]);
            $inv = $chk->fetch(PDO::FETCH_ASSOC);
            if (!$inv) {
                guard_fail(404, 'Invoice not found.');
            }
            if ($inv['status'] === 'void') {
                guard_fail(409, 'A voided invoice cannot be marked paid.');
            }
            $pdo->prepare("UPDATE project_invoice SET status='paid', paid_at=CURRENT_TIMESTAMP, payment_ref=:r WHERE id=:id")
                ->execute([':r' => guard_str($body['payment_ref'] ?? '', 190), ':id' => $id]);
            lc_log($pdo, $projectId, $actor, 'invoice_paid',
                'Invoice ' . $inv['number'] . ' marked paid, ' . number_format($inv['total_paise'] / 100, 2) . ' INR',
                ['invoice_id' => $id]);
            $plog('invoice.paid', 'Invoice ' . $inv['number'] . ' marked paid, ' . number_format($inv['total_paise'] / 100, 2) . ' INR',
                ['invoice_id' => $id, 'number' => $inv['number']], 'notice');
            guard_ok(['message' => 'Invoice marked paid.']);
        }

        case 'void_invoice': {
            $id = (int) ($body['invoice_id'] ?? 0);
            $chk = $pdo->prepare("SELECT number FROM project_invoice WHERE id=:id AND project_id=:p");
            $chk->execute([':id' => $id, ':p' => $projectId]);
            $num = (string) ($chk->fetchColumn() ?: '');
            if ($num === '') {
                guard_fail(404, 'Invoice not found.');
            }
            // Voided, never deleted: the number stays consumed and the record stands.
            $pdo->prepare("UPDATE project_invoice SET status='void' WHERE id=:id")->execute([':id' => $id]);
            lc_log($pdo, $projectId, $actor, 'invoice_void', 'Invoice ' . $num . ' voided', ['invoice_id' => $id]);
            $plog('invoice.void', 'Invoice ' . $num . ' voided', ['invoice_id' => $id, 'number' => $num], 'notice');
            guard_ok(['message' => 'Invoice voided.']);
        }

        /* ------------------------------------------- client: payment notice */
        case 'submit_payment_ref': {
            $id  = (int) ($body['invoice_id'] ?? 0);
            $ref = guard_str($body['payment_ref'] ?? '', 190);
            if ($ref === '') {
                guard_fail(422, 'Add the transaction reference so we can match it.');
            }
            $chk = $pdo->prepare("SELECT number FROM project_invoice WHERE id=:id AND project_id=:p AND status NOT IN ('draft','void','paid')");
            $chk->execute([':id' => $id, ':p' => $projectId]);
            $num = (string) ($chk->fetchColumn() ?: '');
            if ($num === '') {
                guard_fail(404, 'Invoice not found.');
            }
            /* The client records that they have paid; only staff can mark the
               invoice settled, so a client cannot clear their own balance. */
            $pdo->prepare("UPDATE project_invoice SET payment_ref=:r WHERE id=:id")
                ->execute([':r' => $ref, ':id' => $id]);
            lc_log($pdo, $projectId, $actor, 'payment_reported',
                'Client reported payment for ' . $num . ' (ref ' . $ref . ')', ['invoice_id' => $id]);
            $plog('payment.reported', 'Client reported payment for ' . $num, ['invoice_id' => $id, 'payment_ref' => $ref]);
            guard_ok(['message' => 'Thanks. We will confirm once it lands.']);
        }

        /* ------------------------------------------------------ staff: state */
        case 'set_status': {
            $status = guard_str($body['status'] ?? '', 32);
            if (!lc_set_status($pdo, $projectId, $status, $actor, guard_str($body['note'] ?? '', 190))) {
                guard_fail(422, 'Unknown status.');
            }
            $plog('project.status', 'Project moved from ' . lc_stage_label((string) $project['status']) . ' to ' . lc_stage_label($status),
                ['from' => $project['status'], 'to' => $status]);
            guard_ok(['message' => 'Project moved to ' . lc_stage_label($status) . '.']);
        }
    }

    guard_fail(400, 'Unknown action.');
} catch (Throwable $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }
    guard_fail(500, 'That action could not be completed.', $e);
}
