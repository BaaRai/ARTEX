<?php
/**
 * Spectranox — Get and Manage Contact Leads (Super Admin & Portal)
 *
 * GET              every lead, newest first           admin
 * GET  ?id=N       one lead, with lead.notes          admin
 * POST action=update_status {id, status}              admin
 * POST action=delete        {id}                      admin
 * POST action=add_note      {id, note}                admin
 * POST action=delete_note   {id, note_id}             note author or super_admin
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

$pdo = require __DIR__ . '/connection.php';

/* Contact leads are personal data: admin only. */
$user = guard_require_privilege($pdo, 'leads');

/* The statuses the portal offers. Anything else used to be stored as typed,
   at any length. (The status column itself is added by connection.php.) */
const LEAD_STATUSES = ['new', 'contacted', 'in_progress', 'qualified', 'proposal', 'won', 'lost', 'closed', 'spam'];

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

/** Follow-up notes on one lead, newest first. */
function lead_notes(PDO $pdo, int $leadId): array
{
    $st = $pdo->prepare(
        "SELECT id, author_name, body, created_at FROM lead_note WHERE lead_id = :id ORDER BY created_at DESC, id DESC"
    );
    $st->execute([':id' => $leadId]);
    return $st->fetchAll(PDO::FETCH_ASSOC);
}

if ($method === 'GET') {
    try {
        // ?id=<n> returns a single enquiry, for the lead detail page.
        $leadId = (int)($_GET['id'] ?? 0);
        if ($leadId > 0) {
            $stmt = $pdo->prepare("SELECT * FROM leads WHERE id = :id");
            $stmt->execute([':id' => $leadId]);
            $lead = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$lead) {
                http_response_code(404);
                echo json_encode(['success' => false, 'message' => 'Lead not found.']);
                exit;
            }
            if (empty($lead['status'])) {
                $lead['status'] = 'new';
            }
            $lead['notes'] = lead_notes($pdo, $leadId);
            echo json_encode(['success' => true, 'lead' => $lead]);
            exit;
        }

        $stmt = $pdo->query("SELECT * FROM leads ORDER BY created_at DESC, id DESC");
        $leads = $stmt->fetchAll(PDO::FETCH_ASSOC);

        // Normalize status if null
        $leads = array_map(function($l) {
            if (empty($l['status'])) {
                $l['status'] = 'new';
            }
            return $l;
        }, $leads);

        echo json_encode([
            'success' => true,
            'leads'   => $leads,
            'count'   => count($leads)
        ]);
    } catch (Throwable $e) {
        error_log('[spectranox] get-leads failed: ' . $e->getMessage());
        http_response_code(500);
        echo json_encode([
            'success' => false,
            'message' => 'Failed to fetch leads.'
        ]);
    }
    exit;
}

if ($method === 'POST') {
    $data = guard_body();

    $action = guard_str($data['action'] ?? '', 32);
    $id     = (int)($data['id'] ?? 0);

    $find = $pdo->prepare("SELECT id, name, email, status FROM leads WHERE id = :id");
    $find->execute([':id' => $id]);
    $lead = $id > 0 ? $find->fetch(PDO::FETCH_ASSOC) : false;

    if (in_array($action, ['update_status', 'delete', 'add_note', 'delete_note'], true) && !$lead) {
        http_response_code(404);
        echo json_encode(['success' => false, 'message' => 'Lead not found.']);
        exit;
    }

    if ($action === 'update_status') {
        $status = strtolower(guard_str($data['status'] ?? 'new', 50));
        if (!in_array($status, LEAD_STATUSES, true)) {
            http_response_code(422);
            echo json_encode(['success' => false, 'message' => 'Unknown status.']);
            exit;
        }
        try {
            $stmt = $pdo->prepare("UPDATE leads SET status = :status WHERE id = :id");
            $stmt->execute([':status' => $status, ':id' => $id]);
            guard_log($pdo, $user, 'lead.status', [
                'category' => 'lead',
                'target'   => ['lead', $id],
                'summary'  => 'Lead #' . $id . ' (' . $lead['name'] . ') moved from ' . ($lead['status'] ?: 'new') . ' to ' . $status,
                'meta'     => ['from' => $lead['status'] ?: 'new', 'to' => $status],
            ]);
            echo json_encode(['success' => true, 'message' => 'Lead status updated']);
        } catch (Throwable $e) {
            error_log('[spectranox] lead status failed: ' . $e->getMessage());
            http_response_code(500);
            echo json_encode(['success' => false, 'message' => 'Failed to update lead status']);
        }
        exit;
    }

    if ($action === 'add_note') {
        $note = trim(is_scalar($data['note'] ?? null) ? (string) $data['note'] : '');
        if ($note === '') {
            http_response_code(422);
            echo json_encode(['success' => false, 'message' => 'Write the note first.']);
            exit;
        }
        if (mb_strlen($note) > 4000) {
            http_response_code(422);
            echo json_encode(['success' => false, 'message' => 'Please keep notes under 4000 characters.']);
            exit;
        }
        try {
            $pdo->prepare(
                "INSERT INTO lead_note (lead_id, author_id, author_email, author_name, body) VALUES (:l, :uid, :em, :nm, :b)"
            )->execute([
                ':l' => $id, ':uid' => (int) $user['id'], ':em' => $user['email'],
                ':nm' => mb_substr((string) ($user['name'] ?: $user['email']), 0, 120), ':b' => $note,
            ]);
            $noteId = (int) $pdo->lastInsertId();
            guard_log($pdo, $user, 'lead.note_add', [
                'category' => 'lead',
                'target'   => ['lead', $id],
                'summary'  => 'Added note #' . $noteId . ' to lead #' . $id . ' (' . $lead['name'] . ')',
                'meta'     => ['note_id' => $noteId, 'length' => mb_strlen($note)],
            ]);
            $row = $pdo->prepare("SELECT id, author_name, body, created_at FROM lead_note WHERE id = :id");
            $row->execute([':id' => $noteId]);
            echo json_encode(['success' => true, 'message' => 'Note added', 'note' => $row->fetch(PDO::FETCH_ASSOC)]);
        } catch (Throwable $e) {
            error_log('[spectranox] lead note add failed: ' . $e->getMessage());
            http_response_code(500);
            echo json_encode(['success' => false, 'message' => 'Failed to add the note']);
        }
        exit;
    }

    if ($action === 'delete_note') {
        $noteId = (int) ($data['note_id'] ?? 0);
        try {
            $st = $pdo->prepare("SELECT id, author_id FROM lead_note WHERE id = :n AND lead_id = :l");
            $st->execute([':n' => $noteId, ':l' => $id]);
            $note = $st->fetch(PDO::FETCH_ASSOC);
            if (!$note) {
                http_response_code(404);
                echo json_encode(['success' => false, 'message' => 'Note not found.']);
                exit;
            }
            // A note is removed by whoever wrote it, or by a super admin.
            if ((int) $note['author_id'] !== (int) $user['id'] && ($user['role'] ?? '') !== 'super_admin') {
                guard_log($pdo, $user, 'access_denied', [
                    'category' => 'security', 'level' => 'warning', 'target' => ['lead', $id],
                    'summary'  => 'Tried to delete another admin\'s note #' . $noteId . ' on lead #' . $id,
                ]);
                http_response_code(403);
                echo json_encode(['success' => false, 'message' => 'Only the author can delete this note.']);
                exit;
            }
            $pdo->prepare("DELETE FROM lead_note WHERE id = :n")->execute([':n' => $noteId]);
            guard_log($pdo, $user, 'lead.note_delete', [
                'category' => 'lead',
                'level'    => 'notice',
                'target'   => ['lead', $id],
                'summary'  => 'Deleted note #' . $noteId . ' on lead #' . $id . ' (' . $lead['name'] . ')',
            ]);
            echo json_encode(['success' => true, 'message' => 'Note deleted']);
        } catch (Throwable $e) {
            error_log('[spectranox] lead note delete failed: ' . $e->getMessage());
            http_response_code(500);
            echo json_encode(['success' => false, 'message' => 'Failed to delete the note']);
        }
        exit;
    }

    if ($action === 'delete') {
        try {
            $stmt = $pdo->prepare("DELETE FROM leads WHERE id = :id");
            $stmt->execute([':id' => $id]);
            // Its notes go with it.
            $pdo->prepare("DELETE FROM lead_note WHERE lead_id = :id")->execute([':id' => $id]);
            guard_log($pdo, $user, 'lead.delete', [
                'category' => 'lead',
                'level'    => 'notice',
                'target'   => ['lead', $id],
                'summary'  => 'Deleted lead #' . $id . ' (' . $lead['name'] . ', ' . $lead['email'] . ')',
            ]);
            echo json_encode(['success' => true, 'message' => 'Lead deleted successfully']);
        } catch (Throwable $e) {
            error_log('[spectranox] lead delete failed: ' . $e->getMessage());
            http_response_code(500);
            echo json_encode(['success' => false, 'message' => 'Failed to delete lead']);
        }
        exit;
    }

    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Invalid action']);
    exit;
}

http_response_code(405);
echo json_encode(['success' => false, 'message' => 'Method not allowed.']);
