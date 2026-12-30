<?php
/**
 * Spectranox — client portal messaging.
 *
 * GET  ?user_email=…                    threads for the account, with the last
 *                                        message and unread count for each
 * GET  ?user_email=…&thread=general     one thread's messages
 * GET  ?inbox=1                         staff: every account with messages,
 *                                        newest first, with the team's unread
 * POST {user_email, thread, body}       send a message as the client
 * POST {action:'reply', …}              send as the team, from the portal
 *
 * A thread is either "general" or "project:<id>". Deriving threads from the
 * client's own projects means the channel list can never show a project that
 * is not theirs.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

function out(int $code, array $payload): void
{
    http_response_code($code);
    echo json_encode($payload);
    exit;
}

$pdo    = require __DIR__ . '/connection.php';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$clean  = static fn ($v) => trim(strip_tags((string) ($v ?? '')));

/* The account is taken from the session, never from the request. Reading it
   from a user_email parameter meant anyone who knew or guessed a client's
   address could read and send that client's messages. */
$account     = guard_require_session($pdo);
$sessionEmail = (string) $account['email'];
$isStaff     = guard_can($account, 'projects');

/* Only "general" or a project id the caller actually owns. Anything else is
   rejected rather than silently coerced, so a tampered thread key cannot read
   another account's messages. */
function resolveThread(PDO $pdo, string $email, string $thread): ?string
{
    if ($thread === '' || $thread === 'general') {
        return 'general';
    }
    if (preg_match('/^project:(\d+)$/', $thread, $m)) {
        $st = $pdo->prepare("SELECT id FROM portal_projects WHERE id = :id AND user_email = :em LIMIT 1");
        $st->execute([':id' => (int) $m[1], ':em' => $email]);
        return $st->fetchColumn() ? 'project:' . (int) $m[1] : null;
    }
    return null;
}

// ---------------------------------------------------------------- GET ------
if ($method === 'GET') {
    /* Staff inbox: one row per account that has messages, with the last
       message and how many client messages the team has not read yet. */
    if (isset($_GET['inbox'])) {
        if (!$isStaff) {
            guard_log($pdo, $account, 'access_denied', [
                'category' => 'security', 'level' => 'warning',
                'summary'  => 'Client tried to open the staff message inbox',
            ]);
            out(403, ['success' => false, 'message' => 'You do not have access to this.']);
        }
        try {
            $rows = $pdo->query(
                "SELECT m.user_email, u.name, m.thread_key, m.body, m.sender_type, m.sender_name, m.created_at,
                        (SELECT COUNT(*) FROM portal_message x
                          WHERE x.user_email = m.user_email AND x.sender_type = 'client' AND x.read_by_team = 0) AS unread_by_team
                 FROM portal_message m
                 JOIN (SELECT user_email, MAX(id) AS last_id FROM portal_message GROUP BY user_email) l
                   ON l.last_id = m.id
                 LEFT JOIN users u ON CONVERT(u.email USING utf8mb4) COLLATE utf8mb4_unicode_ci
                                  = CONVERT(m.user_email USING utf8mb4) COLLATE utf8mb4_unicode_ci
                 ORDER BY m.created_at DESC, m.id DESC"
            )->fetchAll(PDO::FETCH_ASSOC);
            $accounts = [];
            foreach ($rows as $r) {
                $accounts[] = [
                    'user_email'     => $r['user_email'],
                    'name'           => $r['name'],
                    'last'           => [
                        'thread_key'  => $r['thread_key'],
                        'body'        => $r['body'],
                        'sender_type' => $r['sender_type'],
                        'sender_name' => $r['sender_name'],
                        'created_at'  => $r['created_at'],
                    ],
                    'unread_by_team' => (int) $r['unread_by_team'],
                ];
            }
            out(200, ['success' => true, 'accounts' => $accounts]);
        } catch (Throwable $e) {
            error_log('[spectranox] message inbox failed: ' . $e->getMessage());
            out(500, ['success' => false, 'message' => 'Could not load the inbox.']);
        }
    }

    /* Staff may read a specific client's thread; a client only ever gets
       their own, whatever they ask for. */
    $requested = $clean($_GET['user_email'] ?? '');
    $email = ($isStaff && filter_var($requested, FILTER_VALIDATE_EMAIL)) ? $requested : $sessionEmail;

    try {
        $thread = $clean($_GET['thread'] ?? '');

        if ($thread !== '') {
            $key = resolveThread($pdo, $email, $thread);
            if ($key === null) {
                out(404, ['success' => false, 'message' => 'That conversation could not be found.']);
            }

            $st = $pdo->prepare(
                "SELECT id, sender_type, sender_name, body, created_at
                 FROM portal_message
                 WHERE user_email = :em AND thread_key = :tk
                 ORDER BY created_at ASC, id ASC"
            );
            $st->execute([':em' => $email, ':tk' => $key]);
            $rows = $st->fetchAll(PDO::FETCH_ASSOC);

            /* Mark read for whoever is reading. Staff opening a client's
               thread used to mark the TEAM's own replies as read by the
               client, so the client never saw them as new. */
            if ($isStaff && strcasecmp($email, $sessionEmail) !== 0) {
                $pdo->prepare(
                    "UPDATE portal_message SET read_by_team = 1
                     WHERE user_email = :em AND thread_key = :tk AND sender_type = 'client'"
                )->execute([':em' => $email, ':tk' => $key]);
            } else {
                $pdo->prepare(
                    "UPDATE portal_message SET read_by_client = 1
                     WHERE user_email = :em AND thread_key = :tk AND sender_type = 'team'"
                )->execute([':em' => $email, ':tk' => $key]);
            }

            out(200, ['success' => true, 'thread' => $key, 'messages' => $rows]);
        }

        /* Thread list: the general channel plus one per project on the account.
           Projects still awaiting a quote are included, because that is exactly
           when a client most wants to ask something. */
        $st = $pdo->prepare(
            "SELECT id, project_name, service_name, status
             FROM portal_projects WHERE user_email = :em ORDER BY created_at DESC, id DESC"
        );
        $st->execute([':em' => $email]);
        $projects = $st->fetchAll(PDO::FETCH_ASSOC);

        $threads = [[
            'key'     => 'general',
            'label'   => 'General',
            'sub'     => 'Your account',
            'status'  => null,
        ]];
        foreach ($projects as $pr) {
            $threads[] = [
                'key'    => 'project:' . (int) $pr['id'],
                'label'  => $pr['project_name'],
                'sub'    => $pr['service_name'],
                'status' => $pr['status'],
            ];
        }

        // Last message and unread count per thread, in one pass each.
        $last = $pdo->prepare(
            "SELECT thread_key, body, sender_name, sender_type, created_at
             FROM portal_message
             WHERE user_email = :em
               AND id IN (SELECT MAX(id) FROM portal_message WHERE user_email = :em2 GROUP BY thread_key)"
        );
        $last->execute([':em' => $email, ':em2' => $email]);
        $lastBy = [];
        foreach ($last->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $lastBy[$r['thread_key']] = $r;
        }

        $un = $pdo->prepare(
            "SELECT thread_key, COUNT(*) c FROM portal_message
             WHERE user_email = :em AND sender_type = 'team' AND read_by_client = 0
             GROUP BY thread_key"
        );
        $un->execute([':em' => $email]);
        $unreadBy = [];
        foreach ($un->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $unreadBy[$r['thread_key']] = (int) $r['c'];
        }

        // What the team has not read yet, for the staff view of a client's threads.
        $unTeamBy = [];
        if ($isStaff) {
            $ut = $pdo->prepare(
                "SELECT thread_key, COUNT(*) c FROM portal_message
                 WHERE user_email = :em AND sender_type = 'client' AND read_by_team = 0
                 GROUP BY thread_key"
            );
            $ut->execute([':em' => $email]);
            foreach ($ut->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $unTeamBy[$r['thread_key']] = (int) $r['c'];
            }
        }

        foreach ($threads as &$t) {
            $t['last']   = $lastBy[$t['key']] ?? null;
            $t['unread'] = $unreadBy[$t['key']] ?? 0;
            if ($isStaff) {
                $t['unread_by_team'] = $unTeamBy[$t['key']] ?? 0;
            }
        }
        unset($t);

        out(200, ['success' => true, 'threads' => $threads]);
    } catch (Throwable $e) {
        error_log('[spectranox] portal messages read failed: ' . $e->getMessage());
        out(500, ['success' => false, 'message' => 'Could not load conversations.']);
    }
}

// --------------------------------------------------------------- POST ------
if ($method === 'POST') {
    $raw  = file_get_contents('php://input');
    $json = json_decode($raw, true);
    $data = is_array($json) ? $json : $_POST;

    $thread = $clean($data['thread'] ?? 'general');
    // Plain text, rendered escaped by the portal; scalar only.
    $body   = trim(is_scalar($data['body'] ?? null) ? (string) $data['body'] : '');

    /* Only staff can post as the team, and only staff can post into another
       account's thread. Both used to be decided by the request body. */
    $requested = $clean($data['user_email'] ?? '');
    $email     = ($isStaff && filter_var($requested, FILTER_VALIDATE_EMAIL)) ? $requested : $sessionEmail;
    /* Staff writing into another account's thread always write as the team.
       Without action=reply such a message used to be stored as sent BY the
       client, under the staff member's name. */
    $asTeam    = $isStaff && ((($data['action'] ?? '') === 'reply') || strcasecmp($email, $sessionEmail) !== 0);

    guard_rate_limit($pdo, 'portal-message', 30, 60);
    if ($body === '') {
        out(422, ['success' => false, 'message' => 'Type a message first.']);
    }
    if (mb_strlen($body) > 5000) {
        out(422, ['success' => false, 'message' => 'Please keep messages under 5000 characters.']);
    }

    try {
        $key = resolveThread($pdo, $email, $thread);
        if ($key === null) {
            out(404, ['success' => false, 'message' => 'That conversation could not be found.']);
        }

        if ($asTeam) {
            $name = mb_substr($clean($data['sender_name'] ?? ''), 0, 120) ?: (string) ($account['name'] ?: 'Spectranox');
            $type = 'team';
        } else {
            // Display name comes from the authenticated session, not the body.
            $name = (string) ($account['name'] ?: 'Client');
            $type = 'client';
        }

        $ins = $pdo->prepare(
            "INSERT INTO portal_message (thread_key, user_email, sender_type, sender_name, body)
             VALUES (:tk, :em, :ty, :nm, :bd)"
        );
        $ins->execute([':tk' => $key, ':em' => $email, ':ty' => $type, ':nm' => $name, ':bd' => $body]);

        $id = (int) $pdo->lastInsertId();
        guard_log($pdo, $account, $asTeam ? 'message.reply' : 'message.send', [
            'category' => $asTeam ? 'admin' : 'client',
            'target'   => ['message', $id],
            'summary'  => ($asTeam ? 'Team reply to ' . $email : 'Message sent') . ' in thread ' . $key,
            'meta'     => ['thread' => $key, 'length' => mb_strlen($body), 'account' => $email],
        ]);
        $row = $pdo->prepare("SELECT id, sender_type, sender_name, body, created_at FROM portal_message WHERE id = :id");
        $row->execute([':id' => $id]);

        out(201, ['success' => true, 'message' => $row->fetch(PDO::FETCH_ASSOC)]);
    } catch (Throwable $e) {
        error_log('[spectranox] portal message send failed: ' . $e->getMessage());
        out(500, ['success' => false, 'message' => 'Could not send that message.']);
    }
}

out(405, ['success' => false, 'message' => 'Method not allowed.']);
