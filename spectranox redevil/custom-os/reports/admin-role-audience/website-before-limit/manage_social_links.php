<?php
declare(strict_types=1);

/**
 * Social media links
 * ------------------
 * Super admins manage the site's social profiles here; the public footer reads
 * the active ones and renders an icon per platform. No rows means the footer
 * shows no social icons at all.
 *
 * Actions
 *   GET  ?action=list    public — active links, for the footer
 *   GET  ?action=all     admin  — every link, for the CMS table
 *   POST  action=add     admin
 *   POST  action=edit    admin
 *   POST  action=delete  admin
 *   POST  action=toggle  admin  — flip is_active
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

function respond(int $code, bool $success, string $message, array $data = []): void
{
    http_response_code($code);
    echo json_encode(array_merge(['success' => $success, 'message' => $message], $data));
    exit;
}

/** Slug used to pick the icon — "LinkedIn Page" and "linkedin" both land on "linkedin". */
function social_key(string $name): string
{
    return strtolower((string)preg_replace('/[^a-z0-9]+/i', '', $name));
}

/** Accept "instagram.com/x" as readily as a full URL. */
function social_normalise_url(string $url): string
{
    $url = trim($url);
    if ($url === '') return '';
    if (!preg_match('~^[a-z][a-z0-9+.-]*:~i', $url)) {
        $url = 'https://' . ltrim($url, '/');
    }
    return $url;
}

try {
    /** @var PDO $pdo */
    $pdo = require __DIR__ . '/connection.php';

    // The social_links table is created by the migration block in connection.php.
    $input = guard_body();
    $action = guard_str($input['action'] ?? $_GET['action'] ?? 'list', 20);

    // Everything except the public footer feed needs admin rights, from the
    // session (X-Session-Id header or session_id in the body/query).
    $user = null;
    if ($action !== 'list') {
        $user = guard_user($pdo);
        if ($user === null) {
            respond(401, false, 'Session ID is required.');
        }
        if (!guard_can($user, 'content')) {
            guard_log($pdo, $user, 'access_denied', [
                'category' => 'security', 'level' => 'warning',
                'summary'  => 'Tried to change social links without permission',
            ]);
            respond(403, false, 'You do not have access to this.');
        }
        if ($action !== 'all' && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            respond(405, false, 'Method not allowed.');
        }
    }

    if ($action === 'list' || $action === 'all') {
        $sql = "SELECT id, platform, platform_key, url, sort_order, is_active
                FROM social_links";
        if ($action === 'list') {
            $sql .= " WHERE is_active = 1";
        }
        $sql .= " ORDER BY sort_order, id";
        $links = $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);

        foreach ($links as &$l) {
            $l['id'] = (int)$l['id'];
            $l['sort_order'] = (int)$l['sort_order'];
            $l['is_active'] = (int)$l['is_active'] === 1;
        }
        unset($l);

        respond(200, true, 'Social links retrieved.', ['links' => $links, 'count' => count($links)]);
    }

    if ($action === 'add' || $action === 'edit') {
        $id = (int)($input['id'] ?? 0);
        $platform = guard_str($input['platform'] ?? '', 60);
        $url = social_normalise_url(is_scalar($input['url'] ?? null) ? (string) $input['url'] : '');

        if ($platform === '') {
            respond(422, false, 'Give the platform a name — that is what picks the icon.');
        }
        /* http(s) only. FILTER_VALIDATE_URL alone accepted "javascript://%0Aalert(1)",
           which the footer would have rendered as a clickable link. */
        if ($url === '' || strlen($url) > 500 || !preg_match('~^https?://~i', $url) || !filter_var($url, FILTER_VALIDATE_URL)) {
            respond(422, false, 'Enter a valid link, for example https://instagram.com/spectranox');
        }
        if ($action === 'edit' && $id <= 0) {
            respond(422, false, 'A valid link ID is required.');
        }

        $key = social_key($platform);
        $isActive = array_key_exists('is_active', $input) ? (!empty($input['is_active']) ? 1 : 0) : 1;

        if ($action === 'add') {
            $next = (int)$pdo->query("SELECT COALESCE(MAX(sort_order), 0) + 1 FROM social_links")->fetchColumn();
            $stmt = $pdo->prepare("INSERT INTO social_links (platform, platform_key, url, sort_order, is_active)
                                   VALUES (:platform, :key, :url, :sort_order, :is_active)");
            $stmt->execute([
                ':platform'   => $platform,
                ':key'        => $key,
                ':url'        => $url,
                ':sort_order' => $next,
                ':is_active'  => $isActive,
            ]);
            $newId = (int)$pdo->lastInsertId();
            guard_log($pdo, $user, 'social_link.create', [
                'category' => 'settings', 'target' => ['social_link', $newId],
                'summary'  => 'Added social link ' . $platform . ' → ' . $url,
            ]);
            respond(200, true, 'Social link added.', ['id' => $newId]);
        }

        $exists = $pdo->prepare("SELECT id FROM social_links WHERE id = :id");
        $exists->execute([':id' => $id]);
        if (!$exists->fetchColumn()) {
            respond(404, false, 'That link no longer exists.');
        }
        $stmt = $pdo->prepare("UPDATE social_links
                               SET platform = :platform, platform_key = :key, url = :url, is_active = :is_active
                               WHERE id = :id");
        $stmt->execute([
            ':platform'  => $platform,
            ':key'       => $key,
            ':url'       => $url,
            ':is_active' => $isActive,
            ':id'        => $id,
        ]);
        guard_log($pdo, $user, 'social_link.update', [
            'category' => 'settings', 'target' => ['social_link', $id],
            'summary'  => 'Updated social link #' . $id . ' (' . $platform . ' → ' . $url . ')',
        ]);
        respond(200, true, 'Social link updated.');
    }

    if ($action === 'toggle') {
        $id = (int)($input['id'] ?? 0);
        if ($id <= 0) {
            respond(422, false, 'A valid link ID is required.');
        }
        $pdo->prepare("UPDATE social_links SET is_active = 1 - is_active WHERE id = :id")->execute([':id' => $id]);
        $state = $pdo->prepare("SELECT is_active FROM social_links WHERE id = :id");
        $state->execute([':id' => $id]);
        $raw = $state->fetchColumn();
        if ($raw === false) {
            respond(404, false, 'That link no longer exists.');
        }
        $now = (int)$raw === 1;
        guard_log($pdo, $user, 'social_link.toggle', [
            'category' => 'settings', 'target' => ['social_link', $id],
            'summary'  => 'Social link #' . $id . ($now ? ' shown in' : ' hidden from') . ' the footer',
        ]);
        respond(200, true, $now ? 'Link is now visible in the footer.' : 'Link hidden from the footer.', ['is_active' => $now]);
    }

    if ($action === 'delete') {
        $id = (int)($input['id'] ?? 0);
        if ($id <= 0) {
            respond(422, false, 'A valid link ID is required.');
        }
        $find = $pdo->prepare("SELECT platform FROM social_links WHERE id = :id");
        $find->execute([':id' => $id]);
        $platformName = $find->fetchColumn();
        if ($platformName === false) {
            respond(404, false, 'That link no longer exists.');
        }
        $pdo->prepare("DELETE FROM social_links WHERE id = :id")->execute([':id' => $id]);
        guard_log($pdo, $user, 'social_link.delete', [
            'category' => 'settings', 'level' => 'notice', 'target' => ['social_link', $id],
            'summary'  => 'Deleted social link #' . $id . ' (' . $platformName . ')',
        ]);
        respond(200, true, 'Social link deleted.');
    }

    respond(400, false, 'Invalid action specified.');

} catch (Throwable $e) {
    error_log('[spectranox] manage_social_links failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong. Please try again.');
}
