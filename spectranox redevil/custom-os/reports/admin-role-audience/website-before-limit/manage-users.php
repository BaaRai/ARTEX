<?php
/**
 * Spectranox — all user accounts. 2026-12-11.
 *
 * GET                     list: q (name/email/phone), role, status
 *                         (active|disabled|online), page, per_page.
 * GET ?id=N               one account with its projects, recent activity and
 *                         sign-in history.
 * POST action=update      name, phone, whatsapp, admin_note
 * POST action=set_role    role (client|admin|super_admin) — super_admin only
 * POST action=set_privileges  privileges: [..], or null for the role's own
 *                         default — super_admin only (_privileges.php)
 * POST action=sign_out    end the account's current session
 * POST action=disable     block sign-in and end the session
 * POST action=enable      allow sign-in again
 * POST action=create      add a client (or team member, super_admin only):
 *                         name, email, phone, role. A one-time password is
 *                         returned once so the admin can pass it on; the
 *                         person can change it with "Forgot password".
 *
 * Rules: people with the "users" privilege manage ordinary users; only a super
 * admin touches accounts that can manage something, or changes roles and
 * privileges. Nobody can disable, sign out,
 * demote or lock their own account from here, and the last super admin can
 * never be demoted or disabled. Passwords and tokens are never returned.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_os_link.php';
require_once __DIR__ . '/_licence_api.php'; // and with it _os_audience.php: the role goes along to the person's licences
guard_cors(['GET', 'POST']);

$pdo   = require __DIR__ . '/connection.php';
$actor = guard_require_privilege($pdo, 'users');
$isSuper = ($actor['role'] ?? '') === 'super_admin';

const MU_ROLES = ['client', 'admin', 'super_admin'];

function mu_public(array $u): array
{
    return [
        'id'                  => (int) $u['id'],
        'name'                => (string) $u['name'],
        'email'               => (string) $u['email'],
        'phone'               => $u['phone'] ?? null,
        'whatsapp'            => $u['whatsapp'] ?? null,
        'role'                => (string) ($u['role'] ?: 'client'),
        'privileges'          => guard_privileges($u),
        'company'             => $u['company'] ?? null,
        'profile_pic'         => $u['profile_pic'] ?? null,
        'created_at'          => $u['created_at'] ?? null,
        'contact_verified_at' => $u['contact_verified_at'] ?? null,
        'email_verified_at'   => $u['email_verified_at'] ?? null,
        'last_seen'           => $u['session_last_seen'] ?? null,
        'signed_in'           => !empty($u['has_session']),
        'disabled_at'         => $u['disabled_at'] ?? null,
        'two_step'            => !empty($u['two_step_at']),
        'admin_note'          => $u['admin_note'] ?? null,
        'projects'            => isset($u['projects']) ? (int) $u['projects'] : null,
    ];
}

function mu_load(PDO $pdo, int $id): ?array
{
    $st = $pdo->prepare(
        "SELECT u.id, u.name, u.email, u.phone, u.whatsapp, u.role, u.privileges, u.company, u.profile_pic, u.created_at,
                u.contact_verified_at, u.email_verified_at, u.session_last_seen, u.disabled_at, u.admin_note, u.two_step_at,
                (u.session_id IS NOT NULL AND u.session_id <> '') AS has_session,
                (SELECT COUNT(*) FROM portal_projects p WHERE p.user_email = u.email) AS projects
         FROM users u WHERE u.id = :id"
    );
    $st->execute([':id' => $id]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

/* May the actor change this account at all? */
function mu_can_manage(array $actor, array $target): bool
{
    if (($actor['role'] ?? '') === 'super_admin') {
        return true;
    }
    // An account that can manage something itself is a team account.
    return ($target['role'] ?: 'client') === 'client' && guard_privileges($target) === [];
}

function mu_super_admins(PDO $pdo): int
{
    return (int) $pdo->query("SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND disabled_at IS NULL")->fetchColumn();
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

/* ------------------------------------------------------------------ GET */
if ($method === 'GET') {
    $id = (int) ($_GET['id'] ?? 0);
    if ($id > 0) {
        $u = mu_load($pdo, $id);
        if (!$u) {
            guard_fail(404, 'Account not found.');
        }
        try {
            $p = $pdo->prepare(
                "SELECT id, project_name, service_name, status, created_at, target_delivery
                 FROM portal_projects WHERE user_email = :e ORDER BY id DESC LIMIT 50"
            );
            $p->execute([':e' => $u['email']]);
            $projects = $p->fetchAll(PDO::FETCH_ASSOC);

            $a = $pdo->prepare(
                "SELECT id, created_at, level, category, action, summary, ip, user_agent
                 FROM activity_log
                 WHERE user_id = :id OR (user_id IS NULL AND user_email = :e) OR (target_type = 'user' AND target_id = :sid)
                 ORDER BY id DESC LIMIT 40"
            );
            $a->execute([':id' => $id, ':e' => $u['email'], ':sid' => (string) $id]);
            $activity = $a->fetchAll(PDO::FETCH_ASSOC);

            $l = $pdo->prepare(
                "SELECT
                    SUM(action IN ('login.success','login.google')) AS logins,
                    SUM(action = 'login.failed') AS failed,
                    MAX(CASE WHEN action IN ('login.success','login.google') THEN created_at END) AS last_login
                 FROM activity_log WHERE user_id = :id"
            );
            $l->execute([':id' => $id]);
            $logins = $l->fetch(PDO::FETCH_ASSOC) ?: [];
        } catch (Throwable $e) {
            guard_fail(500, 'Could not load this account.', $e);
        }
        // The log and other people's projects are areas of their own.
        if (!guard_can($actor, 'activity') || !mu_can_manage($actor, $u)) {
            $activity = [];
            $logins = [];
        }
        if (!guard_can($actor, 'projects')) {
            $projects = [];
        }
        guard_ok([
            'user'       => mu_public($u),
            'can_manage' => mu_can_manage($actor, $u),
            'is_self'    => (int) $u['id'] === (int) $actor['id'],
            'projects'   => $projects,
            'activity'   => $activity,
            'logins'     => [
                'count'      => (int) ($logins['logins'] ?? 0),
                'failed'     => (int) ($logins['failed'] ?? 0),
                'last_login' => $logins['last_login'] ?? null,
            ],
        ]);
    }

    $where  = [];
    $params = [];
    $q = guard_str($_GET['q'] ?? '', 120);
    if ($q !== '') {
        $like = '%' . addcslashes($q, '%_\\') . '%';
        $where[] = '(u.name LIKE :q1 OR u.email LIKE :q2 OR u.phone LIKE :q3 OR u.whatsapp LIKE :q4)';
        $params += [':q1' => $like, ':q2' => $like, ':q3' => $like, ':q4' => $like];
    }
    $role = guard_str($_GET['role'] ?? '', 20);
    if ($role === 'team') {
        $where[] = "(u.role IN ('admin','super_admin') OR (u.privileges IS NOT NULL AND u.privileges <> '[]'))";
    } elseif (in_array($role, MU_ROLES, true)) {
        $where[] = 'u.role = :role';
        $params[':role'] = $role;
    }
    $status = guard_str($_GET['status'] ?? '', 20);
    if ($status === 'disabled') {
        $where[] = 'u.disabled_at IS NOT NULL';
    } elseif ($status === 'active') {
        $where[] = 'u.disabled_at IS NULL';
    } elseif ($status === 'online') {
        $where[] = "u.session_id IS NOT NULL AND u.session_last_seen > (NOW() - INTERVAL 15 MINUTE)";
    } elseif ($status === 'unverified') {
        $where[] = 'u.contact_verified_at IS NULL';
    }
    $sqlWhere = $where ? 'WHERE ' . implode(' AND ', $where) : '';
    $sort = guard_str($_GET['sort'] ?? 'newest', 20);
    $order = [
        'newest' => 'u.id DESC',
        'oldest' => 'u.id ASC',
        'name'   => 'u.name ASC',
        'active' => 'u.session_last_seen IS NULL, u.session_last_seen DESC',
    ][$sort] ?? 'u.id DESC';

    $perPage = min(100, max(10, (int) ($_GET['per_page'] ?? 25)));
    $page    = max(1, (int) ($_GET['page'] ?? 1));

    try {
        $c = $pdo->prepare("SELECT COUNT(*) FROM users u $sqlWhere");
        $c->execute($params);
        $total = (int) $c->fetchColumn();

        $st = $pdo->prepare(
            "SELECT u.id, u.name, u.email, u.phone, u.whatsapp, u.role, u.privileges, u.company, u.profile_pic, u.created_at,
                    u.contact_verified_at, u.email_verified_at, u.session_last_seen, u.disabled_at, u.admin_note,
                    (u.session_id IS NOT NULL AND u.session_id <> '') AS has_session,
                    (SELECT COUNT(*) FROM portal_projects p WHERE p.user_email = u.email) AS projects
             FROM users u $sqlWhere ORDER BY $order LIMIT :lim OFFSET :off"
        );
        foreach ($params as $k => $v) {
            $st->bindValue($k, $v);
        }
        $st->bindValue(':lim', $perPage, PDO::PARAM_INT);
        $st->bindValue(':off', ($page - 1) * $perPage, PDO::PARAM_INT);
        $st->execute();
        $rows = array_map('mu_public', $st->fetchAll(PDO::FETCH_ASSOC));

        $counts = $pdo->query(
            "SELECT COUNT(*) AS total,
                    SUM((role = 'client' OR role IS NULL OR role = '') AND (privileges IS NULL OR privileges = '[]')) AS clients,
                    SUM(role IN ('admin','super_admin') OR (privileges IS NOT NULL AND privileges <> '[]')) AS team,
                    SUM(disabled_at IS NOT NULL) AS disabled,
                    SUM(session_id IS NOT NULL AND session_last_seen > (NOW() - INTERVAL 15 MINUTE)) AS online,
                    SUM(created_at >= (NOW() - INTERVAL 30 DAY)) AS new_30d
             FROM users"
        )->fetch(PDO::FETCH_ASSOC) ?: [];
    } catch (Throwable $e) {
        guard_fail(500, 'Could not load accounts.', $e);
    }

    guard_ok([
        'users'    => $rows,
        'total'    => $total,
        'page'     => $page,
        'per_page' => $perPage,
        'counts'   => array_map('intval', $counts),
        'actor'    => ['id' => (int) $actor['id'], 'role' => $actor['role']],
    ]);
}

if ($method !== 'POST') {
    guard_fail(405, 'Method not allowed.');
}

/* ------------------------------------------------------------------ POST */
$body   = guard_body();
$action = guard_str($body['action'] ?? '', 24);

if ($action === 'create') {
    guard_rate_limit($pdo, 'admin-create-user', 30, 3600);
    $name  = trim(preg_replace('/[\r\n\t]+/', ' ', guard_str($body['name'] ?? '', 100)));
    $email = strtolower(trim(guard_str($body['email'] ?? '', 100)));
    $phone = preg_replace('/[^\d+]/', '', guard_str($body['phone'] ?? '', 30));
    $role  = guard_str($body['role'] ?? 'client', 20);
    if ($name === '' || mb_strlen($name) < 2) {
        guard_fail(422, 'Please enter the person\'s name.');
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        guard_fail(422, 'Please enter a valid email address.');
    }
    if (!in_array($role, MU_ROLES, true)) {
        guard_fail(422, 'Unknown role.');
    }
    if ($role !== 'client' && !$isSuper) {
        guard_fail(403, 'Only a super admin can add team members.');
    }
    $exists = $pdo->prepare("SELECT id FROM users WHERE email = :e");
    $exists->execute([':e' => $email]);
    if ($exists->fetchColumn()) {
        guard_fail(409, 'An account with this email already exists.');
    }
    // 14 characters from an unambiguous alphabet.
    $alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $temp = '';
    for ($i = 0; $i < 14; $i++) {
        $temp .= $alphabet[random_int(0, strlen($alphabet) - 1)];
    }
    try {
        $st = $pdo->prepare("INSERT INTO users (name, email, phone, password, role) VALUES (:n, :e, :p, :h, :r)");
        $st->execute([':n' => $name, ':e' => $email, ':p' => $phone !== '' ? $phone : null, ':h' => password_hash($temp, PASSWORD_DEFAULT), ':r' => $role]);
        $newId = (int) $pdo->lastInsertId();
        /* Whoever adds the account sees this password, so it opens nothing: the
           first sign-in with it, within three days, only leads to choosing
           a password of one's own (login.php). */
        $pdo->prepare("UPDATE users SET password_temp_until = NOW() + INTERVAL 3 DAY WHERE id = :i")->execute([':i' => $newId]);
    } catch (Throwable $e) {
        guard_fail(500, 'Could not create the account.', $e);
    }
    guard_log($pdo, $actor, 'user.create', [
        'category' => $role === 'client' ? 'client' : 'security',
        'level'    => $role === 'client' ? 'info' : 'notice',
        'target'   => ['user', $newId],
        'summary'  => "Added $role account for $email",
        'meta'     => ['role' => $role],
    ]);
    guard_ok(['id' => $newId, 'user' => mu_public(mu_load($pdo, $newId)), 'temporary_password' => $temp]);
}

$id = (int) ($body['id'] ?? 0);
$target = $id > 0 ? mu_load($pdo, $id) : null;
if (!$target) {
    guard_fail(404, 'Account not found.');
}
if (!mu_can_manage($actor, $target)) {
    guard_log($pdo, $actor, 'user.manage_denied', [
        'category' => 'security', 'level' => 'warning', 'target' => ['user', $id],
        'summary'  => 'Tried to change a team account without super admin rights',
        'meta'     => ['action' => $action],
    ]);
    guard_fail(403, 'Only a super admin can change team accounts.');
}
$self = (int) $target['id'] === (int) $actor['id'];
$who  = $target['email'];

switch ($action) {
    case 'two_step_off': {
        if (!$isSuper || $self) {
            guard_fail(403, $self ? 'Turn it off in Your account, with a code from your phone.' : 'Only a super admin can do this.');
        }
        $pdo->prepare("UPDATE users SET two_step_secret = NULL, two_step_at = NULL, two_step_last = NULL, two_step_backup = NULL WHERE id = :i")->execute([':i' => $id]);
        guard_session_end($pdo, $id);
        osl_end_user($pdo, $id, 'signed_out');
        guard_log($pdo, $actor, 'two_step.reset', ['category' => 'security', 'level' => 'warning', 'target' => ['user', $id], 'summary' => "Turned off two-step sign-in for $who and signed them out"]);
        guard_ok(['user' => mu_public(mu_load($pdo, $id))]);
    }

    case 'update': {
        $fields = [];
        $params = [':id' => $id];
        $changed = [];
        if (array_key_exists('name', $body)) {
            $name = trim(preg_replace('/[\r\n\t]+/', ' ', guard_str($body['name'], 100)));
            if (mb_strlen($name) < 2) {
                guard_fail(422, 'Name is too short.');
            }
            $fields[] = 'name = :name';
            $params[':name'] = $name;
            $changed[] = 'name';
        }
        foreach (['phone', 'whatsapp'] as $k) {
            if (array_key_exists($k, $body)) {
                $v = preg_replace('/[^\d+]/', '', guard_str($body[$k], 30));
                $fields[] = "$k = :$k";
                $params[":$k"] = $v !== '' ? $v : null;
                $changed[] = $k;
            }
        }
        if (array_key_exists('admin_note', $body)) {
            $note = trim(guard_str($body['admin_note'], 1000));
            $fields[] = 'admin_note = :note';
            $params[':note'] = $note !== '' ? $note : null;
            $changed[] = 'admin_note';
        }
        /* A changed number is not a proven number any more: licences and calls
           rely on the verified one. */
        $digits = static fn ($v): string => preg_replace('/\D/', '', (string) $v) ?? '';
        if (array_key_exists(':phone', $params) && $digits($params[':phone']) !== $digits($target['phone'])) {
            $fields[] = 'contact_verified_at = NULL';
        }
        if (!$fields) {
            guard_fail(422, 'Nothing to update.');
        }
        $pdo->prepare('UPDATE users SET ' . implode(', ', $fields) . ' WHERE id = :id')->execute($params);
        guard_log($pdo, $actor, 'user.update', [
            'category' => 'client', 'target' => ['user', $id],
            'summary'  => "Updated account details for $who",
            'meta'     => ['fields' => $changed],
        ]);
        break;
    }

    case 'set_role': {
        if (!$isSuper) {
            guard_fail(403, 'Only a super admin can change roles.');
        }
        $role = guard_str($body['role'] ?? '', 20);
        if (!in_array($role, MU_ROLES, true)) {
            guard_fail(422, 'Unknown role.');
        }
        if ($self) {
            guard_fail(422, 'You cannot change your own role.');
        }
        $old = $target['role'] ?: 'client';
        if ($old === $role) {
            guard_ok(['user' => mu_public($target)]);
        }
        if ($old === 'super_admin' && mu_super_admins($pdo) <= 1) {
            guard_fail(422, 'This is the last super admin; add another before changing this one.');
        }
        // The role is part of what the session carries: end it so the new
        // permissions apply from the next sign-in.
        $pdo->prepare("UPDATE users SET role = :r, privileges = NULL, session_id = NULL, session_created_at = NULL, session_last_seen = NULL WHERE id = :id")
            ->execute([':r' => $role, ':id' => $id]);
        osl_end_user($pdo, $id, 'role');
        guard_log($pdo, $actor, 'user.role_change', [
            'category' => 'security', 'level' => 'notice', 'target' => ['user', $id],
            'summary'  => "Changed $who from $old to $role",
            'meta'     => ['from' => $old, 'to' => $role],
        ]);
        $wait = oa_role_changed($pdo, $id);
        break;
    }

    case 'set_privileges': {
        if (!$isSuper) {
            guard_fail(403, 'Only a super admin can change privileges.');
        }
        if ($self) {
            guard_fail(422, 'You cannot change your own privileges.');
        }
        if (($target['role'] ?? '') === 'super_admin') {
            guard_fail(422, 'A super admin always has every privilege.');
        }
        $want = $body['privileges'] ?? null;
        if ($want !== null && (!is_array($want) || array_filter($want, static fn ($p) => !is_string($p) || !in_array($p, SX_PRIVILEGES, true)))) {
            guard_fail(422, 'Unknown privilege.');
        }
        $list = $want === null ? null : array_values(array_intersect(SX_PRIVILEGES, $want));
        $was  = guard_privileges($target);
        // Checked on every request, so it applies at once; nobody is signed out.
        $pdo->prepare('UPDATE users SET privileges = :p WHERE id = :id')->execute([':p' => $list === null ? null : json_encode($list), ':id' => $id]);
        if ($list) {
            osl_end_user($pdo, $id, 'role'); // a team account is never opened from a laptop
        }
        guard_log($pdo, $actor, 'user.privileges', [
            'category' => 'security', 'level' => 'notice', 'target' => ['user', $id],
            'summary'  => "Changed what $who can manage: " . ($list === null ? 'default of the role' : ($list ? implode(', ', $list) : 'nothing')),
            'meta'     => ['from' => $was, 'to' => $list],
        ]);
        break;
    }

    case 'sign_out': {
        if ($self) {
            guard_fail(422, 'Use "Sign out" in the menu to end your own session.');
        }
        $pdo->prepare("UPDATE users SET session_id = NULL, session_created_at = NULL, session_last_seen = NULL WHERE id = :id")
            ->execute([':id' => $id]);
        osl_end_user($pdo, $id, 'signed_out');
        guard_log($pdo, $actor, 'user.force_sign_out', [
            'category' => 'security', 'level' => 'notice', 'target' => ['user', $id],
            'summary'  => "Signed $who out of all devices",
        ]);
        break;
    }

    case 'disable': {
        if ($self) {
            guard_fail(422, 'You cannot disable your own account.');
        }
        if (($target['role'] ?? '') === 'super_admin' && mu_super_admins($pdo) <= 1) {
            guard_fail(422, 'The last super admin cannot be disabled.');
        }
        $pdo->prepare("UPDATE users SET disabled_at = NOW(), session_id = NULL, session_created_at = NULL, session_last_seen = NULL WHERE id = :id")
            ->execute([':id' => $id]);
        osl_end_user($pdo, $id, 'disabled');
        guard_log($pdo, $actor, 'user.disable', [
            'category' => 'security', 'level' => 'warning', 'target' => ['user', $id],
            'summary'  => "Disabled the account of $who",
        ]);
        $wait = oa_role_changed($pdo, $id);
        break;
    }

    case 'enable': {
        $pdo->prepare("UPDATE users SET disabled_at = NULL WHERE id = :id")->execute([':id' => $id]);
        guard_log($pdo, $actor, 'user.enable', [
            'category' => 'security', 'level' => 'notice', 'target' => ['user', $id],
            'summary'  => "Re-enabled the account of $who",
        ]);
        $wait = oa_role_changed($pdo, $id);
        break;
    }

    default:
        guard_fail(400, 'Unknown action.');
}

/* licences_waiting: how many of the person's licences do not have the change yet
   (the licence database did not answer); it is tried again until they do. */
guard_ok(['user' => mu_public(mu_load($pdo, $id))] + (isset($wait) ? ['licences_waiting' => $wait] : []));
