<?php
declare(strict_types=1);

/* ==========================================================================
   Privileges (2026-12-23)

   Everyone who signs in is a user. What else a person can open is decided by
   privileges, one per area of the panel:

     - super_admin has all of them, always
     - admin has all of them unless a super admin chose a shorter list
     - everybody else has none unless a super admin gave some

   users.privileges holds the chosen list as JSON; NULL means "the default of
   the role". Only a super admin changes it (manage-users.php). Roles, the
   content export / import and emptying the activity log stay super admin only
   and are not privileges.
   ========================================================================== */

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}

const SX_PRIVILEGES = ['projects', 'users', 'licences', 'leads', 'hiring', 'content', 'analytics', 'activity', 'security', 'verification'];

/** The areas this account may manage. */
function guard_privileges(?array $user): array
{
    $role = (string) ($user['role'] ?? '');
    if ($user === null) {
        return [];
    }
    if ($role === 'super_admin') {
        return SX_PRIVILEGES;
    }
    $stored = $user['privileges'] ?? null;
    if (is_string($stored) && $stored !== '') {
        $list = json_decode($stored, true);
        // A damaged value gives nothing rather than everything.
        return is_array($list) ? array_values(array_intersect(SX_PRIVILEGES, $list)) : [];
    }
    return $role === 'admin' ? SX_PRIVILEGES : [];
}

function guard_can(?array $user, string $privilege): bool
{
    return in_array($privilege, guard_privileges($user), true);
}

/** The signed-in user, or a refusal when the privilege is missing. */
function guard_require_privilege(PDO $pdo, string $privilege): array
{
    $user = guard_require_session($pdo);
    if (!guard_can($user, $privilege)) {
        guard_log($pdo, $user, 'access_denied', [
            'category' => 'security', 'level' => 'warning',
            'summary'  => 'Tried to use "' . $privilege . '" without that privilege',
        ]);
        guard_fail(403, 'You do not have access to this.');
    }
    return $user;
}
