<?php
declare(strict_types=1);

/* ==========================================================================
   Security OS: the administrator role on licences, and who gets which offer,
   price, banner or notice (2026-12-27)

   Contract: docs/ADMIN-ROLE-AND-AUDIENCE.md of the Security OS project.

   1. THE ROLE. The record of a licence in the licence database carries "role"
      ("admin" or "super_admin") while the account that owns it has that role
      and is not disabled; otherwise the field is not there. The website is the
      one that writes it (oa_role_put). A write that fails stays in
      licence_role_queue and is tried again until it is done; oa_tick() does
      that after an answer was sent, looks for differences in the website's own
      tables, and reads a few licences each time to put right what differs in
      the licence database. A role set or taken away by hand in the Admin Center
      is marked there with role_by = "admin_center"; it stays as it is until the
      role of the account changes or the account is disabled.

   2. THE AUDIENCE. An offer, banner, notice or plan change is for everyone, for
      some groups or for one account. A group is chosen people plus, if wanted,
      everybody whose best licence is of an edition, or everybody without a paid
      licence. The rules are those of the Admin Center (acenter/audience.py,
      offers.py, banners.py, notices.py, plans.py): one person comes before a
      group, a group before everyone, then the lower price; a day is a day in
      India; a price is decided here and only for the account that is signed in.

   Used only while the website is its own licence server. With an Admin Center
   connected it decides all of this (lo_everything in _licence_orders.php).
   ========================================================================== */

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}
require_once __DIR__ . '/_licence_engine.php';

const OA_ROLES      = ['admin', 'super_admin'];
const OA_ROLE_HAND  = 'admin_center';   // role_by of a licence whose role was set by hand
const OA_TICK_S     = 60;               // how often the role is looked after at most
const OA_LOOK       = 10;               // licences read from the licence database at a time
const OA_LOOK_H     = 6;                // and each one again after so many hours

const OA_AUTO       = ['edition:student', 'edition:security', 'edition:enterprise', 'no_paid'];
const OA_STYLES     = ['info', 'offer', 'warning'];
const OA_PLACES     = ['plans', 'licence', 'desktop'];
const OA_TARGETS    = ['plans', 'notices'];               // and edition:<id>; never an address
const OA_SEVERITIES = ['info', 'warning', 'critical'];
const OA_BANNERS_MAX = 6;
const OA_NOTICES_MAX = 20;
const OA_GROUPS_MAX  = 10;              // groups in one audience
const OA_MEMBERS_MAX = 2000;            // changed at a time
const OA_PRICE_MAX   = 1000000000;
const OA_ADDRESS     = '#\bwww\.|://|\b[a-z0-9-]+\.(?:com|in|net|org|io|co|info|biz|xyz)\b#i';
// What the plans screens of the OS take for an address or a phone number, the same two rules as in its
// spectranox_plans.py: a name or a line that fits one of them is not shown there at all.
const OA_OS_ADDRESS  = '#\b[a-z][a-z0-9+.-]{1,15}\s*:\s*/\s*/|\bwww\s*\.|\b(?:mailto|javascript)\s*:|\b\d{1,3}(?:\s*\.\s*\d{1,3}){3}\b|[^\W\d_][\w-]*\.(?:[\w-]+\.)*[^\W\d_]{2,24}\b|[^\W\d_][\w-]*(?:\s+[.,]\s*|,)[^\W\d_]{2,24}\b|[^\W\d_][\w-]*\.\s+(?:com|net|org|info|biz|xyz)\b|\bdot\s+(?:com|net|org|in|io|co|info|biz|xyz)\b#iu';
const OA_OS_NUMBER   = '/\d(?:[ ().-]{0,3}\d){7,}/u';
const OA_LABEL_PLAIN = 'Special offer';
const OA_TABLES      = ['offer' => 'licence_offer', 'banner' => 'os_banner', 'notice' => 'os_notice', 'change' => 'os_plan_change', 'group' => 'os_group'];

/* -------------------------------------------------------------- the role */

/** The role a licence of this account carries now: '' for an ordinary, disabled or removed account.
    $lock: inside a transaction, so that the role cannot change before the licence is written. */
function oa_account_role(PDO $pdo, int $userId, bool $lock = false): string
{
    $st = $pdo->prepare('SELECT role, disabled_at FROM users WHERE id = :i' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute([':i' => $userId]);
    $u = $st->fetch(PDO::FETCH_ASSOC);
    return $u && $u['disabled_at'] === null && in_array($u['role'], OA_ROLES, true) ? $u['role'] : '';
}

/** Remember what the licence database says about a licence, for the groups that follow from it. */
function oa_note_record(PDO $pdo, string $hash, array $rec): void
{
    $exp   = is_string($rec['expires'] ?? null) && preg_match('/^\d{4}-\d\d-\d\d/', $rec['expires']) ? substr($rec['expires'], 0, 10) : null;
    $state = le_state($rec);
    $pdo->prepare('UPDATE licence SET rec_state = :s, rec_expires = :x, rec_edition = :e WHERE hash = :h')->execute([
        // The end date is kept beside it: a licence runs out without anybody writing it down.
        ':s' => $state === 'expired' ? 'active' : $state, ':x' => $exp,
        ':e' => isset(LE_EDITIONS[is_string($rec['edition'] ?? null) ? $rec['edition'] : '']) ? $rec['edition'] : '', ':h' => $hash]);
}

/** Bring one licence into line with its owner's account. Throws when the licence database cannot be
    reached; then nothing is changed here either. Returns true when the role was changed. */
function oa_role_put(PDO $pdo, string $hash): bool
{
    $token = le_token($pdo);
    $pdo->beginTransaction();
    try {
        // The licence row is the lock: of two changes at the same moment the later one is written last.
        $st = $pdo->prepare('SELECT user_id, key_hint, role_applied FROM licence WHERE hash = :h FOR UPDATE');
        $st->execute([':h' => $hash]);
        $l = $st->fetch(PDO::FETCH_ASSOC);
        $wrote = null;
        if ($l) {
            $want = oa_account_role($pdo, (int) $l['user_id']);
            $st = $pdo->prepare('SELECT 1 FROM users WHERE id = :i AND disabled_at IS NULL');
            $st->execute([':i' => $l['user_id']]);
            $alive = (bool) $st->fetchColumn();
            $rec = le_db('GET', 'licenses/' . $hash, null, $token);
            if (is_array($rec)) { // writing into a deleted record would bring the key back
                $byHand = ($rec['role_by'] ?? null) === OA_ROLE_HAND && $alive && ($l['role_applied'] === null || $l['role_applied'] === $want);
                if (!$byHand && (($rec['role'] ?? null) !== ($want === '' ? null : $want) || isset($rec['role_by']))) {
                    le_db('PATCH', 'licenses/' . $hash, ['role' => $want === '' ? null : $want, 'role_by' => null], $token);
                    $wrote = $want;
                }
            }
            oa_note_record($pdo, $hash, is_array($rec) ? $rec : []);
            $pdo->prepare('UPDATE licence SET role_applied = :r, rec_checked_at = NOW() WHERE hash = :h')->execute([':r' => $want, ':h' => $hash]);
        }
        $pdo->prepare('DELETE FROM licence_role_queue WHERE hash = :h')->execute([':h' => $hash]);
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    if ($wrote !== null) {
        guard_log($pdo, null, 'licence.role', ['category' => 'security', 'level' => 'notice', 'target' => ['user', $l['user_id']],
            'summary' => ($wrote === '' ? 'Took the administrator role off the licence ending ' : 'Gave the administrator role to the licence ending ') . $l['key_hint']]);
    }
    return $wrote !== null;
}

/** Work through these licences; the ones that fail wait longer each time and are never given up.
    Stops at the first one the licence database does not answer for. Returns how many still wait. */
function oa_role_work(PDO $pdo, array $hashes): int
{
    foreach (array_values($hashes) as $i => $h) {
        try {
            oa_role_put($pdo, $h);
        } catch (Throwable $e) {
            error_log('[spectranox] licence role: ' . $e->getMessage());
            $pdo->prepare('INSERT INTO licence_role_queue (hash, tries, next_at, made_at) VALUES (:h, 1, NOW() + INTERVAL 1 MINUTE, NOW())
                    ON DUPLICATE KEY UPDATE tries = tries + 1, next_at = NOW() + INTERVAL LEAST(60, POW(2, LEAST(tries, 6))) MINUTE')->execute([':h' => $h]);
            return count($hashes) - $i;
        }
    }
    return 0;
}

/** After the role or the state of an account changed: its licences follow. Written down first, so a
    failure or a closed browser loses nothing. Never throws, never undoes the change of the account.
    Returns how many licences still wait. */
function oa_role_changed(PDO $pdo, int $userId): int
{
    try {
        $st = $pdo->prepare('SELECT hash FROM licence WHERE user_id = :u ORDER BY created DESC, hash');
        $st->execute([':u' => $userId]);
        $all = $st->fetchAll(PDO::FETCH_COLUMN);
        if ($all === [] || lic_config() !== null) {
            return 0; // connected: the Admin Center looks after the role
        }
        $q = $pdo->prepare('INSERT INTO licence_role_queue (hash, tries, next_at, made_at) VALUES (:h, 0, NOW(), NOW()) ON DUPLICATE KEY UPDATE tries = 0, next_at = NOW()');
        foreach ($all as $h) {
            $q->execute([':h' => $h]);
        }
        return le_ready($pdo) ? oa_role_work($pdo, $all) : count($all);
    } catch (Throwable $e) {
        error_log('[spectranox] licence role: ' . $e->getMessage());
        return 1;
    }
}

/** Look after the role: what waits, what differs in our own tables (an account changed or removed in
    the database, a licence with another owner), then a few licences as the licence database has them. */
function oa_tick(PDO $pdo): void
{
    if (lic_config() !== null || !le_ready($pdo)) {
        return;
    }
    $st = $pdo->prepare('UPDATE licence_engine SET role_tick_at = NOW() WHERE id = 1 AND (role_tick_at IS NULL OR role_tick_at <= NOW() - INTERVAL ' . OA_TICK_S . ' SECOND)');
    $st->execute();
    if ($st->rowCount() !== 1) {
        return;
    }
    // The words are compared here as written: the two tables may have different collations.
    $pdo->exec("INSERT IGNORE INTO licence_role_queue (hash, tries, next_at, made_at)
        SELECT l.hash, 0, NOW(), NOW() FROM licence l LEFT JOIN users u ON u.id = l.user_id AND u.disabled_at IS NULL
        WHERE BINARY COALESCE(l.role_applied, '') <> CASE WHEN BINARY u.role = 'super_admin' THEN 'super_admin' WHEN BINARY u.role = 'admin' THEN 'admin' ELSE '' END LIMIT 200");
    $due = $pdo->query('SELECT hash FROM licence_role_queue WHERE next_at <= NOW() ORDER BY next_at, hash LIMIT 20')->fetchAll(PDO::FETCH_COLUMN);
    // One that failed waits its turn in the queue, so it cannot keep the others from being read.
    $look = $pdo->query('SELECT hash FROM licence WHERE (rec_checked_at IS NULL OR rec_checked_at < NOW() - INTERVAL ' . OA_LOOK_H . ' HOUR)
        AND hash NOT IN (SELECT hash FROM licence_role_queue) ORDER BY rec_checked_at, hash LIMIT ' . OA_LOOK)->fetchAll(PDO::FETCH_COLUMN);
    if (oa_role_work($pdo, array_values(array_unique(array_merge($due, $look)))) > 0) {
        // No answer: leave the licence database alone for a few minutes.
        $pdo->exec('UPDATE licence_engine SET role_tick_at = NOW() + INTERVAL 4 MINUTE WHERE id = 1');
    }
}

/** The same, once the answer of this request is on its way. */
function oa_tick_later(PDO $pdo): void
{
    register_shutdown_function(static function () use ($pdo): void {
        try {
            if ($pdo->inTransaction()) {
                return;
            }
            ignore_user_abort(true);
            foreach (['litespeed_finish_request', 'fastcgi_finish_request'] as $f) {
                if (function_exists($f)) {
                    $f();
                    break;
                }
            }
            oa_tick($pdo);
        } catch (Throwable $e) {
            error_log('[spectranox] licence role: ' . $e->getMessage());
        }
    });
}

/* ---------------------------------------------------------- who is asking */

/** The best licence somebody still has: [edition id or '', whether it is a paid one]. A licence that
    ran out or was taken back does not count, a paused one does: it is still theirs. */
function oa_best(array $licences): array
{
    $best = '';
    $today = gmdate('Y-m-d');
    foreach ($licences as $l) {
        if (in_array($l['rec_state'], ['revoked', 'unpublished'], true) || ($l['rec_expires'] !== null && $l['rec_expires'] < $today)) {
            continue;
        }
        $e = $l['rec_edition'] !== '' ? $l['rec_edition'] : $l['edition_id'];
        $e = isset(LE_EDITIONS[$e]) ? $e : 'student';
        if ($best === '' || LE_EDITIONS[$e]['rank'] > LE_EDITIONS[$best]['rank']) {
            $best = $e;
        }
    }
    return [$best, $best !== '' && LE_EDITIONS[$best]['rank'] > 1];
}

/** The automatic groups that follow from it. */
function oa_auto_of(array $licences): array
{
    [$best, $paid] = oa_best($licences);
    return array_merge($best === '' ? [] : ['edition:' . $best], $paid ? [] : ['no_paid']);
}

function oa_in(array $values): string
{
    return implode(',', array_fill(0, count($values), '?'));
}

/**
 * Who asks: ['user_id' => the signed-in account or 0, 'users' => accounts, 'groups' => ids of their groups,
 * 'device' => the computer]. A computer names nobody by itself: the account is the one whose licence it
 * says it runs on, and the ones connected through that licence. Somebody who had the computer before, on
 * another licence, is not asked for. Without a licence that is in use here, a connection counts while its
 * own licence is still in use on this computer. That is enough to show something, never to give a
 * price: oa_includes() asks for user_id then.
 */
function oa_who(PDO $pdo, int $userId, string $device = '', string $licence = ''): array
{
    $users = [];
    if ($userId > 0) {
        $users[] = $userId;
    } elseif ($device !== '') {
        $st = $pdo->prepare('SELECT licence_hash, user_id FROM os_link WHERE machine = :m AND ended_at IS NULL');
        $st->execute([':m' => $device]);
        $links = $st->fetchAll(PDO::FETCH_ASSOC);
        $on    = array_values(array_unique(array_column($links, 'licence_hash')));
        // Believed while this computer is not known on another licence, or is really in use on this one.
        $on = $licence !== '' && ($on === [] || in_array($licence, $on, true) || oa_activated($pdo, $licence, $device))
            ? [$licence]
            : array_values(array_filter($on, static fn ($h) => oa_activated($pdo, $h, $device)));
        $users = array_map('intval', array_column(array_filter($links, static fn ($l) => in_array($l['licence_hash'], $on, true)), 'user_id'));
        if ($on) {
            $st = $pdo->prepare('SELECT user_id FROM licence WHERE hash IN (' . oa_in($on) . ')');
            $st->execute($on);
            $users = array_merge($users, array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN)));
        }
    }
    $users = array_values(array_unique($users));
    if ($users) {
        $st = $pdo->prepare('SELECT id FROM users WHERE disabled_at IS NULL AND id IN (' . oa_in($users) . ')');
        $st->execute($users);
        $users = array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN));
    }
    $groups = [];
    if ($users) {
        $st = $pdo->prepare('SELECT DISTINCT group_id FROM os_group_member WHERE user_id IN (' . oa_in($users) . ')');
        $st->execute($users);
        $groups = $st->fetchAll(PDO::FETCH_COLUMN);
        $st = $pdo->prepare('SELECT edition_id, rec_edition, rec_state, rec_expires FROM licence WHERE user_id IN (' . oa_in($users) . ')');
        $st->execute($users);
        $auto = oa_auto_of($st->fetchAll(PDO::FETCH_ASSOC));
        foreach ($pdo->query("SELECT id, auto FROM os_group WHERE auto <> ''")->fetchAll(PDO::FETCH_KEY_PAIR) as $id => $list) {
            if (array_intersect(explode(',', $list), $auto)) {
                $groups[] = $id;
            }
        }
    }
    return ['user_id' => $userId, 'users' => $users, 'groups' => array_values(array_unique($groups)), 'device' => $device];
}

/** Is this computer in use on this licence? No answer is a no. */
function oa_activated(PDO $pdo, string $licence, string $device): bool
{
    try {
        $st = $pdo->prepare('SELECT 1 FROM licence WHERE hash = :h');
        $st->execute([':h' => $licence]);
        return $st->fetchColumn() && le_ready($pdo) && is_array(le_db('GET', "activations/$licence/$device", null, le_token($pdo)));
    } catch (Throwable $e) {
        return false;
    }
}

/** The audience of a kept row: {kind: all} | {kind: groups, groups} | {kind: person, user_id}. An odd one is for nobody. */
function oa_audience(array $row): array
{
    return match ($row['scope']) {
        'all'   => ['kind' => 'all'],
        'user'  => ['kind' => 'person', 'user_id' => (int) $row['user_id']],
        default => ['kind' => 'groups', 'groups' => array_values(array_filter(explode(',', (string) $row['group_ids'])))],
    };
}

/** 0 for one person, 1 for a group, 2 for everyone: the lowest wins. */
function oa_rank(string $scope): int
{
    return ['user' => 0, 'group' => 1][$scope] ?? 2;
}

/** The one place that says whether something is for the one who asks. $paying: the answer decides a price. */
function oa_includes(array $row, array $who, bool $paying = false): bool
{
    $a = oa_audience($row);
    if ($a['kind'] === 'all') {
        return true;
    }
    if ($paying && $who['user_id'] < 1) {
        return false;
    }
    return $a['kind'] === 'person' ? in_array($a['user_id'], $who['users'], true) : (bool) array_intersect($a['groups'], $who['groups']);
}

/* ------------------------------------------------------ what somebody gets */

/** active, scheduled or ended, on this day in India. */
function oa_state(array $row, string $today): string
{
    return match (true) {
        !empty($row['ended_at']) || (!empty($row['ends']) && $today > $row['ends']) => 'ended',
        !empty($row['starts']) && $today < $row['starts'] => 'scheduled',
        default => 'active',
    };
}

/** What is not over of one kind, the newest first. */
function oa_open_rows(PDO $pdo, string $kind): array
{
    $st = $pdo->prepare('SELECT * FROM ' . OA_TABLES[$kind] . ' WHERE ended_at IS NULL AND (ends IS NULL OR ends >= :t) ORDER BY seq DESC');
    $st->execute([':t' => le_offer_today()]);
    return $st->fetchAll(PDO::FETCH_ASSOC);
}

/** The editions with this person's own prices, and without the ones hidden from them. */
function oa_editions(PDO $pdo, array $editions, array $who, bool $paying = false): array
{
    $found = [];
    foreach ($pdo->query('SELECT * FROM os_plan_change ORDER BY seq DESC')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        if (oa_includes($r, $who, $paying)) {
            $found[$r['edition_id']][] = $r;
        }
    }
    $out = [];
    foreach ($editions as $e) {
        $price = $shown = null;
        foreach ($found[$e['id']] ?? [] as $r) {
            $rank = oa_rank($r['scope']);
            if ($r['price_paise'] !== null && ($price === null || [$rank, (int) $r['price_paise']] < $price)) {
                $price = [$rank, (int) $r['price_paise']];
            }
            if ($r['shown'] !== null && ($shown === null || [$rank, 1 - (int) $r['shown']] < $shown)) {
                $shown = [$rank, 1 - (int) $r['shown']];
            }
        }
        if ($shown !== null && $shown[1] === 1) {
            continue;
        }
        if ($shown !== null && !$e['free']) {
            $e['for_sale'] = true;
        }
        if ($price !== null && $e['price_paise'] !== null && !$e['free'] && $price[1] !== $e['price_paise']) {
            $e['price_paise'] = $price[1];
            $e['own_price'] = true;
        }
        $out[] = $e;
    }
    return $out;
}

/** The banners that run today for the one who asks: their own, their groups', everyone's; the newest first. */
function oa_banners(PDO $pdo, array $who, array $editions): array
{
    $today = le_offer_today();
    $ids = array_column($editions, 'id');
    $found = [[], [], []];
    foreach (oa_open_rows($pdo, 'banner') as $r) {
        if (oa_state($r, $today) !== 'active' || !oa_includes($r, $who)) {
            continue;
        }
        $b = ['id' => $r['id'], 'title' => $r['title'], 'text' => $r['body'], 'style' => $r['style'], 'places' => explode(',', $r['places']), 'scope' => $r['scope']];
        if ($r['ends'] !== null) {
            $b['ends'] = $r['ends'];
        }
        [$target, $edition] = explode(':', $r['target'], 2) + ['', ''];
        // The edition is gone, or not for this person: the banner stays, without its button.
        if ($target !== '' && ($target !== 'edition' || in_array($edition, $ids, true))) {
            $b['button'] = ['label' => $r['button_label'], 'target' => $target] + ($target === 'edition' ? ['edition' => $edition] : []);
        }
        $found[oa_rank($r['scope'])][] = $b;
    }
    return array_slice(array_merge(...$found), 0, OA_BANNERS_MAX);
}

/** The notices shown today to the one who asks, the newest first. The OS knows the words "group" and
    "user" here (a notice for everyone used to travel another way), so everyone is told as a group. */
function oa_notices(PDO $pdo, array $who): array
{
    $out = [];
    foreach (oa_open_rows($pdo, 'notice') as $r) {
        if (!oa_includes($r, $who)) {
            continue;
        }
        $n = ['id' => $r['id'], 'title' => $r['title'], 'body' => $r['body'], 'severity' => $r['severity'], 'created' => $r['created'],
            'popup' => (bool) $r['popup'], 'scope' => $r['scope'] === 'user' ? 'user' : 'group'];
        if ($r['ends'] !== null) {
            $n['expires'] = (new DateTimeImmutable($r['ends'], new DateTimeZone('Asia/Kolkata')))->modify('+1 day')->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
        }
        if ($r['url'] !== '') {
            $n += ['url' => $r['url']] + ($r['url_label'] === '' ? [] : ['url_label' => $r['url_label']]);
        }
        $out[] = $n;
        if (count($out) === OA_NOTICES_MAX) {
            break;
        }
    }
    return $out;
}

/* -------------------------------------------------- what the team entered */

function oa_bad(string $message, string $code, int $status = 422): never
{
    throw new LeError($message, $status, $code);
}

/** The text as it is checked: without the two characters that only join letters in Indian scripts and
    build some emoji. They are not seen by themselves; the OS keeps them, so they are allowed. */
function oa_seen(string $t): string
{
    return str_replace(["\u{200C}", "\u{200D}"], '', $t);
}

/** Why a plans screen of the OS would leave out this name or line, as the words that say what to
    change; '' when it shows it. */
function oa_os_refuses(string $t): string
{
    return match (true) {
        preg_match(OA_OS_NUMBER, $t) !== 0 => 'too many digits together. Leave out phone numbers and long dates, or write a date like 5 January',
        preg_match(OA_OS_ADDRESS, $t) !== 0 => 'it reads like a web address. Put a space after each comma and full stop, and none before it',
        default => '',
    };
}

/** Text a screen shows as it is: one line, no markup, no web address. */
function oa_plain($raw, string $what, int $limit, string $code, bool $required = true): string
{
    $t = is_string($raw) ? preg_replace('/\s+/u', ' ', $raw) : '';
    $t = is_string($t) ? trim($t) : oa_bad("$what: use plain words, and no web address or markup.", $code);
    $seen = oa_seen($t);
    if (trim($seen) === '') {
        return $required ? oa_bad("$what is missing.", $code) : '';
    }
    if (mb_strlen($t) > $limit) {
        oa_bad("$what can be at most $limit characters long.", $code);
    }
    if (preg_match('/[<>{}\\\\`]|\p{C}/u', $seen) || preg_match(OA_ADDRESS, $seen)) {
        oa_bad("$what: use plain words, and no web address or markup.", $code);
    }
    return $t;
}

function oa_day($raw, string $what): ?string
{
    if ($raw === null || $raw === '') {
        return null;
    }
    $d = is_string($raw) ? DateTime::createFromFormat('!Y-m-d', $raw) : false;
    return $d !== false && $d->format('Y-m-d') === $raw && $raw >= '2000-01-01' && $raw <= '2100-01-01' ? $raw : oa_bad("$what is not a date.", 'bad_date');
}

/** First and last day, where the request names them. */
function oa_days(array $in, array &$row, bool $new, string $thing): void
{
    foreach (['starts' => 'The first day', 'ends' => 'The last day'] as $k => $what) {
        if (array_key_exists($k, $row) && array_key_exists($k, $in)) {
            $row[$k] = oa_day($in[$k], $what);
        }
    }
    if (($row['starts'] ?? null) !== null && $row['ends'] !== null && $row['ends'] < $row['starts']) {
        oa_bad('The last day is before the first day.', 'bad_date');
    }
    if ($row['ends'] !== null && $row['ends'] < le_offer_today() && ($new || array_key_exists('ends', $in))) {
        oa_bad("The last day is already over. To stop $thing, use End now.", 'bad_date');
    }
}

/** The audience as entered -> scope, group_ids, user_id. */
function oa_read_audience(PDO $pdo, $raw, bool $allowAll = true): array
{
    $kind = is_array($raw) ? ($raw['kind'] ?? null) : null;
    if ($kind === 'all' && $allowAll) {
        return ['scope' => 'all', 'group_ids' => '', 'user_id' => null];
    }
    if ($kind === 'groups') {
        $g = is_array($raw['groups'] ?? null) ? array_values(array_unique(array_filter($raw['groups'], 'is_string'))) : [];
        if ($g === []) {
            oa_bad('Choose at least one group.', 'bad_audience');
        }
        if (count($g) > OA_GROUPS_MAX) {
            oa_bad('Choose at most ' . OA_GROUPS_MAX . ' groups.', 'bad_audience');
        }
        $st = $pdo->prepare('SELECT COUNT(*) FROM os_group WHERE id IN (' . oa_in($g) . ')');
        $st->execute($g);
        if ((int) $st->fetchColumn() !== count($g) || count($g) !== count($raw['groups'])) {
            oa_bad('One of the chosen groups does not exist any more.', 'bad_audience');
        }
        sort($g);
        return ['scope' => 'group', 'group_ids' => implode(',', $g), 'user_id' => null];
    }
    if ($kind === 'person') {
        $id = filter_var($raw['user_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $st = $pdo->prepare('SELECT id FROM users WHERE id = :i');
        $st->execute([':i' => (int) $id]);
        if ($id === false || !$st->fetchColumn()) {
            oa_bad('Choose the person from the list.', 'bad_audience');
        }
        return ['scope' => 'user', 'group_ids' => '', 'user_id' => $id];
    }
    oa_bad('Choose who it is for: ' . ($allowAll ? 'everyone, ' : '') . 'some groups, or one person.', 'bad_audience');
}

function oa_rupees(int $paise): string
{
    $whole = (string) intdiv($paise, 100);
    $head  = strlen($whole) > 3 ? preg_replace('/\B(?=(\d{2})+$)/', ',', substr($whole, 0, -3)) . ',' : '';
    return 'Rs ' . $head . substr($whole, -3) . ($paise % 100 ? sprintf('.%02d', $paise % 100) : '');
}

/** An amount in rupees as typed, in paise. */
function oa_price($raw, string $what): int
{
    $p = lo_price($raw);
    return is_int($p) && $p <= OA_PRICE_MAX ? $p : oa_bad("$what must be an amount in rupees, for example 4999.", 'bad_price');
}

/** One edition of the list, or a refusal. */
function oa_edition(array $editions, $id): array
{
    foreach ($editions as $e) {
        if ($e['id'] === $id) {
            return $e;
        }
    }
    oa_bad('Choose the edition.', 'bad_edition');
}

/** An offer as it will be kept. $old: the one that is changed; its edition stays. */
function oa_clean_offer(PDO $pdo, array $in, ?array $old, array $editions): array
{
    $row = $old ?? ['edition_id' => '', 'label' => '', 'price_paise' => 0, 'starts' => null, 'ends' => null];
    if ($old === null) {
        $row['edition_id'] = oa_edition($editions, $in['edition'] ?? null)['id'];
    } elseif (array_key_exists('edition', $in) && $in['edition'] !== $old['edition_id']) {
        oa_bad('An offer stays with its edition. End this one and make a new one.', 'bad_edition');
    }
    $e = oa_edition($editions, $row['edition_id']);
    if ($old === null || array_key_exists('label', $in)) {
        $l = is_string($in['label'] ?? null) ? trim((string) preg_replace('/\s+/', ' ', $in['label'])) : '';
        if ($l === '') {
            oa_bad('Give the offer a name, for example New Year offer.', 'bad_label');
        }
        if (mb_strlen($l) > 40) {
            oa_bad('The name can be at most 40 characters long.', 'bad_label');
        }
        if (!preg_match('/^[A-Za-z0-9 .,:;!?\'()\/+%-]+$/D', $l) || preg_match(OA_ADDRESS, $l) || preg_match('/\d{8,}/', $l)) {
            oa_bad('Use plain letters, numbers and simple punctuation in the name, and no web address or phone number.', 'bad_label');
        }
        if (($why = oa_os_refuses($l)) !== '') {
            oa_bad("This name cannot be shown on the laptop: $why.", 'bad_label');
        }
        $row['label'] = $l;
    }
    if ($old === null || array_key_exists('price', $in)) {
        $row['price_paise'] = oa_price($in['price'] ?? null, 'The offer price');
    }
    if ($e['price_paise'] === null || $e['free']) {
        oa_bad("The {$e['label']} has no normal price yet. Set it first, under Licence orders.", 'no_price');
    }
    if ((int) $row['price_paise'] >= $e['price_paise']) {
        oa_bad('The offer price must be lower than the normal price (' . oa_rupees($e['price_paise']) . ').', 'not_lower');
    }
    oa_days($in, $row, $old === null, 'an offer');
    if ($old === null || array_key_exists('audience', $in)) {
        $row = oa_read_audience($pdo, $in['audience'] ?? null) + $row;
    }
    $row = array_intersect_key($row, array_flip(['edition_id', 'label', 'price_paise', 'starts', 'ends', 'scope', 'group_ids', 'user_id']));
    foreach (oa_open_rows($pdo, 'offer') as $r) {
        if ($r['id'] !== ($old['id'] ?? '') && $r['source'] === 'portal' && $r['edition_id'] === $row['edition_id']
            && [$r['scope'], (string) $r['group_ids'], (int) $r['user_id']] === [$row['scope'], (string) $row['group_ids'], (int) $row['user_id']]
            && max($r['starts'] ?? '', $row['starts'] ?? '') <= min($r['ends'] ?? '9999', $row['ends'] ?? '9999')) {
            oa_bad('There is already an offer for ' . ['all' => 'everyone', 'group' => 'the same groups', 'user' => 'the same person'][$row['scope']]
                . " on this edition in these days ({$r['label']}). End it first, or choose other days.", 'overlap', 409);
        }
    }
    return $row;
}

function oa_clean_banner(PDO $pdo, array $in, ?array $old, array $editions): array
{
    $new = $old === null;
    $row = $old ?? ['title' => '', 'body' => '', 'style' => 'info', 'places' => '', 'target' => '', 'button_label' => '', 'starts' => null, 'ends' => null];
    if ($new || array_key_exists('title', $in)) {
        $row['title'] = oa_plain($in['title'] ?? null, 'The title', 60, 'bad_title');
    }
    if ($new || array_key_exists('text', $in)) {
        $row['body'] = oa_plain($in['text'] ?? null, 'The text', 140, 'bad_text');
    }
    if (array_key_exists('style', $in)) {
        $row['style'] = in_array($in['style'], OA_STYLES, true) ? $in['style'] : oa_bad('Choose a look: information, offer or warning.', 'bad_style');
    }
    if ($new || array_key_exists('places', $in)) {
        $p = is_array($in['places'] ?? null) ? $in['places'] : [];
        if ($p === [] || array_filter($p, static fn ($x) => !in_array($x, OA_PLACES, true))) {
            oa_bad('Choose where the banner shows: the plans screen, the licence screen, the desktop.', 'bad_places');
        }
        $row['places'] = implode(',', array_values(array_intersect(OA_PLACES, $p)));
    }
    if (array_key_exists('target', $in) || array_key_exists('button_label', $in)) {
        $t = array_key_exists('target', $in) ? ($in['target'] ?? '') : $row['target'];
        $ok = $t === '' || in_array($t, OA_TARGETS, true) || (is_string($t) && str_starts_with($t, 'edition:') && in_array(substr($t, 8), array_column($editions, 'id'), true));
        if (!$ok) {
            oa_bad('Choose what the button opens from the list. A banner cannot open a web address.', 'bad_opens');
        }
        $l = oa_plain(array_key_exists('button_label', $in) ? $in['button_label'] : $row['button_label'], 'The text of the button', 24, 'bad_button', false);
        if ($t !== '' && $l === '') {
            oa_bad('Give the button a text, for example See the plans.', 'bad_button');
        }
        if ($t === '' && $l !== '') {
            oa_bad('Choose what the button opens.', 'bad_opens');
        }
        [$row['target'], $row['button_label']] = [$t, $l];
    }
    oa_days($in, $row, $new, 'a banner');
    if ($new || array_key_exists('audience', $in)) {
        $row = oa_read_audience($pdo, $in['audience'] ?? null) + $row;
    }
    return array_intersect_key($row, array_flip(['title', 'body', 'style', 'places', 'target', 'button_label', 'starts', 'ends', 'scope', 'group_ids', 'user_id']));
}

function oa_clean_notice(PDO $pdo, array $in, ?array $old, array $editions): array
{
    $new = $old === null;
    $row = $old ?? ['title' => '', 'body' => '', 'severity' => 'info', 'popup' => 1, 'url' => '', 'url_label' => '', 'ends' => null];
    $text = static function (string $k, int $max, string $say, bool $lines) use ($in): string {
        $t = is_string($in[$k] ?? null) ? trim(str_replace(["\r\n", "\r"], "\n", $in[$k])) : '';
        if (!mb_check_encoding($t, 'UTF-8') || preg_match($lines ? '/[^\P{C}\n\t]/u' : '/\p{C}/u', oa_seen($t))) {
            oa_bad("$say has signs that cannot be shown.", $k === 'body' ? 'bad_text' : 'bad_title');
        }
        $t = trim(oa_seen($t)) === '' ? '' : $t;
        return mb_strlen($t) <= $max ? $t : oa_bad("$say can be at most " . number_format($max) . ' characters long.', $k === 'body' ? 'bad_text' : 'bad_title');
    };
    if ($new || array_key_exists('title', $in)) {
        $row['title'] = $text('title', 120, 'The title', false);
    }
    if ($new || array_key_exists('body', $in)) {
        $row['body'] = $text('body', 2000, 'The text', true);
    }
    if ($row['title'] === '' || $row['body'] === '') {
        oa_bad('A notice needs a title and a text.', $row['title'] === '' ? 'bad_title' : 'bad_text');
    }
    if (array_key_exists('severity', $in)) {
        $row['severity'] = in_array($in['severity'], OA_SEVERITIES, true) ? $in['severity'] : oa_bad('Choose how important it is.', 'bad_severity');
    }
    if (array_key_exists('popup', $in)) {
        $row['popup'] = empty($in['popup']) ? 0 : 1;
    }
    if (array_key_exists('url', $in)) {
        $u = is_string($in['url']) ? trim($in['url']) : '';
        if ($u !== '' && (strlen($u) > 500 || !preg_match('#^https://[A-Za-z0-9.-]+(?::\d{1,5})?(?:[/?\#][\x21-\x7e]*)?$#D', $u) || preg_match('/["<>\\\\^`{|}]/', $u))) {
            oa_bad('The link must start with https:// and have no spaces.', 'bad_url');
        }
        $row['url'] = $u;
    }
    if (array_key_exists('url_label', $in)) {
        $row['url_label'] = oa_plain($in['url_label'], 'The text of the link', 60, 'bad_url', false);
    }
    if ($row['url'] === '') {
        $row['url_label'] = '';
    }
    oa_days($in, $row, $new, 'a notice');
    if ($new || array_key_exists('audience', $in)) {
        $row = oa_read_audience($pdo, $in['audience'] ?? null) + $row;
    }
    return array_intersect_key($row, array_flip(['title', 'body', 'severity', 'popup', 'url', 'url_label', 'ends', 'scope', 'group_ids', 'user_id']));
}

/** Another price for an edition, or the edition hidden or shown, for some people. */
function oa_clean_change(PDO $pdo, array $in, ?array $old, array $editions): array
{
    $row = $old ?? ['edition_id' => '', 'price_paise' => null, 'shown' => null, 'note' => ''];
    if ($old === null) {
        $row['edition_id'] = oa_edition($editions, $in['edition'] ?? null)['id'];
    } elseif (array_key_exists('edition', $in) && $in['edition'] !== $old['edition_id']) {
        oa_bad('It stays with its edition. Remove this one and make a new one.', 'bad_edition');
    }
    $e = oa_edition($editions, $row['edition_id']);
    if (array_key_exists('price', $in)) {
        if ($in['price'] === null || $in['price'] === '') {
            $row['price_paise'] = null;
        } elseif ($e['price_paise'] === null || $e['free']) {
            oa_bad("The {$e['label']} has no normal price yet. Set it first, under Licence orders.", 'no_price');
        } else {
            $row['price_paise'] = oa_price($in['price'], 'The price');
        }
    }
    if (array_key_exists('shown', $in)) {
        $row['shown'] = $in['shown'] === null ? null : (is_bool($in['shown']) ? (int) $in['shown'] : oa_bad('Choose: as for everybody, shown or hidden.', 'bad_value'));
    }
    if (array_key_exists('note', $in)) {
        $row['note'] = oa_plain($in['note'], 'The note', 120, 'bad_note', false);
    }
    if ($row['price_paise'] === null && $row['shown'] === null) {
        oa_bad('Give another price, or say whether the edition is shown, or both.', 'empty');
    }
    if ($old === null || array_key_exists('audience', $in)) {
        $row = oa_read_audience($pdo, $in['audience'] ?? null, false) + $row;
    }
    $st = $pdo->prepare('SELECT id FROM os_plan_change WHERE edition_id = :e AND scope = :s AND group_ids = :g AND COALESCE(user_id, 0) = :u AND id <> :i');
    $st->execute([':e' => $row['edition_id'], ':s' => $row['scope'], ':g' => $row['group_ids'], ':u' => (int) $row['user_id'], ':i' => $old['id'] ?? '']);
    if ($st->fetchColumn()) {
        oa_bad('These people already have something of their own for this edition. Change that one.', 'overlap', 409);
    }
    return array_intersect_key($row, array_flip(['edition_id', 'price_paise', 'shown', 'note', 'scope', 'group_ids', 'user_id']));
}

function oa_clean_group(PDO $pdo, array $in, ?array $old, array $editions): array
{
    $row = $old ?? ['name' => '', 'description' => '', 'auto' => ''];
    if ($old === null || array_key_exists('name', $in)) {
        $row['name'] = oa_plain($in['name'] ?? null, 'The name of the group', 60, 'bad_name');
    }
    if (array_key_exists('description', $in)) {
        $row['description'] = oa_plain($in['description'], 'The description', 200, 'bad_description', false);
    }
    if (array_key_exists('auto', $in)) {
        $a = is_array($in['auto']) ? $in['auto'] : oa_bad('Choose from the list who is in the group by itself.', 'bad_auto');
        if (array_filter($a, static fn ($x) => !in_array($x, OA_AUTO, true))) {
            oa_bad('Choose from the list who is in the group by itself.', 'bad_auto');
        }
        $row['auto'] = implode(',', array_values(array_intersect(OA_AUTO, $a)));
    }
    $st = $pdo->prepare('SELECT 1 FROM os_group WHERE name = :n AND id <> :i');
    $st->execute([':n' => $row['name'], ':i' => $old['id'] ?? '']);
    if ($st->fetchColumn()) {
        oa_bad('Another group already has this name.', 'name_taken', 409);
    }
    return array_intersect_key($row, array_flip(['name', 'description', 'auto']));
}

/** Add and remove people. Returns how many really changed. */
function oa_members(PDO $pdo, string $group, $add, $remove, string $by): int
{
    $ids = static function ($v): array {
        $v = is_array($v) ? array_values($v) : [];
        foreach ($v as $x) {
            if (!is_int($x) && !(is_string($x) && preg_match('/^[1-9]\d{0,9}$/D', $x))) {
                oa_bad('Choose the person from the list.', 'bad_member');
            }
        }
        return array_values(array_unique(array_map('intval', $v)));
    };
    [$add, $remove] = [$ids($add), $ids($remove)];
    if (count($add) + count($remove) > OA_MEMBERS_MAX) {
        oa_bad('Change at most ' . number_format(OA_MEMBERS_MAX) . ' people at a time.', 'too_many');
    }
    $n = 0;
    if ($add) {
        $st = $pdo->prepare('SELECT COUNT(*) FROM users WHERE id IN (' . oa_in($add) . ')');
        $st->execute($add);
        if ((int) $st->fetchColumn() !== count($add)) {
            oa_bad('There is no such person.', 'bad_member');
        }
        $st = $pdo->prepare('INSERT IGNORE INTO os_group_member (group_id, user_id, added, added_by) VALUES (:g, :u, :a, :b)');
        foreach ($add as $u) {
            $st->execute([':g' => $group, ':u' => $u, ':a' => le_now(), ':b' => $by]);
            $n += $st->rowCount();
        }
    }
    $st = $pdo->prepare('DELETE FROM os_group_member WHERE group_id = :g AND user_id = :u');
    foreach ($remove as $u) {
        $st->execute([':g' => $group, ':u' => $u]);
        $n += $st->rowCount();
    }
    return $n;
}

/** What still uses a group, in words. */
function oa_group_uses(PDO $pdo, string $group): array
{
    $out = [];
    foreach (['offer' => 'the offer ', 'banner' => 'the banner ', 'notice' => 'the notice '] as $kind => $say) {
        foreach (oa_open_rows($pdo, $kind) as $r) {
            if ($r['scope'] === 'group' && in_array($group, explode(',', (string) $r['group_ids']), true)) {
                $out[] = $say . ($r['label'] ?? $r['title']);
            }
        }
    }
    foreach ($pdo->query("SELECT edition_id, group_ids FROM os_plan_change WHERE scope = 'group'")->fetchAll(PDO::FETCH_ASSOC) as $r) {
        if (in_array($group, explode(',', $r['group_ids']), true)) {
            $out[] = 'a price or a hidden plan of the ' . (LE_EDITIONS[$r['edition_id']]['label'] ?? $r['edition_id']);
        }
    }
    return $out;
}

/* ----------------------------------------------------------------- counting */

/** [account id => its automatic groups] of every account that is not disabled. */
function oa_everybody(PDO $pdo): array
{
    $mine = [];
    foreach ($pdo->query('SELECT user_id, edition_id, rec_edition, rec_state, rec_expires FROM licence')->fetchAll(PDO::FETCH_ASSOC) as $l) {
        $mine[(int) $l['user_id']][] = $l;
    }
    $out = [];
    foreach ($pdo->query('SELECT id FROM users WHERE disabled_at IS NULL')->fetchAll(PDO::FETCH_COLUMN) as $id) {
        $out[(int) $id] = oa_auto_of($mine[(int) $id] ?? []);
    }
    return $out;
}

/** How many accounts an audience comes to at this moment. */
function oa_count(PDO $pdo, array $audience, ?array $all = null): int
{
    $all ??= oa_everybody($pdo);
    if ($audience['kind'] === 'all') {
        return count($all);
    }
    if ($audience['kind'] === 'person') {
        return isset($all[$audience['user_id']]) ? 1 : 0;
    }
    if ($audience['groups'] === []) {
        return 0;
    }
    $st = $pdo->prepare('SELECT DISTINCT user_id FROM os_group_member WHERE group_id IN (' . oa_in($audience['groups']) . ')');
    $st->execute($audience['groups']);
    $in = array_intersect_key(array_flip($st->fetchAll(PDO::FETCH_COLUMN)), $all);
    $st = $pdo->prepare("SELECT auto FROM os_group WHERE auto <> '' AND id IN (" . oa_in($audience['groups']) . ')');
    $st->execute($audience['groups']);
    $auto = explode(',', implode(',', $st->fetchAll(PDO::FETCH_COLUMN)));
    foreach ($all as $id => $theirs) {
        if (array_intersect($theirs, $auto)) {
            $in[$id] = true;
        }
    }
    return count($in);
}
