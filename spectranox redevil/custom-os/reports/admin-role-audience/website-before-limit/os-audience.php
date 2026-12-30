<?php
declare(strict_types=1);

/* Offers & messages for Spectranox Security OS: the portal page for people with the "licences" privilege.

   Session, origins, limits and log as in licence-orders.php: the session goes in X-Session-Id, every
   answer is JSON with "success". A refusal is { success: false, code, message }: message is a sentence
   for the person, code says which field it belongs to (bad_title, bad_text, bad_date, bad_price,
   bad_label, not_lower, no_price, bad_audience, bad_edition, bad_places, bad_opens, bad_button, bad_url,
   bad_name, name_taken, bad_member, overlap, in_use, ended, running, used, empty, not_found, read_only, ...).

   AUDIENCE, wherever something is for somebody:
     { kind: "all" }                              everyone
     { kind: "groups", groups: ["ag-...", ...] }  everybody in at least one of these groups, 1 to 10
     { kind: "person", user_id: 12 }              one account
   In answers a person also has "name" and "email" ("" when the account was removed), and groups have
   "names": ["Batch 12", ...]. Of several things that hold for somebody the most specific wins: their own,
   then a group's, then everyone's; of equals the lower price.

   DAYS are days in India, written YYYY-MM-DD; the last day counts. null = none.
   PRICES: sent in rupees as typed ("4,999" or 4999.50) in "price"; answered in paise in "price_paise".
   STATE of an item: "active", "scheduled" (starts later) or "ended".

   GET                      -> { read_only, message, today, editions, groups, offers, banners, notices, changes,
                                 choices, limits, roles_waiting }
     read_only   true while the website is connected to the Admin Center. "message" then says so, every list
                 is empty, and every POST is refused with 409 read_only
     editions    [{ id, label, free, for_sale, price_paise | null, months }]     as sold to everybody
     groups      [{ id, name, description, auto: [...], chosen, people, created, created_by }]
                 auto: who is in it by itself (see choices.auto); chosen: people added by hand;
                 people: accounts it comes to now
     offers      [{ id, edition, edition_label, label, price_paise, normal_paise | null, starts, ends, state, audience,
                    source: "portal" | "file", orders, created, created_by, ended_at, ended_by }]
                 "file" = from the Admin Center's file (Licence orders); it cannot be changed here. The audience
                 of such an offer is { kind: "all" } or { kind: "file", computers, licences }
     banners     [{ id, title, text, style, places: [...], target, button_label, starts, ends, state, audience,
                    created, created_by, ended_at, ended_by }]     target "" = no button
     notices     [{ id, title, body, severity, popup, url, url_label, ends, state, audience,
                    created, created_by, ended_at, ended_by }]
     changes     [{ id, edition, edition_label, price_paise | null, normal_paise | null, shown: true | false | null, note,
                    audience, created, created_by }]     null = as for everybody
     choices     { auto: [{ id, label }], styles: [{ id, label }], places: [...], targets: [...], severities: [...] }
                 with the words to show
     limits      { offer_label, banner_title, banner_text, banner_button, notice_title, notice_body, notice_url_label,
                   group_name, group_description, change_note, groups_per_item, members_per_change }
     roles_waiting   licences that do not have the role of their owner yet (tried again by itself)
   Running and coming items come first, then the ended ones; each the newest first, at most 300 of a kind.

   GET ?people=<text>       -> { people: [{ id, name, email }] }     at least 2 characters, at most 10 accounts,
                                 name or e-mail; disabled accounts are left out
   GET ?group=<id>&page=0   -> { group, members: [{ id, name, email, disabled }], more }     50 a page

   POST { action: "preview", audience }  -> { people }     how many accounts get it at this moment. An item
                                 for everyone also reaches computers without an account

   Every other POST answers { id } and the lists of the GET that changed. *_change takes "id" and only the
   fields that change.
   POST { action: "group_create", name, description?, auto?: ["edition:security", "no_paid", ...], add?: [user ids] }
   POST { action: "group_change", id, name?, description?, auto?, add?: [...], remove?: [...] }
   POST { action: "group_delete", id }                     refused (in_use) while something running uses it
   POST { action: "offer_create", edition, label, price, starts?, ends?, audience }
   POST { action: "offer_change", id, label?, price?, starts?, ends?, audience? }     its edition stays
   POST { action: "banner_create", title, text, places: ["plans", "licence", "desktop"], style?, target?, button_label?,
          starts?, ends?, audience }                        target: "", "plans", "notices" or "edition:<id>"
   POST { action: "banner_change", id, ... }
   POST { action: "notice_create", title, body, severity?, popup?: bool, url?, url_label?, ends?, audience }
   POST { action: "notice_change", id, ... }
   POST { action: "offer_end" | "banner_end" | "notice_end", id }
   POST { action: "offer_delete" | "banner_delete" | "notice_delete", id }     refused (running) until it is ended;
                                 an offer somebody ordered with stays in the list (used)
   POST { action: "change_create", edition, price?: rupees | null, shown?: true | false | null, note?, audience }
                                 a price of their own, an edition hidden from them, or both; not for everyone
                                 (the normal price is under Licence orders)
   POST { action: "change_change", id, price?, shown?, note?, audience? }
   POST { action: "change_delete", id }

   See _os_audience.php. Who gets what, and what a buyer pays, is decided there and never on a page. */

require_once __DIR__ . '/_guard.php';
require_once __DIR__ . '/_licence_api.php';
require_once __DIR__ . '/_licence_orders.php';
guard_cors(['GET', 'POST']);
header('Cache-Control: no-store, private');

const OAP_LISTS = ['group' => 'groups', 'offer' => 'offers', 'banner' => 'banners', 'notice' => 'notices', 'change' => 'changes'];
const OAP_IDS   = ['group' => 'ag', 'banner' => 'b', 'notice' => 'tn', 'change' => 'po'];
const OAP_READ_ONLY = 'Offers and messages are managed in the Admin Center.';

function oap_choices(array $editions): array
{
    $list = static fn (array $x): array => array_map(static fn ($id, $label) => ['id' => $id, 'label' => $label], array_keys($x), $x);
    $names = array_column($editions, 'label', 'id');
    $auto = $open = [];
    foreach (LE_EDITIONS as $id => $e) {
        $auto['edition:' . $id] = 'Everybody with the ' . ($names[$id] ?? $e['label']);
    }
    foreach ($editions as $e) {
        $open['edition:' . $e['id']] = 'The ' . $e['label'];
    }
    return [
        'auto'       => $list($auto + ['no_paid' => 'Everybody without a paid licence']),
        'styles'     => $list(['info' => 'Information', 'offer' => 'Offer', 'warning' => 'Warning']),
        'places'     => $list(['plans' => 'Plans screen', 'licence' => 'Licence screen', 'desktop' => 'Desktop']),
        'targets'    => $list(['' => 'No button', 'plans' => 'The plans', 'notices' => 'The notices'] + $open),
        'severities' => $list(['info' => 'Information', 'warning' => 'Warning', 'critical' => 'Urgent']),
    ];
}

/** The rows of one kind: what is not over first, the newest first. */
function oap_rows(PDO $pdo, string $kind): array
{
    $over = in_array($kind, ['offer', 'banner', 'notice'], true) ? '(ended_at IS NOT NULL OR (ends IS NOT NULL AND ends < :t)), ' : '';
    $st = $pdo->prepare('SELECT * FROM ' . OA_TABLES[$kind] . " ORDER BY {$over}seq DESC LIMIT 300");
    $st->execute($over === '' ? [] : [':t' => le_offer_today()]);
    return $st->fetchAll(PDO::FETCH_ASSOC);
}

/** One list as the page gets it. */
function oap_list(PDO $pdo, string $kind, array $editions): array
{
    $rows = oap_rows($pdo, $kind);
    if ($kind === 'group') {
        $all = $rows === [] ? [] : oa_everybody($pdo);
        $chosen = $pdo->query('SELECT group_id, COUNT(*) FROM os_group_member GROUP BY group_id')->fetchAll(PDO::FETCH_KEY_PAIR);
        return array_map(static fn ($r) => ['id' => $r['id'], 'name' => $r['name'], 'description' => $r['description'], 'auto' => $r['auto'] === '' ? [] : explode(',', $r['auto']),
            'chosen' => (int) ($chosen[$r['id']] ?? 0), 'people' => oa_count($pdo, ['kind' => 'groups', 'groups' => [$r['id']]], $all),
            'created' => $r['created'], 'created_by' => $r['created_by']], $rows);
    }
    $ids = array_values(array_unique(array_filter(array_map('intval', array_column($rows, 'user_id')))));
    $people = [];
    if ($ids) {
        $st = $pdo->prepare('SELECT id, name, email FROM users WHERE id IN (' . oa_in($ids) . ')');
        $st->execute($ids);
        $people = array_column($st->fetchAll(PDO::FETCH_ASSOC), null, 'id');
    }
    $groups = $pdo->query('SELECT id, name FROM os_group')->fetchAll(PDO::FETCH_KEY_PAIR);
    $orders = $kind === 'offer' ? $pdo->query("SELECT offer_id, COUNT(*) FROM licence_order WHERE offer_id IS NOT NULL AND status <> 'cancelled' GROUP BY offer_id")->fetchAll(PDO::FETCH_KEY_PAIR) : [];
    $by    = array_column($editions, null, 'id');
    $today = le_offer_today();
    $count = static function ($json): int {
        $v = json_decode((string) $json, true);
        return is_array($v) ? count($v) : 0;
    };
    $out = [];
    foreach ($rows as $r) {
        $aud = oa_audience($r);
        if (($r['source'] ?? '') === 'file' && $aud['kind'] !== 'all') {
            $aud = ['kind' => 'file', 'computers' => $count($r['devices']), 'licences' => $count($r['licences'])];
        } elseif ($aud['kind'] === 'person') {
            $aud += ['name' => (string) ($people[$aud['user_id']]['name'] ?? ''), 'email' => (string) ($people[$aud['user_id']]['email'] ?? '')];
        } elseif ($aud['kind'] === 'groups') {
            $aud['names'] = array_map(static fn ($g) => (string) ($groups[$g] ?? 'A removed group'), $aud['groups']);
        }
        $item = ['id' => $r['id'], 'audience' => $aud, 'created' => $r['created'], 'created_by' => $r['created_by']];
        if ($kind !== 'change') {
            $item += ['state' => oa_state($r, $today), 'ends' => $r['ends'], 'ended_at' => $r['ended_at'], 'ended_by' => $r['ended_by']];
        }
        if ($kind === 'offer' || $kind === 'change') {
            $e = $by[$r['edition_id']] ?? null;
            $item += ['edition' => $r['edition_id'], 'edition_label' => $e['label'] ?? $r['edition_id'],
                'price_paise' => $r['price_paise'] === null ? null : (int) $r['price_paise'], 'normal_paise' => $e['price_paise'] ?? null];
        }
        $out[] = $item + match ($kind) {
            'offer'  => ['label' => $r['label'], 'starts' => $r['starts'], 'source' => $r['source'], 'orders' => (int) ($orders[$r['id']] ?? 0)],
            'banner' => ['title' => $r['title'], 'text' => $r['body'], 'style' => $r['style'], 'places' => explode(',', $r['places']), 'target' => $r['target'],
                'button_label' => $r['button_label'], 'starts' => $r['starts']],
            'notice' => ['title' => $r['title'], 'body' => $r['body'], 'severity' => $r['severity'], 'popup' => (bool) $r['popup'], 'url' => $r['url'], 'url_label' => $r['url_label']],
            'change' => ['shown' => $r['shown'] === null ? null : (bool) $r['shown'], 'note' => $r['note']],
        };
    }
    return $out;
}

function oap_find(PDO $pdo, string $kind, $id): array
{
    $say = ['group' => 'This group', 'offer' => 'This offer', 'banner' => 'This banner', 'notice' => 'This notice', 'change' => 'This entry'][$kind];
    $st  = $pdo->prepare('SELECT * FROM ' . OA_TABLES[$kind] . ' WHERE id = :i FOR UPDATE');
    $st->execute([':i' => is_string($id) ? $id : '']);
    return $st->fetch(PDO::FETCH_ASSOC) ?: oa_bad("$say does not exist any more. Reload the page.", 'not_found', 404);
}

/** A short name for an offer: its label, and a mark that the ids of the Admin Center's file never have. */
function oap_offer_id(string $label): string
{
    $slug = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower($label)), '-');
    return (trim(substr($slug, 0, 22), '-') ?: 'offer') . '-w' . bin2hex(random_bytes(3));
}

/** For the log: who something is for. */
function oap_whom(array $row): string
{
    return ['all' => 'everyone', 'user' => 'one person'][$row['scope']] ?? (str_contains($row['group_ids'], ',') ? 'some groups' : 'one group');
}

try {
    $pdo   = require __DIR__ . '/connection.php';
    $actor = guard_require_privilege($pdo, 'licences');
    $readOnly = lic_config() !== null;
    $method = $_SERVER['REQUEST_METHOD'] ?? '';

    if ($method === 'GET' && isset($_GET['people'])) {
        guard_rate_limit($pdo, 'os-audience-people', 300, 900);
        $q = trim(guard_str(is_string($_GET['people']) ? $_GET['people'] : '', 80));
        if (mb_strlen($q) < 2 || $readOnly) {
            guard_ok(['people' => []]);
        }
        $like = '%' . addcslashes($q, '%_\\') . '%';
        $st = $pdo->prepare('SELECT id, name, email FROM users WHERE disabled_at IS NULL AND (name LIKE :a OR email LIKE :b) ORDER BY name, id LIMIT 10');
        $st->execute([':a' => $like, ':b' => $like]);
        guard_ok(['people' => array_map(static fn ($u) => ['id' => (int) $u['id']] + $u, $st->fetchAll(PDO::FETCH_ASSOC))]);
    }
    if ($method === 'GET' && isset($_GET['group'])) {
        $st = $pdo->prepare('SELECT * FROM os_group WHERE id = :i');
        $st->execute([':i' => is_string($_GET['group']) ? $_GET['group'] : '']);
        $g = $st->fetch(PDO::FETCH_ASSOC);
        if (!$g || $readOnly) {
            oa_bad('This group does not exist any more. Reload the page.', 'not_found', 404);
        }
        $page = max(0, min(100000, (int) (is_scalar($_GET['page'] ?? 0) ? ($_GET['page'] ?? 0) : 0)));
        $st = $pdo->prepare('SELECT u.id, u.name, u.email, u.disabled_at FROM os_group_member m JOIN users u ON u.id = m.user_id WHERE m.group_id = :g ORDER BY u.name, u.id LIMIT 51 OFFSET ' . $page * 50);
        $st->execute([':g' => $g['id']]);
        $m = $st->fetchAll(PDO::FETCH_ASSOC);
        guard_ok(['group' => ['id' => $g['id'], 'name' => $g['name'], 'description' => $g['description'], 'auto' => $g['auto'] === '' ? [] : explode(',', $g['auto'])],
            'members' => array_map(static fn ($u) => ['id' => (int) $u['id'], 'name' => $u['name'], 'email' => $u['email'], 'disabled' => $u['disabled_at'] !== null], array_slice($m, 0, 50)), 'more' => count($m) > 50]);
    }
    if ($method === 'GET') {
        oa_tick_later($pdo);
        $editions = lo_editions($pdo);
        $lists = [];
        foreach (OAP_LISTS as $kind => $name) {
            $lists[$name] = $readOnly ? [] : oap_list($pdo, $kind, $editions);
        }
        guard_ok(['read_only' => $readOnly, 'message' => $readOnly ? OAP_READ_ONLY : '', 'today' => le_offer_today(),
            'editions' => array_map(static fn ($e) => array_intersect_key($e, array_flip(['id', 'label', 'free', 'for_sale', 'price_paise', 'months'])), $editions)] + $lists + [
            'choices' => oap_choices($editions),
            'limits' => ['offer_label' => 40, 'banner_title' => 60, 'banner_text' => 140, 'banner_button' => 24, 'notice_title' => 120, 'notice_body' => 2000, 'notice_url_label' => 60,
                'group_name' => 60, 'group_description' => 200, 'change_note' => 120, 'groups_per_item' => OA_GROUPS_MAX, 'members_per_change' => OA_MEMBERS_MAX],
            'roles_waiting' => $readOnly ? 0 : (int) $pdo->query('SELECT COUNT(*) FROM licence_role_queue')->fetchColumn()]);
    }
    if ($method !== 'POST') {
        guard_fail(405, 'Method not allowed.');
    }

    if ($readOnly) {
        oa_bad(OAP_READ_ONLY, 'read_only', 409);
    }
    $body   = guard_body();
    $action = is_string($body['action'] ?? null) ? $body['action'] : '';
    if ($action === 'preview') {
        guard_rate_limit($pdo, 'os-audience-preview', 300, 900);
        $row = oa_read_audience($pdo, $body['audience'] ?? null);
        guard_ok(['people' => oa_count($pdo, oa_audience($row))]);
    }
    if (!preg_match('/^(group|offer|banner|notice|change)_(create|change|end|delete)$/D', $action, $m) || ($m[2] === 'end' && in_array($m[1], ['group', 'change'], true))) {
        guard_fail(400, 'Unknown action.');
    }
    [, $kind, $do] = $m;
    guard_rate_limit($pdo, 'os-audience-change', 300, 900);
    $table = OA_TABLES[$kind];
    $by    = guard_str($actor['name'], 120);
    $editions = lo_editions($pdo); // may ask the licence service: before anything is held
    /* One change at a time: "the same days" and "still used by" are only true while nobody else writes. */
    if ((int) $pdo->query("SELECT GET_LOCK(CONCAT(DATABASE(), '.os_audience'), 8)")->fetchColumn() !== 1) {
        oa_bad('Somebody else is saving at this moment. Please try again.', 'busy', 503);
    }
    $pdo->beginTransaction();
    $old = $do === 'create' ? null : oap_find($pdo, $kind, $body['id'] ?? null);
    $id  = $old['id'] ?? '';
    if ($kind === 'offer' && $old !== null && $old['source'] !== 'portal') {
        oa_bad('This offer comes from the Admin Center. Change it there and upload the file again.', 'read_only', 409);
    }
    $dated = in_array($kind, ['offer', 'banner', 'notice'], true);
    $state = $old !== null && $dated ? oa_state($old, le_offer_today()) : '';

    if ($do === 'create' || $do === 'change') {
        if ($state === 'ended') {
            oa_bad("This $kind has ended and cannot be changed. Make a new one.", 'ended', 409);
        }
        $row = ('oa_clean_' . $kind)($pdo, $body, $old, $editions);
        $changed = 0;
        if ($do === 'create') {
            $id = $kind === 'offer' ? oap_offer_id($row['label']) : OAP_IDS[$kind] . '-' . bin2hex(random_bytes(6));
            $full = ['id' => $id, 'created' => le_now(), 'created_by' => $by] + ($kind === 'offer' ? ['source' => 'portal'] : []) + $row;
            $cols = array_keys($full);
            $pdo->prepare("INSERT INTO $table (" . implode(', ', $cols) . ') VALUES (:' . implode(', :', $cols) . ')')->execute($full);
        } else {
            $set = array_filter($row, static fn ($v, $k) => (string) $v !== (string) $old[$k] || ($v === null) !== ($old[$k] === null), ARRAY_FILTER_USE_BOTH);
            if ($set) {
                $pdo->prepare("UPDATE $table SET " . implode(', ', array_map(static fn ($k) => "$k = :$k", array_keys($set))) . ' WHERE id = :id')->execute($set + ['id' => $id]);
                $changed = count($set);
            }
        }
        if ($kind === 'group') {
            $changed += oa_members($pdo, $id, $body['add'] ?? null, $do === 'create' ? null : ($body['remove'] ?? null), $by);
        }
        if ($do === 'change' && $changed === 0) {
            oa_bad('Nothing to change.', 'empty');
        }
    } elseif ($do === 'end') {
        if ($state === 'ended') {
            oa_bad("This $kind has already ended.", 'ended', 409);
        }
        $pdo->prepare("UPDATE $table SET ended_at = :a, ended_by = :b WHERE id = :i")->execute([':a' => le_now(), ':b' => $by, ':i' => $id]);
        $row = $old;
    } else {
        $row = $old;
        if ($state === 'active') {
            oa_bad("This $kind is running. End it first.", 'running', 409);
        }
        if ($kind === 'group') {
            $used = oa_group_uses($pdo, $id);
            if ($used) {
                oa_bad('This group is still used by: ' . implode(', ', array_slice($used, 0, 4)) . (count($used) > 4 ? ' and more' : '') . '. End or change those first.', 'in_use', 409);
            }
            $pdo->prepare('DELETE FROM os_group_member WHERE group_id = :g')->execute([':g' => $id]);
        }
        if ($kind === 'offer') {
            $st = $pdo->prepare('SELECT 1 FROM licence_order WHERE offer_id = :o LIMIT 1');
            $st->execute([':o' => $id]);
            if ($st->fetchColumn()) {
                oa_bad('Somebody ordered with this offer, so it stays in the list. End it instead.', 'used', 409);
            }
        }
        $pdo->prepare("DELETE FROM $table WHERE id = :i")->execute([':i' => $id]);
    }
    $pdo->commit();

    $names = array_column($editions, 'label', 'id');
    $what  = match ($kind) {
        'group'  => 'the group ' . $row['name'],
        'offer'  => "the offer {$row['label']}: " . ($names[$row['edition_id']] ?? $row['edition_id']) . ' for ' . oa_rupees((int) $row['price_paise']) . ', for ' . oap_whom($row),
        'banner', 'notice' => "the $kind {$row['title']}, for " . oap_whom($row),
        'change' => 'what ' . oap_whom($row) . ' gets of the ' . ($names[$row['edition_id']] ?? $row['edition_id']) . ': '
            . implode(', ', array_filter([$row['price_paise'] === null ? '' : 'price ' . oa_rupees((int) $row['price_paise']), $row['shown'] === null ? '' : ($row['shown'] ? 'shown' : 'hidden')])),
    };
    guard_log($pdo, $actor, 'os_audience.' . $action, ['category' => 'settings', 'level' => 'notice', 'target' => ['os_' . $kind, $id],
        'summary' => ['create' => 'Made ', 'change' => 'Changed ', 'end' => 'Ended ', 'delete' => 'Deleted '][$do] . $what]);
    guard_ok(['id' => $id, OAP_LISTS[$kind] => oap_list($pdo, $kind, $editions)]);
} catch (LeError $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    guard_json($e->status, ['success' => false, 'code' => $e->slug, 'message' => $e->getMessage()]);
} catch (Throwable $e) {
    if (isset($pdo) && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    guard_fail(500, 'Offers and messages cannot be loaded right now. Please try again.', $e);
}
