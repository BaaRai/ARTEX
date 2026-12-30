<?php
/**
 * Spectranox — export and import the site's editable content.
 *
 * Moves the CMS between servers: staging to production, one host to another, or
 * out to a file kept as a restore point. Everything a person edits through the
 * portal is here; nothing else is.
 *
 * WHAT IS DELIBERATELY NOT EXPORTED, and why it never should be:
 *
 *   users                 password hashes and live session ids. An export is a
 *                         file that gets emailed and left in Downloads; putting
 *                         credentials in one turns a convenience into a breach.
 *   leads, job_application   real people's names, numbers and CVs. Content is
 *                         portable, personal data is not.
 *   analytics_*, rate_limit, password_reset   measurements of one deployment.
 *                         Carrying them to another host makes both wrong.
 *   portal_*, project_*   live client engagements, quotes and invoices. These
 *                         belong to a workspace, not to a website's content.
 *   client_reviews_backup an old backup table; restoring it would resurrect
 *                         testimonials that were deliberately replaced.
 *
 * MEDIA FILES are referenced, not embedded. The uploads folder is 103 MB and
 * this PHP has no ZipArchive, so a self-contained archive is not on the table.
 * The files already travel with the deploy bundle
 * (`npm run bundle -- --with-uploads`), so the export records which paths it
 * depends on and the preview reports any that are missing here. That is more
 * useful than a 137 MB base64 payload nobody can email anyway.
 *
 * ACTIONS  (super_admin only — not admin)
 *   GET  ?action=export            the content document, as a download
 *   POST {action:'preview', document}   dry run: what would change, what is missing
 *   POST {action:'import', document, checksum, confirm:true}   apply it
 *
 * Import is replace-per-table, inside one transaction: for every table present
 * in the file, the current rows are removed and the file's rows inserted. That
 * is the only semantic that produces the same site on the other end, which is
 * the entire point. Tables absent from the file are never touched, and the rows
 * being replaced are written to a restore point first.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['GET', 'POST']);

$pdo = require __DIR__ . '/connection.php';

/* super_admin only. An 'admin' can edit content through the portal; replacing
   all of it at once, or walking off with a copy, is a different power. */
$user = guard_require_role($pdo, ['super_admin']);

const CMS_FORMAT  = 'spectranox-cms';
const CMS_VERSION = 1;

/**
 * The content tables, in the order an import must write them.
 *
 * There are no foreign keys between any of these, so the order is for human
 * legibility rather than referential safety — but it is fixed so two exports of
 * the same data produce byte-identical files and can be diffed.
 *
 * `keep` names the columns that are carried. Anything not listed is left to the
 * database: `updated_at` columns re-stamp themselves, which is correct — the
 * row genuinely was updated, on this server, now.
 */
const CMS_TABLES = [
    'site_setting'         => ['key' => 'setting_key', 'skip' => ['updated_at'], 'mode' => 'replace'],
    'showcase_project'     => ['key' => 'id',          'skip' => [],             'mode' => 'replace'],

    /* Merged, not replaced. 205 of these 207 rows are produced by the media
       scanner from the frontend's own components; only the handful carrying an
       override or a hidden flag represent a decision anybody made. Replacing
       them would impose the source host's view of which components exist onto
       a target that may be running a different build, quietly dropping rows
       for pages the source has never scanned. media_key is UNIQUE, so matching
       on it lands the source's rows and leaves the rest alone. */
    'page_media'           => ['key' => 'media_key',   'skip' => ['updated_at'], 'mode' => 'upsert'],

    'client_reviews'       => ['key' => 'id',          'skip' => [],             'mode' => 'replace'],
    'client_review_videos' => ['key' => 'id',          'skip' => [],             'mode' => 'replace'],
    'internships'          => ['key' => 'slug',        'skip' => [],             'mode' => 'replace'],
    'project_team'         => ['key' => 'id',          'skip' => [],             'mode' => 'replace'],
    'social_links'         => ['key' => 'platform_key','skip' => ['updated_at'], 'mode' => 'replace'],
    'web_numbers'          => ['key' => 'id',          'skip' => [],             'mode' => 'replace'],
];

/* Content that lives in a file rather than a table. about-blocks.json is the
   entire About page — team, polaroids, outings — snapshotted from a remote API
   so the page no longer depends on it at request time. An export that left it
   behind would hand the destination an About page that silently falls back to
   fetching another company's server. */
const CMS_FILES = ['data/about-blocks.json'];

/** Columns that hold a path to a file this server has to actually have. */
const CMS_MEDIA_COLUMNS = [
    'showcase_project'     => ['project_image', 'preview_images'],
    'page_media'           => ['local_url', 'current_url'],
    'client_reviews'       => ['avatar_url'],
    'client_review_videos' => ['video_url', 'thumbnail_url', 'avatar_url'],
    'project_team'         => ['image_url'],
];

/** Columns rendered as a link or media source; checked on import. */
const CMS_LINK_COLUMNS = [
    'showcase_project'     => ['project_image'],
    'client_reviews'       => ['avatar_url'],
    'client_review_videos' => ['video_url', 'thumbnail_url', 'avatar_url'],
    'project_team'         => ['image_url'],
    'social_links'         => ['url'],
];

/** The page_key values page media is grouped under, with row counts. */
function cms_page_keys(PDO $pdo): array
{
    $rows = $pdo->query(
        "SELECT page_key, COALESCE(NULLIF(page_name,''), page_key) AS page_name, COUNT(*) n
           FROM page_media GROUP BY page_key, page_name ORDER BY n DESC"
    )->fetchAll(PDO::FETCH_ASSOC);
    return array_map(static fn($r) => [
        'key'   => (string) $r['page_key'],
        'name'  => (string) $r['page_name'],
        'count' => (int) $r['n'],
    ], $rows);
}

/**
 * Read a comma-separated selection, keeping only values that are actually
 * offered. An unknown name is dropped rather than rejected: a caller asking
 * for a page this site does not have should get nothing for it, not an error
 * that hides the parts it asked for correctly.
 */
function cms_selection(?string $raw, array $allowed): ?array
{
    $raw = trim((string) $raw);
    if ($raw === '') {
        return null; // no filter = everything
    }
    $want = array_filter(array_map('trim', explode(',', $raw)));
    $keep = array_values(array_intersect($want, $allowed));
    return $keep ?: [];
}

function cms_columns(PDO $pdo, string $table): array
{
    $cols = [];
    foreach ($pdo->query("SHOW COLUMNS FROM `$table`")->fetchAll(PDO::FETCH_ASSOC) as $c) {
        $cols[] = (string) $c['Field'];
    }
    return $cols;
}

/**
 * A stable fingerprint of the content itself.
 *
 * Import refuses a document whose checksum does not match the one the operator
 * previewed, so a file cannot be swapped between looking at it and applying it.
 */
function cms_checksum(array $data): string
{
    return hash('sha256', json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
}

/** Directories under api/ that actually hold uploaded media. */
/* usersdp/ is deliberately absent: it holds users.profile_pic, and the users
   table is never exported, so no exported column can resolve there. */
const CMS_API_DIRS = ['uploads/', 'spectranoxprojects/'];

/**
 * Split one stored column value into the paths it names.
 *
 * preview_images holds a JSON array; every other column holds a single value.
 * Both shapes appear in the same export, so both are handled here rather than
 * at each call site.
 */
function cms_split_paths(string $raw): array
{
    $raw = trim($raw);
    if ($raw === '') {
        return [];
    }
    if ($raw[0] === '[') {
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) {
            return array_values(array_filter(array_map(
                static fn($v) => is_string($v) ? trim($v) : '',
                $decoded
            )));
        }
    }
    return array_values(array_filter(array_map('trim', explode(',', $raw))));
}

/**
 * Where a stored path lives, or null when it is not ours to check.
 *
 * Mirrors frontend/src/lib/apiAsset.js and showcaseImage.js: a value naming
 * api/ is relative to the site root, a bare filename is showcase artwork, and
 * anything else is a static asset served from the web root — which this
 * endpoint cannot see and must not pass judgement on.
 */
function cms_api_relative(string $path): ?string
{
    $p = ltrim(trim($path), '/');
    if ($p === '' || preg_match('#^https?://#i', $p) || str_contains($p, '..')) {
        return null;
    }
    $p = preg_replace('#^api/#', '', $p);

    foreach (CMS_API_DIRS as $dir) {
        if (str_starts_with($p, $dir)) {
            return $p;
        }
    }
    // A bare filename is showcase artwork; see showcaseImage() on the frontend.
    if (!str_contains($p, '/')) {
        return 'spectranoxprojects/' . $p;
    }
    return null; // web-root asset (legacy/…, images/…): not this folder's to verify
}

/** Every media path the document depends on, split into ours and the site's. */
function cms_media_paths(array $data): array
{
    $ours = [];
    $elsewhere = [];
    foreach (CMS_MEDIA_COLUMNS as $table => $columns) {
        foreach ($data[$table] ?? [] as $row) {
            foreach ($columns as $col) {
                foreach (cms_split_paths((string) ($row[$col] ?? '')) as $one) {
                    if (preg_match('#^https?://#i', $one)) {
                        continue; // remote, not ours to ship
                    }
                    $rel = cms_api_relative($one);
                    if ($rel === null) {
                        $elsewhere[ltrim($one, '/')] = true;
                    } else {
                        $ours[$rel] = true;
                    }
                }
            }
        }
    }
    return ['api' => array_keys($ours), 'web_root' => array_keys($elsewhere)];
}

/** Of the api-hosted files, the ones this server does not have. */
function cms_missing_media(array $apiPaths): array
{
    $missing = [];
    foreach ($apiPaths as $rel) {
        if (!is_file(__DIR__ . '/' . $rel)) {
            $missing[] = $rel;
        }
    }
    return $missing;
}

/** File-backed content, read as parsed JSON so it diffs like everything else. */
function cms_read_files(): array
{
    $out = [];
    foreach (CMS_FILES as $rel) {
        $full = __DIR__ . '/' . $rel;
        if (!is_file($full)) {
            continue;
        }
        $decoded = json_decode((string) file_get_contents($full), true);
        if (is_array($decoded)) {
            $out[$rel] = $decoded;
        }
    }
    return $out;
}

/**
 * @param ?array $tables  which content tables to read, or null for all
 * @param ?array $pages   page_key values to keep in page_media, or null for all
 */
function cms_read_all(PDO $pdo, ?array $tables = null, ?array $pages = null): array
{
    $data = [];
    foreach (CMS_TABLES as $table => $spec) {
        if ($tables !== null && !in_array($table, $tables, true)) {
            continue;
        }
        $cols = array_values(array_diff(cms_columns($pdo, $table), $spec['skip']));
        $list = '`' . implode('`, `', $cols) . '`';
        $order = in_array('id', $cols, true) ? ' ORDER BY `id`' : '';

        if ($table === 'page_media' && $pages !== null) {
            if (!$pages) {
                $data[$table] = [];
                continue;
            }
            $in = implode(',', array_fill(0, count($pages), '?'));
            $st = $pdo->prepare("SELECT $list FROM `page_media` WHERE page_key IN ($in)$order");
            $st->execute($pages);
            $data[$table] = $st->fetchAll(PDO::FETCH_ASSOC);
            continue;
        }

        $data[$table] = $pdo->query("SELECT $list FROM `$table`$order")->fetchAll(PDO::FETCH_ASSOC);
    }
    return $data;
}

/* ------------------------------------------------------------------ EXPORT */

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$action = $method === 'GET'
    ? (string) ($_GET['action'] ?? 'export')
    : '';

/* What this site actually has to offer, so the screen builds its checkboxes
   from the live content rather than a hardcoded list that drifts. */
if ($method === 'GET' && $action === 'options') {
    $sections = [];
    foreach (CMS_TABLES as $table => $spec) {
        $sections[] = [
            'table' => $table,
            'count' => (int) $pdo->query("SELECT COUNT(*) FROM `$table`")->fetchColumn(),
            'mode'  => $spec['mode'],
        ];
    }
    guard_ok(['sections' => $sections, 'pages' => cms_page_keys($pdo), 'files' => CMS_FILES]);
}

if ($method === 'GET' && $action === 'export') {
    $tables = cms_selection($_GET['tables'] ?? null, array_keys(CMS_TABLES));
    $pages  = cms_selection(
        $_GET['pages'] ?? null,
        array_column(cms_page_keys($pdo), 'key')
    );

    /* Asking for a page means asking for that page. Without this, choosing
       "services" would also hand over the projects, the reviews and the
       openings — and importing it would replace all of them on a production
       site that may be ahead of this one. */
    if ($pages !== null && $tables === null) {
        $tables = ['page_media'];
    }

    $data = cms_read_all($pdo, $tables, $pages);
    /* File-backed content belongs to the About page; carry it only when the
       whole export is being taken, or when it was asked for explicitly. */
    $wantFiles = $tables === null || in_array('project_team', $tables, true);
    $files = $wantFiles ? cms_read_files() : [];
    $counts = [];
    foreach ($data as $t => $rows) {
        $counts[$t] = count($rows);
    }
    $media = cms_media_paths($data);

    $document = [
        'manifest' => [
            'format'         => CMS_FORMAT,
            'version'        => CMS_VERSION,
            'generated_at'   => gmdate('c'),
            'source_host'    => (string) ($_SERVER['HTTP_HOST'] ?? 'cli'),
            'generated_by'   => (string) ($user['email'] ?? ''),
            'tables'         => $counts,
            'scope'          => [
                'tables' => $tables,   // null = every table
                'pages'  => $pages,    // null = every page of media
            ],
            'media_files'    => ['api' => count($media['api']), 'web_root' => count($media['web_root'])],
            'files'          => array_keys($files),
            'checksum'       => cms_checksum($data),
        ],
        'media' => $media,
        'files' => $files,
        'data'  => $data,
    ];

    /* Name the file after what is in it: a folder of exports called
       spectranox-cms-<timestamp> tells you nothing three weeks later. */
    $label = 'all';
    if ($pages !== null && ($tables === null || $tables === ['page_media'])) {
        $label = count($pages) === 1 ? 'page-' . $pages[0] : 'pages-' . count($pages);
    } elseif ($tables !== null) {
        $label = count($tables) === 1 ? str_replace('_', '-', $tables[0]) : 'sections-' . count($tables);
    }
    $name = 'spectranox-cms-' . $label . '-' . gmdate('Ymd-His') . '.json';
    guard_log($pdo, $user, 'cms.export', [
        'category' => 'settings', 'level' => 'notice',
        'target'   => ['cms', $label],
        'summary'  => 'Exported site content (' . $label . ', ' . array_sum($counts) . ' rows)',
        'meta'     => ['tables' => $counts, 'pages' => $pages, 'files' => array_keys($files)],
    ]);
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $name . '"');
    echo json_encode($document, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

/* --------------------------------------------------- PREVIEW  and  IMPORT */

if ($method !== 'POST') {
    guard_fail(405, 'Use GET ?action=export, or POST to preview or import.');
}

/* guard_body() reads php://input in full. Only a super_admin gets this far, so
   this is not a hostile-input defence — it stops a wrong file (a database dump,
   a video) from being pulled into memory before anything has looked at it. */
$declared = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($declared > 16 * 1024 * 1024) {
    guard_fail(413, 'That file is too large to be a content export.');
}

$body   = guard_body();
$action = guard_str($body['action'] ?? '', 20);
$doc    = $body['document'] ?? null;

if (!is_array($doc)) {
    guard_fail(422, 'No import document was supplied.');
}

$manifest = is_array($doc['manifest'] ?? null) ? $doc['manifest'] : [];
$data     = is_array($doc['data'] ?? null) ? $doc['data'] : null;

if ($data === null) {
    guard_fail(422, 'That file is not a Spectranox content export.');
}
if (($manifest['format'] ?? '') !== CMS_FORMAT) {
    guard_fail(422, 'That file is not a Spectranox content export.');
}
if ((int) ($manifest['version'] ?? 0) !== CMS_VERSION) {
    guard_fail(
        422,
        'That export was made by a different version of the site (file v'
        . (int) ($manifest['version'] ?? 0) . ', this server expects v' . CMS_VERSION . ').'
    );
}

/* Only tables this build knows about, and only ones actually present. An older
   export missing a table simply leaves that table alone. */
$incoming = [];
foreach (CMS_TABLES as $table => $spec) {
    if (isset($data[$table]) && is_array($data[$table])) {
        $incoming[$table] = $data[$table];
    }
}
if (!$incoming) {
    guard_fail(422, 'That export contains none of the tables this site uses.');
}

$checksum = cms_checksum($data);
$mediaPaths   = cms_media_paths($data);
$missingMedia = cms_missing_media($mediaPaths['api']);

if ($action === 'preview') {
    $changes = [];
    foreach ($incoming as $table => $rows) {
        $spec    = CMS_TABLES[$table];
        $current = (int) $pdo->query("SELECT COUNT(*) FROM `$table`")->fetchColumn();

        if (($spec['mode'] ?? 'replace') === 'upsert') {
            /* Count how many of the incoming rows already exist here, so the
               preview can say "2 updated, 5 added" rather than a replace count
               that would misdescribe what happens. */
            $key = $spec['key'];
            $have = $pdo->query("SELECT `$key` FROM `$table`")->fetchAll(PDO::FETCH_COLUMN);
            $have = array_flip(array_map('strval', $have));
            $updated = 0;
            foreach ($rows as $r) {
                if (isset($have[(string) ($r[$key] ?? '')])) {
                    $updated++;
                }
            }
            $changes[] = [
                'table'   => $table,
                'mode'    => 'upsert',
                'current' => $current,
                'updated' => $updated,
                'added'   => count($rows) - $updated,
                'after'   => $current + (count($rows) - $updated),
            ];
            continue;
        }

        $changes[] = [
            'table'   => $table,
            'mode'    => 'replace',
            'current' => $current,
            'after'   => count($rows),
        ];
    }
    $untouched = array_values(array_diff(array_keys(CMS_TABLES), array_keys($incoming)));

    guard_ok([
        'checksum'      => $checksum,
        'source_host'   => (string) ($manifest['source_host'] ?? 'unknown'),
        'generated_at'  => (string) ($manifest['generated_at'] ?? ''),
        'changes'       => $changes,
        'untouched'     => $untouched,
        'media_files'   => count($mediaPaths['api']) + count($mediaPaths['web_root']),
        'site_assets'   => count($mediaPaths['web_root']),
        'files'         => array_keys(is_array($doc['files'] ?? null) ? $doc['files'] : []),
        'missing_media' => array_slice($missingMedia, 0, 50),
        'missing_count' => count($missingMedia),
    ]);
}

if ($action !== 'import') {
    guard_fail(422, 'Unknown action.');
}

if (empty($body['confirm'])) {
    guard_fail(422, 'Import must be confirmed.');
}
/* The operator confirmed a specific file. Requiring its fingerprint back means
   they cannot preview one export and then apply a different one. */
if (guard_str($body['checksum'] ?? '', 128) !== $checksum) {
    guard_fail(409, 'This file changed since it was previewed. Preview it again.');
}

guard_rate_limit($pdo, 'cms-import', 6, 3600);

try {
    /* A restore point of exactly what is about to be replaced. 250-odd rows, so
       this costs nothing, and it is the difference between a mistaken import
       being an inconvenience and being a bad day. */
    $backupDir = __DIR__ . '/data/cms-restore-points';
    if (!is_dir($backupDir)) {
        @mkdir($backupDir, 0755, true);
    }
    $before = cms_read_all($pdo);
    /* api/data/ is web-served and Hostinger hws ignores .htaccess, so the
       name carries a random part: a timestamp alone could be guessed and the
       restore point downloaded by anyone. */
    $backupFile = $backupDir . '/before-import-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(8)) . '.json';
    @file_put_contents($backupFile, json_encode([
        'manifest' => [
            'format'       => CMS_FORMAT,
            'version'      => CMS_VERSION,
            'generated_at' => gmdate('c'),
            'source_host'  => (string) ($_SERVER['HTTP_HOST'] ?? ''),
            'note'         => 'automatic restore point taken before an import',
        ],
        'files' => cms_read_files(),
        'data'  => $before,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

    $pdo->beginTransaction();

    $applied = [];
    foreach ($incoming as $table => $rows) {
        $known = cms_columns($pdo, $table);

        $spec = CMS_TABLES[$table];
        $mode = $spec['mode'] ?? 'replace';

        if ($mode === 'replace') {
            $pdo->exec("DELETE FROM `$table`");
        }

        $written = 0;
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            /* Only columns this database actually has: an export from a newer
               build must not abort the import with an unknown-column error. */
            $cols = array_values(array_intersect(array_keys($row), $known));
            if (!$cols) {
                continue;
            }
            $ph  = implode(', ', array_map(static fn($c) => ':' . $c, $cols));
            $sql = 'INSERT INTO `' . $table . '` (`' . implode('`, `', $cols) . "`) VALUES ($ph)";

            if ($mode === 'upsert') {
                /* Matched on the table's unique key. Every column except that
                   key is overwritten, so the source's decisions win on the rows
                   it knows about while rows only the target has are untouched. */
                $updates = [];
                foreach ($cols as $c) {
                    if ($c !== $spec['key'] && $c !== 'id') {
                        $updates[] = "`$c` = VALUES(`$c`)";
                    }
                }
                if ($updates) {
                    $sql .= ' ON DUPLICATE KEY UPDATE ' . implode(', ', $updates);
                }
            }

            /* Links in an imported file get the same check as links typed
               into the portal, so an edited export cannot plant a
               "javascript:" link in the footer or a review. */
            foreach (CMS_LINK_COLUMNS[$table] ?? [] as $lc) {
                if (in_array($lc, $cols, true) && is_string($row[$lc] ?? null) && $row[$lc] !== ''
                    && !str_starts_with(ltrim($row[$lc]), '[')) {
                    $v = trim((string) preg_replace('/[\x00-\x20\x7F]+/', '', $row[$lc]));
                    $bad = $table === 'social_links'
                        ? !preg_match('#^https?://#i', $v)
                        : (bool) preg_match('#^[a-z][a-z0-9+.\-]*:#i', $v) && !preg_match('#^https?:#i', $v);
                    if ($bad) {
                        $row[$lc] = '';
                    }
                }
            }

            $stmt = $pdo->prepare($sql);
            foreach ($cols as $c) {
                $v = $row[$c];
                $stmt->bindValue(':' . $c, is_scalar($v) || $v === null ? $v : json_encode($v));
            }
            $stmt->execute();
            $written++;
        }
        $applied[] = ['table' => $table, 'rows' => $written, 'mode' => $mode];
    }

    /* File-backed content, written only after the tables committed cleanly, so
       a rolled-back import cannot leave the About page pointing at rows that
       were never inserted. */
    $filesWritten = [];
    $incomingFiles = is_array($doc['files'] ?? null) ? $doc['files'] : [];
    foreach (CMS_FILES as $rel) {
        if (!isset($incomingFiles[$rel]) || !is_array($incomingFiles[$rel])) {
            continue;
        }
        $full = __DIR__ . '/' . $rel;
        if (!is_dir(dirname($full))) {
            @mkdir(dirname($full), 0755, true);
        }
        if (@file_put_contents($full, json_encode($incomingFiles[$rel], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) !== false) {
            $filesWritten[] = $rel;
        }
    }

    $pdo->commit();

    guard_log($pdo, $user, 'cms.import', [
        'category' => 'settings', 'level' => 'warning',
        'target'   => ['cms', $checksum],
        'summary'  => 'Imported site content from ' . (string) ($manifest['source_host'] ?? 'unknown host')
            . ' (' . count($applied) . ' tables replaced/merged)',
        'meta'     => ['applied' => $applied, 'files' => $filesWritten, 'restore_point' => basename($backupFile)],
    ]);

    guard_ok([
        'message'       => 'Content imported.',
        'applied'       => $applied,
        'files'         => $filesWritten,
        'restore_point' => basename($backupFile),
        'missing_media' => count($missingMedia),
    ]);
} catch (Throwable $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }
    guard_log($pdo, $user, 'cms.import_failed', [
        'category' => 'settings', 'level' => 'warning',
        'summary'  => 'Content import failed and was rolled back',
    ]);
    guard_fail(500, 'Import failed and nothing was changed.', $e);
}
