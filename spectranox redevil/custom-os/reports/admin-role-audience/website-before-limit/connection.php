<?php
declare(strict_types=1);

/* Include only. api/.htaccess used to refuse direct requests to this file, but
   the live host (Hostinger hws) does not read .htaccess, so refuse them here. */
if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}


/* Development defaults — the XAMPP install this is written against. Every one
   of these is expected to be overridden in production. */
$dbHost = 'localhost';
$dbUser = 'root';
$dbPass = '';
$dbName = 'spectranox';

/* config.local.php is deliberately absent from the repository and from the
   upload bundle, so re-uploading the api folder cannot overwrite the live
   credentials. Copy config.local.example.php to config.local.php on the server
   and fill it in once. */
$localConfig = __DIR__ . '/config.local.php';
if (is_file($localConfig)) {
    $override = require $localConfig;
    if (is_array($override)) {
        $dbHost = (string) ($override['host'] ?? $dbHost);
        $dbUser = (string) ($override['user'] ?? $dbUser);
        $dbPass = (string) ($override['pass'] ?? $dbPass);
        $dbName = (string) ($override['name'] ?? $dbName);
    }
}

/* Environment wins over the file, for hosts that inject credentials that way.
   getenv() returns false when unset, which is why each is checked rather than
   coalesced. */
foreach ([
    'SPECTRANOX_DB_HOST' => 'dbHost',
    'SPECTRANOX_DB_USER' => 'dbUser',
    'SPECTRANOX_DB_PASS' => 'dbPass',
    'SPECTRANOX_DB_NAME' => 'dbName',
] as $envKey => $var) {
    /* getenv() returns false when the variable is absent and '' when it is
       set but empty. Treating those the same made an intentionally blank
       password impossible to express, which is exactly the shape a local or
       containerised MySQL usually has. */
    $envValue = getenv($envKey);
    if ($envValue !== false) {
        $$var = (string) $envValue;
    }
}

/* One-time database setup. A release package that carries a database dump
   ships it in _install/, and the first request after extraction imports it
   here, before anything below creates or alters tables. The installer deletes
   itself when it is done, so on every later request this is one is_file(). */
if (is_file(__DIR__ . '/_install/_install.php')) {
    // include, not require: a request that loses the race with the one that
    // just finished (and deleted the file) carries on instead of dying.
    @include_once __DIR__ . '/_install/_install.php';
    if (function_exists('sx_release_install')) {
        /* 2026-12-26: a setup that moves the site to a new database answers with that database's
           login once the move is complete; this request then continues on it. */
        $sxMoved = sx_release_install($dbHost, $dbName, $dbUser, $dbPass);
        if (is_array($sxMoved) && count($sxMoved) === 4) {
            [$dbHost, $dbName, $dbUser, $dbPass] = array_map('strval', $sxMoved);
        }
    }
}

try {
    // Connect directly to the database
    $dsn = "mysql:host={$dbHost};dbname={$dbName};charset=utf8mb4";
    $pdo = new PDO($dsn, $dbUser, $dbPass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);

    /* One clock for the whole site: India time (2026-12-11). PHP's default
       zone depends on the server (this PC: Europe/Berlin, 4.5 h off), and a
       hosting database may run UTC, so dates written by PHP and by NOW() could
       disagree. TIMESTAMP columns are stored as UTC and convert correctly. */
    date_default_timezone_set('Asia/Kolkata');
    try {
        $pdo->exec("SET time_zone = '+05:30'");
    } catch (PDOException $e) {}

    /* ======================================================================
       SCHEMA MIGRATIONS, run once per schema version

       Every statement below used to run on every API request (~40 CREATE /
       ALTER statements, most of them failing harmlessly). They now run only
       when SX_SCHEMA_VERSION differs from the version stored in schema_meta,
       and the new version is stored afterwards. Bump SX_SCHEMA_VERSION
       whenever a migration is added or changed, or it will never run on a
       database that already carries the previous version.

       A fresh database has no schema_meta, so it gets the whole block,
       including the base tables (previously only in schema.sql / the dump).
       The _install hook above stays outside the gate on purpose: it is a
       single is_file() and a release that ships a dump must be imported even
       when the schema version did not change.
    ====================================================================== */
    if (!defined('SX_SCHEMA_VERSION')) {
        define('SX_SCHEMA_VERSION', '2026-12-27.1');
    }
    $sxSchemaCurrent = null;
    try {
        $sxSchemaCurrent = $pdo->query("SELECT meta_value FROM schema_meta WHERE meta_key = 'schema_version'")->fetchColumn();
    } catch (PDOException $e) {
        $sxSchemaCurrent = null; // table missing: fresh or pre-gate database
    }
    // The start prices were put in with 2026-12-23.6. After that an empty price is the team's own choice.
    $sxPricesSet = is_string($sxSchemaCurrent) && strcmp($sxSchemaCurrent, '2026-12-23.6') >= 0;

    /* 2026-12-26: the version number alone is not proof. Statements below that were added
       without a new number, or that the server refused, left the live database without
       columns the sign-in reads. When a table or column these statements make is missing,
       they all run again (at most once a minute), whatever the stored number says. */
    $sxSchemaRepair = false;
    /* Never while a move to a new database is waiting (api/_install), and never in a database whose
       `users` table is another website's: these statements would add our columns to its tables. */
    $sxSchemaHands = is_file(__DIR__ . '/_install/_install.php');
    if (!$sxSchemaHands) {
        try {
            require_once __DIR__ . '/_schema_check.php';
            $sxSchemaHands = sx_schema_foreign($pdo);
            if ($sxSchemaHands) {
                error_log('[spectranox] this database holds another website\'s users table: no table is created or changed here');
            }
        } catch (Throwable $e) {
            $sxSchemaHands = true;
        }
    }
    if ($sxSchemaHands) {
        $sxSchemaCurrent = SX_SCHEMA_VERSION;                       // skip every CREATE / ALTER below
    } elseif ($sxSchemaCurrent === SX_SCHEMA_VERSION) {
        try {
            require_once __DIR__ . '/_schema_check.php';
            if (!sx_schema_complete(sx_schema_missing($pdo)) && sx_schema_retry_due()) {
                $sxSchemaCurrent = null;
                $sxSchemaRepair = true;
            }
        } catch (Throwable $e) {
            error_log('[spectranox] schema check failed: ' . $e->getMessage());
        }
    }

    if ($sxSchemaCurrent !== SX_SCHEMA_VERSION) {

    // Base tables. Same definitions as schema.sql, without its seed rows.
    foreach ([
        "CREATE TABLE IF NOT EXISTS leads (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(120) NOT NULL,
            email VARCHAR(190) NOT NULL,
            phone VARCHAR(60) DEFAULT NULL,
            interest VARCHAR(160) DEFAULT NULL,
            message TEXT NOT NULL,
            status VARCHAR(50) DEFAULT 'new',
            ip VARCHAR(45) DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_created_at (created_at),
            INDEX idx_email (email)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(100) NOT NULL UNIQUE,
            phone VARCHAR(60) DEFAULT NULL,
            password VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            session_id VARCHAR(255) DEFAULT NULL,
            role VARCHAR(50) DEFAULT 'client',
            profile_pic VARCHAR(255) DEFAULT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS portal_projects (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_email VARCHAR(100) NOT NULL,
            service_name VARCHAR(100) NOT NULL,
            project_name VARCHAR(100) NOT NULL,
            description TEXT NOT NULL,
            file_path VARCHAR(255) DEFAULT NULL,
            quote_range VARCHAR(100) DEFAULT NULL,
            status VARCHAR(50) DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            est_days VARCHAR(50) DEFAULT NULL,
            initial_payment VARCHAR(50) DEFAULT NULL,
            payment_screenshot VARCHAR(255) DEFAULT NULL,
            signed_agreement VARCHAR(255) DEFAULT NULL,
            admin_message TEXT DEFAULT NULL,
            admin_agreement_file VARCHAR(255) DEFAULT NULL,
            INDEX idx_user_email (user_email),
            INDEX idx_status (status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS project_team (
            id INT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(100) NOT NULL,
            subtitle VARCHAR(100) DEFAULT NULL,
            body TEXT DEFAULT NULL,
            image_url VARCHAR(255) DEFAULT NULL,
            tint VARCHAR(20) DEFAULT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS showcase_project (
            id INT AUTO_INCREMENT PRIMARY KEY,
            project_image VARCHAR(255) NOT NULL,
            title VARCHAR(255) NOT NULL,
            tech_stack VARCHAR(255) NOT NULL,
            year INT NOT NULL,
            categories VARCHAR(255) NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS client_review_videos (
            id INT AUTO_INCREMENT PRIMARY KEY,
            client_name VARCHAR(100) NOT NULL,
            client_role VARCHAR(100) DEFAULT NULL,
            client_company VARCHAR(100) DEFAULT NULL,
            client_country VARCHAR(100) DEFAULT NULL,
            quote TEXT NOT NULL,
            video_url VARCHAR(255) NOT NULL,
            thumbnail_url VARCHAR(255) DEFAULT NULL,
            rating INT DEFAULT 5,
            duration VARCHAR(50) DEFAULT NULL,
            highlight VARCHAR(100) DEFAULT NULL,
            highlight_label VARCHAR(100) DEFAULT NULL,
            category VARCHAR(100) DEFAULT NULL,
            avatar_url VARCHAR(255) DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS client_reviews (
            id INT AUTO_INCREMENT PRIMARY KEY,
            client_name VARCHAR(100) NOT NULL,
            client_role VARCHAR(100) DEFAULT NULL,
            client_company VARCHAR(100) DEFAULT NULL,
            client_country VARCHAR(100) DEFAULT NULL,
            quote TEXT NOT NULL,
            rating INT DEFAULT 5,
            avatar_url VARCHAR(255) DEFAULT NULL,
            page_path VARCHAR(190) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_page_path (page_path)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS internships (
            id INT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(100) NOT NULL,
            department VARCHAR(100) DEFAULT NULL,
            type VARCHAR(50) DEFAULT 'Full-time',
            experience VARCHAR(50) DEFAULT NULL,
            location VARCHAR(100) DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        /* These four used to be created by the endpoint that uses them, on
           every request to it (manage_social_links, get_web_numbers,
           manage_page_media, guard_rate_limit). */
        "CREATE TABLE IF NOT EXISTS social_links (
            id INT AUTO_INCREMENT PRIMARY KEY,
            platform VARCHAR(60) NOT NULL,
            platform_key VARCHAR(60) NOT NULL,
            url VARCHAR(500) NOT NULL,
            sort_order INT NOT NULL DEFAULT 0,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            KEY idx_social_active (is_active, sort_order)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS web_numbers (
            id INT AUTO_INCREMENT PRIMARY KEY,
            number_val VARCHAR(50) NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS rate_limit (
            id INT AUTO_INCREMENT PRIMARY KEY,
            bucket VARCHAR(160) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_bucket (bucket, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS page_media (
            id INT AUTO_INCREMENT PRIMARY KEY,
            media_key VARCHAR(190) NOT NULL,
            page_key VARCHAR(120) NOT NULL,
            page_name VARCHAR(190) NOT NULL,
            page_route VARCHAR(190) NOT NULL DEFAULT '/',
            page_scope VARCHAR(16) NOT NULL DEFAULT 'page',
            nav_order INT NOT NULL DEFAULT 900,
            block_key VARCHAR(190) NOT NULL,
            block_name VARCHAR(190) NOT NULL,
            block_order INT NOT NULL DEFAULT 0,
            media_name VARCHAR(255) NOT NULL,
            media_type VARCHAR(10) NOT NULL DEFAULT 'image',
            origin VARCHAR(16) NOT NULL DEFAULT 'scanned',
            match_key VARCHAR(255) NOT NULL DEFAULT '',
            anchor_key VARCHAR(255) NOT NULL DEFAULT '',
            original_url TEXT NULL,
            web_url VARCHAR(500) NULL,
            local_url VARCHAR(500) NULL,
            current_url VARCHAR(500) NULL,
            alt_text VARCHAR(255) NULL,
            source_file VARCHAR(255) NULL,
            source_line INT NULL,
            sort_order INT NOT NULL DEFAULT 0,
            is_hidden TINYINT(1) NOT NULL DEFAULT 0,
            is_orphan TINYINT(1) NOT NULL DEFAULT 0,
            sync_token VARCHAR(40) NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uq_page_media_key (media_key),
            KEY idx_page_media_page (page_key),
            KEY idx_page_media_route (page_route),
            KEY idx_page_media_match (match_key(180))
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ] as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {
            error_log('[spectranox] migration failed: ' . $e->getMessage());
        }
    }
    foreach ([
        "ALTER TABLE page_media ADD COLUMN nav_order INT NOT NULL DEFAULT 900 AFTER page_scope",
        "ALTER TABLE leads ADD COLUMN status VARCHAR(50) DEFAULT 'new' AFTER message",
    ] as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {}
    }
    try {
        if ((int) $pdo->query("SELECT COUNT(*) FROM web_numbers")->fetchColumn() === 0) {
            $pdo->exec("INSERT INTO web_numbers (number_val) VALUES ('1.4cr+')");
        }
    } catch (PDOException $e) {}

    // Auto-migration: ensure 'phone', 'role', and 'profile_pic' columns exist in 'users' table
    try {
        $pdo->exec("ALTER TABLE users ADD COLUMN phone VARCHAR(60) DEFAULT NULL AFTER email");
    } catch (PDOException $e) {}
    try {
        $pdo->exec("ALTER TABLE users ADD COLUMN role VARCHAR(50) DEFAULT 'client' AFTER session_id");
    } catch (PDOException $e) {}
    try {
        $pdo->exec("ALTER TABLE users ADD COLUMN profile_pic VARCHAR(255) DEFAULT NULL AFTER role");
    } catch (PDOException $e) {}

    // Auto-migration: ensure 'description' exists on 'showcase_project'.
    // The homepage spotlight shows this instead of the tech-stack pill row.
    try {
        $pdo->exec("ALTER TABLE showcase_project ADD COLUMN description TEXT DEFAULT NULL AFTER title");
    } catch (PDOException $e) {}

    // Auto-migration: ensure 'sort_order' exists on 'showcase_project', so the
    // homepage list can be reordered from the portal instead of following the
    // insert order. Existing rows are seeded from their id to preserve the
    // order visitors currently see.
    try {
        $pdo->exec("ALTER TABLE showcase_project ADD COLUMN sort_order INT NOT NULL DEFAULT 0");
        $pdo->exec("UPDATE showcase_project SET sort_order = id WHERE sort_order = 0");
    } catch (PDOException $e) {}

    // Auto-migration: the case-study fields the portfolio pages and the portal
    // editor read and write. They were only ever added by hand on the original
    // database, so a database restored from an older dump came back without
    // them, every showcase query failed (HTTP 500) and the site fell back to the
    // copy bundled at build time. Declaring them here keeps that from recurring.
    // All nullable: the detail page already tolerates a null preview_images.
    foreach ([
        "ADD COLUMN problem TEXT DEFAULT NULL AFTER description",
        "ADD COLUMN solution TEXT DEFAULT NULL AFTER problem",
        "ADD COLUMN preview_images TEXT DEFAULT NULL AFTER solution",
        "ADD COLUMN country_code CHAR(2) DEFAULT NULL AFTER year",
    ] as $clause) {
        try {
            $pdo->exec("ALTER TABLE showcase_project $clause");
        } catch (PDOException $e) {}
    }

    // Auto-migration: remove 'company' and 'budget' columns from 'leads' table if they exist
    try {
        $pdo->exec("ALTER TABLE leads DROP COLUMN company");
    } catch (PDOException $e) {}
    try {
        $pdo->exec("ALTER TABLE leads DROP COLUMN budget");
    } catch (PDOException $e) {}

    // Auto-migration: the careers listing grew from a title-and-location card
    // into a full job page with its own detail view and application form, so
    // the row needs the long-form fields and a slug to be addressable by URL.
    foreach ([
        "ADD COLUMN slug VARCHAR(180) DEFAULT NULL AFTER title",
        "ADD COLUMN summary TEXT DEFAULT NULL",
        "ADD COLUMN description TEXT DEFAULT NULL",
        "ADD COLUMN responsibilities TEXT DEFAULT NULL",
        "ADD COLUMN requirements TEXT DEFAULT NULL",
        "ADD COLUMN salary_range VARCHAR(120) DEFAULT NULL",
        "ADD COLUMN is_open TINYINT(1) NOT NULL DEFAULT 1",
        "ADD COLUMN sort_order INT NOT NULL DEFAULT 0",
    ] as $clause) {
        try {
            $pdo->exec("ALTER TABLE internships $clause");
        } catch (PDOException $e) {}
    }
    try {
        $pdo->exec("UPDATE internships SET sort_order = id WHERE sort_order = 0");
    } catch (PDOException $e) {}

    // Backfill slugs for rows created before the column existed. Done in PHP
    // rather than SQL so the transliteration matches what the frontend links
    // to, and the id suffix keeps two identically titled roles distinct.
    try {
        $rows = $pdo->query("SELECT id, title FROM internships WHERE slug IS NULL OR slug = ''")
                    ->fetchAll(PDO::FETCH_ASSOC);
        if ($rows) {
            $up = $pdo->prepare("UPDATE internships SET slug = :slug WHERE id = :id");
            foreach ($rows as $r) {
                $base = strtolower(trim(preg_replace('/[^a-z0-9]+/i', '-', (string) $r['title']), '-'));
                if ($base === '') { $base = 'role'; }
                $up->execute([':slug' => $base . '-' . $r['id'], ':id' => (int) $r['id']]);
            }
        }
    } catch (PDOException $e) {}

    // Applications submitted against a job from its detail page.
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS job_application (
                id INT AUTO_INCREMENT PRIMARY KEY,
                job_id INT NOT NULL,
                name VARCHAR(160) NOT NULL,
                email VARCHAR(190) NOT NULL,
                phone VARCHAR(40) DEFAULT NULL,
                why_hire TEXT NOT NULL,
                why_us TEXT NOT NULL,
                resume_path VARCHAR(255) DEFAULT NULL,
                resume_name VARCHAR(255) DEFAULT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'new',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_job (job_id),
                INDEX idx_status (status)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
    } catch (PDOException $e) {}

    // Client <-> team messaging. A thread is either a project (thread_key
    // "project:<id>") or the account-wide general channel ("general"), so the
    // same table serves both without a second join table.
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS portal_message (
                id INT AUTO_INCREMENT PRIMARY KEY,
                thread_key VARCHAR(64) NOT NULL,
                user_email VARCHAR(100) NOT NULL,
                sender_type VARCHAR(16) NOT NULL DEFAULT 'client',
                sender_name VARCHAR(120) NOT NULL,
                body TEXT NOT NULL,
                read_by_team TINYINT(1) NOT NULL DEFAULT 0,
                read_by_client TINYINT(1) NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_thread (user_email, thread_key),
                INDEX idx_unread (user_email, read_by_client)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
    } catch (PDOException $e) {}

    /* ======================================================================
       PROJECT LIFECYCLE

       The engagement spine: a quote with real line items, the milestones the
       work is tracked against, change requests raised once it is running,
       invoices, and an append-only event log so both sides see the same
       history in the same order.

       Money is stored in paise (integer) rather than a float. Decimal
       arithmetic on floats loses money at the rounding boundary, and an
       invoice that disagrees with itself by a rupee is worse than useless.
    ====================================================================== */
    $lifecycle = [
        "CREATE TABLE IF NOT EXISTS project_quote (
            id INT AUTO_INCREMENT PRIMARY KEY,
            project_id INT NOT NULL,
            version INT NOT NULL DEFAULT 1,
            currency VARCHAR(8) NOT NULL DEFAULT 'INR',
            subtotal_paise BIGINT NOT NULL DEFAULT 0,
            tax_percent DECIMAL(5,2) NOT NULL DEFAULT 18.00,
            total_paise BIGINT NOT NULL DEFAULT 0,
            timeline_days INT DEFAULT NULL,
            starts_note VARCHAR(190) DEFAULT NULL,
            terms TEXT DEFAULT NULL,
            notes TEXT DEFAULT NULL,
            valid_until DATE DEFAULT NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'draft',
            decline_reason TEXT DEFAULT NULL,
            created_by VARCHAR(120) DEFAULT NULL,
            sent_at TIMESTAMP NULL DEFAULT NULL,
            responded_at TIMESTAMP NULL DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_project (project_id, status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",

        "CREATE TABLE IF NOT EXISTS project_quote_item (
            id INT AUTO_INCREMENT PRIMARY KEY,
            quote_id INT NOT NULL,
            title VARCHAR(190) NOT NULL,
            detail TEXT DEFAULT NULL,
            qty DECIMAL(10,2) NOT NULL DEFAULT 1,
            unit_paise BIGINT NOT NULL DEFAULT 0,
            amount_paise BIGINT NOT NULL DEFAULT 0,
            sort_order INT NOT NULL DEFAULT 0,
            INDEX idx_quote (quote_id, sort_order)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",

        "CREATE TABLE IF NOT EXISTS project_milestone (
            id INT AUTO_INCREMENT PRIMARY KEY,
            project_id INT NOT NULL,
            title VARCHAR(190) NOT NULL,
            detail TEXT DEFAULT NULL,
            due_date DATE DEFAULT NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'pending',
            sort_order INT NOT NULL DEFAULT 0,
            completed_at TIMESTAMP NULL DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_project (project_id, sort_order)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",

        "CREATE TABLE IF NOT EXISTS project_change_request (
            id INT AUTO_INCREMENT PRIMARY KEY,
            project_id INT NOT NULL,
            raised_by VARCHAR(16) NOT NULL DEFAULT 'client',
            raised_by_name VARCHAR(120) DEFAULT NULL,
            title VARCHAR(190) NOT NULL,
            detail TEXT NOT NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'submitted',
            impact_paise BIGINT DEFAULT NULL,
            impact_days INT DEFAULT NULL,
            admin_response TEXT DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            responded_at TIMESTAMP NULL DEFAULT NULL,
            INDEX idx_project (project_id, status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",

        "CREATE TABLE IF NOT EXISTS project_invoice (
            id INT AUTO_INCREMENT PRIMARY KEY,
            project_id INT NOT NULL,
            number VARCHAR(40) NOT NULL,
            title VARCHAR(190) NOT NULL,
            detail TEXT DEFAULT NULL,
            currency VARCHAR(8) NOT NULL DEFAULT 'INR',
            subtotal_paise BIGINT NOT NULL DEFAULT 0,
            tax_percent DECIMAL(5,2) NOT NULL DEFAULT 18.00,
            total_paise BIGINT NOT NULL DEFAULT 0,
            due_date DATE DEFAULT NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'draft',
            payment_ref VARCHAR(190) DEFAULT NULL,
            payment_proof VARCHAR(255) DEFAULT NULL,
            issued_at TIMESTAMP NULL DEFAULT NULL,
            paid_at TIMESTAMP NULL DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_number (number),
            INDEX idx_project (project_id, status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",

        /* Append-only. Nothing in the application updates or deletes a row
           here: the point is that the record of what happened cannot be
           quietly rewritten by either side. */
        "CREATE TABLE IF NOT EXISTS project_event (
            id INT AUTO_INCREMENT PRIMARY KEY,
            project_id INT NOT NULL,
            actor_email VARCHAR(120) DEFAULT NULL,
            actor_name VARCHAR(120) DEFAULT NULL,
            actor_role VARCHAR(24) DEFAULT NULL,
            type VARCHAR(48) NOT NULL,
            summary VARCHAR(255) NOT NULL,
            meta TEXT DEFAULT NULL,
            visible_to_client TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_project (project_id, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ];
    foreach ($lifecycle as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {}
    }

    // Fields the lifecycle needs on the project row itself.
    foreach ([
        "ADD COLUMN accepted_quote_id INT DEFAULT NULL",
        "ADD COLUMN starts_on DATE DEFAULT NULL",
        "ADD COLUMN target_delivery DATE DEFAULT NULL",
        "ADD COLUMN closed_at TIMESTAMP NULL DEFAULT NULL",
    ] as $clause) {
        try {
            $pdo->exec("ALTER TABLE portal_projects $clause");
        } catch (PDOException $e) {}
    }

    /* A reachable phone and WhatsApp number are required before a client can
       use the portal. An email address alone is trivially disposable, which is
       what made the old signup a spam magnet. */
    foreach ([
        "ADD COLUMN whatsapp VARCHAR(60) DEFAULT NULL AFTER phone",
        "ADD COLUMN contact_verified_at TIMESTAMP NULL DEFAULT NULL",
        /* Session expiry (2026-12-11): when the current token was issued and
           when it was last used. guard_user() refuses a token older than 30
           days; a token from before these columns existed is dated on its
           first use. */
        "ADD COLUMN session_created_at DATETIME NULL DEFAULT NULL",
        "ADD COLUMN session_last_seen DATETIME NULL DEFAULT NULL",
        /* Account disabling (2026-12-11, manage-users.php): a disabled
           account cannot sign in and its session is cleared. */
        "ADD COLUMN disabled_at DATETIME NULL DEFAULT NULL",
        "ADD COLUMN admin_note VARCHAR(1000) NULL DEFAULT NULL",
    ] as $clause) {
        try {
            $pdo->exec("ALTER TABLE users $clause");
        } catch (PDOException $e) {}
    }

    /* Password reset tokens. The token itself is never stored, only a hash of
       it, so a dump of this table cannot be used to reset anybody's password. */
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS password_reset (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                token_hash CHAR(64) NOT NULL,
                expires_at DATETIME NOT NULL,
                used_at TIMESTAMP NULL DEFAULT NULL,
                requested_ip VARCHAR(64) DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uniq_token (token_hash),
                INDEX idx_user (user_id, used_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
    } catch (PDOException $e) {}

    /* Small key/value store for things an admin changes without a deploy:
       the WhatsApp number the floating button dials, and anything similar
       that follows. */
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS site_setting (
                setting_key VARCHAR(64) PRIMARY KEY,
                setting_value TEXT DEFAULT NULL,
                updated_by VARCHAR(120) DEFAULT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
        $pdo->exec(
            "INSERT IGNORE INTO site_setting (setting_key, setting_value) VALUES
                ('whatsapp_number', '919121351765'),
                ('whatsapp_enabled', '1'),
                ('whatsapp_greeting', 'Hi Spectranox, I would like to talk about a project.')"
        );
    } catch (PDOException $e) {}

    /* ======================================================================
       ANALYTICS

       Three tables rather than one event firehose: a visitor is a returning
       person, a session is one visit, and events hang off the session. That
       split is what makes "how many people, how often, how long" answerable
       without scanning every row.

       No third-party script is involved, so nothing leaves the server and
       there is no cookie banner to add. IP is stored for geolocation and
       abuse tracing; it is the one field worth reviewing against whatever
       retention policy you settle on.
    ====================================================================== */
    $analytics = [
        "CREATE TABLE IF NOT EXISTS analytics_visitor (
            id INT AUTO_INCREMENT PRIMARY KEY,
            visitor_key CHAR(36) NOT NULL,
            first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP NULL DEFAULT NULL,
            sessions_count INT NOT NULL DEFAULT 0,
            first_referrer VARCHAR(500) DEFAULT NULL,
            first_landing VARCHAR(500) DEFAULT NULL,
            known_email VARCHAR(190) DEFAULT NULL,
            UNIQUE KEY uniq_visitor (visitor_key),
            INDEX idx_last (last_seen)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",

        "CREATE TABLE IF NOT EXISTS analytics_session (
            id INT AUTO_INCREMENT PRIMARY KEY,
            session_key CHAR(36) NOT NULL,
            visitor_key CHAR(36) NOT NULL,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_activity TIMESTAMP NULL DEFAULT NULL,
            duration_seconds INT NOT NULL DEFAULT 0,
            pageviews INT NOT NULL DEFAULT 0,
            events_count INT NOT NULL DEFAULT 0,
            landing_path VARCHAR(500) DEFAULT NULL,
            exit_path VARCHAR(500) DEFAULT NULL,
            referrer VARCHAR(500) DEFAULT NULL,
            utm_source VARCHAR(120) DEFAULT NULL,
            utm_medium VARCHAR(120) DEFAULT NULL,
            utm_campaign VARCHAR(120) DEFAULT NULL,
            ip VARCHAR(64) DEFAULT NULL,
            country VARCHAR(80) DEFAULT NULL,
            region VARCHAR(80) DEFAULT NULL,
            city VARCHAR(80) DEFAULT NULL,
            user_agent VARCHAR(400) DEFAULT NULL,
            device VARCHAR(24) DEFAULT NULL,
            browser VARCHAR(48) DEFAULT NULL,
            os VARCHAR(48) DEFAULT NULL,
            screen_w INT DEFAULT NULL,
            screen_h INT DEFAULT NULL,
            language VARCHAR(24) DEFAULT NULL,
            timezone VARCHAR(64) DEFAULT NULL,
            is_bounce TINYINT(1) NOT NULL DEFAULT 1,
            converted TINYINT(1) NOT NULL DEFAULT 0,
            UNIQUE KEY uniq_session (session_key),
            INDEX idx_visitor (visitor_key),
            INDEX idx_started (started_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",

        "CREATE TABLE IF NOT EXISTS analytics_event (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            session_key CHAR(36) NOT NULL,
            visitor_key CHAR(36) NOT NULL,
            type VARCHAR(32) NOT NULL,
            path VARCHAR(500) DEFAULT NULL,
            page_title VARCHAR(255) DEFAULT NULL,
            label VARCHAR(255) DEFAULT NULL,
            detail VARCHAR(500) DEFAULT NULL,
            seconds_on_page INT DEFAULT NULL,
            scroll_depth TINYINT DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_session (session_key, created_at),
            INDEX idx_type (type, created_at),
            INDEX idx_path (path(191), created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",

        /* Activity and security log (2026-12-11): every sign-in, failed
           sign-in, sign-out, admin change and refused request, with who did
           it, from where and on what. Written by guard_log() in _guard.php,
           read by activity-log.php (admins only). */
        "CREATE TABLE IF NOT EXISTS activity_log (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            level VARCHAR(12) NOT NULL DEFAULT 'info',
            category VARCHAR(24) NOT NULL DEFAULT 'admin',
            action VARCHAR(64) NOT NULL,
            user_id INT DEFAULT NULL,
            user_email VARCHAR(190) DEFAULT NULL,
            user_role VARCHAR(32) DEFAULT NULL,
            target_type VARCHAR(48) DEFAULT NULL,
            target_id VARCHAR(64) DEFAULT NULL,
            summary VARCHAR(500) DEFAULT NULL,
            meta TEXT DEFAULT NULL,
            ip VARCHAR(64) DEFAULT NULL,
            user_agent VARCHAR(400) DEFAULT NULL,
            endpoint VARCHAR(120) DEFAULT NULL,
            INDEX idx_created (created_at),
            INDEX idx_category (category, created_at),
            INDEX idx_user (user_id, created_at),
            INDEX idx_level (level, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ];
    foreach ($analytics as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {}
    }

    /* Portal / admin pass (2026-12-11.3): follow-up notes on a contact lead,
       and files added to a project after the quote request (by the team or
       the client). The project row's file_path keeps the brief attachments;
       this table holds everything added later, one row per file. */
    foreach ([
        "CREATE TABLE IF NOT EXISTS lead_note (
            id INT AUTO_INCREMENT PRIMARY KEY,
            lead_id INT NOT NULL,
            author_id INT DEFAULT NULL,
            author_email VARCHAR(190) DEFAULT NULL,
            author_name VARCHAR(120) DEFAULT NULL,
            body TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_lead (lead_id, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS project_file (
            id INT AUTO_INCREMENT PRIMARY KEY,
            project_id INT NOT NULL,
            path VARCHAR(255) NOT NULL,
            original_name VARCHAR(190) NOT NULL,
            label VARCHAR(190) DEFAULT NULL,
            size_bytes INT NOT NULL DEFAULT 0,
            uploaded_by VARCHAR(16) NOT NULL DEFAULT 'client',
            uploader_email VARCHAR(190) DEFAULT NULL,
            uploader_name VARCHAR(120) DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_project (project_id, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ] as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {}
    }

    /* Security fixes (2026-12-11.4).
       users.email_verified_at: when the account's email address was proven
       to belong to its holder (signup code or Google sign-in). NULL for every
       account made before this, which is what lets a later Google sign-in
       take back an address somebody else signed up with.
       email_verification: one-time signup codes, stored hashed only. */
    try {
        $pdo->exec("ALTER TABLE users ADD COLUMN email_verified_at DATETIME NULL DEFAULT NULL");
    } catch (PDOException $e) {}
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS email_verification (
                id INT AUTO_INCREMENT PRIMARY KEY,
                email VARCHAR(190) NOT NULL,
                code_hash CHAR(64) NOT NULL,
                expires_at DATETIME NOT NULL,
                attempts INT NOT NULL DEFAULT 0,
                used_at DATETIME NULL DEFAULT NULL,
                requested_ip VARCHAR(64) DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_email (email, created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
    } catch (PDOException $e) {}
    /* app_secret: values generated once per installation (file-link signing
       key, private upload folder name). Not site_setting, which
       cms-transfer.php exports and replaces. */
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS app_secret (
                secret_key VARCHAR(64) PRIMARY KEY,
                secret_value VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
    } catch (PDOException $e) {}
    /* Brief attachments are a JSON list of paths; with the private folder
       in each path five of them no longer fit in 255 characters. */
    try {
        $pdo->exec("ALTER TABLE portal_projects MODIFY file_path TEXT NULL DEFAULT NULL");
    } catch (PDOException $e) {}

    /* Everyone is a user; privileges decide what else they can open
       (_privileges.php), and Security OS editions can be ordered
       (_licence_orders.php). 2026-12-23.1. */
    foreach ([
        "ALTER TABLE users ADD COLUMN privileges VARCHAR(400) NULL DEFAULT NULL AFTER role",
        "ALTER TABLE users ADD COLUMN company VARCHAR(120) NULL DEFAULT NULL",
        "CREATE TABLE IF NOT EXISTS licence_edition (
            edition_id VARCHAR(40) PRIMARY KEY,
            label VARCHAR(120) NOT NULL,
            edition_rank INT NOT NULL DEFAULT 0,
            max_devices INT NOT NULL DEFAULT 0,
            max_tier VARCHAR(20) NOT NULL DEFAULT '',
            is_free TINYINT(1) NOT NULL DEFAULT 0,
            listed TINYINT(1) NOT NULL DEFAULT 1,
            for_sale TINYINT(1) NOT NULL DEFAULT 1,
            price_paise BIGINT NULL DEFAULT NULL,
            synced_at DATETIME NULL DEFAULT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS licence_pay (
            id TINYINT PRIMARY KEY,
            payee VARCHAR(120) NOT NULL DEFAULT '',
            upi_id VARCHAR(120) NOT NULL DEFAULT '',
            bank_name VARCHAR(120) NOT NULL DEFAULT '',
            account_no VARCHAR(30) NOT NULL DEFAULT '',
            ifsc VARCHAR(11) NOT NULL DEFAULT '',
            updated_by VARCHAR(120) NULL DEFAULT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS licence_order (
            id INT AUTO_INCREMENT PRIMARY KEY,
            ref VARCHAR(20) NOT NULL UNIQUE,
            user_id INT NOT NULL,
            edition_id VARCHAR(40) NOT NULL,
            edition_label VARCHAR(120) NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'requested',
            price_paise BIGINT NULL DEFAULT NULL,
            buyer_note VARCHAR(500) NOT NULL DEFAULT '',
            pay_note VARCHAR(1000) NOT NULL DEFAULT '',
            pay_link VARCHAR(500) NOT NULL DEFAULT '',
            pay_reference VARCHAR(120) NOT NULL DEFAULT '',
            team_note VARCHAR(500) NOT NULL DEFAULT '',
            handled_by VARCHAR(100) NULL DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_user (user_id, id),
            INDEX idx_status (status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        // QR code people pay to, and the screenshot they send back (2026-12-23)
        "ALTER TABLE licence_pay ADD COLUMN qr_path VARCHAR(255) NOT NULL DEFAULT ''",
        "ALTER TABLE licence_order ADD COLUMN pay_proof VARCHAR(255) NOT NULL DEFAULT ''",
        "ALTER TABLE licence_order ADD COLUMN pay_proof_sha CHAR(64) NULL DEFAULT NULL, ADD INDEX idx_proof (pay_proof_sha)",
        // Which profile picture the Security OS account last got: its sha256, 'none', or NULL (2026-12-23)
        "ALTER TABLE users ADD COLUMN pic_synced VARCHAR(64) NULL DEFAULT NULL",
        // The licence server inside the website (_licence_engine.php, 2026-12-23)
        "CREATE TABLE IF NOT EXISTS licence_engine (
            id TINYINT PRIMARY KEY,
            service_box TEXT NULL,
            service_email VARCHAR(190) NOT NULL DEFAULT '',
            token_box TEXT NULL,
            token_until BIGINT NOT NULL DEFAULT 0,
            free_on TINYINT(1) NOT NULL DEFAULT 1,
            free_daily INT NOT NULL DEFAULT 200,
            connected_at DATETIME NULL DEFAULT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS licence (
            hash CHAR(32) PRIMARY KEY,
            user_id INT NOT NULL,
            edition_id VARCHAR(40) NOT NULL,
            key_box VARCHAR(255) NOT NULL,
            key_hint VARCHAR(8) NOT NULL,
            created VARCHAR(24) NOT NULL,
            source VARCHAR(20) NOT NULL,
            order_id INT NULL DEFAULT NULL,
            UNIQUE KEY one_per_order (order_id),
            KEY user_id (user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS licence_free (
            phone_mark CHAR(64) PRIMARY KEY,
            user_id INT NOT NULL,
            made_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            KEY made_at (made_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        /* What each edition includes, coupon codes and the websites a licence may test (2026-12-23.6).
           plan / extras: JSON, NULL = the defaults in LE_EDITIONS. */
        "ALTER TABLE licence_edition ADD COLUMN plan TEXT NULL, ADD COLUMN extras TEXT NULL",
        ...($sxPricesSet ? [] : [
            "UPDATE licence_edition SET price_paise = 749900 WHERE edition_id = 'security' AND price_paise IS NULL",
            "UPDATE licence_edition SET price_paise = 1649900 WHERE edition_id = 'enterprise' AND price_paise IS NULL",
        ]),
        "UPDATE licence_edition SET synced_at = '2000-01-01'",
        "ALTER TABLE licence_order ADD COLUMN list_paise BIGINT NULL DEFAULT NULL, ADD COLUMN discount_paise BIGINT NOT NULL DEFAULT 0,
            ADD COLUMN coupon_code VARCHAR(30) NOT NULL DEFAULT '', ADD COLUMN months INT NOT NULL DEFAULT 0, ADD INDEX idx_coupon (coupon_code)",
        "CREATE TABLE IF NOT EXISTS licence_coupon (
            code VARCHAR(30) PRIMARY KEY,
            kind VARCHAR(10) NOT NULL,
            value BIGINT NOT NULL,
            edition_id VARCHAR(40) NOT NULL DEFAULT '',
            max_uses INT NOT NULL DEFAULT 0,
            once_each TINYINT(1) NOT NULL DEFAULT 1,
            valid_until DATE NULL DEFAULT NULL,
            active TINYINT(1) NOT NULL DEFAULT 1,
            created_by VARCHAR(120) NULL DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS licence_site (
            id INT AUTO_INCREMENT PRIMARY KEY,
            hash CHAR(32) NOT NULL,
            host VARCHAR(190) NOT NULL,
            added_at DATETIME NOT NULL,
            removed_at DATETIME NULL DEFAULT NULL,
            KEY hash (hash, host)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        /* Offers: a lower price for some days, for everyone or for one person (2026-12-26.1).
           licence_order.offer_id: the offer an order was priced with, NULL = none.
           licence_offer: the website's own copy of the Admin Center's offers, used only while the
           website is its own licence server (_licence_engine.php). devices / licences: JSON lists. */
        "ALTER TABLE licence_order ADD COLUMN offer_id VARCHAR(32) NULL DEFAULT NULL",
        "CREATE TABLE IF NOT EXISTS licence_offer (
            id VARCHAR(32) PRIMARY KEY,
            edition_id VARCHAR(40) NOT NULL,
            label VARCHAR(40) NOT NULL,
            price_paise BIGINT NOT NULL,
            starts DATE NULL DEFAULT NULL,
            ends DATE NULL DEFAULT NULL,
            scope VARCHAR(10) NOT NULL DEFAULT 'all',
            devices MEDIUMTEXT NULL,
            licences MEDIUMTEXT NULL,
            imported_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ] as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {}
    }

    /* Administrators on Security OS, and offers, banners, notices and prices for everyone, for
       groups or for one person (_os_audience.php, 2026-12-27.1). One column to a statement: the
       schema check can then add a single one that is missing. */
    foreach ([
        /* What the licence database last said about a licence (rec_...), and the role its owner's
           account had when it was last written there; NULL = not looked at yet. */
        "ALTER TABLE licence ADD COLUMN role_applied VARCHAR(12) NULL DEFAULT NULL",
        "ALTER TABLE licence ADD COLUMN rec_state VARCHAR(12) NOT NULL DEFAULT ''",
        "ALTER TABLE licence ADD COLUMN rec_expires DATE NULL DEFAULT NULL",
        "ALTER TABLE licence ADD COLUMN rec_edition VARCHAR(40) NOT NULL DEFAULT ''",
        "ALTER TABLE licence ADD COLUMN rec_checked_at DATETIME NULL DEFAULT NULL",
        "ALTER TABLE licence ADD INDEX idx_checked (rec_checked_at)",
        "ALTER TABLE licence_engine ADD COLUMN role_tick_at DATETIME NULL DEFAULT NULL",
        "CREATE TABLE IF NOT EXISTS licence_role_queue (
            hash CHAR(32) PRIMARY KEY,
            tries INT NOT NULL DEFAULT 0,
            next_at DATETIME NOT NULL,
            made_at DATETIME NOT NULL,
            KEY idx_next (next_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        // How the Admin Center sells an edition, while one is connected: JSON, NULL = it was not asked or cannot say.
        "ALTER TABLE licence_edition ADD COLUMN ac_card TEXT NULL DEFAULT NULL",
        /* source: 'file' = from the Admin Center's file, replaced by the next one; 'portal' = made
           on the website. scope: all | group | user, in every table below as well. */
        "ALTER TABLE licence_offer ADD COLUMN source VARCHAR(10) NOT NULL DEFAULT 'file'",
        "ALTER TABLE licence_offer ADD COLUMN group_ids VARCHAR(255) NOT NULL DEFAULT ''",
        "ALTER TABLE licence_offer ADD COLUMN user_id INT NULL DEFAULT NULL",
        "ALTER TABLE licence_offer ADD COLUMN ended_at VARCHAR(24) NULL DEFAULT NULL",
        "ALTER TABLE licence_offer ADD COLUMN ended_by VARCHAR(120) NOT NULL DEFAULT ''",
        "ALTER TABLE licence_offer ADD COLUMN created VARCHAR(24) NOT NULL DEFAULT ''",
        "ALTER TABLE licence_offer ADD COLUMN created_by VARCHAR(120) NOT NULL DEFAULT ''",
        "ALTER TABLE licence_offer ADD COLUMN seq INT NOT NULL AUTO_INCREMENT UNIQUE",
        "CREATE TABLE IF NOT EXISTS os_group (
            id CHAR(15) PRIMARY KEY,
            seq INT NOT NULL AUTO_INCREMENT UNIQUE,
            name VARCHAR(60) NOT NULL,
            description VARCHAR(200) NOT NULL DEFAULT '',
            auto VARCHAR(120) NOT NULL DEFAULT '',
            created VARCHAR(24) NOT NULL,
            created_by VARCHAR(120) NOT NULL DEFAULT ''
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS os_group_member (
            group_id CHAR(15) NOT NULL,
            user_id INT NOT NULL,
            added VARCHAR(24) NOT NULL,
            added_by VARCHAR(120) NOT NULL DEFAULT '',
            PRIMARY KEY (group_id, user_id),
            KEY idx_user (user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS os_banner (
            id CHAR(14) PRIMARY KEY,
            seq INT NOT NULL AUTO_INCREMENT UNIQUE,
            title VARCHAR(60) NOT NULL,
            body VARCHAR(140) NOT NULL,
            style VARCHAR(10) NOT NULL DEFAULT 'info',
            places VARCHAR(40) NOT NULL,
            target VARCHAR(60) NOT NULL DEFAULT '',
            button_label VARCHAR(24) NOT NULL DEFAULT '',
            starts DATE NULL DEFAULT NULL,
            ends DATE NULL DEFAULT NULL,
            scope VARCHAR(10) NOT NULL,
            group_ids VARCHAR(255) NOT NULL DEFAULT '',
            user_id INT NULL DEFAULT NULL,
            ended_at VARCHAR(24) NULL DEFAULT NULL,
            ended_by VARCHAR(120) NOT NULL DEFAULT '',
            created VARCHAR(24) NOT NULL,
            created_by VARCHAR(120) NOT NULL DEFAULT ''
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS os_notice (
            id CHAR(15) PRIMARY KEY,
            seq INT NOT NULL AUTO_INCREMENT UNIQUE,
            title VARCHAR(120) NOT NULL,
            body TEXT NOT NULL,
            severity VARCHAR(10) NOT NULL DEFAULT 'info',
            popup TINYINT(1) NOT NULL DEFAULT 1,
            url VARCHAR(500) NOT NULL DEFAULT '',
            url_label VARCHAR(60) NOT NULL DEFAULT '',
            ends DATE NULL DEFAULT NULL,
            scope VARCHAR(10) NOT NULL,
            group_ids VARCHAR(255) NOT NULL DEFAULT '',
            user_id INT NULL DEFAULT NULL,
            ended_at VARCHAR(24) NULL DEFAULT NULL,
            ended_by VARCHAR(120) NOT NULL DEFAULT '',
            created VARCHAR(24) NOT NULL,
            created_by VARCHAR(120) NOT NULL DEFAULT ''
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        // price_paise NULL = the normal price; shown NULL = as for everybody, 0 = hidden, 1 = shown.
        "CREATE TABLE IF NOT EXISTS os_plan_change (
            id CHAR(15) PRIMARY KEY,
            seq INT NOT NULL AUTO_INCREMENT UNIQUE,
            edition_id VARCHAR(40) NOT NULL,
            price_paise BIGINT NULL DEFAULT NULL,
            shown TINYINT(1) NULL DEFAULT NULL,
            note VARCHAR(120) NOT NULL DEFAULT '',
            scope VARCHAR(10) NOT NULL,
            group_ids VARCHAR(255) NOT NULL DEFAULT '',
            user_id INT NULL DEFAULT NULL,
            created VARCHAR(24) NOT NULL,
            created_by VARCHAR(120) NOT NULL DEFAULT ''
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ] as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {
            // 1060, 1061: the column or index is there already.
            if (!in_array((int) ($e->errorInfo[1] ?? 0), [1060, 1061], true)) {
                error_log('[spectranox] migration failed: ' . $e->getMessage());
            }
        }
    }

    /* Laptops with Security OS that open the website signed in (_os_link.php,
       2026-12-26). Every secret is stored as its SHA-256. */
    foreach ([
        "CREATE TABLE IF NOT EXISTS os_link_ticket (
            id INT AUTO_INCREMENT PRIMARY KEY,
            ticket_hash CHAR(64) NOT NULL,
            laptop_hash CHAR(64) NOT NULL,
            licence_hash CHAR(32) NOT NULL,
            machine CHAR(24) NOT NULL,
            edition_id VARCHAR(40) NOT NULL DEFAULT '',
            dest VARCHAR(120) NOT NULL,
            port INT NOT NULL DEFAULT 0,
            created_at DATETIME NOT NULL,
            expires_at DATETIME NOT NULL,
            used_at DATETIME NULL DEFAULT NULL,
            connect_hash CHAR(64) NULL DEFAULT NULL,
            connect_expires_at DATETIME NULL DEFAULT NULL,
            connect_used_at DATETIME NULL DEFAULT NULL,
            user_id INT NULL DEFAULT NULL,
            password_mark CHAR(64) NULL DEFAULT NULL,
            code_hash CHAR(64) NULL DEFAULT NULL,
            code_expires_at DATETIME NULL DEFAULT NULL,
            code_used_at DATETIME NULL DEFAULT NULL,
            link_id INT NULL DEFAULT NULL,
            UNIQUE KEY uq_ticket (ticket_hash),
            UNIQUE KEY uq_connect (connect_hash),
            UNIQUE KEY uq_code (code_hash),
            KEY idx_user (user_id),
            KEY idx_created (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS os_link (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            laptop_hash CHAR(64) NOT NULL,
            licence_hash CHAR(32) NOT NULL,
            machine CHAR(24) NOT NULL,
            password_mark CHAR(64) NOT NULL,
            created_at DATETIME NOT NULL,
            last_used_at DATETIME NULL DEFAULT NULL,
            ended_at DATETIME NULL DEFAULT NULL,
            ended_why VARCHAR(20) NOT NULL DEFAULT '',
            KEY idx_laptop (laptop_hash, ended_at),
            KEY idx_user (user_id, ended_at),
            KEY idx_licence (licence_hash, machine)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS os_link_session (
            id INT AUTO_INCREMENT PRIMARY KEY,
            token_hash CHAR(64) NOT NULL,
            link_id INT NOT NULL,
            edition_id VARCHAR(40) NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL,
            last_seen DATETIME NOT NULL,
            checked_at DATETIME NOT NULL,
            ended_at DATETIME NULL DEFAULT NULL,
            UNIQUE KEY uq_token (token_hash),
            KEY idx_link (link_id, ended_at),
            KEY idx_created (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        // The laptop session an order was made in: only there may it show the key.
        "ALTER TABLE licence_order ADD COLUMN os_session_id INT NULL DEFAULT NULL",
    ] as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {}
    }

    /* Security (2026-12-24): two-step sign-in, first passwords that only lead
       to choosing one's own, and the tables of the built-in shield
       (_shield.php). */
    foreach ([
        "ALTER TABLE users ADD COLUMN two_step_secret VARCHAR(64) NULL DEFAULT NULL",
        "ALTER TABLE users ADD COLUMN two_step_at DATETIME NULL DEFAULT NULL",
        "ALTER TABLE users ADD COLUMN two_step_last BIGINT NULL DEFAULT NULL",
        "ALTER TABLE users ADD COLUMN two_step_backup TEXT NULL DEFAULT NULL",
        "ALTER TABLE users ADD COLUMN password_temp_until DATETIME NULL DEFAULT NULL",
        "ALTER TABLE activity_log ADD INDEX idx_ip (ip, created_at)",
        "ALTER TABLE analytics_session ADD INDEX idx_ip (ip, started_at)",
        "CREATE TABLE IF NOT EXISTS security_setting (
            name VARCHAR(40) PRIMARY KEY,
            value VARCHAR(500) NOT NULL DEFAULT ''
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS security_event (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            created_at DATETIME NOT NULL,
            last_at DATETIME NOT NULL,
            hits INT NOT NULL DEFAULT 1,
            kind VARCHAR(32) NOT NULL,
            severity TINYINT NOT NULL DEFAULT 1,
            score INT NOT NULL DEFAULT 0,
            stopped TINYINT(1) NOT NULL DEFAULT 0,
            ip VARCHAR(64) NOT NULL DEFAULT '',
            method VARCHAR(8) NOT NULL DEFAULT '',
            path VARCHAR(300) NOT NULL DEFAULT '',
            detail VARCHAR(500) NOT NULL DEFAULT '',
            sample VARCHAR(300) NOT NULL DEFAULT '',
            user_id INT NULL DEFAULT NULL,
            user_email VARCHAR(190) NULL DEFAULT NULL,
            user_agent VARCHAR(300) NOT NULL DEFAULT '',
            state VARCHAR(12) NOT NULL DEFAULT 'open',
            note VARCHAR(500) NOT NULL DEFAULT '',
            handled_by VARCHAR(120) NOT NULL DEFAULT '',
            handled_at DATETIME NULL DEFAULT NULL,
            KEY idx_ip (ip, last_at),
            KEY idx_last (last_at),
            KEY idx_state (state, severity, last_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS security_block (
            id INT AUTO_INCREMENT PRIMARY KEY,
            ip VARCHAR(64) NOT NULL,
            allow TINYINT(1) NOT NULL DEFAULT 0,
            reason VARCHAR(300) NOT NULL DEFAULT '',
            made_by VARCHAR(120) NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL,
            until DATETIME NULL DEFAULT NULL,
            lifted_at DATETIME NULL DEFAULT NULL,
            lifted_by VARCHAR(120) NOT NULL DEFAULT '',
            hits INT NOT NULL DEFAULT 0,
            last_hit DATETIME NULL DEFAULT NULL,
            KEY idx_ip (ip, lifted_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS web_log (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            at DATETIME NOT NULL,
            ip VARCHAR(64) NOT NULL DEFAULT '',
            method VARCHAR(8) NOT NULL DEFAULT '',
            path VARCHAR(300) NOT NULL DEFAULT '',
            status SMALLINT NOT NULL DEFAULT 0,
            ms INT NOT NULL DEFAULT 0,
            user_id INT NULL DEFAULT NULL,
            user_email VARCHAR(190) NULL DEFAULT NULL,
            user_agent VARCHAR(300) NOT NULL DEFAULT '',
            KEY idx_at (at),
            KEY idx_ip (ip, at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS schema_meta (
            meta_key VARCHAR(64) PRIMARY KEY,
            meta_value VARCHAR(190) NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ] as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {}
    }
    /* Verification of employees and documents (2026-12-25): verify.php answers
       companies, verification.php is the team's side. */
    foreach ([
        "CREATE TABLE IF NOT EXISTS staff_record (
            id INT AUTO_INCREMENT PRIMARY KEY,
            emp_no VARCHAR(24) NOT NULL,
            name VARCHAR(120) NOT NULL,
            role_title VARCHAR(120) NOT NULL DEFAULT '',
            department VARCHAR(80) NOT NULL DEFAULT '',
            kind VARCHAR(40) NOT NULL DEFAULT '',
            joined_on DATE NOT NULL,
            left_on DATE NULL DEFAULT NULL,
            shown TINYINT(1) NOT NULL DEFAULT 1,
            updated_by VARCHAR(190) NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            UNIQUE KEY uq_emp_no (emp_no)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS issued_document (
            id INT AUTO_INCREMENT PRIMARY KEY,
            code VARCHAR(20) NOT NULL,
            kind VARCHAR(60) NOT NULL,
            title VARCHAR(160) NOT NULL DEFAULT '',
            person VARCHAR(120) NOT NULL,
            emp_no VARCHAR(24) NOT NULL DEFAULT '',
            issued_on DATE NOT NULL,
            valid_until DATE NULL DEFAULT NULL,
            file_hash CHAR(64) NULL DEFAULT NULL,
            withdrawn_at DATETIME NULL DEFAULT NULL,
            withdrawn_note VARCHAR(300) NOT NULL DEFAULT '',
            updated_by VARCHAR(190) NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            UNIQUE KEY uq_code (code),
            UNIQUE KEY uq_file (file_hash)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS verify_check (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            at DATETIME NOT NULL,
            kind VARCHAR(12) NOT NULL,
            ref VARCHAR(80) NOT NULL DEFAULT '',
            found TINYINT(1) NOT NULL DEFAULT 0,
            ip VARCHAR(64) NOT NULL DEFAULT '',
            KEY idx_at (at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ] as $ddl) {
        try {
            $pdo->exec($ddl);
        } catch (PDOException $e) {
            error_log('[spectranox] migration failed: ' . $e->getMessage());
        }
    }

    /* Sign-ins made before tokens were stored as fingerprints stay valid: each
       token is replaced by its fingerprint, exactly once. */
    try {
        if ($pdo->exec("INSERT IGNORE INTO schema_meta (meta_key, meta_value) VALUES ('sessions_hashed', '1')") === 1) {
            $pdo->exec("UPDATE users SET session_id = SHA2(LOWER(session_id), 256) WHERE session_id REGEXP '^[0-9A-Fa-f]{64}$'");
        }
    } catch (PDOException $e) {
        error_log('[spectranox] sessions could not be hashed: ' . $e->getMessage());
    }

    /* Record the version last, so a request that dies half-way through the
       block leaves it to run again on the next one. */
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS schema_meta (
                meta_key VARCHAR(64) PRIMARY KEY,
                meta_value VARCHAR(190) NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
        $pdo->prepare(
            "INSERT INTO schema_meta (meta_key, meta_value) VALUES ('schema_version', :v)
             ON DUPLICATE KEY UPDATE meta_value = VALUES(meta_value)"
        )->execute([':v' => SX_SCHEMA_VERSION]);
    } catch (PDOException $e) {
        error_log('[spectranox] could not record schema version: ' . $e->getMessage());
    }
    if ($sxSchemaRepair) {
        try {
            $sxLeft = sx_schema_missing($pdo);
            if ($sxLeft['columns']) {
                error_log('[spectranox] schema repair: ' . json_encode(sx_schema_add_columns($pdo, $sxLeft)));
            }
            if ($sxLeft['tables']) {
                error_log('[spectranox] schema repair: tables still missing: ' . implode(', ', $sxLeft['tables']));
            }
        } catch (Throwable $e) {
            error_log('[spectranox] schema repair failed: ' . $e->getMessage());
        }
    }

    } // end of the schema-version gate

    /* Every request to the API passes the shield before anything else. */
    require_once __DIR__ . '/_guard.php';
    require_once __DIR__ . '/_shield.php';
    shield_run($pdo);

    // Return the connection instance
    return $pdo;

} catch (PDOException $e) {
    // If headers haven't been sent, ensure we respond with JSON
    if (!headers_sent()) {
        header('Content-Type: application/json; charset=utf-8');
    }
    http_response_code(500);
    error_log('[spectranox] database connection failed: ' . $e->getMessage());
    echo json_encode(['success' => false, 'message' => 'The service is temporarily unavailable. Please try again shortly.']);
    exit;
}
