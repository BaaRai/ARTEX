package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
)

// Versioned migrations, applied by Open after schema.sql (rules in the package
// comment, db.go).
//
//go:embed migrations/*.sql
var embeddedMigrationFiles embed.FS

// Embedded migration files that EnsureLLMRecordsTable / EnsureLLMUsageTable
// re-run on demand.
const (
	llmRecordsMigration         = "0001_llm_records.sql"
	llmUsageMigration           = "0002_llm_usage.sql"
	legacySubscriptionMigration = "0016_subscription_profiles.sql"
	subscriptionMigration       = "0025_subscription_profiles.sql"
)

// migrationsFS is the embedded migrations directory, rooted so file names are
// the bare NNNN_slug.sql names.
func migrationsFS() fs.FS {
	sub, err := fs.Sub(embeddedMigrationFiles, "migrations")
	if err != nil {
		panic(err) // the embed pattern guarantees the directory exists
	}
	return sub
}

const schemaMigrationsTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT,
    checksum   TEXT,
    applied_at TIMESTAMPTZ DEFAULT now()
);
`

var migrationNameRE = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)

type migration struct {
	version  int
	name     string // file name, e.g. 0001_llm_records.sql
	sql      string
	checksum string // hex SHA-256 of the file content
}

// loadMigrations reads every *.sql file at the root of fsys, sorted by version.
// A .sql file that does not follow NNNN_slug.sql, or a duplicated version, is
// an error so a typo cannot silently skip a migration.
func loadMigrations(fsys fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var out []migration
	seen := map[int]string{}
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		m := migrationNameRE.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration file %s: name must be NNNN_slug.sql", e.Name())
		}
		version, _ := strconv.Atoi(m[1])
		if version == 0 {
			return nil, fmt.Errorf("migration file %s: version must be > 0", e.Name())
		}
		if prev, dup := seen[version]; dup {
			return nil, fmt.Errorf("migration version %04d is used by both %s and %s", version, prev, e.Name())
		}
		seen[version] = e.Name()
		content, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", e.Name(), err)
		}
		sum := sha256.Sum256(content)
		out = append(out, migration{version: version, name: e.Name(), sql: string(content), checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// applyMigrations brings the database up to the migrations in fsys. conn must
// be the connection that holds the schema advisory lock (see Open); every
// statement runs on it, so nothing here waits on that lock again.
//
// It fails closed before applying anything when the database records a version
// this binary does not ship, or an applied migration whose name or checksum
// differs from the file, or a pending migration is older than the newest
// applied one. Each pending migration then runs in its own
// transaction together with its schema_migrations row; a failure rolls that one
// back and stops, leaving earlier migrations applied.
func applyMigrations(ctx context.Context, conn *sql.Conn, fsys fs.FS) error {
	migrations, err := loadMigrations(fsys)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, schemaMigrationsTable); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	if err := upgradeLegacySubscriptionMigration(ctx, conn, migrations); err != nil {
		return fmt.Errorf("upgrade legacy subscription migration: %w", err)
	}

	type appliedRow struct{ name, checksum string }
	applied := map[int]appliedRow{}
	rows, err := conn.QueryContext(ctx, `SELECT version, COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	var appliedVersions []int
	for rows.Next() {
		var v int
		var r appliedRow
		if err := rows.Scan(&v, &r.name, &r.checksum); err != nil {
			rows.Close()
			return fmt.Errorf("read schema_migrations: %w", err)
		}
		applied[v] = r
		appliedVersions = append(appliedVersions, v)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}

	byVersion := map[int]migration{}
	for _, m := range migrations {
		byVersion[m.version] = m
	}
	for _, v := range appliedVersions {
		r := applied[v]
		m, ok := byVersion[v]
		if !ok {
			return fmt.Errorf("migration %04d (%s) is applied in the database but missing from this binary", v, r.name)
		}
		if r.name != m.name {
			return fmt.Errorf("migration %04d: database records file %s but this binary has %s", v, r.name, m.name)
		}
		if r.checksum != m.checksum {
			return fmt.Errorf("migration %04d (%s): checksum changed since it was applied (database %s, file %s); published migrations must not be edited", v, m.name, r.checksum, m.checksum)
		}
	}

	// A pending version below the newest applied one would run out of order on
	// this database: refuse it before writing anything.
	if len(appliedVersions) > 0 {
		maxVersion := appliedVersions[len(appliedVersions)-1]
		for _, m := range migrations {
			if _, done := applied[m.version]; !done && m.version < maxVersion {
				return fmt.Errorf("migration %s (%04d) is older than the applied migration %s (%04d); migrations must be appended, never inserted",
					m.name, m.version, applied[maxVersion].name, maxVersion)
			}
		}
	}

	for _, m := range migrations {
		if _, done := applied[m.version]; done {
			continue
		}
		if err := applyMigration(ctx, conn, m); err != nil {
			return fmt.Errorf("migration %04d (%s): %w", m.version, m.name, err)
		}
	}
	return nil
}

// The fork shipped subscription profiles as 0016, 0018 and 0020 before
// upstream assigned those versions to other changes. Reconcile only the exact
// published SQL and complete history up to the subscription version. Moving
// that row to 0025 and applying the missing upstream migrations share one
// transaction, so a failure leaves the old fork record intact.
func upgradeLegacySubscriptionMigration(ctx context.Context, conn *sql.Conn, migrations []migration) error {
	byVersion := make(map[int]migration, len(migrations))
	for _, m := range migrations {
		byVersion[m.version] = m
	}
	subscription, ok := byVersion[25]
	if !ok || subscription.name != subscriptionMigration {
		return nil // older/custom manifests, including the old fork manifest
	}
	legacyNames := map[int]string{
		16: legacySubscriptionMigration,
		18: "0018_subscription_profiles.sql",
		20: "0020_subscription_profiles.sql",
	}
	upstreamNames := map[int]string{
		16: "0016_chat_bridge_access.sql",
		17: "0017_legacy_fact_capture_provenance.sql",
		18: "0018_chat_bridge_share_text.sql",
		19: "0019_chat_bridge_approvals.sql",
		20: "0020_chat_bridge_chat_type_backfill.sql",
		21: "0021_planner_progress.sql",
		22: "0022_target_gate_backfill.sql",
		23: "0023_task_scope_operator_approval.sql",
		24: "0024_task_scope_egress.sql",
	}
	legacyVersion := 0
	var legacyChecksum string
	for _, version := range []int{16, 18, 20} {
		var name, checksum string
		err := conn.QueryRowContext(ctx, `SELECT COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations WHERE version=$1`, version).Scan(&name, &checksum)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return fmt.Errorf("read version %d: %w", version, err)
		}
		if name == legacyNames[version] {
			legacyVersion, legacyChecksum = version, checksum
			break
		}
	}
	if legacyVersion == 0 {
		return nil
	}
	if legacyChecksum != subscription.checksum {
		return fmt.Errorf("legacy subscription migration checksum differs from %s", subscription.name)
	}
	for version := legacyVersion; version < subscription.version; version++ {
		m, ok := byVersion[version]
		if !ok || m.name != upstreamNames[version] {
			return fmt.Errorf("current migration manifest lacks upstream version %d", version)
		}
	}

	rows, err := conn.QueryContext(ctx, `SELECT version, COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read applied migrations: %w", err)
	}
	expected := 1
	for rows.Next() {
		var version int
		var appliedName, appliedChecksum string
		if err := rows.Scan(&version, &appliedName, &appliedChecksum); err != nil {
			rows.Close()
			return fmt.Errorf("read applied migrations: %w", err)
		}
		if version != expected || version > legacyVersion {
			rows.Close()
			return fmt.Errorf("legacy subscription migration requires applied versions 1 through %d in order", legacyVersion)
		}
		if version < legacyVersion {
			m, ok := byVersion[version]
			if !ok || appliedName != m.name || appliedChecksum != m.checksum {
				rows.Close()
				return fmt.Errorf("legacy subscription migration: applied version %04d name or checksum differs from this binary", version)
			}
		} else if appliedName != legacyNames[legacyVersion] || appliedChecksum != subscription.checksum {
			rows.Close()
			return fmt.Errorf("legacy subscription migration: version %d name or checksum changed", legacyVersion)
		}
		expected++
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read applied migrations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("read applied migrations: %w", err)
	}
	if expected != legacyVersion+1 {
		return fmt.Errorf("legacy subscription migration requires applied versions 1 through %d in order", legacyVersion)
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	result, err := tx.ExecContext(ctx, `UPDATE schema_migrations SET version=$1, name=$2 WHERE version=$3 AND name=$4 AND checksum=$5`, subscription.version, subscription.name, legacyVersion, legacyNames[legacyVersion], legacyChecksum)
	if err != nil {
		return fmt.Errorf("move subscription record to version %d: %w", subscription.version, err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("move subscription record to version %d: expected one row, got %d (%v)", subscription.version, n, err)
	}
	for version := legacyVersion; version < subscription.version; version++ {
		m := byVersion[version]
		// No args lets pgx execute the migration's multiple SQL statements.
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			return fmt.Errorf("apply %s: %w", m.name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum) VALUES ($1, $2, $3)`, m.version, m.name, m.checksum); err != nil {
			return fmt.Errorf("record %s: %w", m.name, err)
		}
	}
	return tx.Commit()
}

func applyMigration(ctx context.Context, conn *sql.Conn, m migration) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// No args: pgx sends it over the simple protocol, which allows several statements.
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum) VALUES ($1, $2, $3)`, m.version, m.name, m.checksum); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return tx.Commit()
}

// execEmbeddedMigration re-runs one embedded (idempotent) migration file in its
// own transaction under the schema lock. It does not touch schema_migrations.
// The lock is taken on a pooled connection, so this must never be called from
// inside Open's withSchemaMigrationLock callback: it would wait on the lock
// that callback's connection holds.
func (d *DB) execEmbeddedMigration(name string) error {
	content, err := fs.ReadFile(migrationsFS(), name)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(string(content)); err != nil {
		return err
	}
	return tx.Commit()
}
