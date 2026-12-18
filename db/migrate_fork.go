package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
)

// Fork migration track. This repository is a fork: upstream appends to
// migrations/ and numbers its files without knowing about ours, so a fork
// migration in that directory collides with upstream's next number. The fork's
// DDL lives in migrations_fork/ instead, numbered from 0001 on its own and
// recorded in fork_schema_migrations. Open applies upstream's track first, then
// this one, with the same fail-closed rules (applyMigrationTrack). A fork
// migration may therefore rely on every upstream migration this binary ships,
// and never the other way round.
//
//go:embed migrations_fork/*.sql
var embeddedForkMigrationFiles embed.FS

func forkMigrationsFS() fs.FS {
	sub, err := fs.Sub(embeddedForkMigrationFiles, "migrations_fork")
	if err != nil {
		panic(err) // the embed pattern guarantees the directory exists
	}
	return sub
}

const forkSchemaMigrationsTable = `
CREATE TABLE IF NOT EXISTS fork_schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT,
    checksum   TEXT,
    applied_at TIMESTAMPTZ DEFAULT now()
);
`

var forkTrack = migrationTrack{table: "fork_schema_migrations", ddl: forkSchemaMigrationsTable}

// legacyForkMigrations are the fork migrations that were first published inside
// upstream's number space. A database that applied them there has their rows in
// schema_migrations under the old version and file name; the files now live in
// the fork track with unchanged content, so the checksum carries over.
var legacyForkMigrations = []struct {
	oldVersion int
	oldName    string
	newVersion int
	newName    string
}{
	{30, "0030_claude_oauth_profiles.sql", 1, "0001_claude_oauth_profiles.sql"},
	{31, "0031_task_llm_waits.sql", 2, "0002_task_llm_waits.sql"},
}

// adoptLegacyForkMigrations moves the rows of legacyForkMigrations from
// schema_migrations to fork_schema_migrations, once, in one transaction. A row
// is moved only when both its version and its file name match, so an upstream
// migration that later takes number 30 or 31 is left alone. The checksum is
// copied as recorded; the fork track then verifies it against the moved file
// like any applied migration. A database that never applied them is untouched
// and gets them from the fork track.
func adoptLegacyForkMigrations(ctx context.Context, conn *sql.Conn) error {
	if _, err := conn.ExecContext(ctx, schemaMigrationsTable); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	if _, err := conn.ExecContext(ctx, forkSchemaMigrationsTable); err != nil {
		return fmt.Errorf("create fork_schema_migrations: %w", err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	for _, m := range legacyForkMigrations {
		if _, err := tx.ExecContext(ctx, `WITH moved AS (
  DELETE FROM schema_migrations WHERE version=$1 AND name=$2 RETURNING checksum, applied_at
)
INSERT INTO fork_schema_migrations(version, name, checksum, applied_at)
SELECT $3::int, $4::text, checksum, applied_at FROM moved
ON CONFLICT (version) DO NOTHING`, m.oldVersion, m.oldName, m.newVersion, m.newName); err != nil {
			return fmt.Errorf("move %s: %w", m.oldName, err)
		}
	}
	return tx.Commit()
}
