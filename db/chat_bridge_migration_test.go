package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5005 (the chat bridge tables, issue #9) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5005.sql. A database this release started has 5005 as its newest fork migration,
// so the recipes of every earlier migration refuse it until 5005 is dropped.

const (
	chatBridgeMigration         = "5005_chat_bridges.sql"
	rollbackDropChatBridgesFile = "rollback-drop-5005.sql"
	// chatBridgeObjectToken: every catalog line of migration 5005 carries this name.
	chatBridgeObjectToken = "chat_bridge"
)

var chatBridgeTables = []string{"chat_bridges", "chat_bridge_chats"}

const noChatBridges = "the releases of every shape predate migration 5005; the first start creates the two chat bridge tables, which hold no row"

// withChatBridges adds the two tables of migration 5005 to the exemptions of a shape.
func withChatBridges(exempt map[string]string) map[string]string {
	for _, tbl := range chatBridgeTables {
		exempt[tbl] = noChatBridges
	}
	return exempt
}

// referenceWithoutChatBridges removes the lines of the objects that migration 5005 creates.
func referenceWithoutChatBridges(lines []string) []string {
	var out []string
	for _, l := range lines {
		if !strings.Contains(l, chatBridgeObjectToken) {
			out = append(out, l)
		}
	}
	return out
}

// dropChatBridgeMigration runs the recipe of 5005.
func dropChatBridgeMigration(t *testing.T, d *DB) {
	t.Helper()
	if err := rollbackRunScript(t, d.DB, rollbackDropChatBridgesFile); err != nil {
		t.Fatalf("the 5005 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5005 refuses a database that applied it, and starts with
// ARTEX_SCHEMA_ALLOW_NEWER=5005, leaving the tables and the ledger as they are.
func TestMigrationChatBridgeOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "cbolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{chatBridgeMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5005", chatBridgeMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5005")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, name := range chatBridgeTables {
		if !migrationTableExists(t, conn, name) {
			t.Errorf("the older binary start removed %s", name)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the tables and the ledger row, only when 5005 is the newest fork migration under its
// shipped name; the next start applies it again.
func TestMigrationChatBridgeDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "cbdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)

	// A newer fork migration on record: the recipe raises and changes nothing.
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5005 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropChatBridgesFile), "5005 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	// Recorded under another name: refused.
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5005_renamed.sql' WHERE version = 5005`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5005 under another name", rollbackRunScript(t, d.DB, rollbackDropChatBridgesFile), "5005 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5005`, chatBridgeMigration); err != nil {
		t.Fatal(err)
	}

	// The older recipes refuse while 5005 is on record.
	requireGuardRefusal(t, "the 5004 recipe before 5005", rollbackRunScript(t, d.DB, rollbackDropSignalSidecarFile), "5004 is not the newest fork migration")

	dropChatBridgeMigration(t, d)
	for _, name := range chatBridgeTables {
		if migrationTableExists(t, d.DB, name) {
			t.Errorf("the recipe left %s", name)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5005`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5005 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropChatBridgesFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5005")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, name := range chatBridgeTables {
		if !migrationTableExists(t, d2.DB, name) {
			t.Errorf("the start after the recipe did not re-create %s", name)
		}
	}
}
