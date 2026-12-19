package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestUnusedIndexesRemoved(t *testing.T) {
	dsn := scratchDSN(t, "index_cleanup")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	checkIndexes := func(stage string) {
		t.Helper()
		for name, want := range map[string]bool{
			"idx_server_logs_id":     false,
			"idx_av2_c_segment":      false,
			"idx_av2_bound_domains":  false,
			"idx_tool_usage_tool":    false,
			"idx_llm_usage_task":     false,
			"idx_conv_act_tool_call": true, // GetInterceptExecution looks up a call by conversation and tool_use_id.
			"idx_llm_usage_model":    true,
			"idx_llm_usage_exp":      true,
			"idx_llm_usage_ts":       true,
			"idx_tool_usage_task":    true,
			"server_logs_pkey":       true,
		} {
			var exists bool
			if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, name).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists != want {
				t.Errorf("%s: index %s exists=%t, want %t", stage, name, exists, want)
			}
		}
	}
	checkIndexes("fresh Open")

	// Recreate the pre-upgrade indexes and exercise the cleanup on an existing database.
	for _, stmt := range []string{
		`CREATE INDEX idx_server_logs_id ON server_logs(id DESC)`,
		`CREATE INDEX idx_av2_c_segment ON assets USING GIST(c_segment inet_ops) WHERE c_segment IS NOT NULL`,
		`CREATE INDEX idx_av2_bound_domains ON assets USING GIN(bound_domains) WHERE type = 'ip'`,
		`CREATE INDEX IF NOT EXISTS idx_conv_act_tool_call ON conversation_activities(conversation_id, tool_use_id, id) WHERE kind IN ('tool_use', 'tool_result')`,
		`CREATE INDEX idx_tool_usage_tool ON tool_usage(tool_key, ts DESC)`,
		`CREATE INDEX idx_llm_usage_task ON llm_usage(task_id)`,
	} {
		if _, err := d.Exec(stmt); err != nil {
			t.Fatalf("create historical index: %v", err)
		}
	}
	// Release the blocker even if the migration loses its own lock timeout.
	holdLock := func(t *testing.T, stmt string) context.Context {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		t.Cleanup(cancel)
		blocker, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { blocker.Rollback() })
		if _, err := blocker.Exec(stmt); err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	wantLockTimeout := func(t *testing.T, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("expected lock timeout, got %v", err)
		}
	}

	const cleanup = "0043_drop_unused_indexes.sql"
	t.Run("lock contention rolls back earlier drops", func(t *testing.T) {
		holdLock(t, "LOCK TABLE assets IN ACCESS SHARE MODE")
		wantLockTimeout(t, d.execEmbeddedMigration(cleanup))
		if _, err := d.Exec("SELECT 'idx_server_logs_id'::regclass"); err != nil {
			t.Fatalf("first drop was not rolled back: %v", err)
		}
	})
	if err := d.execEmbeddedMigration(cleanup); err != nil {
		t.Fatal(err)
	}
	checkIndexes("after upgrade")

	const writer = "LOCK TABLE llm_usage IN ROW EXCLUSIVE MODE"
	t.Run("existing usage indexes do not wait for writers", func(t *testing.T) {
		ctx := holdLock(t, writer)
		if err := d.EnsureLLMUsageTable(); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != nil {
			t.Fatal("usage setup waited for the writer to finish")
		}
	})
	if _, err := d.Exec("DROP INDEX idx_llm_usage_exp"); err != nil {
		t.Fatal(err)
	}
	t.Run("missing usage index has a bounded lock wait", func(t *testing.T) {
		holdLock(t, writer)
		wantLockTimeout(t, d.EnsureLLMUsageTable())
	})
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	checkIndexes("after EnsureLLMUsageTable")

	// Simulate an upgrade where the composite index is missing. Open must
	// leave repair to the manager and keep the remaining task lookup usable.
	if _, err := d.Exec(`
		DROP INDEX idx_llm_usage_model;
		CREATE INDEX idx_llm_usage_task ON llm_usage(task_id)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE version >=
		(SELECT version FROM schema_migrations WHERE name = $1)`, cleanup); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var deferred bool
	if err := upgraded.QueryRow(`SELECT to_regclass('idx_llm_usage_model') IS NULL
		AND to_regclass('idx_llm_usage_task') IS NOT NULL`).Scan(&deferred); err != nil || !deferred {
		t.Fatalf("Open must defer repair and preserve the task index: deferred=%t err=%v", deferred, err)
	}
	t.Run("blocked fallback cleanup preserves task lookup", func(t *testing.T) {
		holdLock(t, "LOCK TABLE llm_usage IN ACCESS SHARE MODE")
		wantLockTimeout(t, upgraded.EnsureLLMUsageTable())
		if _, err := upgraded.Exec("SELECT 'idx_llm_usage_task'::regclass"); err != nil {
			t.Fatalf("lost fallback during rollback: %v", err)
		}
	})
	if err := upgraded.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	checkIndexes("after manager repair")
}

func TestRepairInvalidUsageIndexes(t *testing.T) {
	d, err := Open(scratchDSN(t, "invalid_usage_indexes"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`
		INSERT INTO llm_usage(task_id, model, exploration_id)
		VALUES ('task', 'model', 1), ('task', 'model', 1)`); err != nil {
		t.Fatal(err)
	}

	// A failed concurrent build leaves an index that exists but cannot serve queries.
	for _, tc := range []struct{ name, columns, other string }{
		{"idx_llm_usage_model", "task_id, model", "idx_llm_usage_exp"},
		{"idx_llm_usage_exp", "exploration_id", "idx_llm_usage_model"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var otherOID int64
			if err := d.QueryRow("SELECT to_regclass($1)::oid", tc.other).Scan(&otherOID); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exec("DROP INDEX " + tc.name); err != nil {
				t.Fatal(err)
			}
			_, err := d.Exec("CREATE UNIQUE INDEX CONCURRENTLY " + tc.name + " ON llm_usage(" + tc.columns + ")")
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
				t.Fatalf("expected duplicate keys in concurrent build, got %v", err)
			}
			var valid bool
			const status = `SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`
			if err := d.QueryRow(status, tc.name).Scan(&valid); err != nil || valid {
				t.Fatalf("expected an invalid index, valid=%t err=%v", valid, err)
			}
			if err := d.EnsureLLMUsageTable(); err != nil {
				t.Fatal(err)
			}
			var repaired bool
			if err := d.QueryRow(`SELECT indisvalid AND NOT indisunique AND to_regclass($2)::oid = $3
				FROM pg_index WHERE indexrelid = to_regclass($1) AND indrelid = 'llm_usage'::regclass`,
				tc.name, tc.other, otherOID).Scan(&repaired); err != nil || !repaired {
				t.Fatalf("expected only the invalid index to be rebuilt, repaired=%t err=%v", repaired, err)
			}
		})
	}
}
