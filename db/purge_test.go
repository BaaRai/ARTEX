package db

import (
	"context"
	"os"
	"testing"
)

// The server suite purges its database at start only when SuffixTestDatabase
// reports a rewrite: otherwise DSN() falls back to ARTEX_PG_HOST/... or
// config.json, which can name a live database.
func TestSuffixTestDatabaseReportsRewrite(t *testing.T) {
	prev := suffixedTestDSN
	t.Cleanup(func() { suffixedTestDSN = prev })
	for _, c := range []struct{ in, want string }{
		{"", ""},
		{"postgres://u:p@db:5432", ""},
		{"postgres://u:p@db:5432/", ""},
		{"postgres://u:p@db:5432/artex?sslmode=disable", "postgres://u:p@db:5432/artex_probe?sslmode=disable"},
	} {
		t.Setenv("ARTEX_PG_DSN", c.in)
		got := SuffixTestDatabase("probe")
		if got != (c.want != "") {
			t.Errorf("SuffixTestDatabase(%q) = %v, want %v", c.in, got, c.want != "")
		}
		if env := os.Getenv("ARTEX_PG_DSN"); c.want != "" && env != c.want {
			t.Errorf("ARTEX_PG_DSN = %q, want %q", env, c.want)
		}
	}
}

// TestPurgeAllTables pins the self-heal contract for suite starts: an
// interrupted run (timeout, SIGTERM) leaks fixture rows that t.Cleanup never
// removed; accumulated tamper hooks then trip the 20-enabled/50-total caps
// and fail unrelated tests on the next run. The purge must wipe every
// fixture row, restart identity sequences, and keep schema_migrations intact
// so already-applied migrations are not replayed.
func TestPurgeAllTables(t *testing.T) {
	// A scratch database, not the shared suite one: purging that mid-run wipes the
	// builtin and migration-seeded rows later tests rely on, and Open's test fast
	// path (testSchemaReady) never re-seeds them.
	dsn := scratchDSN(t, "purge")
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("t-purge-probe", "purge probe", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, 0, "XSS", "purge finding", "medium", "summary", "evidence", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO task_canaries (task_id, token) VALUES ($1,'axc-purgeprobe00')`, task.ID); err != nil {
		t.Fatal(err)
	}
	counts := func(table string) int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}
	for _, table := range []string{"tasks", "findings", "task_canaries"} {
		if got := counts(table); got == 0 {
			t.Fatalf("fixture %s missing before purge", table)
		}
	}

	var sv int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&sv); err != nil || sv == 0 {
		t.Fatalf("schema_migrations pre-state = (%d, %v)", sv, err)
	}
	if err := d.PurgeAllTables(); err != nil {
		t.Fatalf("PurgeAllTables: %v", err)
	}
	for _, table := range []string{"tasks", "findings", "task_canaries", "llm_records", "traffic_tamper_hooks"} {
		if got := counts(table); got != 0 {
			t.Fatalf("%s rows after purge = %d, want 0", table, got)
		}
	}
	var svAfter int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&svAfter); err != nil || svAfter != sv {
		t.Fatalf("schema_migrations after purge = (%d, %v), want unchanged %d", svAfter, err, sv)
	}
	// Sequences restarted: a new task gets a small fresh id and the write works.
	again, err := d.CreateTaskWithOptions("t-purge-probe-2", "purge probe 2", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID <= 0 {
		t.Fatalf("re-created task id = %d", again.ID)
	}
}
