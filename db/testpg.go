package db

import "strings"

// skipper is the part of testing.TB used by the PostgreSQL test helpers below.
// A local interface keeps the production package from importing "testing":
// *testing.T, *testing.B and the test-only wrappers all satisfy it.
type skipper interface {
	Helper()
	Skip(args ...any)
	Skipf(format string, args ...any)
}

// SkipPGUnavailable skips the calling test with one uniform reason when err
// reports that the test database could not be configured or opened.
//
// Every PostgreSQL-dependent test uses this instead of spelling the skip text
// inline (the old variants differed by package: "no database config",
// "database unavailable", "postgres unavailable — skipping", ...). Call it
// with the err returned by DSN(), Open() or NewManager(). It does not change
// when a test skips — only how the reason is reported.
func SkipPGUnavailable(t skipper, err error) {
	t.Helper()
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
}

// SkipNoPG skips with the same uniform reason when a store is unexpectedly nil
// after a successful open (for example Manager.pg when only some backends are
// configured). It carries no error because there is none to report.
func SkipNoPG(t skipper) {
	t.Helper()
	t.Skip("postgres unavailable")
}

// PurgeAllTables removes every row of every public-schema table except
// schema_migrations, restarting identity sequences. A package's test suite
// shares one persistent database for its whole lifetime; a run killed
// mid-way (timeout, SIGTERM) never runs its t.Cleanup fixtures, and the
// leaked rows eventually trip row limits that then fail unrelated tests on
// the next start. The database belongs exclusively to this package's suite,
// so a pristine start is always safe; seeds re-run idempotently on every
// Open. schema_migrations stays intact so applied migrations are not replayed.
func (d *DB) PurgeAllTables() error {
	var names []string
	rows, err := d.Query(`SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'schema_migrations' ORDER BY 1`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(names) == 0 {
		return nil
	}
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = `"` + strings.ReplaceAll(n, `"`, `""`) + `"`
	}
	_, err = d.Exec(`TRUNCATE ` + strings.Join(q, ", ") + ` RESTART IDENTITY CASCADE`)
	return err
}
