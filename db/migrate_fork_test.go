package db

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func readForkApplied(t *testing.T, d *DB) []appliedMigration {
	t.Helper()
	rows, err := d.Query(`SELECT version, name, checksum, applied_at FROM fork_schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []appliedMigration
	for rows.Next() {
		var m appliedMigration
		if err := rows.Scan(&m.version, &m.name, &m.checksum, &m.appliedAt); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// The fork track is numbered on its own, from 1, with no gap.
func TestForkMigrationsContiguous(t *testing.T) {
	ms, err := loadMigrations(forkMigrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 {
		t.Fatal("no embedded fork migrations")
	}
	for i, m := range ms {
		if m.version != i+1 {
			t.Fatalf("fork migration %s is at position %d, want version %d", m.name, i+1, i+1)
		}
	}
	for _, l := range legacyForkMigrations {
		if l.newVersion > len(ms) || ms[l.newVersion-1].name != l.newName {
			t.Errorf("legacy migration %s maps to %s, which the fork track does not ship", l.oldName, l.newName)
		}
	}
}

// A fresh database gets the fork migrations in fork_schema_migrations and none
// of them in schema_migrations; a second Open changes nothing.
func TestForkMigrationsApplyOnFreshDatabase(t *testing.T) {
	dsn := scratchDSN(t, "forkfresh")
	want, err := loadMigrations(forkMigrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	var first []appliedMigration
	for pass := 1; pass <= 2; pass++ {
		d, err := Open(dsn)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		got := readForkApplied(t, d)
		if len(got) != len(want) {
			t.Fatalf("pass %d: fork_schema_migrations has %d rows, want %d", pass, len(got), len(want))
		}
		for i, m := range want {
			if got[i].version != m.version || got[i].name != m.name || got[i].checksum != m.checksum {
				t.Errorf("pass %d: row %d = %+v, want %s", pass, i, got[i], m.name)
			}
		}
		if pass == 1 {
			first = got
		} else {
			for i := range got {
				if !got[i].appliedAt.Equal(first[i].appliedAt) {
					t.Errorf("fork migration %04d was applied again", got[i].version)
				}
			}
		}
		for _, m := range readApplied(t, d) {
			for _, l := range legacyForkMigrations {
				if m.name == l.oldName {
					t.Errorf("pass %d: %s is recorded in schema_migrations", pass, m.name)
				}
			}
		}
		d.Close()
	}
}

// A database that applied the fork's migrations inside upstream's number space
// (0030, 0031) is adopted: the rows move to the fork track with their checksum
// and applied_at, the migrations are not run again, the pending fork
// migrations after them are applied, and upstream's own 0030 and 0031 run.
func TestForkMigrationsAdoptLegacyRows(t *testing.T) {
	dsn := scratchDSN(t, "forklegacy")
	ms, err := loadMigrations(forkMigrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	// State of the old binary: upstream's migrations below the legacy numbers
	// plus the two legacy rows.
	firstLegacy := legacyForkMigrations[0].oldVersion
	oldUpstream := fstest.MapFS{}
	for _, m := range upstream {
		if m.version < firstLegacy {
			content, err := fs.ReadFile(migrationsFS(), m.name)
			if err != nil {
				t.Fatal(err)
			}
			oldUpstream[m.name] = &fstest.MapFile{Data: content}
		}
	}
	d, err := openWithTracks(dsn, oldUpstream, fstest.MapFS{})
	if err != nil {
		t.Fatalf("Open without the fork track: %v", err)
	}
	for _, l := range legacyForkMigrations {
		m := ms[l.newVersion-1]
		if _, err := d.Exec(m.sql); err != nil {
			t.Fatalf("apply %s: %v", m.name, err)
		}
		if _, err := d.Exec(`INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES ($1,$2,$3,'2026-01-02T03:04:05Z')`,
			l.oldVersion, l.oldName, m.checksum); err != nil {
			t.Fatal(err)
		}
	}
	d.Close()

	for pass := 1; pass <= 2; pass++ {
		d, err = Open(dsn)
		if err != nil {
			t.Fatalf("pass %d: Open after the move: %v", pass, err)
		}
		applied := readApplied(t, d)
		if len(applied) != len(upstream) {
			t.Fatalf("pass %d: schema_migrations has %d rows, want %d (upstream's track only)", pass, len(applied), len(upstream))
		}
		for i, m := range upstream {
			if applied[i].version != m.version || applied[i].name != m.name {
				t.Errorf("pass %d: schema_migrations row %d = %+v, want %s", pass, i, applied[i], m.name)
			}
		}
		got := readForkApplied(t, d)
		if len(got) != len(ms) {
			t.Fatalf("pass %d: fork_schema_migrations has %d rows, want %d", pass, len(got), len(ms))
		}
		for _, l := range legacyForkMigrations {
			r := got[l.newVersion-1]
			if r.name != l.newName || r.appliedAt.UTC().Format("2006-01-02") != "2026-01-02" {
				t.Errorf("pass %d: adopted row = %+v, want %s with the original applied_at", pass, r, l.newName)
			}
		}
		d.Close()
	}
}

// An upstream migration that takes one of the legacy numbers under its own name
// stays in schema_migrations.
func TestForkMigrationsLeaveUpstreamRowAlone(t *testing.T) {
	dsn := scratchDSN(t, "forkkeep")
	upstream := withEmbedded(t, fstest.MapFS{})
	d, err := openWithTracks(dsn, upstream, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO schema_migrations(version, name, checksum) VALUES (30, '0030_upstream_thing.sql', 'x')`); err != nil {
		t.Fatal(err)
	}
	d.Close()
	// The binary does not ship 0030_upstream_thing.sql, so upstream's track must
	// still see the row and refuse: it was not mistaken for a fork migration.
	_, err = openWithTracks(dsn, upstream, fstest.MapFS{})
	if err == nil || !strings.Contains(err.Error(), "0030_upstream_thing.sql") {
		t.Fatalf("Open = %v, want the missing-from-binary error for the upstream row", err)
	}
}

// A changed fork migration fails closed, like an upstream one.
func TestForkMigrationsChecksumFailClosed(t *testing.T) {
	dsn := scratchDSN(t, "forksum")
	probe := fstest.MapFS{"0001_probe.sql": &fstest.MapFile{Data: []byte("CREATE TABLE IF NOT EXISTS fork_probe (id INT);")}}
	d, err := openWithTracks(dsn, withEmbedded(t, fstest.MapFS{}), probe)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	edited := fstest.MapFS{"0001_probe.sql": &fstest.MapFile{Data: []byte("CREATE TABLE IF NOT EXISTS fork_probe (id BIGINT);")}}
	if _, err := openWithTracks(dsn, withEmbedded(t, fstest.MapFS{}), edited); err == nil || !strings.Contains(err.Error(), "checksum changed") {
		t.Fatalf("Open = %v, want a checksum error", err)
	}
}
