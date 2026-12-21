package db

import (
	"strings"
	"testing"
)

func TestMigrationOverlap(t *testing.T) {
	// The three pull requests in #1764 each added a different 0043 file.
	// Each one is contiguous alone. Together they are not.
	err := MigrationOverlap(MigrationOverlapFocus, []string{
		"this pull request\tdb/migrations/0043_llm_profile_request_timeout.sql",
		"#1566\tdb/migrations/0043_other.sql",
		"#1761\tdb/migrations/0043_dreamer_completed_lease.sql",
		"#1566\tdb/migrations/0044_unrelated.sql",
		"notes\tREADME.md",
		"",
	})
	if err == nil {
		t.Fatal("expected a collision")
	}
	got := err.Error()
	for _, want := range []string{
		"migration version 0043 is used by",
		"this pull request (0043_llm_profile_request_timeout.sql)",
		"#1566 (0043_other.sql)",
		"#1761 (0043_dreamer_completed_lease.sql)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("report %q does not contain %q", got, want)
		}
	}
	if strings.Contains(got, "0044") || strings.Contains(got, "README") {
		t.Errorf("report mentions a file that does not collide: %s", got)
	}

	if err := MigrationOverlap(MigrationOverlapFocus, []string{
		"this pull request\tdb/migrations/0043_one.sql",
		"this pull request\tdb/migrations/0043_one.sql",
		"#9\tdb/migrations/0044_two.sql",
	}); err != nil {
		t.Fatalf("one file per version is not a collision: %v", err)
	}

	err = MigrationOverlap(MigrationOverlapFocus, []string{
		"this pull request\tdb/migrations/0045_a.sql",
		"this pull request\tdb/migrations/0045_b.sql",
	})
	if err == nil || !strings.Contains(err.Error(), "this pull request (0045_a.sql)") || !strings.Contains(err.Error(), "this pull request (0045_b.sql)") {
		t.Fatalf("one change with two files for 0045: %v", err)
	}

	// 0043_BAD.sql is not a migration name, so it is not this pull request's
	// claim. Two other pull requests sharing 0043 are not its failure.
	if err := MigrationOverlap(MigrationOverlapFocus, []string{
		"this pull request\tdb/migrations/0043_BAD.sql",
		"#1\tdb/migrations/0043_one.sql",
		"#2\tdb/migrations/0043_two.sql",
	}); err != nil {
		t.Fatalf("invalid name is not a claim: %v", err)
	}

	// A subdirectory is still db/migrations, and the base name is the migration.
	err = MigrationOverlap(MigrationOverlapFocus, []string{
		"this pull request\tdb/migrations/sub/0043_ok.sql",
		"#9\tdb/migrations/0043_other.sql",
	})
	if err == nil || !strings.Contains(err.Error(), "this pull request (0043_ok.sql)") || !strings.Contains(err.Error(), "#9 (0043_other.sql)") {
		t.Fatalf("nested migration path: %v", err)
	}

	// Another pair can collide on 0049 without failing the request that added 0050.
	if err := MigrationOverlap(MigrationOverlapFocus, []string{
		"this pull request\tdb/migrations/0050_ok.sql",
		"#1\tdb/migrations/0049_a.sql",
		"#2\tdb/migrations/0049_b.sql",
	}); err != nil {
		t.Fatalf("a collision this pull request did not take: %v", err)
	}
}
