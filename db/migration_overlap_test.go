package db

import (
	"strings"
	"testing"
)

func TestMigrationOverlap(t *testing.T) {
	// The three pull requests in #1764 each added a different 0043 file.
	// Each one is contiguous alone. Together they are not.
	err := MigrationOverlap([]string{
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

	if err := MigrationOverlap([]string{
		"this pull request\tdb/migrations/0043_one.sql",
		"this pull request\tdb/migrations/0043_one.sql",
		"#9\tdb/migrations/0044_two.sql",
	}); err != nil {
		t.Fatalf("one file per version is not a collision: %v", err)
	}

	err = MigrationOverlap([]string{
		"this pull request\tdb/migrations/0045_a.sql",
		"this pull request\tdb/migrations/0045_b.sql",
	})
	if err == nil || !strings.Contains(err.Error(), "this pull request (0045_a.sql)") || !strings.Contains(err.Error(), "this pull request (0045_b.sql)") {
		t.Fatalf("one change with two files for 0045: %v", err)
	}
}
