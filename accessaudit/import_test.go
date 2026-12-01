package accessaudit

import (
	"path/filepath"
	"testing"
	"time"
)

func TestImportAtomicRetryAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.sqlite")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	records := []ImportedEvent{{Key: "segment:1", Event: Event{URL: "https://example.com/path?secret=hidden", Source: "docker_egress", ObservedAt: at, Identity: Identity{TaskID: "a"}}}}
	if err := s.Import(t.Context(), "docker:a", "", "one", records, false); err != nil {
		t.Fatal(err)
	}
	if err := s.Import(t.Context(), "docker:a", "", "two", records, false); err == nil {
		t.Fatal("stale cursor accepted")
	}
	// Same observation at a later cursor is idempotent.
	if err := s.Import(t.Context(), "docker:a", "one", "two", records, true); err != nil {
		t.Fatal(err)
	}
	bad := append(append([]ImportedEvent{}, records...), ImportedEvent{Key: "bad", Event: Event{URL: "invalid"}})
	if err := s.Import(t.Context(), "docker:a", "two", "three", bad, false); err == nil {
		t.Fatal("invalid page committed")
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cursor, err := s.ImportCursor(t.Context(), "docker:a")
	if err != nil || cursor != "two" {
		t.Fatal(cursor, err)
	}
	page, err := s.Search(t.Context(), window())
	if err != nil || len(page.Events) != 1 {
		t.Fatal(page, err)
	}
	if !page.Events[0].ObservedAt.Equal(at) || page.Events[0].URL != "https://example.com/path" {
		t.Fatal(page.Events[0])
	}
	if gaps, err := s.ImportGaps(t.Context()); err != nil || gaps != 1 {
		t.Fatal(gaps, err)
	}
	// Pruning observations also prunes their deduplication keys.
	if _, err := s.db.Exec("DELETE FROM access_events"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM access_imports").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
}
