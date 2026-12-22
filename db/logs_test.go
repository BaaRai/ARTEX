package db

import (
	"context"
	"testing"
	"time"
)

// The log retention sweep deletes only rows older than the cutoff, in batches,
// and leaves newer rows alone (H1). It runs against a disposable database: the
// sweep deletes by age across the whole table, so on the shared test database
// it would remove unrelated expired rows.
func TestDeleteLogsBefore(t *testing.T) {
	d, err := Open(scratchDSN(t, "logs_retention"))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	old1, err := d.InsertLog("info", "retention-test", "old one")
	if err != nil {
		t.Fatal(err)
	}
	old2, err := d.InsertLog("info", "retention-test", "old two")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := d.InsertLog("info", "retention-test", "fresh")
	if err != nil {
		t.Fatal(err)
	}
	ids := []int64{old1, old2, fresh}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM server_logs WHERE id = ANY($1::bigint[])`, ids)
	})
	if _, err := d.Exec(`UPDATE server_logs SET created_at=now()-interval '2 hours' WHERE id = ANY($1::bigint[])`, []int64{old1, old2}); err != nil {
		t.Fatal(err)
	}
	// batch=1 forces the loop to run more than once.
	n, err := d.DeleteLogsBefore(context.Background(), time.Now().Add(-time.Hour), 1)
	if err != nil || n != 2 {
		t.Fatalf("deleted=%d err=%v, want 2", n, err)
	}
	var remaining int
	if err := d.QueryRow(`SELECT count(*) FROM server_logs WHERE id = ANY($1::bigint[])`, ids).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("remaining=%d, want only the fresh row", remaining)
	}
}
