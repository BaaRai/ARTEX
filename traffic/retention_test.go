package traffic

import "testing"

// TestDeleteOlderThanRemovesOnlyOldExchanges is the retention contract: rows
// recorded before the cutoff go away, newer rows stay, and the count reports
// exactly what was removed.
func TestDeleteOlderThanRemovesOnlyOldExchanges(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("old.example.com", "GET", "/old", nil, []byte("old"), withRespType("application/octet-stream")))
	tr.record(newFlow("new.example.com", "GET", "/new", nil, []byte("new"), withRespType("application/octet-stream")))
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=100 WHERE host='old.example.com'`); err != nil {
		t.Fatal(err)
	}

	n, err := tr.DeleteOlderThan(1000)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("DeleteOlderThan deleted %d rows, want 1", n)
	}
	var host string
	if err := tr.DB().QueryRow(`SELECT host FROM exchanges`).Scan(&host); err != nil {
		t.Fatalf("read remaining exchange: %v", err)
	}
	if host != "new.example.com" {
		t.Fatalf("remaining host = %q, want new.example.com", host)
	}
}

// A non-positive cutoff would delete the entire store; retention callers must
// opt in with a real time boundary.
func TestDeleteOlderThanRejectsNonPositiveCutoff(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("keep.example.com", "GET", "/", nil, []byte("keep"), withRespType("application/octet-stream")))
	for _, cutoff := range []int64{0, -1} {
		if _, err := tr.DeleteOlderThan(cutoff); err == nil {
			t.Fatalf("DeleteOlderThan(%d) returned no error", cutoff)
		}
	}
	if n, err := tr.Count(); err != nil || n != 1 {
		t.Fatalf("Count = (%d,%v), want (1,nil): a rejected cutoff must not delete", n, err)
	}
}
