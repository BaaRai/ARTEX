package server

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A client matches the lines a restarted server replays by their time. A line
// has to keep it, however late it was stored, and no two lines may share one.
func TestLogLineTimeSurvivesRestart(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err := m.pg.Exec(`DELETE FROM server_logs`); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	before := &logSinkT{cap: 100, out: io.Discard}
	for range 20 {
		before.add(LogLine{Level: "info", Tag: "t", Text: "retrying"})
	}
	live, _ := before.recent(0, 0)
	time.Sleep(10 * time.Millisecond) // the rows are stored later than printed
	ch := make(chan LogLine, len(live))
	for _, l := range live {
		ch <- l
	}
	close(ch)
	before.persistLogs(ctx, m.pg, ch)

	after := &logSinkT{cap: 100, out: io.Discard}
	after.SetDB(ctx, m.pg)
	restored, _ := after.recent(0, 0)
	if len(restored) != len(live) {
		t.Fatalf("restored %d of %d lines", len(restored), len(live))
	}
	seen := map[string]bool{}
	for i, l := range live {
		if restored[i].TS != l.TS {
			t.Errorf("line %d: restored with time %s, sent with %s", i, restored[i].TS, l.TS)
		}
		if seen[l.TS] {
			t.Errorf("line %d shares the time %s", i, l.TS)
		}
		seen[l.TS] = true
	}
}
