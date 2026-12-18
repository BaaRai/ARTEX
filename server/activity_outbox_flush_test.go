package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A queued activity (one whose live append failed) must be replayed at a run
// boundary instead of waiting for the next process restart (D3).
func TestFlushActivityOutboxAtRunBoundary(t *testing.T) {
	s, _ := newRetestServer(t)
	task, err := s.m.pg.CreateTaskWithOptions("outbox flush", "test", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(task.ID) })
	store := s.m.pg.Exploration(task.ExplorationID)
	if err := store.EnqueueActivity(db.Activity{Worker: "worker", Kind: "text", Summary: "queued boundary row"}, "forced failure"); err != nil {
		t.Fatal(err)
	}

	e := &Engine{}
	e.flushActivityOutbox(&Task{ID: strconv.FormatInt(task.ID, 10), Store: store})

	var stored, queued int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND summary='queued boundary row'`, task.ExplorationID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, task.ExplorationID).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if stored != 1 || queued != 0 {
		t.Fatalf("outbox not flushed at the run boundary: stored=%d queued=%d", stored, queued)
	}
}
