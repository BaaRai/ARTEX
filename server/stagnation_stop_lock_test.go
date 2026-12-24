package server

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The stagnation watcher reads a task's policy from its own goroutine while an
// operator can change that policy over HTTP. Reading the Task fields directly
// races the write; both sides go through the lifecycle lock instead. Run under
// -race, this test is what shows the difference.
func TestStagnationPolicyReadAndWriteShareTheLifecycleLock(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	created, err := d.CreateTaskWithContext(context.Background(), "stagnation lock", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(created.ID) })
	id := strconv.FormatInt(created.ID, 10)

	// The live handle the watcher and the HTTP handler both see.
	live := &Task{ID: id, Status: "created"}
	m := &Manager{pg: d, tasks: map[string]*Task{id: live}}
	s := &Server{m: m}

	// A threshold no task reaches, so the policy never fires and the test only
	// exercises the read and the write.
	policy := db.StagnationPolicy{Enabled: true, QuietMinutes: db.MaxStagnationQuietMinutes}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			s.checkStagnationStop(time.Now())
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			if _, err := m.SetStagnationPolicy(id, policy); err != nil {
				t.Errorf("set policy: %v", err)
				return
			}
		}
	}()
	wg.Wait()

	snapshot := live.lifecycleSnapshot()
	if !snapshot.StagnationStop || snapshot.StagnationQuietMinutes != db.MaxStagnationQuietMinutes {
		t.Fatalf("the policy did not reach the lifecycle snapshot: %+v", snapshot)
	}
}
