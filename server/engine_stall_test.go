package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Stall detection (engine.go noteHeartbeatProgress): consecutive heartbeat rounds
// that add no new intents, while nothing is running and the goal is still open,
// accumulate a stall streak; at ARTEX_STALL_HEARTBEATS the task is settled early.
// The first heartbeat only seeds the intent-total baseline (it cannot yet tell
// "no change" from "first look"), and any real progress resets the streak.
func TestNoteHeartbeatProgressStallStreak(t *testing.T) {
	skipWithoutDSN(t)
	t.Setenv("ARTEX_STALL_HEARTBEATS", "2")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	created, err := m.CreateTaskWithOptions("stall probe", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, ok := m.Task(created.ID)
	if !ok {
		t.Fatal("task not found after creation")
	}
	store := tt.Store
	e := NewEngine(m)

	// Open goal, no intents and nothing running: exactly the stalled shape.
	if _, err := store.AddGoal(map[string]any{"summary": "g1"}, "seed"); err != nil {
		t.Fatal(err)
	}

	// Heartbeat 1: only seeds the baseline, never settles.
	if e.noteHeartbeatProgress(tt) {
		t.Fatal("first heartbeat must only seed the baseline, not report stalled")
	}
	// Heartbeat 2: no new intents, nothing active → streak 1 (< limit 2).
	if e.noteHeartbeatProgress(tt) {
		t.Fatal("streak 1 (< limit) must not report stalled yet")
	}
	// Heartbeat 3: streak reaches the limit → stalled.
	if !e.noteHeartbeatProgress(tt) {
		t.Fatal("streak reaching the limit must report stalled")
	}

	// Progress resets the streak: an open intent is active work.
	iid, err := store.AddIntent(map[string]any{"summary": "i1"}, 0, nil, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if e.noteHeartbeatProgress(tt) {
		t.Fatal("an active intent must reset the streak (not stalled)")
	}
	if _, ok := e.stallCount.Load(tt.ID); ok {
		t.Fatal("the stall streak must be cleared once there is active work")
	}

	// Intent finishes → no active work, and the intent total did not grow since the
	// last heartbeat: the streak accumulates again from scratch.
	if err := store.SetIntentState(iid, "done"); err != nil {
		t.Fatal(err)
	}
	if e.noteHeartbeatProgress(tt) { // this heartbeat re-baselines after the reset
		t.Fatal("first heartbeat after a reset must only re-seed the baseline")
	}
	if !e.noteHeartbeatProgress(tt) { // next with no change → streak hits the limit
		t.Fatal("renewed no-progress heartbeats must reach the limit again")
	}
}

// With an open goal met (so no open goal remains) the goalless branch owns ending
// the task; stall detection must never fire and must clear any streak.
func TestNoteHeartbeatProgressNoOpenGoal(t *testing.T) {
	skipWithoutDSN(t)
	t.Setenv("ARTEX_STALL_HEARTBEATS", "1")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	created, err := m.CreateTaskWithOptions("no-goal probe", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, _ := m.Task(created.ID)
	e := NewEngine(m)

	// No goal added at all → HasOpenGoal is false.
	if e.noteHeartbeatProgress(tt) {
		t.Fatal("no open goal must never report stalled")
	}
	if _, ok := e.stallCount.Load(tt.ID); ok {
		t.Fatal("no open goal must leave no stall streak")
	}
}

// A non-positive ARTEX_STALL_HEARTBEATS disables stall detection entirely.
func TestNoteHeartbeatProgressDisabled(t *testing.T) {
	skipWithoutDSN(t)
	t.Setenv("ARTEX_STALL_HEARTBEATS", "0")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	created, err := m.CreateTaskWithOptions("disabled probe", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, _ := m.Task(created.ID)
	e := NewEngine(m)
	if _, err := tt.Store.AddGoal(map[string]any{"summary": "g1"}, "seed"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if e.noteHeartbeatProgress(tt) {
			t.Fatal("disabled stall detection must never report stalled")
		}
	}
}
