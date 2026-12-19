package server

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAdmissionRejectsTrapCommittedAfterTerminalSnapshot(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("trap-admission-race", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := m.pg.SetStatus(taskID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.pg.RecordTaskTrapAndStop(taskID, strings.Repeat("a", 64), "", "late report", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskAdmission(task.ID, "done", "running", false, "resume", false); err == nil {
		t.Fatal("admission committed running over a pending trap")
	}
	stored, err := m.pg.GetTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.Status != "done" {
		t.Fatalf("stale admission changed terminal trap state: %+v", stored)
	}
}

func TestClearTaskTrapReleasesSchedulerHold(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("clear-trap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	stopped, err := m.RecordTaskTrapAndStop(task.ID, strings.Repeat("b", 64), "/workspace/x.pkl", "poisoned", "worker", nil)
	if err != nil || !stopped {
		t.Fatalf("record trap: stopped=%v err=%v", stopped, err)
	}
	traps, err := m.pg.ListTaskTraps(taskID)
	if err != nil || len(traps) != 1 {
		t.Fatalf("list traps = %+v, %v", traps, err)
	}
	trapID := traps[0].ID
	s := newAdmissionTestServer(m, nil)
	s.engine.holdTaskTrap(task.ID)
	result, err := s.clearTaskTrap(task, trapID, false)
	if err != nil || !result.TrapCleared {
		t.Fatalf("clear trap = %+v, %v", result, err)
	}
	if s.engine.isTaskTrapHeld(task.ID) {
		t.Fatal("scheduler hold survived clearing the last trap")
	}
	if pending, err := m.pg.TaskTrapPending(taskID); err != nil || pending {
		t.Fatalf("pending after clear = %v, %v", pending, err)
	}
}
