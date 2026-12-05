package server

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
)

func waitPersistedPause(t *testing.T, m *Manager, id int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if row, err := m.pg.GetTask(id); err == nil && row != nil && row.Paused {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("pause was not persisted")
}

// Issue 188: a sandbox-triggered pause must be as persistent as a user pause.
func TestSandboxUnavailablePausePersistsAndSurvivesRestart(t *testing.T) {
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := m.CreateTask("sandbox pause persist", "pause survives restart", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	defer func() {
		m3, err := NewManager(t.TempDir(), "", testDSN())
		if err == nil {
			_, _ = m3.DeleteTask(task.ID, DeleteTaskOptions{})
			m3.Close()
		}
	}()
	id, _ := strconv.ParseInt(task.ID, 10, 64)

	s := newAdmissionTestServer(m, nil)
	s.onSandboxUnavailable(task.ID, errors.New("runner down"))
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("engine must be paused immediately")
	}
	waitPersistedPause(t, m, id)
	m.Close()

	// Restart: a fresh Manager and Server restore from the DB only.
	m2, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	s2 := newAdmissionTestServer(m2, nil)
	s2.restoreTaskRuntimes()
	t2, ok := m2.Task(task.ID)
	if !ok || !t2.lifecycleSnapshot().Paused {
		t.Fatal("restored task must stay paused")
	}
	if !s2.engine.IsPaused(task.ID) {
		t.Fatal("restored engine must be paused")
	}
}

func TestSandboxUnavailablePersistFailureKeepsEnginePaused(t *testing.T) {
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("sandbox pause persist fail", "fail closed", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	// A concurrent terminal commit makes the persisted pause UPDATE match no row while the live handle is stale.
	if err := m.pg.SetStatus(id, "done"); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, nil)
	cause := agent.AbortPausedRunnerUnavailable
	s.engine.Pause(task.ID, cause)
	if err := s.persistSandboxPause(task.ID, cause); err == nil {
		t.Fatal("expected a persist error")
	}
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("a failed persist must leave the engine paused (fail-closed)")
	}
}
