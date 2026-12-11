package server

import (
	"context"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestEngineReapTerminalSandbox(t *testing.T) {
	stub := &stubSandboxClient{}
	e := NewEngine(nil)
	e.SetSandbox(stub, sandbox.ModeRequired, t.TempDir())

	busy := map[string]bool{"12": true}
	e.SetSandboxBusyCheck(func(taskID string) bool { return busy[taskID] })

	e.reapTerminalSandbox("10")
	e.reapTerminalSandbox("12") // deferred while chat is active

	if !slices.Equal(stub.deletes, []string{"10"}) {
		t.Fatalf("deletes = %v, want [10]", stub.deletes)
	}

	// ModeOff and nil client are no-ops.
	e.SetSandbox(stub, sandbox.ModeOff, t.TempDir())
	e.reapTerminalSandbox("13")
	e.SetSandbox(nil, sandbox.ModeRequired, t.TempDir())
	e.reapTerminalSandbox("14")
	if !slices.Equal(stub.deletes, []string{"10"}) {
		t.Fatalf("deletes after off/nil = %v, want [10]", stub.deletes)
	}
}

func TestFinishTaskChatReapsTerminalTaskSandbox(t *testing.T) {
	stub := &stubSandboxClient{}
	m := &Manager{tasks: map[string]*Task{
		"10": {ID: "10", Status: "timeout"},
		"11": {ID: "11", Status: "running"},
		"12": {ID: "12", Status: "done"},
		"13": {ID: "13", Status: "failed"},
		"14": {ID: "14", Status: "running", Paused: true},
		"15": {ID: "15", Status: "timeout"},
	}}
	e := NewEngine(m)
	e.SetSandbox(stub, sandbox.ModeRequired, t.TempDir())
	s := &Server{
		m:             m,
		engine:        e,
		sandboxClient: stub,
		sandboxMode:   sandbox.ModeRequired,
		chatBusy: map[string]bool{
			"10": true, "11": true, "12": true, "13": true, "14": true, "15": true,
		},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	e.SetSandboxBusyCheck(s.isTaskChatBusy)
	// Task 15 is under an active delete barrier; finishTaskChat must leave its
	// sandbox lifecycle to the delete path.
	e.BeginDelete("15")

	for _, id := range []string{"10", "11", "12", "13", "14", "15"} {
		_, cancel := context.WithCancelCause(context.Background())
		s.finishTaskChat(id, cancel)
	}

	if !slices.Equal(stub.deletes, []string{"10", "12", "13"}) {
		t.Fatalf("deletes = %v, want [10 12 13]", stub.deletes)
	}
}

func TestReapStaleSandboxesDistinguishesLiveAndTerminal(t *testing.T) {
	stub := &stubSandboxClient{
		health: sandbox.HealthResponse{
			OK:      true,
			Docker:  true,
			Workers: 9,
			TaskIDs: []string{"1", "2", "3", "4", "5", "6", "7", "8", "retest-9"},
		},
	}
	m := &Manager{tasks: map[string]*Task{
		"1": {ID: "1", Status: "timeout"},
		"2": {ID: "2", Status: "done"},
		"3": {ID: "3", Status: "failed"},
		"4": {ID: "4", Status: "running"},
		"5": {ID: "5", Status: "running", Paused: true},
		"6": {ID: "6", Status: "running", Queued: true},
		"7": {ID: "7", Status: "timeout"},
		"8": {ID: "8", Status: "timeout"},
	}}
	e := NewEngine(m)
	e.SetSandbox(stub, sandbox.ModeRequired, t.TempDir())
	e.BeginDelete("8")

	s := &Server{
		m:             m,
		engine:        e,
		sandboxClient: stub,
		sandboxMode:   sandbox.ModeRequired,
		chatBusy:      map[string]bool{"7": true},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	n := s.reapStaleSandboxes(context.Background())
	if n != 3 {
		t.Fatalf("reapStaleSandboxes() = %d, want 3", n)
	}
	if !slices.Equal(stub.deletes, []string{"1", "2", "3"}) {
		t.Fatalf("deletes = %v, want [1 2 3]", stub.deletes)
	}
}

func TestReapStaleSandboxesOlderRunnerFallback(t *testing.T) {
	// Older runners report Workers > 0 without TaskIDs.
	stub := &stubSandboxClient{
		health: sandbox.HealthResponse{OK: true, Docker: true, Workers: 2},
	}
	m := &Manager{tasks: map[string]*Task{
		"1": {ID: "1", Status: "timeout"},
		"2": {ID: "2", Status: "done"},
		"3": {ID: "3", Status: "running"},
		"4": {ID: "4", Status: "timeout"},
	}}
	s := &Server{
		m:             m,
		engine:        NewEngine(m),
		sandboxClient: stub,
		sandboxMode:   sandbox.ModeRequired,
		chatBusy:      map[string]bool{"4": true},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	n := s.reapStaleSandboxes(context.Background())
	if n != 2 {
		t.Fatalf("reapStaleSandboxes() = %d, want 2", n)
	}
	got := slices.Clone(stub.deletes)
	slices.Sort(got)
	if !slices.Equal(got, []string{"1", "2"}) {
		t.Fatalf("deletes = %v, want [1 2]", got)
	}
}

func TestReapStaleSandboxesSkipsWhenRunnerDownOrIdle(t *testing.T) {
	cases := []struct {
		name string
		mode string
		stub *stubSandboxClient
	}{
		{"mode off", sandbox.ModeOff, &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, Workers: 1, TaskIDs: []string{"1"}}}},
		{"runner down", sandbox.ModeRequired, &stubSandboxClient{healthEr: sandbox.ErrRunnerUnavailable}},
		{"no workers", sandbox.ModeRequired, &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, Workers: 0}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &Manager{tasks: map[string]*Task{"1": {ID: "1", Status: "timeout"}}}
			s := &Server{
				m:             m,
				engine:        NewEngine(m),
				sandboxClient: tc.stub,
				sandboxMode:   tc.mode,
				chatBusy:      map[string]bool{},
				chatCancel:    map[string]context.CancelCauseFunc{},
			}
			if n := s.reapStaleSandboxes(context.Background()); n != 0 || len(tc.stub.deletes) != 0 {
				t.Fatalf("reaped=%d deletes=%v, want 0 and empty", n, tc.stub.deletes)
			}
		})
	}
}

func TestReapStaleSandboxesReapsOrphanedDeletedTaskPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })

	liveTask, err := m.CreateTask("live sandbox task", "keep live sandbox", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	liveID := mustTaskID(t, liveTask.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(liveID) })

	orphanTask, err := m.CreateTask("deleted sandbox task", "reap orphan sandbox", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	orphanID := mustTaskID(t, orphanTask.ID)
	if err := m.pg.DeleteTask(orphanID); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	delete(m.tasks, orphanTask.ID)
	m.mu.Unlock()

	stub := &stubSandboxClient{
		health: sandbox.HealthResponse{
			OK:      true,
			Docker:  true,
			Workers: 2,
			TaskIDs: []string{liveTask.ID, orphanTask.ID},
		},
	}
	s := &Server{
		m:             m,
		engine:        NewEngine(m),
		sandboxClient: stub,
		sandboxMode:   sandbox.ModeRequired,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	n := s.reapStaleSandboxes(context.Background())
	if n != 1 {
		t.Fatalf("reapStaleSandboxes() = %d, want 1", n)
	}
	if !slices.Equal(stub.deletes, []string{orphanTask.ID}) {
		t.Fatalf("deletes = %v, want [%s]", stub.deletes, orphanTask.ID)
	}
}
