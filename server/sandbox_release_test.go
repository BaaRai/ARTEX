package server

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func newReleaseTestServer(stub *stubSandboxClient, mode string) *Server {
	return &Server{
		ctx:           context.Background(),
		sandboxMode:   mode,
		sandboxClient: stub,
		engine:        NewEngine(nil),
		chatBusy:      map[string]bool{},
	}
}

func (c *stubSandboxClient) deleteCalls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.deletes...)
}

func TestReleaseFinishedTaskSandboxDeletesWhenQuiet(t *testing.T) {
	stub := &stubSandboxClient{}
	s := newReleaseTestServer(stub, sandbox.ModeRequired)
	s.releaseTaskSandboxWhenQuiet("23", func() bool { return true })
	if got := stub.deleteCalls(); len(got) != 1 || got[0] != "23" {
		t.Fatalf("deletes = %v, want [23]", got)
	}
}

func TestReleaseFinishedTaskSandboxWaitsForInflightAndChat(t *testing.T) {
	stub := &stubSandboxClient{}
	s := newReleaseTestServer(stub, sandbox.ModeRequired)
	// The terminal transition happens inside a task operation; a main-agent
	// chat may also still be running.
	atomic.AddInt64(s.engine.inflightCounter("24"), 1)
	s.chatMu.Lock()
	s.chatBusy["24"] = true
	s.chatMu.Unlock()

	done := make(chan struct{})
	go func() {
		s.releaseTaskSandboxWhenQuiet("24", func() bool { return true })
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	if got := stub.deleteCalls(); len(got) != 0 {
		t.Fatalf("deleted while the task was busy: %v", got)
	}
	s.engine.decInflight("24")
	time.Sleep(50 * time.Millisecond)
	if got := stub.deleteCalls(); len(got) != 0 {
		t.Fatalf("deleted while the main-agent chat was running: %v", got)
	}
	s.chatMu.Lock()
	s.chatBusy["24"] = false
	s.chatMu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("release did not finish after the task went quiet")
	}
	if got := stub.deleteCalls(); len(got) != 1 || got[0] != "24" {
		t.Fatalf("deletes = %v, want [24]", got)
	}
}

func TestReleaseFinishedTaskSandboxSkipsRevivedTask(t *testing.T) {
	stub := &stubSandboxClient{}
	s := newReleaseTestServer(stub, sandbox.ModeRequired)
	s.releaseTaskSandboxWhenQuiet("25", func() bool { return false })
	if got := stub.deleteCalls(); len(got) != 0 {
		t.Fatalf("a revived task lost its worker: %v", got)
	}
}

func TestReleaseFinishedTaskSandboxKeepsBusyTaskAfterWait(t *testing.T) {
	prev := finishedSandboxQuietWait
	finishedSandboxQuietWait = 30 * time.Millisecond
	t.Cleanup(func() { finishedSandboxQuietWait = prev })

	stub := &stubSandboxClient{}
	s := newReleaseTestServer(stub, sandbox.ModeRequired)
	atomic.AddInt64(s.engine.inflightCounter("26"), 1)
	s.releaseTaskSandboxWhenQuiet("26", func() bool { return true })
	if got := stub.deleteCalls(); len(got) != 0 {
		t.Fatalf("deleted a task that never went quiet: %v", got)
	}
}

func TestReleaseFinishedTaskSandboxOffModeDoesNothing(t *testing.T) {
	stub := &stubSandboxClient{}
	s := newReleaseTestServer(stub, sandbox.ModeOff)
	s.releaseFinishedTaskSandbox("27")
	time.Sleep(20 * time.Millisecond)
	if got := stub.deleteCalls(); len(got) != 0 {
		t.Fatalf("sandbox off mode called the runner: %v", got)
	}
}

func TestManagerTerminalHookNotify(t *testing.T) {
	m := &Manager{}
	var got []string
	m.SetTerminalHook(func(id string) { got = append(got, id) })
	m.notifyTerminal("28")
	if len(got) != 1 || got[0] != "28" {
		t.Fatalf("hook calls = %v, want [28]", got)
	}
	m.SetTerminalHook(nil)
	m.notifyTerminal("29") // no hook: must not panic
}

func TestManagerTerminalHookFollowsStatusTransitions(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("sandbox release hook", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	var got []string
	m.SetTerminalHook(func(id string) { got = append(got, id) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("hook ran for a non-terminal status: %v", got)
	}
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != task.ID {
		t.Fatalf("hook calls after done = %v, want [%s]", got, task.ID)
	}
	// Revive, then settle through the guarded path a deadline uses.
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	won, err := m.SetTaskStatusGuarded(task.ID, "timeout", "")
	if err != nil {
		t.Fatal(err)
	}
	if won && (len(got) != 2 || got[1] != task.ID) {
		t.Fatalf("hook calls after guarded timeout = %v", got)
	}
	if !won && len(got) != 1 {
		t.Fatalf("hook ran for a lost guarded transition: %v", got)
	}
}
