package server

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestSandboxCanceledRunDoesNotPauseTask(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	for _, before := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		stub := &stubSandboxClient{execFn: func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			calls++
			cancel()
			return sandbox.ExecResponse{}, sandbox.ErrRunnerUnavailable
		}}
		agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub, OnUnavailable: func(string, error) { t.Error("canceled run paused task") }})
		if before {
			cancel()
		}
		ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: "1"})
		if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil {
			t.Fatal("cancellation returned success")
		}
		if before && calls != 0 {
			t.Fatal("already canceled run reached runner")
		}
		cancel()
	}
}

func newSandboxPauseTestTask(t *testing.T) (*Manager, *Server, *Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("sandbox pause regression", "test lifecycle only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		// A failure test closes the manager connection. Cleanup uses its own handle.
		dsn, _, err := db.DSN()
		if err != nil {
			t.Error(err)
			return
		}
		pg, err := db.Open(dsn)
		if err != nil {
			t.Error(err)
			return
		}
		defer pg.Close()
		if err := pg.DeleteTask(tid); err != nil {
			t.Error(err)
		}
	})
	return m, newAdmissionTestServer(m, nil), task
}

func TestSandboxFailurePersistsPauseAndCanResume(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	ctx := s.engine.execContextFor(context.Background(), task.ID)
	s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrRunnerUnavailable)
	if !task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatal("pause not reflected in lifecycle and engine")
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil || !stored.Paused || stored.Queued {
		t.Fatalf("persisted pause=%+v err=%v", stored, err)
	}
	if !errors.Is(context.Cause(ctx), agent.AbortSandboxUnavailable) || !taskExecutionPaused(context.Cause(ctx)) {
		t.Fatalf("wrong cause: %v", context.Cause(ctx))
	}
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
	if task.lifecycleSnapshot().Paused || s.engine.IsPaused(task.ID) {
		t.Fatal("resume left task paused")
	}
	stored, err = m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil || stored.Paused {
		t.Fatalf("resume not persisted: %+v %v", stored, err)
	}
}

func TestSandboxFailureStaysPausedWhenPersistenceFails(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	ctx := s.engine.execContextFor(context.Background(), task.ID)
	chat, cancel := context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)
	s.chatCancel[task.ID] = cancel
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrDockerUnavailable)
	if !s.engine.IsPaused(task.ID) || !errors.Is(context.Cause(ctx), agent.AbortSandboxUnavailable) {
		t.Fatal("failed persistence lifted safety pause")
	}
	if !errors.Is(context.Cause(chat), agent.AbortSandboxUnavailable) {
		t.Fatal("main chat still active after safety pause")
	}
}

func TestSandboxLegacyPauseCanResumeButQueueCannot(t *testing.T) {
	for _, queued := range []bool{false, true} {
		name := "legacy"
		if queued {
			name = "queue"
		}
		t.Run(name, func(t *testing.T) {
			m, s, task := newSandboxPauseTestTask(t)
			defer restoreConcurrencySetting(t, m)()
			if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
				t.Fatal(err)
			}
			if queued {
				if err := m.EnqueueTask(task.ID, "bootstrap"); err != nil {
					t.Fatal(err)
				}
			}
			s.engine.Pause(task.ID, agent.AbortSandboxUnavailable)
			_, err := s.applyTaskControl(task, "resume")
			if queued {
				if err == nil || !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Queued {
					t.Fatal("resume bypassed queue barrier")
				}
			} else if err != nil || s.engine.IsPaused(task.ID) {
				t.Fatalf("legacy resume failed: %v", err)
			}
		})
	}
}

func TestSandboxFailureHonorsExistingControlBarriers(t *testing.T) {
	for _, state := range []string{"paused", "terminal", "deleting", "queued"} {
		t.Run(state, func(t *testing.T) {
			m, s, task := newSandboxPauseTestTask(t)
			ctx := s.engine.execContextFor(context.Background(), task.ID)
			switch state {
			case "paused":
				if _, err := s.applyTaskControl(task, "pause"); err != nil {
					t.Fatal(err)
				}
			case "terminal":
				if err := m.SetTaskStatus(task.ID, "done"); err != nil {
					t.Fatal(err)
				}
			case "deleting":
				s.engine.BeginDelete(task.ID)
			case "queued":
				if err := m.EnqueueTask(task.ID, "bootstrap"); err != nil {
					t.Fatal(err)
				}
				s.engine.Pause(task.ID, agent.AbortPausedRaceGuard)
			}
			s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrRunnerUnavailable)
			switch state {
			case "paused":
				if !errors.Is(context.Cause(ctx), agent.AbortPausedByUser) {
					t.Fatal("user pause cause replaced")
				}
			case "terminal":
				if s.engine.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
					t.Fatal("terminal task paused")
				}
			case "deleting":
				if !errors.Is(context.Cause(ctx), agent.AbortTaskDeleted) || task.lifecycleSnapshot().Paused {
					t.Fatal("deletion barrier changed")
				}
			case "queued":
				if !task.lifecycleSnapshot().Paused || task.lifecycleSnapshot().Queued {
					t.Fatal("safety pause did not dequeue task")
				}
			}
		})
	}
}
