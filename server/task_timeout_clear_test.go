package server

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestClearTaskTimeoutHTTPHandler(t *testing.T) {
	skipWithoutDSN(t)

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	task, err := m.CreateTaskWithOptions("clear-timeout-test", "Audit https://target.example.test", db.TaskCreateOptions{
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	origDL, err := m.StampTaskFirstRun(task.ID)
	if err != nil || origDL <= 0 {
		t.Fatalf("StampTaskFirstRun: dl=%d err=%v", origDL, err)
	}
	s.engine.deadline.Store(task.ID, origDL)

	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	clearTimeout := func(id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("DELETE", "/api/tasks/"+id+"/timeout", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 404 on unknown task.
	if rec := clearTimeout("999999"); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 200 removes timeout_seconds, deadline_at, live lifecycle values and the
	// engine cached deadline.
	rec := clearTimeout(task.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := task.lifecycleSnapshot(); got.TimeoutSeconds != 0 || got.DeadlineAt != 0 {
		t.Fatalf("live lifecycle kept timeout: %+v", got)
	}
	if dl := s.engine.taskDeadline(task); dl != 0 {
		t.Fatalf("engine cached deadline=%d, want 0", dl)
	}
	var storedTimeout int
	var storedDeadline sql.NullTime
	if err := m.pg.QueryRow(`SELECT timeout_seconds, deadline_at FROM tasks WHERE id=$1`, task.ID).Scan(&storedTimeout, &storedDeadline); err != nil {
		t.Fatal(err)
	}
	if storedTimeout != 0 || storedDeadline.Valid {
		t.Fatalf("stored timeout=%d deadline=%v, want 0/NULL", storedTimeout, storedDeadline)
	}

	// Idempotent for an already unbounded task.
	if rec := clearTimeout(task.ID); rec.Code != http.StatusOK {
		t.Fatalf("second clear expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// A coordinator still alive from the old deadline must not settle the task
	// after its timeout was removed, even if a stale deadline value is present.
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.TimeoutSeconds = 0
		state.DeadlineAt = time.Now().Add(-time.Minute).Unix()
	})
	coordDone := make(chan struct{})
	go func() {
		s.engine.deadlineCoordinator(ctx, task)
		close(coordDone)
	}()
	select {
	case <-coordDone:
	case <-time.After(2 * time.Second):
		t.Fatal("deadline coordinator did not exit after timeout removal")
	}
	if got := m.TaskStatus(task.ID); isTerminalStatus(got) {
		t.Fatalf("task settled as %q after timeout removal", got)
	}

	// Extend refuses an unbounded task after the timeout was removed.
	extendReq := httptest.NewRequest("POST", "/api/tasks/"+task.ID+"/extend", bytes.NewBufferString(`{"seconds":300}`))
	extendReq.Header.Set("Content-Type", "application/json")
	extendReq.Header.Set("Authorization", "Bearer "+tok)
	extendRec := httptest.NewRecorder()
	h.ServeHTTP(extendRec, extendReq)
	if extendRec.Code != http.StatusConflict {
		t.Fatalf("expected extend 409 after clear, got %d (%s)", extendRec.Code, extendRec.Body.String())
	}

	// Terminal task returns 409.
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if rec := clearTimeout(task.ID); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on terminal task, got %d (%s)", rec.Code, rec.Body.String())
	}
}
