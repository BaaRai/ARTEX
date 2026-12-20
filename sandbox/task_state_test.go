package sandbox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// stateFakeBackend adds the optional TaskState view to the shared fake backend.
type stateFakeBackend struct {
	Backend
	state TaskStateResponse
	ok    bool
}

func (f stateFakeBackend) TaskState(taskID string) (TaskStateResponse, bool) {
	st := f.state
	st.TaskID = taskID
	return st, f.ok
}

func callRunnerState(t *testing.T, rs *RunnerServer, taskID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/tasks/"+taskID+"/state", nil)
	req.Header.Set("Authorization", "Bearer token")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	return rec
}

// The runner exposes the applied egress policy for the panel's
// applied-vs-approved view (G3).
func TestRunnerTaskStateEndpoint(t *testing.T) {
	rs, err := NewRunnerServer("token", "test", stateFakeBackend{
		Backend: newFakeBackend(),
		state:   TaskStateResponse{ScopePolicy: "policy-text", ScopeAppliedAt: "2026-12-18T00:00:00Z", ProxyRunning: true},
		ok:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := callRunnerState(t, rs, "7")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got TaskStateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.TaskID != "7" || got.ScopePolicy != "policy-text" || !got.ProxyRunning || got.ScopeAppliedAt == "" {
		t.Fatalf("state = %+v", got)
	}
}

func TestRunnerTaskStateUnknownTask(t *testing.T) {
	rs, err := NewRunnerServer("token", "test", stateFakeBackend{Backend: newFakeBackend()})
	if err != nil {
		t.Fatal(err)
	}
	if rec := callRunnerState(t, rs, "7"); rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d, want 404", rec.Code)
	}
}

// A busy lifecycle lock must not block the state request: Docker setup or
// cleanup can hold it, and the runner handler has no context to cancel.
func TestTaskStateBusyLifecycleLockReturnsUnknown(t *testing.T) {
	tc := &taskContainers{taskID: "7", proxyID: "proxy", scopePolicy: "policy-text"}
	b := &DockerBackend{tasks: map[string]*taskContainers{"7": tc}}
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()

	done := make(chan TaskStateResponse, 1)
	go func() {
		st, _ := b.TaskState("7")
		done <- st
	}()
	select {
	case st := <-done:
		if st.TaskID != "7" || st.ScopePolicy != "" || st.ProxyRunning {
			t.Fatalf("busy lock state = %+v, want an unknown state", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TaskState blocked on the lifecycle lock")
	}
}
