package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A draft is saved and nothing more. The row lands in 'draft' - the pre-run state
// POST /api/tasks/{id}/start promotes - so a creation path that persisted the
// task as 'created' and launched it would run a task the operator only meant to
// save, with its goal and sandbox checks still owed.
func TestCreateTaskSavesADraftWithoutLaunching(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	s := &Server{m: m, engine: NewEngine(m)}
	body, err := json.Marshal(map[string]any{
		"description": "draft task saved for later",
		// A draft may be written with an incomplete goal: the gate runs at start.
		"goal":  "",
		"draft": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.createTask(rec, httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader(body)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dto map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode task: %v body=%s", err, rec.Body.String())
	}
	id, _ := dto["id"].(string)
	if id == "" {
		t.Fatalf("no task id in %s", rec.Body.String())
	}
	defer func() { _, _ = m.DeleteTask(id, DeleteTaskOptions{}) }()

	if got, _ := dto["status"].(string); got != "draft" {
		t.Fatalf("a saved draft reports status %q, want \"draft\"", got)
	}
	task, ok := m.Task(id)
	if !ok || task == nil {
		t.Fatalf("the saved draft %s is not tracked", id)
	}
	if got := task.lifecycleSnapshot().Status; got != "draft" {
		t.Fatalf("the stored task is in status %q, want \"draft\"", got)
	}
}
