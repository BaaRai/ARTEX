package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// The per-task judge policy round-trips through the manager, the PATCH API and
// the task detail response, and is length-bounded like the judge prompt.
func TestTaskJudgePolicyAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	tk, err := m.CreateTaskWithOptions("judge policy api", "goal", db.TaskCreateOptions{
		JudgePolicy: "initial policy",
	})
	if err != nil {
		t.Fatal(err)
	}
	taskNum, _ := strconv.ParseInt(tk.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskNum) }()

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	// The manager's in-memory task mirrors the stored policy.
	mt, ok := m.Task(tk.ID)
	if !ok {
		t.Fatal("task not found in manager")
	}
	if mt.JudgePolicy != "initial policy" {
		t.Fatalf("in-memory judge policy = %q, want %q", mt.JudgePolicy, "initial policy")
	}

	patch := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+tk.ID, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec := patch(`{"judge_policy": "patched policy"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated struct {
		JudgePolicy string `json:"judge_policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.JudgePolicy != "patched policy" {
		t.Fatalf("patch response judge_policy = %q, want %q", updated.JudgePolicy, "patched policy")
	}

	// The task detail response carries it too.
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+tk.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", rec.Code, rec.Body.String())
	}
	var detail struct {
		JudgePolicy string `json:"judge_policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.JudgePolicy != "patched policy" {
		t.Fatalf("task detail judge_policy = %q, want %q", detail.JudgePolicy, "patched policy")
	}

	// Overlong policy is rejected.
	long, _ := json.Marshal(map[string]string{"judge_policy": strings.Repeat("x", intercept.PolicyRuneLimit+1)})
	if rec := patch(string(long)); rec.Code != http.StatusBadRequest {
		t.Fatalf("overlong judge_policy status=%d body=%s", rec.Code, rec.Body.String())
	}

	// A maximum-length policy in a multi-byte script is accepted: the body
	// limit must not reject a policy the rune limit allows.
	wide, _ := json.Marshal(map[string]string{"judge_policy": strings.Repeat("範", intercept.PolicyRuneLimit)})
	if rec := patch(string(wide)); rec.Code != http.StatusOK {
		t.Fatalf("max-length multi-byte judge_policy status=%d body=%s", rec.Code, rec.Body.String())
	}

	// An empty policy clears it (omitempty drops the field from the response).
	rec = patch(`{"judge_policy": ""}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	var cleared struct {
		JudgePolicy string `json:"judge_policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cleared); err != nil {
		t.Fatal(err)
	}
	if cleared.JudgePolicy != "" {
		t.Fatalf("judge_policy after clear = %q, want empty", cleared.JudgePolicy)
	}
}
