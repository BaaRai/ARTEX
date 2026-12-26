package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestExcerptGoal(t *testing.T) {
	short := strings.Repeat("é", goalExcerptRunes)
	dto := TaskDTO{Goal: short}
	excerptGoal(&dto)
	if dto.Goal != short || dto.GoalTruncated {
		t.Fatalf("a goal of %d characters was cut", goalExcerptRunes)
	}
	dto = TaskDTO{Goal: short + "ü"}
	excerptGoal(&dto)
	if dto.Goal != short+"…" || !dto.GoalTruncated || !utf8.ValidString(dto.Goal) {
		t.Fatalf("goal=%q truncated=%v", dto.Goal, dto.GoalTruncated)
	}
}

// The list keeps full goals unless the client asks for excerpts. The detail and
// the search always see the whole goal.
func TestTaskListGoalExcerptAndSearch(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	goal := strings.Repeat("Check https://shop.example.com. ", 400) + "Last word: ZebraFinch, 100% & more ΛΟΓΟΣ"
	task, err := m.CreateTaskWithOptions("list excerpt", goal, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, jwtKey: []byte("task-list-signing-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, v any) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		body := rec.Body.String()
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", path, rec.Code, body)
		}
		if err := json.Unmarshal([]byte(body), v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return body
	}
	list := func(query string) TaskDTO {
		t.Helper()
		var resp struct {
			Tasks []TaskDTO `json:"tasks"`
		}
		get("/api/tasks"+query, &resp)
		i := slices.IndexFunc(resp.Tasks, func(dto TaskDTO) bool { return dto.ID == task.ID })
		if i < 0 {
			t.Fatalf("task missing from the list%s", query)
		}
		return resp.Tasks[i]
	}

	if dto := list(""); dto.Goal != goal || dto.GoalTruncated {
		t.Fatalf("default list: %d bytes, truncated=%v", len(dto.Goal), dto.GoalTruncated)
	}
	if body := get("/api/tasks", &struct{}{}); strings.Contains(body, "goal_truncated") {
		t.Fatal("the default list has a new field")
	}
	if dto := list("?goal=excerpt"); !dto.GoalTruncated || !strings.HasSuffix(dto.Goal, "…") ||
		utf8.RuneCountInString(dto.Goal) != goalExcerptRunes+1 {
		t.Fatalf("excerpt: %d characters, truncated=%v", utf8.RuneCountInString(dto.Goal), dto.GoalTruncated)
	}
	var detail TaskDTO
	if get("/api/tasks/"+task.ID, &detail); detail.Goal != goal || detail.GoalTruncated {
		t.Fatalf("detail: %d bytes, truncated=%v", len(detail.Goal), detail.GoalTruncated)
	}

	for q, want := range map[string]bool{
		"zebrafinch":            true, // only at the end of the goal
		"  LAST word: ZEBRA ":   true,
		"100% & more":           true,
		"λογος":                 true, // final sigma
		"λογοσ":                 true,
		"%":                     true, // plain text, not a pattern
		"zebra_inch":            false,
		"shop.example.com. che": true,
		"…":                     false, // the excerpt's mark is not part of the goal
		"":                      false,
	} {
		var resp struct {
			IDs []string `json:"ids"`
		}
		if get("/api/tasks/search?q="+url.QueryEscape(q), &resp); resp.IDs == nil {
			t.Fatalf("search %q: ids is null", q)
		}
		if got := slices.Contains(resp.IDs, task.ID); got != want {
			t.Errorf("search %q: found=%v, want %v", q, got, want)
		}
	}
}
