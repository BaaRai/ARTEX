package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func templateGoalsCreateServer(t *testing.T) (*Server, *db.DB, func(string, string, any) (int, map[string]any)) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	return s, m.pg, do
}

func taskSeedGoals(s *Server, task *Task) []db.TemplateGoal {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return append([]db.TemplateGoal(nil), task.SeedGoals...)
}

func templateGoalSpawnsLinked(task *Task, goals []*db.Node) bool {
	origin, err := task.Store.OriginFactID()
	if err != nil || origin <= 0 {
		return false
	}
	edges, err := task.Store.Edges(200)
	if err != nil {
		return false
	}
	for _, goal := range goals {
		linked := false
		for _, edge := range edges {
			if edge.From == origin && edge.Rel == db.RelSpawns && edge.To == goal.ID {
				linked = true
				break
			}
		}
		if !linked {
			return false
		}
	}
	return true
}

func waitForTemplateGoals(t *testing.T, task *Task, want int) []*db.Node {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var goals []*db.Node
	var err error
	for time.Now().Before(deadline) {
		goals, err = task.Store.ListByKind(db.KindGoal, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(goals) >= want && templateGoalSpawnsLinked(task, goals) {
			return goals
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d linked template goals; got %d goals", want, len(goals))
	return nil
}

const templateGoalsTestGoal = "Probe the lab target at http://127.0.0.1:9/v1 for unauthenticated data exposure; record one record as evidence and stop."

func TestCreateTaskSeedsTemplateGoals(t *testing.T) {
	s, pg, do := templateGoalsCreateServer(t)
	name := fmt.Sprintf("goals-create-%d", time.Now().UnixNano())
	template, err := pg.CreateTaskTemplate(db.TaskTemplateInput{
		Name: name, Description: "description", Goal: "goal",
		Goals: []db.TemplateGoal{
			{Text: "Enumerate login endpoints", VulnClass: "auth"},
			{Text: "Test access control"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteTaskTemplate(template.ID) })

	code, created := do(http.MethodPost, "/api/tasks", map[string]any{
		"description": "template goal seeding test",
		"goal":        templateGoalsTestGoal,
		"template_id": template.ID,
	})
	if code != http.StatusCreated {
		t.Fatalf("create status=%d body=%v", code, created)
	}
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("create response has no task id: %v", created)
	}
	task, ok := s.m.Task(id)
	if !ok {
		t.Fatalf("created task %s is not in the manager", id)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(id, DeleteTaskOptions{}) })

	goals := waitForTemplateGoals(t, task, 2)
	if len(goals) != 2 {
		t.Fatalf("got %d goals, want exactly 2: %+v", len(goals), goals)
	}
	// ListByKind returns newest first; reverse it to compare with the template's
	// ordered insertion.
	for i, j := 0, len(goals)-1; i < j; i, j = i+1, j-1 {
		goals[i], goals[j] = goals[j], goals[i]
	}
	want := []db.TemplateGoal{
		{Text: "Enumerate login endpoints", VulnClass: "auth"},
		{Text: "Test access control"},
	}
	for i, goal := range goals {
		var payload struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		if err := json.Unmarshal(goal.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Text != want[i].Text || payload.VulnClass != want[i].VulnClass {
			t.Fatalf("goal %d = %+v, want %+v", i, payload, want[i])
		}
		if goal.Origin != "template" {
			t.Fatalf("goal %d origin = %q, want template", i, goal.Origin)
		}
	}
	if pending := taskSeedGoals(s, task); pending != nil {
		t.Fatalf("SeedGoals was not consumed: %+v", pending)
	}
	code, listed := do(http.MethodGet, "/api/tasks/"+id+"/goals", nil)
	if code != http.StatusOK {
		t.Fatalf("list goals status=%d body=%v", code, listed)
	}
	listedGoals, _ := listed["goals"].([]any)
	if len(listedGoals) != 2 {
		t.Fatalf("listed goals = %#v, want 2", listed["goals"])
	}
	if first, _ := listedGoals[0].(map[string]any); first["text"] != "Enumerate login endpoints" {
		t.Fatalf("listed goals are not in template order: %#v", listedGoals)
	}
	origin, err := task.Store.OriginFactID()
	if err != nil || origin <= 0 {
		t.Fatalf("origin fact id=%d err=%v", origin, err)
	}
	edges, err := task.Store.Edges(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, goal := range goals {
		linked := false
		for _, edge := range edges {
			if edge.From == origin && edge.Rel == db.RelSpawns && edge.To == goal.ID {
				linked = true
				break
			}
		}
		if !linked {
			t.Fatalf("goal #%d is not linked from origin #%d via %q", goal.ID, origin, db.RelSpawns)
		}
	}
	activities, _, err := task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, activity := range activities {
		if activity.IsError && (strings.Contains(activity.Summary, "Goal decomposition failed") || strings.Contains(activity.Summary, "Template goal seeding failed")) {
			t.Fatalf("unexpected goal failure activity after template seeding: %+v", activity)
		}
	}
}

// Pending seed goals are persisted with the task row and reload from the
// database after a manager restart, then cleared when consumed.
func TestTaskSeedGoalsPersistAcrossReload(t *testing.T) {
	s, pg, _ := templateGoalsCreateServer(t)
	want := []db.TemplateGoal{{Text: "Persisted goal", VulnClass: "auth"}, {Text: "Second goal"}}
	task, err := s.m.CreateTaskWithOptions("persist seed goals", templateGoalsTestGoal, db.TaskCreateOptions{SeedGoals: want})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := pg.GetTask(id)
	if err != nil || stored == nil {
		t.Fatalf("GetTask: %+v err=%v", stored, err)
	}
	if len(stored.SeedGoals) != len(want) || stored.SeedGoals[0].Text != want[0].Text || stored.SeedGoals[0].VulnClass != want[0].VulnClass || stored.SeedGoals[1].Text != want[1].Text {
		t.Fatalf("persisted seed goals = %+v, want %+v", stored.SeedGoals, want)
	}
	// A fresh manager reloads the persisted goals from PostgreSQL.
	s.m.mu.RLock()
	loaded := taskFromPG(stored, nil, nil)
	live := s.m.tasks[task.ID]
	s.m.mu.RUnlock()
	if len(loaded.SeedGoals) != len(want) || loaded.SeedGoals[0].Text != want[0].Text {
		t.Fatalf("reloaded seed goals = %+v, want %+v", loaded.SeedGoals, want)
	}
	if live == nil {
		t.Fatalf("created task %s is not in the manager", task.ID)
	}
	if err := pg.SetTaskSeedGoals(id, nil); err != nil {
		t.Fatal(err)
	}
	cleared, err := pg.GetTask(id)
	if err != nil || cleared == nil {
		t.Fatalf("GetTask after clear: %+v err=%v", cleared, err)
	}
	if len(cleared.SeedGoals) != 0 {
		t.Fatalf("cleared seed goals = %+v, want empty", cleared.SeedGoals)
	}
}

func TestCreateTaskTemplateWithoutGoalsUsesDecomposition(t *testing.T) {
	s, pg, do := templateGoalsCreateServer(t)
	profiles, err := pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) > 0 {
		t.Skip("test database already has configured LLM profiles; the no-provider fallback is covered by TestCreateGoalsNoProviderSeedsRawGoalAndKeepsTaskAlive")
	}
	name := fmt.Sprintf("no-goals-%d", time.Now().UnixNano())
	template, err := pg.CreateTaskTemplate(db.TaskTemplateInput{
		Name: name, Description: "description", Goal: "goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteTaskTemplate(template.ID) })

	code, created := do(http.MethodPost, "/api/tasks", map[string]any{
		"description": "template without goals test",
		"goal":        templateGoalsTestGoal,
		"template_id": template.ID,
	})
	if code != http.StatusCreated {
		t.Fatalf("create status=%d body=%v", code, created)
	}
	id, _ := created["id"].(string)
	task, ok := s.m.Task(id)
	if !ok {
		t.Fatalf("created task %s is not in the manager", id)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(id, DeleteTaskOptions{}) })
	if pending := taskSeedGoals(s, task); pending != nil {
		t.Fatalf("template without goals must not seed a list: %+v", pending)
	}
	goals := waitForTemplateGoals(t, task, 1)
	if len(goals) != 1 {
		t.Fatalf("got %d goals, want the no-provider fallback goal", len(goals))
	}
	var payload struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(goals[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Text != templateGoalsTestGoal {
		t.Fatalf("fallback goal = %q, want %q", payload.Text, templateGoalsTestGoal)
	}
}

func TestCreateTaskTemplateGoalsOverrideAndValidation(t *testing.T) {
	s, pg, do := templateGoalsCreateServer(t)
	name := fmt.Sprintf("goals-override-%d", time.Now().UnixNano())
	template, err := pg.CreateTaskTemplate(db.TaskTemplateInput{
		Name: name, Description: "description", Goal: "goal",
		Goals: []db.TemplateGoal{{Text: "Stored goal", VulnClass: "stored"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteTaskTemplate(template.ID) })

	code, created := do(http.MethodPost, "/api/tasks", map[string]any{
		"description": "template goal override test",
		"goal":        templateGoalsTestGoal,
		"template_id": template.ID,
		"goals":       []map[string]any{{"text": "Edited goal", "vulnclass": "edited"}},
	})
	if code != http.StatusCreated {
		t.Fatalf("create with edited goals status=%d body=%v", code, created)
	}
	id, _ := created["id"].(string)
	task, ok := s.m.Task(id)
	if !ok {
		t.Fatalf("created task %s is not in the manager", id)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(id, DeleteTaskOptions{}) })
	goals := waitForTemplateGoals(t, task, 1)
	if len(goals) != 1 {
		t.Fatalf("got %d goals, want exactly 1: %+v", len(goals), goals)
	}
	var payload struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	if err := json.Unmarshal(goals[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Text != "Edited goal" || payload.VulnClass != "edited" {
		t.Fatalf("override goal = %+v, want edited goal", payload)
	}

	if code, body := do(http.MethodPost, "/api/tasks", map[string]any{
		"description": "missing template", "goal": templateGoalsTestGoal,
		"template_id": int64(999999999),
	}); code != http.StatusNotFound {
		t.Fatalf("missing template status=%d body=%v, want 404", code, body)
	}
	if code, _ := do(http.MethodPost, "/api/tasks", map[string]any{
		"description": "goals without template", "goal": templateGoalsTestGoal,
		"goals": []map[string]any{{"text": "orphan goal"}},
	}); code != http.StatusBadRequest {
		t.Fatalf("goals without template status=%d, want 400", code)
	}
	if code, _ := do(http.MethodPost, "/api/tasks", map[string]any{
		"description": "empty edited goals", "goal": templateGoalsTestGoal,
		"template_id": template.ID, "goals": []any{},
	}); code != http.StatusBadRequest {
		t.Fatalf("empty edited goals status=%d, want 400", code)
	}
	if code, _ := do(http.MethodPost, "/api/tasks", map[string]any{
		"description": "invalid template", "goal": templateGoalsTestGoal,
		"template_id": int64(0),
	}); code != http.StatusBadRequest {
		t.Fatalf("invalid template id status=%d, want 400", code)
	}
}
