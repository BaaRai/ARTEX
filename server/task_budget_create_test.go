package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

func TestBudgetForWithServerCapsUnset(t *testing.T) {
	cases := []struct {
		name          string
		tokens, turns int64
		intentTokens  string
		ledger        bool
		task          agent.Budget
	}{
		{name: "no budget at all"},
		{name: "task tokens", tokens: 70_000, ledger: true, task: agent.NewBudget(70_000, 0)},
		{name: "task turns", turns: 30, ledger: true, task: agent.NewBudget(0, 30)},
		{name: "both", tokens: 70_000, turns: 30, ledger: true, task: agent.NewBudget(70_000, 30)},
		{name: "intent cap kept", tokens: 70_000, turns: 30, intentTokens: "20000", ledger: true, task: agent.NewBudget(70_000, 30)},
		{name: "intent cap alone", intentTokens: "20000", ledger: true, task: agent.NewBudget(0, 0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearBudgetEnv(t)
			t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", tc.intentTokens)
			task := &Task{ID: "7", BudgetTokens: tc.tokens, BudgetTurns: tc.turns}
			l := testBudgetLedger(t, NewEngine(&Manager{tasks: map[string]*Task{task.ID: task}}), task.ID)
			if (l != nil) != tc.ledger {
				t.Fatalf("ledger = %v, want present=%v", l, tc.ledger)
			}
			if l == nil {
				return
			}
			if got := l.State().Task; got != tc.task {
				t.Fatalf("task budget = %+v, want %+v", got, tc.task)
			}
			// A worker gets the intent cap if set, else the task budget above the reserve.
			want := agent.Unlimited
			switch {
			case tc.intentTokens != "":
				want = 20_000
			case tc.tokens > 0:
				want = tc.tokens - agent.BudgetMarginMinTokens
			}
			if got := l.StartIntent().Remaining().Tokens; got != want {
				t.Fatalf("worker tokens = %d, want %d", got, want)
			}
		})
	}
}

// A task's own token and turn limits must not drop the server's cost cap.
func TestBudgetForKeepsServerCostCap(t *testing.T) {
	cases := []struct {
		name          string
		tokens, turns int64
	}{
		{"task tokens", 70_000, 0},
		{"task turns", 0, 13},
		{"both", 70_000, 13},
		{"neither", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearBudgetEnv(t)
			t.Setenv("ARTEX_TASK_BUDGET_COST", "2.50")
			task := &Task{ID: "7", BudgetTokens: tc.tokens, BudgetTurns: tc.turns}
			l := testBudgetLedger(t, NewEngine(&Manager{tasks: map[string]*Task{task.ID: task}}), task.ID)
			want := agent.NewBudgetWithCost(tc.tokens, tc.turns, 2_500_000)
			if got := l.State().Task; got != want {
				t.Fatalf("task budget = %+v, want %+v", got, want)
			}
		})
	}
}

// Both create routes are registered and validate the budget, seen through the
// real router and auth chain. A bad budget is refused before any store access,
// so this runs without PostgreSQL.
func TestCreateTaskRoutesRejectInvalidBudget(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	for _, path := range []string{"/api/tasks", "/api/tasks/with-budget"} {
		t.Run(path, func(t *testing.T) {
			r := httptest.NewRequest("POST", path, strings.NewReader(`{"description":"budget check","goal":"[targetless] budget check","budget_tokens":-1}`))
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 400 || !strings.Contains(w.Body.String(), "budget") {
				t.Fatalf("status = %d %s, want a 400 about the budget", w.Code, w.Body.String())
			}
		})
	}
}

func TestTaskFromPGCarriesBudget(t *testing.T) {
	got := taskFromPG(&pgdb.Task{ID: 7, BudgetTokens: 70_000, BudgetTurns: 13}, nil, nil)
	if got.BudgetTokens != 70_000 || got.BudgetTurns != 13 {
		t.Fatalf("budget = %d tokens / %d turns, want 70000 / 13", got.BudgetTokens, got.BudgetTurns)
	}
}

func TestCreateTaskStoresBudget(t *testing.T) {
	clearBudgetEnv(t)
	s, _, request := trafficEvidenceServer(t)
	for _, path := range []string{"/api/tasks", "/api/tasks/with-budget"} {
		t.Run(path, func(t *testing.T) {
			resp := request("POST", path, `{"description":"budget create","goal":"[targetless] budget create","skip_goal_decomposition":true,"budget_tokens":70000,"budget_turns":13}`)
			var created struct {
				ID string `json:"id"`
			}
			if resp.Code != 201 || json.Unmarshal(resp.Body.Bytes(), &created) != nil || created.ID == "" {
				t.Fatalf("create = %d %s, want 201 with an id", resp.Code, resp.Body.String())
			}
			t.Cleanup(func() { _, _ = s.m.DeleteTask(created.ID, DeleteTaskOptions{}) })

			task, ok := s.m.Task(created.ID)
			if !ok || task.BudgetTokens != 70_000 || task.BudgetTurns != 13 {
				t.Fatalf("live task = %+v, want budget 70000 / 13", task)
			}
			id, err := strconv.ParseInt(created.ID, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := s.m.pg.GetTask(id)
			if err != nil || stored == nil {
				t.Fatalf("GetTask = %v, %v", stored, err)
			}
			reloaded := s.m.taskFromPG(stored)
			if reloaded.BudgetTokens != 70_000 || reloaded.BudgetTurns != 13 {
				t.Fatalf("reloaded budget = %d / %d, want 70000 / 13", reloaded.BudgetTokens, reloaded.BudgetTurns)
			}
		})
	}
}

func TestGoalReviveWarning(t *testing.T) {
	cases := []struct {
		name    string
		paused  bool
		warning bool
	}{
		{"revived", false, false},
		{"refused, task paused", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearBudgetEnv(t)
			s, _, request := trafficEvidenceServer(t)
			task, err := s.m.CreateTaskWithOptions("revive warning", "Check the saved goal", pgdb.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
			if tc.paused {
				// A persisted status='paused' is the pause automatic revival
				// must not lift (see TestAutomaticRevivalDoesNotClearPersistedPausedStatus).
				if err := s.m.SetTaskStatus(task.ID, "running"); err != nil {
					t.Fatal(err)
				}
				if _, err := s.m.pg.Exec(`UPDATE tasks SET status='paused' WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
					t.Fatal(err)
				}
				if !s.engine.planningBlocked(t.Context(), task) {
					t.Fatal("persisted pause was not mirrored")
				}
			} else if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
				t.Fatal(err)
			}

			check := func(method, path, body string) string {
				t.Helper()
				resp := request(method, path, body)
				var result struct {
					ID      string `json:"id"`
					Warning string `json:"warning"`
				}
				if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &result) != nil || result.ID == "" {
					t.Fatalf("expected a saved goal, got %d %s", resp.Code, resp.Body.String())
				}
				if (result.Warning != "") != tc.warning {
					t.Fatalf("%s warning = %q, want present=%v", method, result.Warning, tc.warning)
				}
				return result.ID
			}
			goals := "/api/tasks/" + task.ID + "/goals"
			gid := check("POST", goals, `{"text":"Check the new goal"}`)
			check("PATCH", goals+"/"+gid, `{"text":"Updated goal"}`)
			check("PATCH", goals+"/"+gid, `{"state":"abandoned","reason":"Out of scope"}`)
			status := task.lifecycleSnapshot().Status
			if tc.paused && status != "paused" {
				t.Fatalf("task status = %s, want paused", status)
			}
			if !tc.paused && status == "done" {
				t.Fatal("task was not revived")
			}
		})
	}
}
