package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/budget"
	"github.com/mkilijanek/artex/db"
)

func getCoverage(s *Server, token, taskID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/coverage", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestCoverageAPILedgerField(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	s, token := budgetAPIServer(t, f)

	if _, err := task.Store.AddGoal(map[string]any{"text": "private goal wording", "vulnclass": "SQLi"}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddGoal(map[string]any{"text": "second", "vulnclass": "xss"}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode("finding", map[string]any{"vulnclass": "sqli"}, 0, "confirmed", "test", nil); err != nil {
		t.Fatal(err)
	}

	t.Run("existing fields stay and the ledger is added", func(t *testing.T) {
		rec := getCoverage(s, token, task.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var got map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"enabled", "scope_rows", "denominator", "tested", "pct", "by_type", "ledger"} {
			if _, ok := got[k]; !ok {
				t.Errorf("field %q missing: %s", k, rec.Body.String())
			}
		}
		var l db.CoverageLedger
		if err := json.Unmarshal(got["ledger"], &l); err != nil {
			t.Fatal(err)
		}
		status := map[string]string{}
		for _, c := range l.Classes {
			status[c.Class] = c.Status
		}
		if status["sqli"] != "finding_reported" || status["xss"] != "unexamined" {
			t.Errorf("classes: %v", status)
		}
		if l.Completeness == "" || l.Caveat == "" {
			t.Errorf("completeness missing: %+v", l)
		}
		if strings.Contains(rec.Body.String(), "private goal wording") {
			t.Error("goal text in the answer")
		}
	})

	t.Run("the existing fields are byte-identical to the asset coverage", func(t *testing.T) {
		id, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		cov, err := f.m.Assets().TaskCoverageWithSources(id)
		if err != nil {
			t.Fatal(err)
		}
		cov.Enabled = true
		want, err := json.Marshal(cov)
		if err != nil {
			t.Fatal(err)
		}
		rec := getCoverage(s, token, task.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		// The answer is the coverage object with the ledger appended after its last field.
		head := string(want[:len(want)-1]) + `,"ledger":`
		if !strings.HasPrefix(rec.Body.String(), head) {
			t.Fatalf("existing fields changed:\n got: %s\nwant prefix: %s", rec.Body.String(), head)
		}
	})

	t.Run("disabled coverage answers enabled false without a ledger", func(t *testing.T) {
		off := false
		task2, err := f.m.CreateTaskWithOptions("no coverage", "goal", db.TaskCreateOptions{CoverageEnabled: &off})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task2.ID, 10, 64)
		t.Cleanup(func() { _ = f.m.pg.DeleteTask(id) })
		rec := getCoverage(s, token, task2.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var got map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if string(got["enabled"]) != "false" {
			t.Errorf("enabled = %s", got["enabled"])
		}
		if _, ok := got["ledger"]; ok {
			t.Errorf("ledger present when coverage is disabled: %s", rec.Body.String())
		}
	})
}

type fakeBudgetSource struct {
	snap BudgetSnapshot
	ok   bool
}

func (f fakeBudgetSource) BudgetSnapshot(string) (BudgetSnapshot, bool) { return f.snap, f.ok }

func TestBudgetWouldStop(t *testing.T) {
	cross := func(level string, reserve bool) BudgetSnapshot {
		return BudgetSnapshot{Mode: budgetModeObserve, Ledger: budget.Snapshot{Crossings: []budget.Crossing{{Level: level, Dimension: "tokens", Reserve: reserve}}}}
	}
	var nilEngine *Engine
	cases := []struct {
		name string
		src  budgetCrossingSource
		want bool
	}{
		{"nil interface", nil, false},
		{"nil engine", nilEngine, false},
		{"unknown task", fakeBudgetSource{ok: false}, false},
		{"no crossing", fakeBudgetSource{snap: BudgetSnapshot{Mode: budgetModeObserve}, ok: true}, false},
		{"reserve line only", fakeBudgetSource{snap: cross("task", true), ok: true}, false},
		{"task 100 percent", fakeBudgetSource{snap: cross("task", false), ok: true}, true},
		{"intent 100 percent", fakeBudgetSource{snap: cross("intent", false), ok: true}, true},
		{"mode off", fakeBudgetSource{snap: BudgetSnapshot{Mode: budgetModeOff, Ledger: cross("task", false).Ledger}, ok: true}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := budgetWouldStop(c.src, "1"); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
