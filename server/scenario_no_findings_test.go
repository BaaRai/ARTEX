package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// ---- scenario: a task that finds nothing

// A task whose worker looks, finds nothing and says so must still end: the engine settles it as
// done once the last intent is finished, no worker claims anything after that, no finding exists
// anywhere (the exploration graph, the findings table), and the report renders for the
// task with an explicit "none confirmed", not as an error or an empty page.
//
// The task has no goal node, so there is no planner round: the engine's own settlement (the
// branch of Engine.plannerLoop for a task with no open goal) is what ends it.
func TestScnNoFindingsEndsAndReports(t *testing.T) {
	scnLeakCheck(t)
	w := scnStartWire(t, "no-findings")
	m := scnNewManager(t)
	s := scnNewServer(t, m)
	profile := scnProfile(t, m, "nofindings", w.url(), nil)
	task := scnTask(t, m, s, "look at one branch", "check the second branch of the scenario", profile)
	intent, err := task.Store.AddIntent(map[string]any{"summary": "SCN-INTENT-NOFINDINGS look at the second branch"}, 1, nil, "scenario")
	if err != nil {
		t.Fatal(err)
	}

	s.engine.Run(t.Context(), task)
	scnWait(t, "the task to settle as done", func() bool { return m.TaskStatus(task.ID) == "done" })

	// The script ended on its own: a look at the findings, then the closing text.
	var steps []int
	for _, ex := range w.requests("worker") {
		steps = append(steps, ex.Step)
	}
	if len(steps) != 2 || steps[0] != 0 || steps[1] != 1 {
		t.Errorf("worker steps on the wire = %v, want [0 1]", steps)
	}
	node, err := task.Store.GetNode(intent)
	if err != nil || node == nil || node.State != "done" {
		t.Errorf("the intent is %+v (%v), want done", node, err)
	}
	if pt := scnTaskRow(t, m, task); pt.Status != "done" {
		t.Errorf("the stored task status is %q, want done", pt.Status)
	}
	if rows := scnUsage(t, m, task.ID); len(rows) != 2 || rows[0].Input != 1000 || rows[1].Input != 1100 {
		t.Errorf("usage rows = %+v, want two worker rows with the scripted tokens", rows)
	}

	// Terminal means terminal: nothing more is claimed or sent.
	scnStays(t, "worker requests after the task is done", 1500*time.Millisecond, func() int { return len(w.requests("worker")) }, 2)

	// No finding anywhere.
	nodes, err := task.Store.ListByKind(db.KindFinding, 1000)
	if err != nil || len(nodes) != 0 {
		t.Errorf("%d finding node(s) in the graph (%v), want none", len(nodes), err)
	}
	var stored int
	if err := m.pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id = $1`, task.ID).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("%d row(s) in the findings table (%v), want none", stored, err)
	}

	// The report renders, and says that nothing was confirmed.
	rec := httptest.NewRecorder()
	s.getReport(rec, httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("the report answered %d, want 200: %.200s", rec.Code, body)
	}
	for _, want := range []string{
		"# Penetration Test Report — look at one branch",
		"check the second branch of the scenario",
		"Confirmed findings: **0**",
		"_No vulnerabilities confirmed this time._",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the report lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "### ") {
		t.Errorf("the report lists a finding heading although none was confirmed:\n%s", body)
	}
}
