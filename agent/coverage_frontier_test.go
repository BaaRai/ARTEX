package agent

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCoverageModeGatesGoalMetAndProveGoal(t *testing.T) {
	ts := guardTaskStore(t)
	goalID, err := ts.AddNode(db.KindGoal, map[string]any{"text": "Audit API endpoints"}, 10, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Create a verified operator_input fact so prove_goal accepts the proof itself.
	intentID, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "test intent"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := ts.AddNode(db.KindFact, map[string]any{
		"summary":    "Operator confirmed baseline check",
		"source":     factSourceOperatorInput,
		"provenance": factProvenanceOperator,
		"confidence": "observed",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = ts.Link(intentID, db.RelYields, factID)

	tools := NewToolSet(ts, "planner")
	openFrontier := db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"idor_bola", "injection"}, []db.FrontierCell{
		{Surface: "https://api.example.com/users", RiskArea: "idor_bola", State: db.FrontierStateUntested},
		{Surface: "https://api.example.com/search", RiskArea: "injection", State: db.FrontierStateUntested},
	}, 5)
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) {
		return openFrontier, nil
	}

	// 1. prove_goal marks the goal met, but MUST keep GoalMet=false while frontier cells are open.
	res := callGuardTool(t, tools.proveGoal(), `{"goal_id":`+strconv.FormatInt(goalID, 10)+`,"evidence_id":`+strconv.FormatInt(factID, 10)+`,"reason":"goal proved"}`)
	if res.IsError {
		t.Fatalf("prove_goal should mark goal met without error: %s", res.Flatten())
	}
	if tools.GoalMet {
		t.Fatal("coverage mode completed task despite uncovered frontier cells")
	}
	if !strings.Contains(res.Flatten(), "coverage mode requires 0 uncovered frontier cells") {
		t.Fatalf("expected coverage frontier notice, got: %s", res.Flatten())
	}

	// 2. goal_met must refuse while frontier cells remain uncovered.
	gm := callGuardTool(t, tools.goalMet(), `{"reason":"done"}`)
	if !gm.IsError || tools.GoalMet {
		t.Fatalf("goal_met must refuse while coverage frontier is open: isErr=%v goalMet=%v out=%s", gm.IsError, tools.GoalMet, gm.Flatten())
	}

	// 3. Once all frontier cells are covered or waived (open_count == 0), goal_met completes cleanly.
	closedFrontier := db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"idor_bola", "injection"}, []db.FrontierCell{
		{Surface: "https://api.example.com/users", RiskArea: "idor_bola", State: db.FrontierStateVerifiedClean},
		{Surface: "https://api.example.com/search", RiskArea: "injection", State: db.FrontierStateWaived},
	}, 5)
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) {
		return closedFrontier, nil
	}
	gmOK := callGuardTool(t, tools.goalMet(), `{"reason":"all frontier cells covered or waived"}`)
	if gmOK.IsError || !tools.GoalMet {
		t.Fatalf("expected goal_met to succeed once frontier open_count=0: isErr=%v goalMet=%v out=%s", gmOK.IsError, tools.GoalMet, gmOK.Flatten())
	}
}

func TestGoalModeUnchangedWithFrontierHook(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "planner")
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) {
		return db.BuildFrontierSummary(db.TaskModeGoal, "", nil, []db.FrontierCell{
			{Surface: "/x", RiskArea: "sqli", State: db.FrontierStateUntested},
		}, 5), nil
	}
	gm := callGuardTool(t, tools.goalMet(), `{"reason":"goal mode completion"}`)
	if gm.IsError || !tools.GoalMet {
		t.Fatalf("goal mode must not be blocked by frontier cells: isErr=%v out=%s", gm.IsError, gm.Flatten())
	}
}

func TestRenderCoverageFrontierEnvelope(t *testing.T) {
	env := newDataEnvelope()
	rep := db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"idor_bola"}, []db.FrontierCell{
		{Surface: "https://api.example.com/orders", RiskArea: "idor_bola", State: db.FrontierStateUntested, Actor: "user_a"},
	}, 5)
	got := renderCoverageFrontier(rep, false, env)
	if !strings.Contains(got, "open 1 / total 1") || !strings.Contains(got, "field="+coverageFrontierField) || !strings.Contains(got, "idor_bola @ https://api.example.com/orders [actor=user_a]") {
		t.Fatalf("unexpected rendered frontier block:\n%s", got)
	}
	if goalOut := renderCoverageFrontier(db.BuildFrontierSummary(db.TaskModeGoal, "", nil, nil, 5), false, env); goalOut != "" {
		t.Fatalf("goal mode must render empty frontier block, got %q", goalOut)
	}
}
