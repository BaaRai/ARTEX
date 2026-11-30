package qaiqrt

import (
	"context"
	"strings"
	"testing"
)

func TestBuildDynamicQUBOHasPeriodAndSlackVariables(t *testing.T) {
	g := qdtTestGraph()
	cands := BuildCandidates(g, 0)
	if len(cands) == 0 {
		t.Fatal("expected candidates from test graph")
	}
	problem := BuildDynamicQUBO(cands, DynamicOptions{Periods: 3, BudgetPerPeriod: 20})
	vars := variableNames(problem)
	if len(vars) < len(cands)*3 {
		t.Fatalf("variables = %d, want at least %d", len(vars), len(cands)*3)
	}
	var candidateVar, slackVar bool
	for _, v := range vars {
		if v == "0:0" {
			candidateVar = true
		}
		if strings.HasPrefix(v, "s:0:") {
			slackVar = true
		}
	}
	if !candidateVar || !slackVar {
		t.Fatalf("missing period/slack variables: %+v", vars)
	}
}

func TestOptimizeDynamicGreedyFallback(t *testing.T) {
	e := &Engine{}
	g := qdtTestGraph()
	qdt := ComputeQDT(g, nil, QDTInput{NowYear: 2026, DefaultRetentionYears: 7})
	run, err := e.OptimizeDynamic(context.Background(), g, nil, qdt, DynamicOptions{
		Periods: 4, BudgetPerPeriod: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	if run.Solver != "local-greedy-dynamic" {
		t.Fatalf("solver = %q", run.Solver)
	}
	if len(run.Entries) == 0 {
		t.Fatal("expected scheduled entries")
	}
	if len(run.Periods) == 0 {
		t.Fatal("expected period plan")
	}
	if run.Score["migrated"] != float64(len(run.Entries)) {
		t.Fatalf("score migrated = %v, entries = %d", run.Score["migrated"], len(run.Entries))
	}
	md := DynamicMarkdown(run)
	if !strings.Contains(md, "Dynamic migration plan") || !strings.Contains(md, "period 1") {
		t.Fatalf("unexpected markdown: %s", md)
	}
}

func TestGreedyDynamicRespectsPrecedence(t *testing.T) {
	cands := []Candidate{
		{Key: "candidate:a", Title: "A", Benefit: 10, Cost: 1, Score: 10},
		{Key: "candidate:b", Title: "B", Benefit: 30, Cost: 1, Score: 30},
	}
	plan := greedyDynamicPlan(cands, DynamicOptions{
		Periods: 3, BudgetPerPeriod: 1,
		Precedence: map[string][]string{"candidate:b": {"candidate:a"}},
	})
	aPeriod, aOK := planPeriodByKey(plan, "candidate:a")
	bPeriod, bOK := planPeriodByKey(plan, "candidate:b")
	if !aOK || !bOK {
		t.Fatalf("plan missing candidates: %+v", plan.Periods)
	}
	if aPeriod >= bPeriod {
		t.Fatalf("precedence violated: a=%d b=%d", aPeriod, bPeriod)
	}
}
