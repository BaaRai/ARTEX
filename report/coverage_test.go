package report

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

func coverageInput(l *db.CoverageLedger, unavailable bool) Input {
	return Input{Title: "t", Goal: "g", GeneratedAt: time.Unix(0, 0), Coverage: l, CoverageUnavailable: unavailable}
}

func TestMarkdownCoverageSection(t *testing.T) {
	t.Run("absent when coverage is not part of the input", func(t *testing.T) {
		if md := Markdown(coverageInput(nil, false)); strings.Contains(md, "Coverage and completeness") {
			t.Fatalf("section present without a ledger:\n%s", md)
		}
	})

	t.Run("present with statuses, wording and caveat", func(t *testing.T) {
		l := db.BuildCoverageLedger(db.CoverageInputs{
			Goals:    []db.CoverageGoalIn{{ID: 1, State: "met", Class: "idor", EvidenceIDs: []int64{7}}, {ID: 2, State: "open", Class: "xss"}},
			Findings: []db.CoverageFindingIn{{Class: "sqli", Count: 2}},
			Intents:  map[string]int{"open": 3, "done": 4},
			Status:   "timeout", BudgetWouldStop: true,
		})
		md := Markdown(coverageInput(&l, false))
		for _, want := range []string{
			"## Coverage and completeness",
			"`sqli`", "finding reported",
			"`idor`", "goal met (judged by the agent)",
			"`xss`", "not examined: no finding does not mean no issue",
			"timeout", l.Caveat, "Intents left open: 3",
		} {
			if !strings.Contains(md, want) {
				t.Errorf("missing %q in:\n%s", want, md)
			}
		}
		for _, bad := range []string{"clean", "negative", "no issues found"} {
			if strings.Contains(md, bad) {
				t.Errorf("report says %q", bad)
			}
		}
	})

	t.Run("230 classes give 200 lines and a count line", func(t *testing.T) {
		var goals []db.CoverageGoalIn
		for i := 0; i < 230; i++ {
			goals = append(goals, db.CoverageGoalIn{ID: int64(i), State: "open", Class: fmt.Sprintf("class-%03d", i)})
		}
		l := db.BuildCoverageLedger(db.CoverageInputs{Goals: goals, Status: "running"})
		md := Markdown(coverageInput(&l, false))
		if n := strings.Count(md, "- `class-"); n != 200 {
			t.Errorf("%d class lines, want 200", n)
		}
		if !strings.Contains(md, "and 30 more") {
			t.Errorf("no count line:\n%s", md)
		}
	})

	t.Run("a fence or a newline in a class name is bucketed", func(t *testing.T) {
		l := db.BuildCoverageLedger(db.CoverageInputs{
			Goals: []db.CoverageGoalIn{{ID: 1, State: "open", Class: "```\n# injected heading"}},
		})
		md := Markdown(coverageInput(&l, false))
		if strings.Contains(md, "injected") || strings.Contains(md, "```") {
			t.Errorf("class text reached the report:\n%s", md)
		}
		if !strings.Contains(md, "`other`") {
			t.Errorf("no other bucket:\n%s", md)
		}
	})

	t.Run("an unavailable ledger is said so", func(t *testing.T) {
		md := Markdown(coverageInput(nil, true))
		if !strings.Contains(md, "## Coverage and completeness") || !strings.Contains(md, "coverage ledger unavailable") {
			t.Fatalf("unavailable not reported:\n%s", md)
		}
	})
}
