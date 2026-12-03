package db

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func classByName(t *testing.T, l CoverageLedger, name string) CoverageClass {
	t.Helper()
	for _, c := range l.Classes {
		if c.Class == name {
			return c
		}
	}
	t.Fatalf("class %q not in the ledger: %+v", name, l.Classes)
	return CoverageClass{}
}

func TestBuildCoverageLedger(t *testing.T) {
	t.Run("statuses", func(t *testing.T) {
		l := BuildCoverageLedger(CoverageInputs{
			Goals: []CoverageGoalIn{
				{ID: 1, State: "open", Class: "SQLi"},
				{ID: 2, State: "met", Class: "idor", EvidenceIDs: []int64{50}},
				{ID: 3, State: "open", Class: "xss"},
				{ID: 4, State: "open", Class: "ssrf"},
			},
			// only confirmed findings are loaded; "ssrf" has a dismissed one, which never arrives here
			Findings: []CoverageFindingIn{{Class: "sqli", Count: 2}},
			Status:   "running",
		})
		want := map[string]string{"sqli": "finding_reported", "idor": "goal_met", "xss": "unexamined", "ssrf": "unexamined"}
		for name, st := range want {
			if got := classByName(t, l, name).Status; got != st {
				t.Errorf("class %s: status %q, want %q", name, got, st)
			}
		}
		if c := classByName(t, l, "idor"); c.Basis != "agent_judged" || !reflect.DeepEqual(c.EvidenceIDs, []int64{50}) {
			t.Errorf("goal_met class: %+v", c)
		}
		if c := classByName(t, l, "sqli"); c.Basis != "derived" || c.Findings != 2 {
			t.Errorf("finding_reported class: %+v", c)
		}
		if !reflect.DeepEqual(l.Gaps, []string{"ssrf", "xss"}) {
			t.Errorf("gaps = %v, want [ssrf xss]", l.Gaps)
		}
	})

	t.Run("a finding outranks a met goal", func(t *testing.T) {
		l := BuildCoverageLedger(CoverageInputs{
			Goals:    []CoverageGoalIn{{ID: 1, State: "met", Class: "xss"}},
			Findings: []CoverageFindingIn{{Class: "xss", Count: 1}},
		})
		if got := classByName(t, l, "xss").Status; got != "finding_reported" {
			t.Fatalf("status %q", got)
		}
	})

	t.Run("no finding never reads as clean", func(t *testing.T) {
		l := BuildCoverageLedger(CoverageInputs{
			Goals:  []CoverageGoalIn{{ID: 1, State: "abandoned", Class: "rce"}, {ID: 2, State: "open", Class: "lfi"}},
			Status: "done",
		})
		raw, _ := json.Marshal(l)
		for _, bad := range []string{"clean", "negative", "no_issue", "safe", "not_vulnerable"} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("ledger contains %q: %s", bad, raw)
			}
		}
		for _, name := range []string{"rce", "lfi"} {
			if got := classByName(t, l, name).Status; got != "unexamined" {
				t.Errorf("class %s: status %q", name, got)
			}
		}
	})

	t.Run("unclassified goals and odd class names", func(t *testing.T) {
		long := strings.Repeat("a", 65)
		l := BuildCoverageLedger(CoverageInputs{
			Goals: []CoverageGoalIn{
				{ID: 1, State: "open", Class: ""},
				{ID: 2, State: "open", Class: "   "},
				{ID: 3, State: "open", Class: "```\nx"},
				{ID: 4, State: "open", Class: long},
				{ID: 5, State: "open", Class: "  Broken   Access\tControl "},
			},
			Findings: []CoverageFindingIn{{Class: "<script>", Count: 1}, {Class: "", Count: 1}},
		})
		if l.UnclassifiedGoals != 2 {
			t.Errorf("unclassified_goals = %d, want 2", l.UnclassifiedGoals)
		}
		if got := classByName(t, l, "broken access control").Status; got != "unexamined" {
			t.Errorf("normalised class status %q", got)
		}
		other := classByName(t, l, "other")
		if other.Status != "finding_reported" || other.Findings != 2 {
			t.Errorf("other: %+v", other)
		}
		for _, c := range l.Classes {
			if strings.ContainsAny(c.Class, "`\n<") || len(c.Class) > 64 {
				t.Errorf("odd class leaked: %q", c.Class)
			}
		}
	})

	t.Run("intents left open", func(t *testing.T) {
		l := BuildCoverageLedger(CoverageInputs{Intents: map[string]int{
			"done": 5, "exhausted": 1, "blocked": 2, "stopped": 3, "open": 4, "paused": 5, "running": 6, "deleted": 7,
		}})
		if l.Intents.LeftOpen != 15 {
			t.Errorf("left_open = %d, want 15", l.Intents.LeftOpen)
		}
		if l.Intents.ByState["done"] != 5 {
			t.Errorf("by_state: %v", l.Intents.ByState)
		}
	})

	t.Run("empty input", func(t *testing.T) {
		l := BuildCoverageLedger(CoverageInputs{})
		raw, _ := json.Marshal(l)
		if strings.Contains(string(raw), "null") {
			t.Errorf("empty ledger has a null: %s", raw)
		}
	})
}

func TestCoverageCompleteness(t *testing.T) {
	const dl, first = int64(2000), int64(1000)
	cases := []struct {
		name string
		in   CoverageInputs
		want string
		stop bool
	}{
		{"done", CoverageInputs{Status: "done", FirstRunAt: first, DeadlineAt: dl, CompletedAt: 1500}, "complete", false},
		{"done after the deadline", CoverageInputs{Status: "done", FirstRunAt: first, DeadlineAt: dl, CompletedAt: 2500}, "complete", false},
		{"timeout", CoverageInputs{Status: "timeout", DeadlineAt: dl, CompletedAt: 2000}, "timeout", false},
		{"failed", CoverageInputs{Status: "failed"}, "failed", false},
		{"paused flag", CoverageInputs{Status: "running", Paused: true}, "paused", false},
		{"paused status", CoverageInputs{Status: "paused"}, "paused", false},
		{"running", CoverageInputs{Status: "running"}, "in_progress", false},
		{"created", CoverageInputs{Status: "created"}, "in_progress", false},
		{"live 100 percent crossing", CoverageInputs{Status: "running", BudgetWouldStop: true}, "in_progress", true},
		{"crossing on a finished run", CoverageInputs{Status: "done", BudgetWouldStop: true}, "complete", true},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := BuildCoverageLedger(c.in)
			if l.Completeness != c.want {
				t.Errorf("completeness = %q, want %q", l.Completeness, c.want)
			}
			if l.BudgetWouldStop != c.stop {
				t.Errorf("budget_would_stop = %v, want %v", l.BudgetWouldStop, c.stop)
			}
			if strings.TrimSpace(l.Caveat) == "" {
				t.Error("empty caveat")
			}
			if c.stop && !strings.Contains(l.Caveat, "budget") {
				t.Errorf("caveat does not mention the budget crossing: %q", l.Caveat)
			}
			seen[l.Caveat] = true
		})
	}
	if len(seen) < 6 {
		t.Errorf("only %d distinct caveats", len(seen))
	}
}

func TestLoadCoverageInputs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	task, err := d.CreateTask("coverage loader fixture", "coverage loader goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	st := d.Exploration(task.ExplorationID)

	g1, _ := st.AddGoal(map[string]any{"text": "secret goal text", "vulnclass": "SQLi"}, "test")
	g2, _ := st.AddGoal(map[string]any{"text": "other goal", "vulnclass": "IDOR"}, "test")
	if _, err := st.AddGoal(map[string]any{"text": "no class"}, "test"); err != nil {
		t.Fatal(err)
	}
	fact, err := st.AddNode("fact", map[string]any{"text": "proof"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Link(fact, RelProves, g2); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeState(g2, "met"); err != nil {
		t.Fatal(err)
	}
	_ = g1
	if _, err := st.AddNode("finding", map[string]any{"vulnclass": " SQLi "}, 0, "confirmed", "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddNode("finding", map[string]any{"vulnclass": "idor"}, 0, "dismissed", "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddIntent(map[string]any{"text": "i1"}, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET status='done', first_run_at=to_timestamp(1000), deadline_at=to_timestamp(2000), completed_at=to_timestamp(2500) WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}

	in, err := d.LoadCoverageInputs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != "done" || in.FirstRunAt != 1000 || in.DeadlineAt != 2000 || in.CompletedAt != 2500 {
		t.Errorf("lifecycle: %+v", in)
	}
	if in.Intents["open"] != 1 {
		t.Errorf("intents: %v", in.Intents)
	}
	l := BuildCoverageLedger(in)
	if got := classByName(t, l, "sqli"); got.Status != "finding_reported" || got.Findings != 1 {
		t.Errorf("sqli: %+v", got)
	}
	if got := classByName(t, l, "idor"); got.Status != "goal_met" || !reflect.DeepEqual(got.EvidenceIDs, []int64{fact}) {
		t.Errorf("idor (dismissed finding must not count): %+v", got)
	}
	if l.UnclassifiedGoals != 1 {
		t.Errorf("unclassified = %d", l.UnclassifiedGoals)
	}
	if l.Assets == nil {
		t.Error("asset coverage not read")
	}
	if raw, _ := json.Marshal(l); strings.Contains(string(raw), "secret goal text") {
		t.Errorf("goal text leaked into the ledger: %s", raw)
	}
	if _, err := d.LoadCoverageInputs(task.ID + 1_000_000_000); err == nil {
		t.Error("an unknown task must be an error")
	}
}
