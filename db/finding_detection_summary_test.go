package db

import (
	"strconv"
	"testing"
)

// finishRun ends a running run as completed with rules of the given validations (all sigma, attempt stage).
func (x *detLayer) finishRun(id int64, outcome string, validations ...string) {
	x.t.Helper()
	var rules []DetectionRuleInput
	for i, v := range validations {
		in := sigmaRule("rule " + string(rune('a'+i)))
		in.Validation = v
		rules = append(rules, in)
	}
	if err := x.d.FinishFindingDetection(x.ctx, id, DetectionFinish{Status: "completed", Outcome: outcome, Summary: "done", Rules: rules}); err != nil {
		x.t.Fatalf("finish run %d: %v", id, err)
	}
}

// TestDetectionSummaryAndCoverageMatchTheRuleTable checks the read side of the UI against direct counts of
// detection_rules: the latest run supersedes earlier ones, a deleted run does not count, a finding without a run
// has no summary, and the task coverage is the sum of the summaries.
func TestDetectionSummaryAndCoverageMatchTheRuleTable(t *testing.T) {
	x := newDetLayer(t, "detsummary")
	task, err := x.d.CreateTask("summary task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(label string) int64 {
		id, err := x.d.AddFinding(task.ID, 0, "sqli", label, "high", "s", "e", "w", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	none, done, running, superseded, deleted := mk("none"), mk("done"), mk("running"), mk("superseded"), mk("deleted")

	x.finishRun(x.runningRun(done), "partial", "validated", "validated", "telemetry_gap", "noisy")
	x.runningRun(running)
	// superseded: an older run with a validated rule, then a newer failed run without rules.
	x.finishRun(x.runningRun(superseded), "validated", "validated")
	failed := x.runningRun(superseded)
	if err := x.d.FinishFindingDetection(x.ctx, failed, DetectionFinish{Status: "failed", EndCode: "model_error", Error: "failed"}); err != nil {
		t.Fatal(err)
	}
	// deleted: its only run is deleted, so it has no run at all.
	only := x.runningRun(deleted)
	x.finishRun(only, "validated", "validated")
	if _, err := x.d.DeleteFindingDetection(x.ctx, only); err != nil {
		t.Fatal(err)
	}

	sums, err := x.d.DetectionSummariesForFindings(x.ctx, []int64{none, done, running, superseded, deleted})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := sums[none]; ok {
		t.Errorf("a finding without a run has a summary: %+v", sums[none])
	}
	if _, ok := sums[deleted]; ok {
		t.Errorf("a finding whose only run was deleted has a summary: %+v", sums[deleted])
	}
	if s := sums[done]; s.Status != "completed" || s.Outcome != "partial" || s.RulesTotal != 4 || s.Validated != 2 || s.TelemetryGap != 1 || s.LastRunAt.IsZero() {
		t.Errorf("done summary: %+v", s)
	}
	if s := sums[running]; s.Status != "pending" && s.Status != "running" || s.RulesTotal != 0 {
		t.Errorf("running summary: %+v", s)
	}
	if s := sums[superseded]; s.Status != "failed" || s.RulesTotal != 0 || s.Validated != 0 {
		t.Errorf("the latest run must supersede the earlier one: %+v", s)
	}
	// Every number equals a direct count of the rule table for the latest run.
	for _, f := range []int64{done, superseded} {
		latest := x.latestRun(f)
		total := x.count(`SELECT count(*) FROM detection_rules WHERE detection_id=$1`, latest)
		val := x.count(`SELECT count(*) FROM detection_rules WHERE detection_id=$1 AND validation='validated'`, latest)
		gap := x.count(`SELECT count(*) FROM detection_rules WHERE detection_id=$1 AND validation='telemetry_gap'`, latest)
		if s := sums[f]; s.RulesTotal != total || s.Validated != val || s.TelemetryGap != gap {
			t.Errorf("finding %d: summary %+v differs from the table (%d/%d/%d)", f, s, total, val, gap)
		}
	}

	cov, err := x.d.TaskDetectionCoverage(x.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := DetectionCoverage{FindingsTotal: 5, WithDetection: 3, WithValidated: 1, TelemetryGaps: 1, Running: 1, RulesTotal: 4, ValidatedRules: 2, TelemetryGapRules: 1}
	if cov != want {
		t.Errorf("coverage %+v, want %+v", cov, want)
	}
	if other, err := x.d.TaskDetectionCoverage(x.ctx, task.ID+1000000); err != nil || other != (DetectionCoverage{}) {
		t.Errorf("an unknown task: %+v %v", other, err)
	}

	// The filter uses the same definition of the latest run.
	ids := func(filter string) map[int64]bool {
		t.Helper()
		got, _, err := x.d.ListFindingsPage(FindingFilter{TaskID: strconv.FormatInt(task.ID, 10), Detection: filter}, 1, 50)
		if err != nil {
			t.Fatal(err)
		}
		m := map[int64]bool{}
		for _, f := range got {
			m[f.ID] = true
		}
		return m
	}
	for filter, want := range map[string][]int64{
		DetectionFilterNone:      {none, deleted},
		DetectionFilterRunning:   {running},
		DetectionFilterFailed:    {superseded},
		DetectionFilterGap:       {done},
		DetectionFilterValidated: {done},
		"nonsense":               {none, done, running, superseded, deleted},
		"":                       {none, done, running, superseded, deleted},
	} {
		got := ids(filter)
		if len(got) != len(want) {
			t.Errorf("filter %q: got %v, want %v", filter, got, want)
			continue
		}
		for _, id := range want {
			if !got[id] {
				t.Errorf("filter %q: missing %d in %v", filter, id, got)
			}
		}
	}

	active, err := x.d.ListActiveFindingDetections(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].FindingID != running || active[0].ConversationID != nil {
		t.Errorf("active runs: %+v", active)
	}
}
