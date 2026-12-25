package campaign

import (
	"testing"
	"time"
)

func TestValidateTarget(t *testing.T) {
	valid := map[string]Scope{
		"api.example.com":            {Kind: "subdomain", Value: "api.example.com"},
		"API.Example.COM.":           {Kind: "subdomain", Value: "api.example.com"},
		"api.example.com:8443":       {Kind: "subdomain", Value: "api.example.com"},
		"https://api.example.com/x":  {Kind: "subdomain", Value: "api.example.com"},
		"http://10.0.0.5:3000/login": {Kind: "ip", Value: "10.0.0.5"},
		"192.168.1.10":               {Kind: "ip", Value: "192.168.1.10"},
		"[2001:db8::1]:443":          {Kind: "ip", Value: "2001:db8::1"},
		"app.internal.example.org":   {Kind: "subdomain", Value: "app.internal.example.org"},
	}
	for raw, want := range valid {
		got, err := ValidateTarget(raw)
		if err != nil || got != want {
			t.Errorf("ValidateTarget(%q) = %+v, %v; want %+v", raw, got, err, want)
		}
	}
	invalid := []string{
		"", "  ", "*.example.com", "10.0.0.0/24", "example.com/path",
		"localhost", "app.localhost", "host.localdomain", "https://user:pass@example.com/",
		"ftp://example.com/", "exa mple.com", "-bad.example.com", "bad-.example.com",
		"example", "999.999.999.999", "example.com:", "user@example.com",
		"https://", "exam_ple.com",
	}
	for _, raw := range invalid {
		if scope, err := ValidateTarget(raw); err == nil {
			t.Errorf("ValidateTarget(%q) = %+v, want error", raw, scope)
		}
	}
}

func TestBuildPlanBlocksOnlyInvalidAndDuplicates(t *testing.T) {
	plan, err := BuildPlan(
		[]string{"a.example.com", "*.example.com", "https://a.example.com/other", "b.example.com"},
		Settings{StaggerSeconds: 120, MaxConcurrent: 2, PerTargetBudgetMicros: 5_000_000, CampaignBudgetMicros: 12_000_000},
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.ValidCount != 2 || plan.BlockedCount != 2 {
		t.Fatalf("valid=%d blocked=%d, want 2/2", plan.ValidCount, plan.BlockedCount)
	}
	if !plan.Targets[0].Valid || plan.Targets[1].Valid || plan.Targets[2].Valid || !plan.Targets[3].Valid {
		t.Fatalf("unexpected validity pattern: %+v", plan.Targets)
	}
	if plan.Targets[2].DuplicateOfTarget != "a.example.com" {
		t.Fatalf("duplicate line = %+v", plan.Targets[2])
	}
	if plan.MaxSpendMicros != 12_000_000 {
		t.Fatalf("max spend = %d, want campaign ceiling", plan.MaxSpendMicros)
	}
	if plan.EstimatedDurationSec != 120 {
		t.Fatalf("stagger span = %d, want 120", plan.EstimatedDurationSec)
	}
	// No valid target at all is a hard error, but the plan still explains why.
	plan, err = BuildPlan([]string{"*.example.com"}, Settings{MaxConcurrent: 1})
	if err == nil || plan.BlockedCount != 1 {
		t.Fatalf("all-invalid plan = %+v, %v", plan, err)
	}
	if _, err := BuildPlan(nil, Settings{MaxConcurrent: 1}); err == nil {
		t.Fatal("empty target list accepted")
	}
	if _, err := BuildPlan([]string{"a.example.com"},
		Settings{MaxConcurrent: 1, PerTargetBudgetMicros: 10, CampaignBudgetMicros: 5}); err == nil {
		t.Fatal("per-target budget above campaign ceiling accepted")
	}
}

func TestPlanRecalculateEstimatesAfterBlocking(t *testing.T) {
	// Two valid targets, no campaign ceiling: estimates price and stagger
	// both. Blocking one afterwards must shrink both derived fields.
	plan, err := BuildPlan(
		[]string{"a.example.com", "b.example.com"},
		Settings{StaggerSeconds: 120, MaxConcurrent: 2, PerTargetBudgetMicros: 5_000_000},
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.MaxSpendMicros != 10_000_000 || plan.EstimatedDurationSec != 120 {
		t.Fatalf("plan estimates = %d micros / %ds, want 10000000 / 120",
			plan.MaxSpendMicros, plan.EstimatedDurationSec)
	}
	plan.Targets[1].Valid = false
	plan.ValidCount--
	plan.BlockedCount++
	plan.RecalculateEstimates()
	if plan.MaxSpendMicros != 5_000_000 || plan.EstimatedDurationSec != 0 {
		t.Fatalf("recalculated estimates = %d micros / %ds, want 5000000 / 0 for the one remaining target",
			plan.MaxSpendMicros, plan.EstimatedDurationSec)
	}
	// With a campaign ceiling the spend cap stays the ceiling, but the
	// stagger span still follows the remaining valid targets.
	plan.Settings.CampaignBudgetMicros = 9_000_000
	plan.RecalculateEstimates()
	if plan.MaxSpendMicros != 9_000_000 || plan.EstimatedDurationSec != 0 {
		t.Fatalf("ceiling estimates = %d micros / %ds, want 9000000 / 0",
			plan.MaxSpendMicros, plan.EstimatedDurationSec)
	}
}

// fakeWorld executes Decide actions the way the server layer does, so the
// orchestration can be tested end to end without a database or an LLM.
type fakeWorld struct {
	snap     Snapshot
	admitted []int64
	paused   []int64
}

func (w *fakeWorld) tick(now time.Time) []Action {
	actions := Decide(w.snap, now)
	for _, a := range actions {
		switch a.Kind {
		case ActionAdmit:
			w.admitted = append(w.admitted, a.TargetID)
			w.snap.LastAdmittedAt = now
			for i := range w.snap.Targets {
				if w.snap.Targets[i].ID == a.TargetID {
					w.snap.Targets[i].State = TargetRunning
					w.snap.Targets[i].TaskID = 1000 + a.TargetID
					w.snap.Targets[i].TaskStatus = "running"
					w.snap.Targets[i].TaskPaused = false
				}
			}
		case ActionPauseBudget:
			w.paused = append(w.paused, a.TargetID)
			for i := range w.snap.Targets {
				if w.snap.Targets[i].ID == a.TargetID {
					w.snap.Targets[i].State = TargetBudgetExceeded
					w.snap.Targets[i].TaskPaused = true
				}
			}
		case ActionPauseCampaignCap:
			w.paused = append(w.paused, a.TargetID)
			for i := range w.snap.Targets {
				if w.snap.Targets[i].ID == a.TargetID {
					w.snap.Targets[i].State = TargetPaused
					w.snap.Targets[i].TaskPaused = true
				}
			}
		case ActionComplete:
			w.snap.Status = StatusCompleted
		}
	}
	return actions
}

func pendingTargets(n int) []TargetSnapshot {
	out := make([]TargetSnapshot, n)
	for i := range out {
		out[i] = TargetSnapshot{ID: int64(i + 1), State: TargetPending}
	}
	return out
}

func TestDecideStaggerAndConcurrencyCap(t *testing.T) {
	w := &fakeWorld{snap: Snapshot{
		Status:   StatusRunning,
		Settings: Settings{StaggerSeconds: 120, MaxConcurrent: 2},
		Targets:  pendingTargets(4),
	}}
	t0 := time.Unix(1_700_000_000, 0)
	w.tick(t0) // first admission is immediate, one per stagger window
	if len(w.admitted) != 1 {
		t.Fatalf("admitted %v at t0, want 1", w.admitted)
	}
	w.tick(t0.Add(60 * time.Second)) // inside the stagger window
	if len(w.admitted) != 1 {
		t.Fatalf("admitted %v inside stagger window, want still 1", w.admitted)
	}
	w.tick(t0.Add(120 * time.Second)) // window elapsed, cap now reached (2 running)
	if len(w.admitted) != 2 {
		t.Fatalf("admitted %v, want 2", w.admitted)
	}
	w.tick(t0.Add(600 * time.Second)) // cap full: no admission however long we wait
	if len(w.admitted) != 2 {
		t.Fatalf("admitted %v past the concurrency cap", w.admitted)
	}
	// One task finishes: exactly one more is admitted (stagger still applies).
	w.snap.Targets[0].State = TargetDone
	w.snap.Targets[0].TaskStatus = "done"
	w.tick(t0.Add(600 * time.Second))
	if len(w.admitted) != 3 {
		t.Fatalf("admitted %v after a slot freed, want 3", w.admitted)
	}
}

func TestDecideNoStaggerAdmitsUpToCap(t *testing.T) {
	w := &fakeWorld{snap: Snapshot{
		Status:   StatusRunning,
		Settings: Settings{StaggerSeconds: 0, MaxConcurrent: 3},
		Targets:  pendingTargets(5),
	}}
	w.tick(time.Unix(1_700_000_000, 0))
	if len(w.admitted) != 3 {
		t.Fatalf("admitted %v, want 3 (cap)", w.admitted)
	}
}

func TestDecidePerTargetBudgetIsolatesFailure(t *testing.T) {
	w := &fakeWorld{snap: Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 2, PerTargetBudgetMicros: 1_000_000},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetRunning, TaskID: 11, TaskStatus: "running", SpendMicros: 1_500_000},
			{ID: 2, State: TargetRunning, TaskID: 12, TaskStatus: "running", SpendMicros: 10},
			{ID: 3, State: TargetPending},
		},
	}}
	w.tick(time.Unix(1_700_000_000, 0))
	if len(w.paused) != 1 || w.paused[0] != 1 {
		t.Fatalf("paused %v, want only the over-budget target 1", w.paused)
	}
	// The freed slot admits the pending sibling in the same tick; the
	// under-budget sibling was never touched.
	if len(w.admitted) != 1 || w.admitted[0] != 3 {
		t.Fatalf("admitted %v, want [3]", w.admitted)
	}
	if w.snap.Targets[1].State != TargetRunning || w.snap.Targets[1].TaskPaused {
		t.Fatalf("sibling disturbed: %+v", w.snap.Targets[1])
	}
}

func TestDecideCampaignCeilingPausesAllAndStopsAdmission(t *testing.T) {
	w := &fakeWorld{snap: Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 3, CampaignBudgetMicros: 2_000_000},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetRunning, TaskID: 11, TaskStatus: "running", SpendMicros: 1_200_000},
			{ID: 2, State: TargetRunning, TaskID: 12, TaskStatus: "running", SpendMicros: 900_000},
			{ID: 3, State: TargetPending},
		},
	}}
	actions := w.tick(time.Unix(1_700_000_000, 0))
	if len(w.paused) != 2 || len(w.admitted) != 0 {
		t.Fatalf("paused %v admitted %v, want both running paused, none admitted", w.paused, w.admitted)
	}
	assertCeilingPauseTargets(t, actions, 1, 2)
}

// assertCeilingPauseTargets checks the exact set of targets a ceiling
// decision pauses: every expected target exactly once, no duplicates, no
// other action kinds. Counts alone would pass if one target were paused
// twice and another never.
func assertCeilingPauseTargets(t *testing.T, actions []Action, want ...int64) {
	t.Helper()
	got := map[int64]int{}
	for _, a := range actions {
		if a.Kind != ActionPauseCampaignCap {
			t.Fatalf("unexpected action %+v past the ceiling", a)
		}
		got[a.TargetID]++
	}
	if len(got) != len(want) {
		t.Fatalf("ceiling pauses %v, want exactly targets %v", actions, want)
	}
	for _, id := range want {
		if got[id] != 1 {
			t.Fatalf("ceiling pauses %v, want target %d exactly once (all of %v)", actions, id, want)
		}
	}
}

func TestDecideFailedSiblingDoesNotBlockOthers(t *testing.T) {
	w := &fakeWorld{snap: Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 1},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetFailed},
			{ID: 2, State: TargetBlocked},
			{ID: 3, State: TargetPending},
		},
	}}
	w.tick(time.Unix(1_700_000_000, 0))
	if len(w.admitted) != 1 || w.admitted[0] != 3 {
		t.Fatalf("admitted %v, want [3]", w.admitted)
	}
}

func TestDecideCompletionAndNonRunning(t *testing.T) {
	snap := Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 1},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetDone, TaskStatus: "done"},
			{ID: 2, State: TargetBlocked},
			{ID: 3, State: TargetRunning, TaskID: 13, TaskStatus: "failed"},
		},
	}
	actions := Decide(snap, time.Unix(1_700_000_000, 0))
	if len(actions) != 1 || actions[0].Kind != ActionComplete {
		t.Fatalf("actions %+v, want [complete]", actions)
	}
	snap.Status = StatusPaused
	if actions := Decide(snap, time.Unix(1_700_000_000, 0)); actions != nil {
		t.Fatalf("paused campaign decided %+v", actions)
	}
	// A budget-exceeded target resumed individually keeps the campaign open.
	snap.Status = StatusRunning
	snap.Targets = []TargetSnapshot{
		{ID: 1, State: TargetBudgetExceeded, TaskID: 11, TaskStatus: "running", TaskPaused: false},
	}
	if actions := Decide(snap, time.Unix(1_700_000_000, 0)); len(actions) != 0 {
		t.Fatalf("actions %+v while individually resumed task runs", actions)
	}
}

func TestDecideOperatorPausedTaskFreesSlotButIsNotReadmitted(t *testing.T) {
	w := &fakeWorld{snap: Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 1},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetRunning, TaskID: 11, TaskStatus: "running", TaskPaused: true},
			{ID: 2, State: TargetPending},
		},
	}}
	w.tick(time.Unix(1_700_000_000, 0))
	if len(w.admitted) != 1 || w.admitted[0] != 2 {
		t.Fatalf("admitted %v, want [2] (operator pause frees the slot)", w.admitted)
	}
	if w.snap.Targets[0].State != TargetRunning {
		t.Fatalf("operator-paused target state changed: %+v", w.snap.Targets[0])
	}
}

func TestDecideCampaignCeilingPausesIndividuallyResumedTask(t *testing.T) {
	// A budget_exceeded task resumed individually keeps its label; when the
	// aggregate reaches the campaign ceiling it must be paused too — the
	// individual override covers the per-target budget, not the ceiling.
	snap := Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 2, PerTargetBudgetMicros: 1_000_000, CampaignBudgetMicros: 2_000_000},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetBudgetExceeded, TaskID: 11, TaskStatus: "running", SpendMicros: 1_500_000},
			{ID: 2, State: TargetRunning, TaskID: 12, TaskStatus: "running", SpendMicros: 600_000},
			{ID: 3, State: TargetPending},
		},
	}
	actions := Decide(snap, time.Unix(1_700_000_000, 0))
	// Exactly {1, 2}: the individually resumed target 1 must receive its
	// own pause, not just contribute to a count of two.
	assertCeilingPauseTargets(t, actions, 1, 2)
}

func TestDecideIndividuallyResumedTaskCountsAgainstCap(t *testing.T) {
	// max_concurrent=1: the resumed budget_exceeded task occupies the only
	// slot, so the pending sibling must not be admitted alongside it.
	snap := Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 1, PerTargetBudgetMicros: 1_000_000},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetBudgetExceeded, TaskID: 11, TaskStatus: "running", SpendMicros: 1_500_000},
			{ID: 2, State: TargetPending},
		},
	}
	if actions := Decide(snap, time.Unix(1_700_000_000, 0)); len(actions) != 0 {
		t.Fatalf("actions %+v, want none while the resumed task holds the slot", actions)
	}
	// Once it is paused again the sibling is admitted.
	snap.Targets[0].TaskPaused = true
	actions := Decide(snap, time.Unix(1_700_000_000, 0))
	if len(actions) != 1 || actions[0].Kind != ActionAdmit || actions[0].TargetID != 2 {
		t.Fatalf("actions %+v, want admit of target 2", actions)
	}
}

func TestDecideExhaustedPausedTargetIsNotReadmitted(t *testing.T) {
	// Campaign paused after the target reached its budget but before the
	// budget tick: on resume it is marked budget_exceeded, not readmitted.
	// A sibling below budget remains resumable.
	snap := Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 2, PerTargetBudgetMicros: 1_000_000},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetPaused, TaskID: 11, TaskStatus: "running", TaskPaused: true, SpendMicros: 1_200_000},
			{ID: 2, State: TargetPaused, TaskID: 12, TaskStatus: "running", TaskPaused: true, SpendMicros: 10},
		},
	}
	actions := Decide(snap, time.Unix(1_700_000_000, 0))
	if len(actions) != 2 || actions[0].Kind != ActionPauseBudget || actions[0].TargetID != 1 ||
		actions[1].Kind != ActionAdmit || actions[1].TargetID != 2 {
		t.Fatalf("actions %+v, want pause_budget(1) then admit(2)", actions)
	}
}

func TestDecideUnfinishedPauseRetainsSlot(t *testing.T) {
	// A budget pause persisted Paused=true but its local cleanup failed:
	// the task reads paused, yet the unfinished stop keeps the only slot,
	// so the pending sibling is not admitted on the next tick either.
	snap := Snapshot{
		Status:   StatusRunning,
		Settings: Settings{MaxConcurrent: 1, PerTargetBudgetMicros: 1_000_000},
		Targets: []TargetSnapshot{
			{ID: 1, State: TargetRunning, TaskID: 11, TaskStatus: "running", TaskPaused: true, PausePending: true, SpendMicros: 1_500_000},
			{ID: 2, State: TargetPending},
		},
	}
	if actions := Decide(snap, time.Unix(1_700_000_000, 0)); len(actions) != 0 {
		t.Fatalf("actions %+v, want none while the unfinished stop holds the slot", actions)
	}
	// Once the retry completes the stop (marker cleared, outcome
	// recorded), the slot is released and the sibling is admitted.
	snap.Targets[0].State = TargetBudgetExceeded
	snap.Targets[0].PausePending = false
	actions := Decide(snap, time.Unix(1_700_000_000, 0))
	if len(actions) != 1 || actions[0].Kind != ActionAdmit || actions[0].TargetID != 2 {
		t.Fatalf("actions %+v, want admit of target 2 after cleanup succeeds", actions)
	}
	// An unfinished stop also blocks completion.
	snap.Targets = snap.Targets[:1]
	snap.Targets[0].PausePending = true
	if actions := Decide(snap, time.Unix(1_700_000_000, 0)); len(actions) != 0 {
		t.Fatalf("actions %+v, want no completion while a stop is unfinished", actions)
	}
}
