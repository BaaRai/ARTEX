package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

func at(hoursAgo int) time.Time {
	return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC).Add(-time.Duration(hoursAgo) * time.Hour)
}

func TestEvaluateStagnationIsOffUnlessATaskTurnsItOn(t *testing.T) {
	now := at(0)
	// The issue's own measurements show long silences that end in findings, so an
	// unconfigured task is never stopped by this policy.
	if v := EvaluateStagnation(StagnationPolicy{}, StagnationSample{StartedAt: at(200)}, now); v.Stop {
		t.Fatalf("disabled policy stopped a task: %q", v.Reason)
	}
	// Enabled with no threshold is the same as disabled, not "stop immediately".
	policy := NormalizeStagnationPolicy(StagnationPolicy{Enabled: true})
	if policy.Enabled {
		t.Fatal("a policy with no threshold must normalize to disabled")
	}
	if v := EvaluateStagnation(StagnationPolicy{Enabled: true}, StagnationSample{StartedAt: at(200)}, now); v.Stop {
		t.Fatalf("empty enabled policy stopped a task: %q", v.Reason)
	}
}

func TestEvaluateStagnationStopsOnQuietTimeSinceTheLastFinding(t *testing.T) {
	now := at(0)
	last := at(9)
	policy := StagnationPolicy{Enabled: true, QuietMinutes: 8 * 60}
	verdict := EvaluateStagnation(policy, StagnationSample{StartedAt: at(48), LastFindingAt: &last}, now)
	if !verdict.Stop {
		t.Fatal("a task quiet for 9h with an 8h limit was not stopped")
	}
	if !strings.Contains(verdict.Reason, "no new finding for 9h0m") || !strings.Contains(verdict.Reason, "limit 8h0m") {
		t.Fatalf("reason does not name the quiet time and the limit: %q", verdict.Reason)
	}
}

func TestEvaluateStagnationKeepsRunningUnderTheQuietLimit(t *testing.T) {
	now := at(0)
	last := at(7)
	policy := StagnationPolicy{Enabled: true, QuietMinutes: 8 * 60}
	if v := EvaluateStagnation(policy, StagnationSample{StartedAt: at(48), LastFindingAt: &last}, now); v.Stop {
		t.Fatalf("a task quiet for 7h was stopped by an 8h limit: %q", v.Reason)
	}
}

func TestEvaluateStagnationMeasuresFromTheStartWhenNothingWasFoundYet(t *testing.T) {
	now := at(0)
	policy := StagnationPolicy{Enabled: true, QuietMinutes: 3 * 60}
	if v := EvaluateStagnation(policy, StagnationSample{StartedAt: at(2)}, now); v.Stop {
		t.Fatalf("a 2h-old task with no finding was stopped by a 3h limit: %q", v.Reason)
	}
	verdict := EvaluateStagnation(policy, StagnationSample{StartedAt: at(4)}, now)
	if !verdict.Stop {
		t.Fatal("a 4h-old task with no finding was not stopped by a 3h limit")
	}
}

func TestEvaluateStagnationStopsOnInputTokensSpentSinceTheLastFinding(t *testing.T) {
	now := at(0)
	last := at(1)
	policy := StagnationPolicy{Enabled: true, MaxInputTokens: 500_000}
	verdict := EvaluateStagnation(policy, StagnationSample{
		StartedAt: at(10), LastFindingAt: &last, InputTokensSinceFinding: 1_200_000,
	}, now)
	if !verdict.Stop {
		t.Fatal("a task that spent 1.2M input tokens since its last finding was not stopped at a 500k limit")
	}
	if !strings.Contains(verdict.Reason, "1.2M input tokens") || !strings.Contains(verdict.Reason, "limit 500.0k") {
		t.Fatalf("reason does not name the spend and the limit: %q", verdict.Reason)
	}
	if v := EvaluateStagnation(policy, StagnationSample{StartedAt: at(10), LastFindingAt: &last, InputTokensSinceFinding: 400_000}, now); v.Stop {
		t.Fatalf("a task under its token limit was stopped: %q", v.Reason)
	}
}

func TestEvaluateStagnationIgnoresAClockThatHasNotMoved(t *testing.T) {
	now := at(0)
	policy := StagnationPolicy{Enabled: true, QuietMinutes: 60}
	if v := EvaluateStagnation(policy, StagnationSample{StartedAt: now.Add(time.Hour)}, now); v.Stop {
		t.Fatalf("a sample from the future stopped a task: %q", v.Reason)
	}
}

func TestNormalizeStagnationPolicyClampsItsThresholds(t *testing.T) {
	p := NormalizeStagnationPolicy(StagnationPolicy{Enabled: true, QuietMinutes: -5, MaxInputTokens: -1})
	if p.Enabled || p.QuietMinutes != 0 || p.MaxInputTokens != 0 {
		t.Fatalf("negative thresholds must clamp to zero and disable an empty policy: %+v", p)
	}
	p = NormalizeStagnationPolicy(StagnationPolicy{
		Enabled: true, QuietMinutes: MaxStagnationQuietMinutes + 1, MaxInputTokens: MaxStagnationInputTokens + 1,
	})
	if p.QuietMinutes != MaxStagnationQuietMinutes || p.MaxInputTokens != MaxStagnationInputTokens {
		t.Fatalf("thresholds above the cap were not clamped: %+v", p)
	}
}

// The policy round-trips through the task row and the stop is guarded, so a task
// that finished on its own is never relabelled as a stagnation stop.
func TestStagnationPolicyRoundTripAndGuardedStop(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTaskWithContext(context.Background(), "stagnation policy", "goal", TaskCreateOptions{
		StagnationPolicy: StagnationPolicy{Enabled: true, QuietMinutes: 120, MaxInputTokens: 250_000},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	stored, err := d.GetTask(task.ID)
	if err != nil || stored == nil {
		t.Fatalf("read back: %+v err=%v", stored, err)
	}
	if !stored.StagnationStop || stored.StagnationQuietMinutes != 120 || stored.StagnationMaxInputTokens != 250_000 {
		t.Fatalf("policy did not persist at creation: %+v", stored.StagnationPolicy())
	}

	updated, err := d.SetStagnationPolicy(task.ID, StagnationPolicy{Enabled: true, QuietMinutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	if updated == nil || updated.StagnationQuietMinutes != 30 || updated.StagnationMaxInputTokens != 0 {
		t.Fatalf("policy update did not persist: %+v", updated)
	}
	// An enabled policy with no threshold is stored as off, not as "stop now".
	cleared, err := d.SetStagnationPolicy(task.ID, StagnationPolicy{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if cleared == nil || cleared.StagnationStop {
		t.Fatalf("an enabled policy with no threshold must store as off: %+v", cleared)
	}

	sample, err := d.TaskStagnationSample(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sample.StartedAt.IsZero() {
		t.Fatal("the sample must carry the task's start")
	}
	if sample.LastFindingAt != nil {
		t.Fatalf("a task with no findings must report none, got %v", sample.LastFindingAt)
	}

	won, err := d.StopTaskForStagnation(task.ID)
	if err != nil || !won {
		t.Fatalf("the first stagnation stop must win: won=%v err=%v", won, err)
	}
	again, err := d.StopTaskForStagnation(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again {
		t.Fatal("a second stagnation stop must not win over the terminal state")
	}
	final, err := d.GetTask(task.ID)
	if err != nil || final == nil {
		t.Fatalf("read back: %+v err=%v", final, err)
	}
	if final.Status != "done" || final.StagnationStoppedAt == nil {
		t.Fatalf("stop did not record its status and time: %+v", final)
	}
	if changed, err := d.SetStagnationPolicy(task.ID, StagnationPolicy{Enabled: true, QuietMinutes: 10}); err != nil || changed != nil {
		t.Fatalf("a terminal task must not accept a policy change: %+v err=%v", changed, err)
	}
}
