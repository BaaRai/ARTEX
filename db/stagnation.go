package db

import (
	"fmt"
	"time"
)

// Stagnation stop (issue #2055). A task can keep running long after its last
// finding: one reported run spent 78 hours and about a million input tokens
// after its final finding. The timeout only knows wall clock, so a task can also
// be stopped on what it actually spends or on how long it has been quiet.
//
// It is off unless a task turns it on. The reporter's own follow-up measured
// runs that went quiet for 41 and 56 hours and then produced findings again, so
// a default would have cut work that was still paying off.

const (
	// EndReasonStagnation marks a task ended by its stagnation policy rather than
	// by finishing, failing or its wall-clock budget.
	EndReasonStagnation = "stagnation"

	// MaxStagnationQuietMinutes caps the quiet threshold at 30 days: anything
	// longer is the same as having no threshold at all.
	MaxStagnationQuietMinutes = 30 * 24 * 60
	// MaxStagnationInputTokens caps the token threshold at 100 billion input
	// tokens, well past any real task, so a typo cannot overflow the arithmetic.
	MaxStagnationInputTokens int64 = 100_000_000_000
)

// StagnationPolicy is one task's stagnation brake. Enabled with no threshold is
// not a policy: NormalizeStagnationPolicy turns it off so an enabled-but-empty
// row cannot stop a task on the first check.
type StagnationPolicy struct {
	Enabled        bool  `json:"enabled"`
	QuietMinutes   int   `json:"quiet_minutes"`
	MaxInputTokens int64 `json:"max_input_tokens"`
}

// NormalizeStagnationPolicy clamps a policy into the range the server accepts.
func NormalizeStagnationPolicy(policy StagnationPolicy) StagnationPolicy {
	if policy.QuietMinutes < 0 {
		policy.QuietMinutes = 0
	}
	if policy.QuietMinutes > MaxStagnationQuietMinutes {
		policy.QuietMinutes = MaxStagnationQuietMinutes
	}
	if policy.MaxInputTokens < 0 {
		policy.MaxInputTokens = 0
	}
	if policy.MaxInputTokens > MaxStagnationInputTokens {
		policy.MaxInputTokens = MaxStagnationInputTokens
	}
	if policy.QuietMinutes == 0 && policy.MaxInputTokens == 0 {
		policy.Enabled = false
	}
	return policy
}

// StagnationSample is what the policy is judged against: when the task started,
// when it last registered a finding (nil = none yet), and the input tokens spent
// since that finding.
type StagnationSample struct {
	StartedAt               time.Time
	LastFindingAt           *time.Time
	InputTokensSinceFinding int64
}

// StagnationVerdict is the policy's decision plus the sentence an operator reads
// when it fires. Reason is empty when Stop is false.
type StagnationVerdict struct {
	Stop   bool
	Reason string
}

// EvaluateStagnation decides whether a task should stop. It is pure so the
// thresholds can be tested without a task, a clock or a database.
func EvaluateStagnation(policy StagnationPolicy, sample StagnationSample, now time.Time) StagnationVerdict {
	policy = NormalizeStagnationPolicy(policy)
	if !policy.Enabled {
		return StagnationVerdict{}
	}
	// Quiet time is measured from the last finding, or from the start when the
	// task has not found anything yet.
	quietFrom := sample.StartedAt
	if sample.LastFindingAt != nil {
		quietFrom = *sample.LastFindingAt
	}
	if !now.After(quietFrom) {
		return StagnationVerdict{}
	}
	quiet := now.Sub(quietFrom)
	if policy.QuietMinutes > 0 && quiet >= time.Duration(policy.QuietMinutes)*time.Minute {
		return StagnationVerdict{
			Stop: true,
			Reason: fmt.Sprintf("no new finding for %s (limit %s)",
				roundDuration(quiet), time.Duration(policy.QuietMinutes)*time.Minute),
		}
	}
	if policy.MaxInputTokens > 0 && sample.InputTokensSinceFinding >= policy.MaxInputTokens {
		return StagnationVerdict{
			Stop: true,
			Reason: fmt.Sprintf("%s input tokens since the last finding (limit %s)",
				formatTokens(sample.InputTokensSinceFinding), formatTokens(policy.MaxInputTokens)),
		}
	}
	return StagnationVerdict{}
}

// roundDuration trims a duration to the unit an operator cares about.
func roundDuration(d time.Duration) time.Duration {
	switch {
	case d >= 24*time.Hour:
		return d.Round(time.Hour)
	case d >= time.Hour:
		return d.Round(time.Minute)
	default:
		return d.Round(time.Minute)
	}
}

// formatTokens renders a token count in the short form the rest of the UI uses.
func formatTokens(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.1fB", float64(n)/1_000_000_000)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}
