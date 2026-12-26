package eval

import "testing"

// Fixture corpora are deterministic: fixed ids and statuses, no clock, no rand.
// Each status is one the production classifier (db.FindingDisposition) groups.
var (
	// baseline: 4 confirmed, 1 dismissed, 2 undecided -> 4/5 decided = 800 permille.
	baselineCorpus = []Finding{
		{ID: 1, Status: "confirmed"},
		{ID: 2, Status: "resolved"},
		{ID: 3, Status: "fixed"},
		{ID: 4, Status: "confirmed"},
		{ID: 5, Status: "false_positive"},
		{ID: 6, Status: "pending"},
		{ID: 7, Status: "in_progress"},
	}
	// regressed: 2 confirmed, 3 dismissed -> 2/5 decided = 400 permille (below baseline).
	regressedCorpus = []Finding{
		{ID: 1, Status: "confirmed"},
		{ID: 2, Status: "resolved"},
		{ID: 3, Status: "false_positive"},
		{ID: 4, Status: "duplicate"},
		{ID: 5, Status: "ignored"},
	}
	// atBaselineCorpus: positive twin of regressedCorpus. Different findings,
	// same 4/5 = 800 permille as the baseline, so NOT a regression.
	atBaselineCorpus = []Finding{
		{ID: 1, Status: "fixed"},
		{ID: 2, Status: "confirmed"},
		{ID: 3, Status: "resolved"},
		{ID: 4, Status: "fixed"},
		{ID: 5, Status: "risk_accepted"},
	}
	// aboveBaselineCorpus: 3 confirmed, 0 dismissed -> 1000 permille.
	aboveBaselineCorpus = []Finding{
		{ID: 1, Status: "confirmed"},
		{ID: 2, Status: "confirmed"},
		{ID: 3, Status: "confirmed"},
	}
	// pendingExcludedCorpus: 1 confirmed + 4 undecided. If pending leaked into
	// the denominator the rate would be 200; the real rate is 1000.
	pendingExcludedCorpus = []Finding{
		{ID: 1, Status: "confirmed"},
		{ID: 2, Status: "pending"},
		{ID: 3, Status: "in_progress"},
		{ID: 4, Status: "pending"},
		{ID: 5, Status: "triage_in_flight"}, // unknown status -> undecided
	}
)

func TestConfirmRate(t *testing.T) {
	tests := []struct {
		name          string
		corpus        []Finding
		wantConfirmed int
		wantDecided   int
		wantPerMille  int
	}{
		{"baseline", baselineCorpus, 4, 5, 800},
		{"regressed", regressedCorpus, 2, 5, 400},
		{"at_baseline_twin", atBaselineCorpus, 4, 5, 800},
		{"above_baseline", aboveBaselineCorpus, 3, 3, 1000},
		{"pending_excluded_from_denominator", pendingExcludedCorpus, 1, 1, 1000},
		{"empty", nil, 0, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ConfirmRate(tt.corpus)
			if got.Confirmed != tt.wantConfirmed {
				t.Fatalf("%s: Confirmed = %d, want %d", tt.name, got.Confirmed, tt.wantConfirmed)
			}
			if got.Decided != tt.wantDecided {
				t.Fatalf("%s: Decided = %d, want %d", tt.name, got.Decided, tt.wantDecided)
			}
			if pm := got.PerMille(); pm != tt.wantPerMille {
				t.Fatalf("%s: PerMille = %d, want %d", tt.name, pm, tt.wantPerMille)
			}
		})
	}
}

// TestHarnessCheck is the regression guard. The negative case (regressedCorpus,
// expected BelowBaseline=true) has its positive twin in the same test
// (atBaselineCorpus, expected BelowBaseline=false): a corpus whose confirm-rate
// equals the baseline must be kept, only one strictly below is flagged.
func TestHarnessCheck(t *testing.T) {
	h := Harness{BaselinePerMille: 800}

	tests := []struct {
		name         string
		corpus       []Finding
		wantPerMille int
		wantBelow    bool
	}{
		{"baseline_not_flagged", baselineCorpus, 800, false},
		{"regressed_flagged", regressedCorpus, 400, true},              // negative
		{"at_baseline_twin_not_flagged", atBaselineCorpus, 800, false}, // positive twin
		{"above_baseline_not_flagged", aboveBaselineCorpus, 1000, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := h.Check(tt.corpus)
			if got.PerMille != tt.wantPerMille {
				t.Fatalf("%s: PerMille = %d, want %d", tt.name, got.PerMille, tt.wantPerMille)
			}
			if got.BelowBaseline != tt.wantBelow {
				t.Fatalf("%s: BelowBaseline = %v, want %v (rate %d vs baseline %d)",
					tt.name, got.BelowBaseline, tt.wantBelow, got.PerMille, h.BaselinePerMille)
			}
		})
	}
}
