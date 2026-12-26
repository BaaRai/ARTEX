// Package eval is a minimal, deterministic RSI regression harness. It exists to
// give Loop C (harness-on-the-harness work, see RSI.md) a guard that a change to
// the scoring logic does not quietly lower how often the system confirms the
// findings it should.
//
// The harness replays a fixed fixture set of already-dispositioned findings
// through the REAL triage classifier (db.FindingDisposition, the same function
// the lesson extractor uses) and computes a confirm-rate. There is no
// randomness and no clock: the same fixtures always yield the same rate, so the
// rate can be pinned as a baseline and any regression below it flagged.
package eval

import "github.com/Autumn-27/artex/db"

// Finding is one replay fixture: a stable id and the terminal triage status it
// was given. The harness never invents a status; it classifies the ones here
// through the production classifier.
type Finding struct {
	ID     int64
	Status string
}

// Rate is a confirm-rate expressed as an exact integer fraction so it can be
// asserted deterministically without floating-point comparison. Confirmed is
// the count of findings the real classifier put in DispositionConfirmed;
// Decided is confirmed plus dismissed (pending/undecided findings are excluded
// from the denominator, matching the lesson extractor, which writes nothing for
// them).
type Rate struct {
	Confirmed int
	Decided   int
}

// PerMille is the confirm-rate in parts per thousand, rounded to nearest, with
// an empty corpus (no decided findings) defined as 0. Integer math keeps it
// exact and reproducible across platforms.
func (r Rate) PerMille() int {
	if r.Decided == 0 {
		return 0
	}
	return (r.Confirmed*1000 + r.Decided/2) / r.Decided
}

// ConfirmRate replays the corpus through db.FindingDisposition and tallies the
// confirm-rate. This is the whole of the harness's scoring: it delegates the
// per-finding decision to the production classifier so the guard cannot drift
// from the behavior it guards.
func ConfirmRate(corpus []Finding) Rate {
	var r Rate
	for _, f := range corpus {
		switch db.FindingDisposition(f.Status) {
		case db.DispositionConfirmed:
			r.Confirmed++
			r.Decided++
		case db.DispositionDismissed:
			r.Decided++
		case db.DispositionPending:
			// Undecided: counts toward neither numerator nor denominator.
		}
	}
	return r
}

// Result is the harness verdict for one corpus against a pinned baseline.
type Result struct {
	PerMille      int
	BelowBaseline bool
}

// Harness holds the pinned baseline confirm-rate (parts per thousand) that a
// corpus must not fall below.
type Harness struct {
	BaselinePerMille int
}

// Check scores one corpus and flags it when its confirm-rate is strictly below
// the baseline. A corpus at or above baseline is not a regression.
func (h Harness) Check(corpus []Finding) Result {
	pm := ConfirmRate(corpus).PerMille()
	return Result{
		PerMille:      pm,
		BelowBaseline: pm < h.BaselinePerMille,
	}
}
