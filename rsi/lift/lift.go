// Package lift measures whether injecting RSI lessons changes task outcomes,
// by holding a deterministic fraction of inject-mode tasks out of injection and
// comparing the two arms' confirm-rates. Like rsi/eval it is deterministic: no
// clock and no randomness, so the same inputs always yield the same arm and the
// same lift. The outcome scoring is delegated to the production classifier
// (through rsi/eval.ConfirmRate -> db.FindingDisposition) so the measurement
// cannot drift from the behavior it measures.
package lift

import (
	"hash/fnv"
	"strconv"

	"github.com/Autumn-27/artex/rsi/eval"
)

// Arm names the experiment arm a task is in.
const (
	ArmInject  = "inject"  // lessons were injected (the treatment)
	ArmHoldout = "holdout" // lessons were selected+logged but NOT injected (control)
)

// Arm assigns a task to the holdout (control) or inject (treatment) arm from a
// stable hash of its id, given a holdout rate in parts per thousand. The
// mapping is total and deterministic:
//
//	holdoutPerMille <= 0   -> always ArmInject   (feature off; no task is held out)
//	holdoutPerMille >= 1000 -> always ArmHoldout (every task held out)
//	otherwise              -> ArmHoldout when hash(id) mod 1000 < holdoutPerMille
//
// A given id always lands in the same arm for a given rate, so an id cannot
// drift between arms across selections. The default rate is 0, so with the
// feature off Arm is the identity on inject mode: every task injects, exactly as
// before this package existed.
func Arm(taskID int64, holdoutPerMille int) string {
	if holdoutPerMille <= 0 {
		return ArmInject
	}
	if holdoutPerMille >= 1000 {
		return ArmHoldout
	}
	h := fnv.New32a()
	// FormatInt is a stable, platform-independent encoding of the id.
	_, _ = h.Write([]byte(strconv.FormatInt(taskID, 10)))
	if int(h.Sum32()%1000) < holdoutPerMille {
		return ArmHoldout
	}
	return ArmInject
}

// ArmFinding is one dispositioned finding tagged with the arm its task was in.
// Status is the finding's raw triage status; it is classified through the
// production classifier at measure time, never pre-judged here.
type ArmFinding struct {
	Arm    string
	Status string
}

// Lift is the measured outcome of one corpus: the confirm-rate of each arm and
// the count of decided-or-pending findings that fed it. Rates are exact integer
// fractions (rsi/eval.Rate) so the delta is reproducible without floating point.
type Lift struct {
	Inject   eval.Rate
	Holdout  eval.Rate
	InjectN  int // findings assigned to the inject arm (any status)
	HoldoutN int // findings assigned to the holdout arm (any status)
}

// DeltaPerMille is the confirm-rate lift of injection over holdout, in parts per
// thousand (inject minus holdout). Positive means injected lessons coincided
// with a higher confirm-rate than the held-out control. An empty arm scores 0
// (eval.Rate.PerMille), so a one-armed corpus yields the present arm's rate as
// the delta's sole contributor rather than a divide-by-zero.
func (l Lift) DeltaPerMille() int {
	return l.Inject.PerMille() - l.Holdout.PerMille()
}

// Measure splits the corpus by arm and scores each arm's confirm-rate through
// the production classifier (eval.ConfirmRate). Findings whose Arm is neither
// ArmInject nor ArmHoldout are ignored (they belong to no experiment arm).
func Measure(corpus []ArmFinding) Lift {
	var inj, hold []eval.Finding
	for _, f := range corpus {
		switch f.Arm {
		case ArmInject:
			inj = append(inj, eval.Finding{Status: f.Status})
		case ArmHoldout:
			hold = append(hold, eval.Finding{Status: f.Status})
		}
	}
	return Lift{
		Inject:   eval.ConfirmRate(inj),
		Holdout:  eval.ConfirmRate(hold),
		InjectN:  len(inj),
		HoldoutN: len(hold),
	}
}
