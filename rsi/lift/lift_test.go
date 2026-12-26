package lift

import "testing"

// A fixed, representative id set used across the arm-assignment tests. Concrete
// ids (not a range built from a loop var alone) so a reader sees exactly what is
// covered, including a negative and a large id.
var armIDs = []int64{1, 2, 3, 7, 42, 99, 100, 255, 1000, 123456, 987654321, -5}

// Holdout rate 0 (the default; ARTEX_RSI_LESSONS_HOLDOUT unset) must leave every
// task in the inject arm: with the feature off, inject mode behaves exactly as
// before this package existed. This is the no-op guarantee.
func TestArmZeroRateAlwaysInject(t *testing.T) {
	for _, id := range armIDs {
		if got := Arm(id, 0); got != ArmInject {
			t.Fatalf("Arm(%d, 0) = %q, want %q", id, got, ArmInject)
		}
	}
	// Negative rates are treated as 0, not as some fraction.
	for _, id := range armIDs {
		if got := Arm(id, -250); got != ArmInject {
			t.Fatalf("Arm(%d, -250) = %q, want %q", id, got, ArmInject)
		}
	}
}

// The positive twin of the zero-rate test: rate 1000 (and above) holds every
// task out.
func TestArmFullRateAlwaysHoldout(t *testing.T) {
	for _, id := range armIDs {
		if got := Arm(id, 1000); got != ArmHoldout {
			t.Fatalf("Arm(%d, 1000) = %q, want %q", id, got, ArmHoldout)
		}
		if got := Arm(id, 5000); got != ArmHoldout { // clamped above 1000
			t.Fatalf("Arm(%d, 5000) = %q, want %q", id, got, ArmHoldout)
		}
	}
}

// A task's arm is stable: the same id and rate always give the same arm, so a
// task cannot drift between arms across selections.
func TestArmDeterministic(t *testing.T) {
	for _, id := range armIDs {
		first := Arm(id, 500)
		for i := 0; i < 5; i++ {
			if got := Arm(id, 500); got != first {
				t.Fatalf("Arm(%d, 500) not stable: %q then %q", id, first, got)
			}
		}
	}
}

// Assignment is monotonic in the holdout rate: once an id is held out at some
// rate, it stays held out at every higher rate (the threshold only widens). An
// id never moves holdout -> inject as the rate rises. This pins the direction of
// the mapping exactly without restating the hash.
func TestArmMonotonicInRate(t *testing.T) {
	for _, id := range armIDs {
		heldFrom := 1001 // the lowest rate at which this id is held out (none yet)
		for r := 0; r <= 1000; r++ {
			if Arm(id, r) == ArmHoldout {
				heldFrom = r
				break
			}
		}
		for r := heldFrom; r <= 1000; r++ {
			if Arm(id, r) != ArmHoldout {
				t.Fatalf("Arm(%d,%d) = inject after being held out at rate %d: not monotonic", id, r, heldFrom)
			}
		}
	}
}

// Measure computes each arm's confirm-rate through the production classifier and
// the exact perMille delta. Statuses are the real triage values
// db.FindingDisposition classifies: "confirmed" is decided+confirmed,
// "false_positive" is decided+dismissed, "pending" is undecided (excluded from
// the denominator, counted in N).
func TestMeasureExactLift(t *testing.T) {
	corpus := []ArmFinding{
		{ArmInject, "confirmed"}, {ArmInject, "confirmed"}, {ArmInject, "confirmed"}, {ArmInject, "false_positive"},
		{ArmHoldout, "confirmed"}, {ArmHoldout, "false_positive"}, {ArmHoldout, "false_positive"}, {ArmHoldout, "false_positive"},
	}
	l := Measure(corpus)
	if l.InjectN != 4 || l.HoldoutN != 4 {
		t.Fatalf("arm sizes = inject %d holdout %d, want 4 and 4", l.InjectN, l.HoldoutN)
	}
	if got := l.Inject.PerMille(); got != 750 {
		t.Fatalf("inject perMille = %d, want 750", got)
	}
	if got := l.Holdout.PerMille(); got != 250 {
		t.Fatalf("holdout perMille = %d, want 250", got)
	}
	if got := l.DeltaPerMille(); got != 500 {
		t.Fatalf("delta perMille = %d, want 500", got)
	}
}

// Positive twin of the lift test: swapping the arms flips the delta's sign
// exactly, proving the delta is inject-minus-holdout and not its magnitude.
func TestMeasureLiftSignFlips(t *testing.T) {
	corpus := []ArmFinding{
		{ArmHoldout, "confirmed"}, {ArmHoldout, "confirmed"}, {ArmHoldout, "confirmed"}, {ArmHoldout, "false_positive"},
		{ArmInject, "confirmed"}, {ArmInject, "false_positive"}, {ArmInject, "false_positive"}, {ArmInject, "false_positive"},
	}
	if got := Measure(corpus).DeltaPerMille(); got != -500 {
		t.Fatalf("delta perMille = %d, want -500", got)
	}
}

// An empty arm scores 0 perMille, so a one-armed corpus does not divide by zero;
// the delta is then the present arm's rate (here the inject arm's 750).
func TestMeasureEmptyHoldoutArm(t *testing.T) {
	corpus := []ArmFinding{
		{ArmInject, "confirmed"}, {ArmInject, "confirmed"}, {ArmInject, "confirmed"}, {ArmInject, "false_positive"},
	}
	l := Measure(corpus)
	if l.HoldoutN != 0 {
		t.Fatalf("holdout N = %d, want 0", l.HoldoutN)
	}
	if got := l.Holdout.PerMille(); got != 0 {
		t.Fatalf("empty holdout perMille = %d, want 0", got)
	}
	if got := l.DeltaPerMille(); got != 750 {
		t.Fatalf("one-armed delta = %d, want 750", got)
	}
}

// Pending findings are counted in N but excluded from the confirm-rate
// denominator, so adding one to the inject arm raises InjectN without moving the
// rate. This pins the pending-exclusion exactly.
func TestMeasurePendingExcludedFromRate(t *testing.T) {
	base := []ArmFinding{
		{ArmInject, "confirmed"}, {ArmInject, "confirmed"}, {ArmInject, "confirmed"}, {ArmInject, "false_positive"},
	}
	withPending := append(append([]ArmFinding{}, base...), ArmFinding{ArmInject, "pending"})
	l := Measure(withPending)
	if l.InjectN != 5 {
		t.Fatalf("inject N = %d, want 5 (pending counted in N)", l.InjectN)
	}
	if got := l.Inject.PerMille(); got != 750 {
		t.Fatalf("inject perMille = %d, want 750 (pending excluded from denominator)", got)
	}
}

// Findings in neither arm are ignored entirely (they belong to no experiment).
func TestMeasureIgnoresUnknownArm(t *testing.T) {
	corpus := []ArmFinding{
		{ArmInject, "confirmed"},
		{"", "confirmed"},
		{"other", "false_positive"},
	}
	l := Measure(corpus)
	if l.InjectN != 1 || l.HoldoutN != 0 {
		t.Fatalf("arm sizes = inject %d holdout %d, want 1 and 0 (unknown arms ignored)", l.InjectN, l.HoldoutN)
	}
}
