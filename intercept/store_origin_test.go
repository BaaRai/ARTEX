package intercept

import "testing"

// A rule-store failure is infrastructure, not an operator decision: the
// decision must carry StoreFailure so the guard can give it the platform
// block code instead of the operator-rule code (BaaRai review on #1692).
func TestStoreUnreadableDecisionMarksTheStoreFailure(t *testing.T) {
	dec := storeUnreadableDecision()
	if dec.Action != "deny" {
		t.Fatalf("store failure decision action = %q, want deny (fail closed)", dec.Action)
	}
	if !dec.StoreFailure {
		t.Fatal("a decision produced from an unreadable rule store must set StoreFailure")
	}
	if dec.FromJudge {
		t.Fatal("a store failure is not a judge decision")
	}
}

// An explicit operator rule denial stays a plain rule decision: no StoreFailure,
// no FromJudge, so the guard keeps the operator-rule block code on it.
func TestExplicitRuleDenyIsNotMarkedAsStoreOrJudge(t *testing.T) {
	dec := Decision{Action: "deny", RuleName: "no destructive command", Message: "the operator rule forbids it"}
	if dec.StoreFailure || dec.FromJudge {
		t.Fatal("an explicit operator deny rule is neither a store failure nor a judge decision")
	}
}
