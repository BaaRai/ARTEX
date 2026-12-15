package benchmarks

import (
	"math"
	"testing"
)

func almost(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestScore(t *testing.T) {
	base := Baseline{Fixture: "juice-shop", Expected: []string{"sqli-login", "xss-search", "idor-basket", "sqli-login"}}
	produced := []string{"sqli-login", "xss-search", "noisy-fp", "noisy-fp"}

	m := Score(base, produced)
	// expected unique: sqli-login, xss-search, idor-basket
	// produced unique: sqli-login(TP), xss-search(TP), noisy-fp(FP)
	// missed: idor-basket (FN)
	if m.TruePositives != 2 || m.FalsePositives != 1 || m.FalseNegatives != 1 {
		t.Fatalf("confusion wrong: %+v", m.Confusion)
	}
	if !almost(m.Precision, 2.0/3.0) {
		t.Errorf("precision=%v want 0.667", m.Precision)
	}
	if !almost(m.Recall, 2.0/3.0) {
		t.Errorf("recall=%v want 0.667", m.Recall)
	}
	if !almost(m.F1, 2.0/3.0) {
		t.Errorf("f1=%v want 0.667", m.F1)
	}
}

func TestScoreEmpty(t *testing.T) {
	m := Score(Baseline{Expected: nil}, nil)
	if m.Precision != 0 || m.Recall != 0 || m.F1 != 0 {
		t.Fatalf("empty should be all-zero, got %+v", m)
	}
}

func TestScorePerfect(t *testing.T) {
	base := Baseline{Expected: []string{"a", "b"}}
	m := Score(base, []string{"a", "b"})
	if !almost(m.Precision, 1) || !almost(m.Recall, 1) || !almost(m.F1, 1) {
		t.Fatalf("perfect run should be 1.0, got %+v", m)
	}
}

func TestMissed(t *testing.T) {
	base := Baseline{Expected: []string{"a", "b", "c"}}
	got := Missed(base, []string{"b"})
	if len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Fatalf("missed=%v want [a c]", got)
	}
}

func TestFixturesAreLocalOnly(t *testing.T) {
	fs := Fixtures()
	if len(fs) < 4 {
		t.Fatalf("expected the benchmark fixtures, got %d", len(fs))
	}
	for _, f := range fs {
		if !f.LocalOnly {
			t.Errorf("fixture %q must be local-only (benchmarks never target hosted sites)", f.Key)
		}
		if f.Key == "" || f.Name == "" || f.RepoURL == "" {
			t.Errorf("fixture %q missing a field", f.Key)
		}
	}
	if _, ok := FixtureByKey("juice-shop"); !ok {
		t.Error("juice-shop fixture should exist")
	}
	if _, ok := FixtureByKey("nope"); ok {
		t.Error("unknown fixture should not resolve")
	}
}
