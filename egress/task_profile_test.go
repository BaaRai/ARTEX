package egress

import (
	"testing"

	"github.com/Autumn-27/artex/scenario"
)

// The scenario package orders profiles by strictness without importing
// egress; pin that ordering to the real RPS values here.
func TestStricterNoiseMatchesProfileRates(t *testing.T) {
	names := []string{"quiet", "balanced", "aggressive", "off"}
	for i, stricter := range names {
		for _, looser := range names[i+1:] {
			if got := scenario.StricterNoise(stricter, looser); got != stricter {
				t.Fatalf("StricterNoise(%q, %q) = %q, want %q", stricter, looser, got, stricter)
			}
			sp, _ := ProfileByName(stricter)
			lp, _ := ProfileByName(looser)
			if sp.RPS != 0 && lp.RPS != 0 && sp.RPS >= lp.RPS {
				t.Fatalf("%s RPS %v is not stricter than %s RPS %v", stricter, sp.RPS, looser, lp.RPS)
			}
		}
	}
}

func TestGovernorForTaskNoise(t *testing.T) {
	prev := CurrentProfile()
	t.Cleanup(func() { SetProfile(prev) })

	// Global off: a quiet preset task gets a quiet governor, a task without
	// a preset (or with an unknown one) gets Current() itself.
	SetProfile(Profile{Name: "off"})
	if g := GovernorForTaskNoise(""); g != Current() {
		t.Fatal("no preset must resolve to Current()")
	}
	if g := GovernorForTaskNoise("loud"); g != Current() {
		t.Fatal("unknown task noise must resolve to Current()")
	}
	quiet := GovernorForTaskNoise("quiet")
	if quiet == Current() || quiet.Profile().Name != "quiet" {
		t.Fatalf("quiet task under global off = %q, want its own quiet governor", quiet.Profile().Name)
	}
	if again := GovernorForTaskNoise("quiet"); again != quiet {
		t.Fatal("task governors must be shared per effective profile")
	}
	if p := EffectiveProfileForTask("quiet"); p.Name != "quiet" {
		t.Fatalf("EffectiveProfileForTask(quiet) = %q", p.Name)
	}
	if p := EffectiveProfileForTask(""); p.Name != "off" {
		t.Fatalf("EffectiveProfileForTask(\"\") = %q, want the global off", p.Name)
	}

	// Global quiet: a Lab (aggressive) preset can never loosen it.
	SetProfile(Profiles["quiet"])
	if g := GovernorForTaskNoise("aggressive"); g != Current() {
		t.Fatal("aggressive preset loosened the global quiet profile")
	}
	if p := EffectiveProfileForTask("aggressive"); p.Name != "quiet" {
		t.Fatalf("EffectiveProfileForTask(aggressive) under global quiet = %q", p.Name)
	}

	// Global balanced: a quiet preset tightens, an aggressive one does not loosen.
	SetProfile(Profiles["balanced"])
	if g := GovernorForTaskNoise("quiet"); g.Profile().Name != "quiet" {
		t.Fatalf("quiet task under global balanced = %q", g.Profile().Name)
	}
	if g := GovernorForTaskNoise("aggressive"); g != Current() {
		t.Fatal("aggressive preset loosened the global balanced profile")
	}
}
