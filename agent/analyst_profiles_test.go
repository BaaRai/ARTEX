package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAnalystProfilesCatalog(t *testing.T) {
	ps := AnalystProfiles()
	if len(ps) != 13 {
		t.Fatalf("expected 13 analyst profiles, got %d", len(ps))
	}
	seen := map[string]bool{}
	validClass := map[string]bool{
		db.ActivityPassive: true, db.ActivityActive: true, db.ActivityAuth: true, db.ActivityIntrusive: true,
	}
	for _, p := range ps {
		if p.Key == "" || p.Name == "" || p.Mission == "" || p.Phase == "" {
			t.Errorf("profile %q has empty required field", p.Key)
		}
		if seen[p.Key] {
			t.Errorf("duplicate profile key %q", p.Key)
		}
		seen[p.Key] = true
		if !validClass[p.ActivityCeiling] {
			t.Errorf("profile %q has invalid activity ceiling %q", p.Key, p.ActivityCeiling)
		}
		// No default persona may be intrusive — exploit is operator-gated.
		if p.ActivityCeiling == db.ActivityIntrusive {
			t.Errorf("profile %q must not default to intrusive", p.Key)
		}
	}
}

func TestAnalystProfileByKey(t *testing.T) {
	if _, ok := AnalystProfileByKey("coordinator"); !ok {
		t.Error("coordinator should exist")
	}
	if _, ok := AnalystProfileByKey("nope"); ok {
		t.Error("unknown key should not resolve")
	}
}

func TestAnalystProfilesForPhase(t *testing.T) {
	if got := AnalystProfilesForPhase(PhaseReporting); len(got) < 2 {
		t.Errorf("expected reporting-phase analysts, got %d", len(got))
	}
	if got := AnalystProfilesForPhase("no_such_phase"); len(got) != 0 {
		t.Errorf("unknown phase should be empty, got %d", len(got))
	}
}

func TestEffectiveActivityCeiling(t *testing.T) {
	cases := []struct {
		profile, auth, want string
	}{
		{db.ActivityActive, db.ActivityPassive, db.ActivityPassive}, // auth narrower wins
		{db.ActivityPassive, db.ActivityIntrusive, db.ActivityPassive},
		{db.ActivityAuth, db.ActivityActive, db.ActivityActive},
		{"", db.ActivityActive, db.ActivityActive},
		{db.ActivityActive, "", db.ActivityActive},
		{db.ActivityActive, db.ActivityActive, db.ActivityActive},
	}
	for _, c := range cases {
		if got := EffectiveActivityCeiling(c.profile, c.auth); got != c.want {
			t.Errorf("EffectiveActivityCeiling(%q,%q)=%q want %q", c.profile, c.auth, got, c.want)
		}
	}
}
