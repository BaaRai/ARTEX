package scenario

import (
	"errors"
	"testing"
)

func TestBuiltInsAreValidAndOrdered(t *testing.T) {
	all := All()
	if len(all) != 3 {
		t.Fatalf("All() = %d presets, want 3", len(all))
	}
	want := []string{Lab, Client, BugBounty}
	for i, p := range all {
		if p.Name != want[i] {
			t.Fatalf("All()[%d].Name = %q, want %q", i, p.Name, want[i])
		}
		if p.Label == "" || p.Description == "" {
			t.Fatalf("preset %q has empty label/description", p.Name)
		}
		if err := p.Bundle.Validate(); err != nil {
			t.Fatalf("preset %q bundle invalid: %v", p.Name, err)
		}
		// No built-in invents a cost cap: that stays the operator's env knob.
		if p.Bundle.BudgetTaskCostMicros != 0 || p.Bundle.BudgetIntentCostMicros != 0 {
			t.Fatalf("preset %q sets a cost cap", p.Name)
		}
	}
	// All returns a copy.
	all[0].Bundle.Turbo = false
	if !presets[0].Bundle.Turbo {
		t.Fatal("All() exposed the shared definitions")
	}
}

func TestPresetShape(t *testing.T) {
	lab, _ := ByName("lab")
	if lab.Bundle.NoiseProfile != "aggressive" || !lab.Bundle.Turbo || lab.Bundle.TimeoutSeconds != 0 {
		t.Fatalf("lab bundle = %+v", lab.Bundle)
	}
	for _, name := range []string{Client, BugBounty} {
		p, _ := ByName(name)
		if p.Bundle.NoiseProfile != "quiet" || p.Bundle.Turbo {
			t.Fatalf("%s bundle = %+v, want quiet + approvals waiting", name, p.Bundle)
		}
		if p.Bundle.TimeoutSeconds <= 0 || p.Bundle.BudgetTaskTokens <= 0 {
			t.Fatalf("%s bundle = %+v, want bounded time and tokens", name, p.Bundle)
		}
	}
	client, _ := ByName(Client)
	bounty, _ := ByName(BugBounty)
	if bounty.Bundle.BudgetTaskTokens >= client.Bundle.BudgetTaskTokens ||
		bounty.Bundle.TimeoutSeconds >= client.Bundle.TimeoutSeconds {
		t.Fatal("bug bounty must be more conservative than client")
	}
	if lab.Bundle.BudgetTaskTokens <= client.Bundle.BudgetTaskTokens {
		t.Fatal("lab must be more generous than client")
	}
}

func TestResolveNoPreset(t *testing.T) {
	for _, name := range []string{"", "  "} {
		preset, bundle, customized, err := Resolve(name, Overrides{})
		if err != nil || customized || preset.Name != "" || bundle != (Bundle{}) {
			t.Fatalf("Resolve(%q) = %+v %+v %v %v, want no preset", name, preset, bundle, customized, err)
		}
	}
}

func TestResolveUnknown(t *testing.T) {
	if _, _, _, err := Resolve("internal", Overrides{}); !errors.Is(err, ErrUnknownPreset) {
		t.Fatalf("Resolve(internal) err = %v, want ErrUnknownPreset", err)
	}
	if _, ok := ByName(""); ok {
		t.Fatal(`ByName("") accepted`)
	}
}

func TestResolveOverridesAndCustomized(t *testing.T) {
	preset, bundle, customized, err := Resolve(" CLIENT ", Overrides{})
	if err != nil || customized || bundle != preset.Bundle {
		t.Fatalf("plain resolve = %+v customized=%v err=%v", bundle, customized, err)
	}
	if got := preset.DisplayLabel(bundle); got != "Client engagement" {
		t.Fatalf("DisplayLabel = %q", got)
	}

	turbo := true
	_, bundle, customized, err = Resolve(Client, Overrides{Turbo: &turbo})
	if err != nil || !customized || !bundle.Turbo {
		t.Fatalf("turbo override = %+v customized=%v err=%v", bundle, customized, err)
	}
	if got := preset.DisplayLabel(bundle); got != "Client engagement (customized)" {
		t.Fatalf("DisplayLabel customized = %q", got)
	}

	// An override equal to the preset value is not a customization.
	noise := "quiet"
	_, _, customized, err = Resolve(Client, Overrides{NoiseProfile: &noise})
	if err != nil || customized {
		t.Fatalf("equal override customized=%v err=%v", customized, err)
	}

	// Explicit zero timeout (no limit) is expressible and customized.
	zero := 0
	_, bundle, customized, err = Resolve(BugBounty, Overrides{TimeoutSeconds: &zero})
	if err != nil || !customized || bundle.TimeoutSeconds != 0 {
		t.Fatalf("zero timeout override = %+v customized=%v err=%v", bundle, customized, err)
	}
}

func TestResolveRejectsInvalidOverrides(t *testing.T) {
	loud := "loud"
	if _, _, _, err := Resolve(Lab, Overrides{NoiseProfile: &loud}); err == nil {
		t.Fatal("invalid noise profile accepted")
	}
	neg := int64(-1)
	if _, _, _, err := Resolve(Lab, Overrides{BudgetTaskTokens: &neg}); err == nil {
		t.Fatal("negative budget accepted")
	}
	negTimeout := -5
	if _, _, _, err := Resolve(Lab, Overrides{TimeoutSeconds: &negTimeout}); err == nil {
		t.Fatal("negative timeout accepted")
	}
}

func TestStricterNoise(t *testing.T) {
	cases := []struct{ a, b, want string }{
		{"quiet", "aggressive", "quiet"},
		{"aggressive", "quiet", "quiet"},
		{"balanced", "quiet", "quiet"},
		{"off", "balanced", "balanced"},
		{"off", "off", "off"},
		{"", "quiet", "quiet"}, // no preset: global wins exactly
		{"quiet", "", "quiet"}, // preset tightens an unset global
		{"", "", "off"},        // both unset: the global default
		{"loud", "quiet", "quiet"},
		{"loud", "", "off"},
		{" QUIET ", "balanced", "quiet"},
	}
	for _, c := range cases {
		if got := StricterNoise(c.a, c.b); got != c.want {
			t.Errorf("StricterNoise(%q, %q) = %q, want %q", c.a, c.b, got, c.want)
		}
	}
}
