package agent

import (
	"strings"
	"testing"
)

func clearStrictModeEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"ARTEX_CAPABILITY_STRICT", "ARTEX_GATE_CONSTANT_STRICT", "ARTEX_CTF_STRICT"} {
		t.Setenv(name, "")
	}
	gateConstantStrictOverride.Store(0)
	capabilityStrictOverride.Store(0)
}

func TestValidateStrictModeEnvMatchesWhatTheGateConstantSwitchReads(t *testing.T) {
	var ts *ToolSet
	for _, name := range []string{"ARTEX_GATE_CONSTANT_STRICT", "ARTEX_CTF_STRICT"} {
		for value, want := range map[string]struct{ accepted, strict bool }{
			"":        {true, false},
			"1":       {true, true},
			"true":    {true, true},
			" ON ":    {true, true},
			"Yes":     {true, true},
			"0":       {true, false},
			"false":   {true, false},
			"off":     {true, false},
			"No":      {true, false},
			"enabled": {false, false},
			"strict":  {false, false},
			"y":       {false, false},
			"2":       {false, false},
			"ture":    {false, false},
		} {
			t.Run(name+"="+value, func(t *testing.T) {
				clearStrictModeEnv(t)
				t.Setenv(name, value)
				if got := ts.isGateConstantStrict(); got != want.strict {
					t.Fatalf("%s=%q: strict = %v, want %v", name, value, got, want.strict)
				}
				err := ValidateStrictModeEnv()
				if (err == nil) != want.accepted {
					t.Fatalf("%s=%q: accepted = %v, want %v (%v)", name, value, err == nil, want.accepted, err)
				}
				if err != nil && (!strings.Contains(err.Error(), name+"=") || !strings.Contains(err.Error(), "write 1, true, on or yes for on, or 0, false, off or no for off")) {
					t.Fatalf("error %q does not name %s and the values that are read", err, name)
				}
			})
		}
	}
}

func TestValidateStrictModeEnvMatchesWhatTheCapabilitySwitchReads(t *testing.T) {
	for value, want := range map[string]struct{ accepted, strict bool }{
		"":      {true, false},
		"1":     {true, true},
		"0":     {true, false},
		"false": {true, false},
		"off":   {true, false},
		"no":    {true, false},
		"true":  {false, false},
		"on":    {false, false},
		"yes":   {false, false},
		" 1":    {false, false},
		"2":     {false, false},
	} {
		t.Run("ARTEX_CAPABILITY_STRICT="+value, func(t *testing.T) {
			clearStrictModeEnv(t)
			t.Setenv("ARTEX_CAPABILITY_STRICT", value)
			if got := capabilityStrictEnabled(); got != want.strict {
				t.Fatalf("%q: strict = %v, want %v", value, got, want.strict)
			}
			err := ValidateStrictModeEnv()
			if (err == nil) != want.accepted {
				t.Fatalf("%q: accepted = %v, want %v (%v)", value, err == nil, want.accepted, err)
			}
			if err != nil && !strings.Contains(err.Error(), "only 1 does: write 1 for on, or 0 for off") {
				t.Fatalf("error %q does not say that only 1 turns the mode on", err)
			}
		})
	}
}

func TestValidateStrictModeEnvReportsEveryUnreadableSwitch(t *testing.T) {
	clearStrictModeEnv(t)
	t.Setenv("ARTEX_CAPABILITY_STRICT", "true")
	t.Setenv("ARTEX_GATE_CONSTANT_STRICT", "on")
	t.Setenv("ARTEX_CTF_STRICT", "enabled")
	err := ValidateStrictModeEnv()
	if err == nil {
		t.Fatal("two unreadable switches were accepted")
	}
	for _, name := range []string{"ARTEX_CAPABILITY_STRICT=", "ARTEX_CTF_STRICT="} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("error %q does not name %s", err, name)
		}
	}
	if strings.Contains(err.Error(), "ARTEX_GATE_CONSTANT_STRICT=") {
		t.Fatalf("error %q names a readable switch", err)
	}
}
