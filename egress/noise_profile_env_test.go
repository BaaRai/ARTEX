package egress

import (
	"strings"
	"testing"
)

func TestValidateNoiseProfileEnvMatchesTheProfileThatIsUsed(t *testing.T) {
	for value, want := range map[string]struct {
		accepted bool
		profile  string
	}{
		"":           {true, "off"},
		"off":        {true, "off"},
		"quiet":      {true, "quiet"},
		" Balanced ": {true, "balanced"},
		"AGGRESSIVE": {true, "aggressive"},
		"quite":      {false, "off"},
		"slow":       {false, "off"},
		"1":          {false, "off"},
		"on":         {false, "off"},
	} {
		t.Run("ARTEX_NOISE_PROFILE="+value, func(t *testing.T) {
			t.Setenv("ARTEX_NOISE_PROFILE", value)
			t.Setenv("ARTEX_TARGET_USER_AGENT", "")
			if got := ProfileFromEnv().Name; got != want.profile {
				t.Fatalf("%q: profile in use = %q, want %q", value, got, want.profile)
			}
			err := ValidateNoiseProfileEnv()
			if (err == nil) != want.accepted {
				t.Fatalf("%q: accepted = %v, want %v (%v)", value, err == nil, want.accepted, err)
			}
			if err != nil && !strings.Contains(err.Error(), "write off, aggressive, balanced, quiet") {
				t.Fatalf("error %q does not list the profiles", err)
			}
		})
	}
}
