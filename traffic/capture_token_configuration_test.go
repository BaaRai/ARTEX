package traffic

import (
	"os"
	"strings"
	"testing"
)

func TestConfiguredCaptureTokenRequiresStrongExplicitSecret(t *testing.T) {
	secret := strings.Repeat("fixture-only_", 4)
	t.Setenv(ConfiguredCaptureTokenEnv, secret)
	got, err := configuredCaptureToken()
	if err != nil || got != secret {
		t.Fatalf("configuredCaptureToken() = %q, %v", got, err)
	}
	for _, invalid := range []string{"", "short", "contains:colon", "contains/slash", "has space", strings.Repeat("x", 129)} {
		t.Setenv(ConfiguredCaptureTokenEnv, invalid)
		if _, err := configuredCaptureToken(); err == nil {
			t.Fatalf("invalid configured token %q was accepted", invalid)
		} else if strings.Contains(err.Error(), invalid) && invalid != "" {
			t.Fatal("capture-token configuration error disclosed the supplied secret")
		}
	}
}

func TestCaptureTokenDefaultsToRandomWithoutConfiguration(t *testing.T) {
	t.Setenv(ConfiguredCaptureTokenEnv, "")
	if err := os.Unsetenv(ConfiguredCaptureTokenEnv); err != nil {
		t.Fatal(err)
	}
	first, err := configuredCaptureToken()
	if err != nil {
		t.Fatal(err)
	}
	second, err := configuredCaptureToken()
	if err != nil {
		t.Fatal(err)
	}
	if first == "" || second == "" || first == second {
		t.Fatal("unset capture-token configuration did not generate independent random secrets")
	}
}
