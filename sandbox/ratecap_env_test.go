package sandbox

import (
	"testing"
	"time"
)

func TestRateCapFromEnvOff(t *testing.T) {
	// No variables set: the cap is off and the proxy stays a passthrough.
	c, err := RateCapFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !c.Off() {
		t.Fatalf("cap %+v, want off", c)
	}
}

func TestRateCapFromEnvValid(t *testing.T) {
	t.Setenv(EnvRateRunRPS, "5")
	t.Setenv(EnvRateRunBurst, "10")
	t.Setenv(EnvRateHostRPS, "2")
	t.Setenv(EnvRateHostBurst, "4")
	t.Setenv(EnvRateMaxWait, "2s")
	c, err := RateCapFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.RunRPS != 5 || c.RunBurst != 10 || c.HostRPS != 2 || c.HostBurst != 4 || c.MaxWait != 2*time.Second {
		t.Fatalf("parsed %+v", c)
	}
	if c.Off() {
		t.Fatal("cap should be on")
	}
}

func TestRateCapFromEnvErrors(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"non-numeric rps", map[string]string{EnvRateRunRPS: "fast"}},
		{"bad duration", map[string]string{EnvRateRunRPS: "5", EnvRateRunBurst: "10", EnvRateMaxWait: "soon"}},
		{"burst below one", map[string]string{EnvRateRunRPS: "5", EnvRateRunBurst: "0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if _, err := RateCapFromEnv(); err == nil {
				t.Fatal("want an error, got nil")
			}
		})
	}
}
