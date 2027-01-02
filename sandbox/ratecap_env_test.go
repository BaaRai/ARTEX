package sandbox

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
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

func TestRateCapEnvPairsRoundTrip(t *testing.T) {
	// What the runner renders into the proxy environment is what the proxy reads
	// back: the two sides share one contract.
	want := ratecap.RateCap{RunRPS: 5, RunBurst: 10, HostRPS: 2, HostBurst: 4, MaxWait: 2 * time.Second}
	for _, kv := range RateCapEnvPairs(want) {
		t.Setenv(kv[0], kv[1])
	}
	got, err := RateCapFromEnv()
	if err != nil {
		t.Fatalf("round trip parse: %v", err)
	}
	if got != want {
		t.Fatalf("round trip: got %+v, want %+v", got, want)
	}
}

func TestRateCapEnvPairsOffRendersNothing(t *testing.T) {
	if pairs := RateCapEnvPairs(ratecap.RateCap{}); pairs != nil {
		t.Fatalf("off cap rendered %v, want nothing", pairs)
	}
}

func TestValidateExecRequestRateCap(t *testing.T) {
	base := func() *ExecRequest { return &ExecRequest{Argv: []string{"true"}} }

	// Nil cap is fine.
	if err := ValidateExecRequest(base()); err != nil {
		t.Fatalf("nil cap rejected: %v", err)
	}
	// A valid cap is fine.
	ok := base()
	ok.RateCap = &ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	if err := ValidateExecRequest(ok); err != nil {
		t.Fatalf("valid cap rejected: %v", err)
	}
	// An invalid cap is refused at the door, not left to stop the proxy later.
	bad := base()
	bad.RateCap = &ratecap.RateCap{RunRPS: 5, RunBurst: 0}
	if err := ValidateExecRequest(bad); err == nil {
		t.Fatal("invalid cap accepted, want a bad-request error")
	}
}

func TestMutationCapFromEnvRoundTrip(t *testing.T) {
	want := ratecap.MutationCap{Window: time.Minute, Max: 5, Pause: 10 * time.Minute}
	for _, kv := range MutationCapEnvPairs(want) {
		t.Setenv(kv[0], kv[1])
	}
	got, err := MutationCapFromEnv()
	if err != nil {
		t.Fatalf("round trip parse: %v", err)
	}
	if got != want {
		t.Fatalf("round trip: got %+v, want %+v", got, want)
	}
}

func TestMutationCapFromEnvOffAndErrors(t *testing.T) {
	c, err := MutationCapFromEnv()
	if err != nil || !c.Off() {
		t.Fatalf("unset: cap %+v err %v, want off and no error", c, err)
	}
	// A half-set cap (window and pause but no count) is an error.
	t.Setenv(EnvMutationWindow, "1m")
	t.Setenv(EnvMutationPause, "5m")
	if _, err := MutationCapFromEnv(); err == nil {
		t.Fatal("window+pause with no max: want an error")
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
