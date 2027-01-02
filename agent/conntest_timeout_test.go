package agent

import (
	"testing"
	"time"
)

// TestConnTestTimeout verifies the connection-test budget follows the profile's
// own per-call stall budget (so a slow self-hosted model is not reported as a
// failure) while keeping a 30s floor for fast endpoints.
func TestConnTestTimeout(t *testing.T) {
	// Pin the env-derived defaults so the RequestTimeout==0 case is deterministic.
	t.Setenv("ARTEX_LLM_REQUEST_TIMEOUT", "")
	t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "")
	t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", "")

	for _, tc := range []struct {
		name    string
		reqTO   time.Duration
		want    time.Duration
	}{
		{
			name: "default stall timeouts give header+idle",
			want: DefaultLLMResponseHeaderTimeout + DefaultLLMStreamIdleTimeout, // 8m
		},
		{
			name:  "a small per-profile timeout is floored at 30s",
			reqTO: 2 * time.Second,
			want:  connTestMinTimeout,
		},
		{
			name:  "a large per-profile timeout widens the test budget",
			reqTO: 5 * time.Minute,
			want:  10 * time.Minute,
		},
		{
			name:  "a disabled (negative) timeout still keeps the 30s floor",
			reqTO: -1,
			want:  connTestMinTimeout,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := connTestTimeout(Config{RequestTimeout: tc.reqTO})
			if got != tc.want {
				t.Fatalf("connTestTimeout(reqTO=%s) = %s, want %s", tc.reqTO, got, tc.want)
			}
			if got < connTestMinTimeout {
				t.Fatalf("connTestTimeout(reqTO=%s) = %s, below the %s floor", tc.reqTO, got, connTestMinTimeout)
			}
		})
	}
}
