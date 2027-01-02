package agent

import (
	"testing"
	"time"
)

// TestDefaultSettlementGrace covers the planner wrap-up backstop budget: it must
// cover one full slow model call (header wait + stalled stream), never shrink
// below the historical 2m floor, and track the configured stall timeouts.
func TestDefaultSettlementGrace(t *testing.T) {
	for _, tc := range []struct {
		name         string
		header, idle string
		want         time.Duration
	}{
		{
			name: "defaults cover a full slow call (5m header + 3m idle)",
			want: DefaultLLMResponseHeaderTimeout + DefaultLLMStreamIdleTimeout,
		},
		{
			name:   "tiny stall timeouts are floored at 2m",
			header: "10s", idle: "10s",
			want: 2 * time.Minute,
		},
		{
			name:   "large stall timeouts are summed",
			header: "8m", idle: "6m",
			want: 14 * time.Minute,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_LLM_REQUEST_TIMEOUT", "")
			t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", tc.header)
			t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", tc.idle)
			if got := defaultSettlementGrace(); got != tc.want {
				t.Fatalf("defaultSettlementGrace() = %s, want %s", got, tc.want)
			}
			if got := defaultSettlementGrace(); got < 2*time.Minute {
				t.Fatalf("defaultSettlementGrace() = %s, below the 2m floor", got)
			}
		})
	}
}

// TestRequestTimeoutOverrideDrivesSettlementGrace confirms the single-knob
// ARTEX_LLM_REQUEST_TIMEOUT, which replaces both stall timers, also widens the
// wrap-up grace (so a profile that raises its request timeout for a slow local
// model does not then lose wrap-up to the backstop).
func TestRequestTimeoutOverrideDrivesSettlementGrace(t *testing.T) {
	t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "")
	t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", "")
	t.Setenv("ARTEX_LLM_REQUEST_TIMEOUT", "7m")
	if got, want := defaultSettlementGrace(), 14*time.Minute; got != want {
		t.Fatalf("defaultSettlementGrace() with request-timeout override = %s, want %s", got, want)
	}
}
