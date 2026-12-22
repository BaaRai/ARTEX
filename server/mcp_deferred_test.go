package server

import "testing"

// The eager-schema flag only lifts deferral for directly visible servers;
// skill-gated servers stay deferred until their skill loads (J3).
func TestMCPToolDeferred(t *testing.T) {
	for _, tc := range []struct {
		eager, gated, want bool
	}{
		{false, false, true}, // default: deferred, today's behaviour
		{true, false, false},
		{false, true, true},
		{true, true, true}, // gated always wins
	} {
		if got := mcpToolDeferred(tc.eager, tc.gated); got != tc.want {
			t.Errorf("mcpToolDeferred(eager=%v, gated=%v) = %v, want %v", tc.eager, tc.gated, got, tc.want)
		}
	}
}
