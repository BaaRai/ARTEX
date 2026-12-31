package intercept

import "testing"

func TestResolveBindingRejectsUnbalancedBrackets(t *testing.T) {
	for _, raw := range []string{"internal:443:[::1", "internal:443:::1]"} {
		if got, ok := resolveBinding(raw); ok {
			t.Fatalf("resolveBinding(%q) = (%v, true), want false", raw, got)
		}
	}
	if got, ok := resolveBinding("internal:443:[::1]"); !ok || got.Host != "internal" || got.Port != 443 {
		t.Fatalf("resolveBinding valid IPv6 got (%v, %v), want (internal:443, true)", got, ok)
	}
}
