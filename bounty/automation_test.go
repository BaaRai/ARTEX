package bounty

import "testing"

func TestAutomationPolicyDecisionFailsClosed(t *testing.T) {
	tests := []struct {
		name, policy string
		want         bool
	}{
		{name: "explicit automated scan permission", policy: "Automated scanners are permitted. Keep rates below 1 request per second.", want: true},
		{name: "manual only", policy: "Manual testing only. Automated scanning is prohibited.", want: false},
		{name: "ambiguous", policy: "Testing must be responsible and comply with applicable law.", want: false},
		{name: "prohibition overrides permission", policy: "Automated scanners are permitted for low volume. Do not use automated tools.", want: false},
		{name: "alternate prohibition wording", policy: "Automated tools are not allowed. Manual testing is required.", want: false},
		{name: "prohibition for a restricted category", policy: "Automated scanning is permitted for public endpoints. Automated testing is prohibited for authentication endpoints.", want: false},
		{name: "conditional permission requires review", policy: "Automated scanners are permitted only in staging.", want: false},
		{name: "marketing mention is not permission", policy: "We use automated scanners to protect our services.", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := AutomationAllowed(tt.policy)
			if got != tt.want {
				t.Fatalf("AutomationAllowed(%q) = %v, want %v", tt.policy, got, tt.want)
			}
		})
	}
}
