package guard

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// The block code must come from the decision origin, never from the prose:
// an explicit operator rule keeps TARGET_RULE_BLOCKED:, while a judge deny and
// an unreadable rule store are platform errors and carry [PLATFORM_BLOCK].
func TestDecisionBlockMessageMapsTheDecisionOrigin(t *testing.T) {
	cases := []struct {
		name     string
		dec      intercept.Decision
		wantCode string
		noCode   string
	}{
		{
			name:     "explicit operator rule",
			dec:      intercept.Decision{Action: "deny", RuleName: "no rm -rf", Message: "the operator rule forbids destructive commands"},
			wantCode: "TARGET_RULE_BLOCKED:",
			noCode:   "[PLATFORM_BLOCK]",
		},
		{
			name:     "rule store unreadable",
			dec:      intercept.Decision{Action: "deny", StoreFailure: true, Message: "the intercept rules could not be loaded"},
			wantCode: "[PLATFORM_BLOCK]",
			noCode:   "TARGET_RULE_BLOCKED:",
		},
		{
			name:     "fallback judge",
			dec:      intercept.Decision{Action: "deny", FromJudge: true, Message: "the judge refused this call"},
			wantCode: "[PLATFORM_BLOCK]",
			noCode:   "TARGET_RULE_BLOCKED:",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			msg := DecisionBlockMessage(c.dec)
			if !strings.Contains(msg, c.wantCode) {
				t.Errorf("block message = %q, want the %s code", msg, c.wantCode)
			}
			if strings.Contains(msg, c.noCode) {
				t.Errorf("block message = %q, must not carry the %s code", msg, c.noCode)
			}
			if !strings.Contains(msg, "[ARTEX platform control, not target defense]") {
				t.Errorf("block message = %q, want the platform banner first", msg)
			}
		})
	}
}
