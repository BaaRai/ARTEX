package intercept

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A deny refusal names the matched text, but a value restored into the input
// for matching (a stored secret) must not be quoted back: the refusal is the
// audit reason and the block output. Matching still runs on the full input,
// and a non-secret match still names the matched text.
func TestMatchRedactingMasksStoredSecret(t *testing.T) {
	t.Parallel()
	const secret = "Bearer STORED_SECRET_VALUE"
	input := []byte(`{"headers":{"Authorization":"` + secret + `"},"url":"https://api.example.com/destroy"}`)

	cases := []struct {
		name    string
		pattern string
		want    string
		absent  string
	}{
		{"whole secret", "STORED_SECRET_VALUE", "__masked__", "STORED_SECRET_VALUE"},
		{"fragment of the secret", "STORED_SECRET", "__masked__", "STORED_SECRET"},
		{"non-secret text", "/destroy", `(matched "/destroy")`, "STORED_SECRET_VALUE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ic := New(nil)
			ic.SetRulesForTest([]db.InterceptRule{{
				ID: 1, Name: "operator deny", Enabled: true, Priority: 100,
				MatchTarget: "tool_input", MatchType: "string", Pattern: tc.pattern,
				Action: "deny", Message: "operator rule forbids this",
			}})
			dec, matched := ic.MatchRedacting("custom_tool", input, []string{secret})
			if !matched || dec.Action != "deny" {
				t.Fatalf("matched=%v dec=%+v, want a deny on the unmasked input", matched, dec)
			}
			if strings.Contains(dec.Message, tc.absent) {
				t.Errorf("refusal leaked %q: %q", tc.absent, dec.Message)
			}
			if !strings.Contains(dec.Message, tc.want) {
				t.Errorf("refusal %q does not contain %q", dec.Message, tc.want)
			}
		})
	}
}
