package agent

import "strings"
import "testing"

// The operator-handoff discipline must stay in the executor agents' default
// seeds: environmental failures stop the retry loop and are recorded as a
// fact, never offloaded to the operator as a command to run.
func TestPromptSeedsCarryOperatorHandoff(t *testing.T) {
	t.Parallel()
	for name, tmpl := range BuiltinPromptSeeds() {
		switch name {
		case "worker", "pentest":
			for _, marker := range []string{
				"Operator handoff on environmental blocks",
				"Never ask the operator to run terminal/curl/pip commands",
				"never batch",
			} {
				if !strings.Contains(tmpl, marker) {
					t.Errorf("%s seed missing operator-handoff marker %q", name, marker)
				}
			}
		}
	}
}
