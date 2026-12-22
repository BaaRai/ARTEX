package agent

import (
	"strings"
	"testing"
)

// The worker prompt must say how to conclude blocked/incomplete work, or the
// planner loses the checkpoint and the revisit condition (B3).
func TestWorkerPromptSeedExplainsBlockedConclusion(t *testing.T) {
	seed := BuiltinPromptSeeds()["worker"]
	for _, want := range []string{`outcome="blocked"`, "checkpoint", "revisit_condition"} {
		if !strings.Contains(seed, want) {
			t.Fatalf("worker prompt seed missing %q", want)
		}
	}
}
