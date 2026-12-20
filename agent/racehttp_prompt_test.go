package agent

import (
	"strings"
	"testing"
)

func TestWirePromptsRequireRaceHTTPWithExample(t *testing.T) {
	seeds := BuiltinPromptSeeds()
	planner := seeds["planner"]
	for _, want := range []string{
		"RaceHTTP", `name "RaceHTTP" explicitly in the intent summary`,
		"Bash/Python threads", "asymmetric fan-out", "1–3 mutating requests", "10–20 concurrent reads",
		"re-establish or verify a valid session between bursts",
		"last_byte_h1", "different Cookie/Authorization headers", "h2_single_packet", "traffic capture off",
		"witness request on the same socket",
	} {
		if !strings.Contains(planner, want) {
			t.Errorf("planner prompt missing %q", want)
		}
	}
	worker := seeds["worker"]
	for _, want := range []string{
		"RaceHTTP", "never emulate the race with Bash/Python threads or sequential curl",
		"asymmetric fan-out", "1–3 mutating requests", "10–20 concurrent reads",
		"re-establish or verify a valid session between bursts",
		"witness request on the same socket", "last_byte_h1", "different Cookie/Authorization headers",
		"h2_single_packet requires one scheme://host:port", `"requests":[{"method":"GET"`, `"method":"POST"`, `"name":"Cookie"`,
	} {
		if !strings.Contains(worker, want) {
			t.Errorf("worker prompt missing %q", want)
		}
	}
	for _, bad := range []string{"All requests must share one scheme://host:port", "same Cookie/Authorization headers"} {
		if strings.Contains(worker, bad) || strings.Contains(planner, bad) {
			t.Errorf("prompt still carries the over-restrictive rule %q", bad)
		}
	}
}
