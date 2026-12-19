package agent

import (
	"strings"
	"testing"
)

func TestWirePromptsRequireRaceHTTPWithExample(t *testing.T) {
	seeds := BuiltinPromptSeeds()
	planner := seeds["planner"]
	for _, want := range []string{"RaceHTTP", "name \"RaceHTTP\" explicitly in the intent summary", "Bash/Python threads", "same scheme://host:port", "Cookie/Authorization"} {
		if !strings.Contains(planner, want) {
			t.Errorf("planner prompt missing %q", want)
		}
	}
	worker := seeds["worker"]
	for _, want := range []string{"RaceHTTP", "never emulate the race with Bash/Python threads or sequential curl", "last_byte_h1", `"requests":[{"method":"GET"`, `"method":"POST"`, `"name":"Cookie"`, "scheme://host:port"} {
		if !strings.Contains(worker, want) {
			t.Errorf("worker prompt missing %q", want)
		}
	}
}
