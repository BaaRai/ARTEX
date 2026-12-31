package agent

import "testing"

// Exploration-graph tools need a per-task ExplorationStore. The task-less
// registry behind buildDomainReg must not inject nil-store copies into
// worker/specialist runs: add_intent there only answers "requires a task
// context", and identical retries trip the failure-loop guard and exhaust
// the intent. Per-task base instances are unaffected (ToolResolve keeps
// the base list first).
func TestAllDomainToolsExcludesExplorationGraphTools(t *testing.T) {
	ts := NewToolSet(nil, "")
	for _, tool := range ts.AllDomainTools() {
		if explorationGraphTools[tool.Name()] {
			t.Fatalf("%s is in AllDomainTools; a task-less instance injects a nil-store copy that only fails", tool.Name())
		}
	}
}
