package agent

import (
	"strings"
	"testing"
)

// Every rendered agent system prompt must pin the output language (issue 174),
// including one rendered from a stale DB row that predates the rule.
func TestRenderedPromptsPinOutputLanguage(t *testing.T) {
	prompts := map[string]string{
		"planner":   plannerSystem("goal", "/data", ""),
		"worker":    workerSystem("", "", "/data", "/data/tasks/1/i1"),
		"mainagent": mainAgentSystem("goal", "/data", "/work"),
		"goals":     withOutputLanguage(renderSystem("goals", goalsDefaultTmpl, GoalsVars{})),
		"auto":      chatSystem("auto", "/data", "/work"),
		"pentest":   chatSystem("pentest", "/data", "/work"),
	}
	for k, p := range prompts {
		if n := strings.Count(p, outputLanguageRule); n != 1 {
			t.Errorf("%s: output language rule appears %d times, want 1", k, n)
		}
	}
	SetPromptOverride(func(string) (string, bool) { return "legacy stored prompt: report in plain language", true })
	defer SetPromptOverride(nil)
	if p := workerSystem("", "", "/data", "/data/tasks/1/i1"); !strings.Contains(p, outputLanguageRule) {
		t.Errorf("stale DB prompt lacks the rule: %q", p)
	}
}
