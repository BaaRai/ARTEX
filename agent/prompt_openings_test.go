package agent

import (
	"strings"
	"testing"
)

// defaultPrompts is every default prompt that the server stores.
func defaultPrompts() map[string]string {
	prompts := BuiltinPromptSeeds()
	prompts["reporter"] = ReporterDefaultPrompt
	prompts["retester"] = RetesterDefaultPrompt
	return prompts
}

func TestDefaultPromptsStartWithTheCurrentOpening(t *testing.T) {
	prompts := defaultPrompts()
	covered := map[string]bool{}
	for _, o := range promptOpenings {
		covered[o.agentKey] = true
		if !strings.HasPrefix(prompts[o.agentKey], o.current) {
			t.Errorf("%s: the default prompt does not start with %q", o.agentKey, o.current)
		}
		if strings.HasPrefix(o.current, o.former) {
			t.Errorf("%s: the current opening would match again", o.agentKey)
		}
	}
	for key, text := range prompts {
		if !covered[key] {
			t.Errorf("%s: no opening listed", key)
		}
		if first, _, _ := strings.Cut(text, "\n"); !strings.Contains(first, assessmentPlatform) {
			t.Errorf("%s: opening = %q", key, first)
		}
	}
}

func TestRefreshPromptOpening(t *testing.T) {
	prompts := defaultPrompts()
	for _, o := range promptOpenings {
		for name, rest := range map[string]string{
			"default text":  strings.TrimPrefix(prompts[o.agentKey], o.current),
			"edited text":   " House rule: answer in French.\n\nGoal: {{.Goal}} {{.Now}} {{.DataDir}}\n" + o.former,
			"opening alone": "",
		} {
			got, changed := RefreshPromptOpening(o.agentKey, o.former+rest)
			if !changed || got != o.current+rest {
				t.Errorf("%s, %s: changed=%v, got %q", o.agentKey, name, changed, got)
			}
			if again, changed := RefreshPromptOpening(o.agentKey, got); changed || again != got {
				t.Errorf("%s, %s: a second call changed the prompt", o.agentKey, name)
			}
		}
		for _, kept := range []string{
			"",
			prompts[o.agentKey],
			"You are our own assistant. Goal: {{.Goal}}",
			"Answer in French. " + o.former,
			" " + o.former,
			strings.TrimSuffix(o.former, ".") + " of ACME.",
		} {
			if got, changed := RefreshPromptOpening(o.agentKey, kept); changed || got != kept {
				t.Errorf("%s: %q became %q", o.agentKey, kept, got)
			}
		}
		if _, changed := RefreshPromptOpening("my-agent", o.former); changed {
			t.Errorf("the %s opening was replaced for another agent", o.agentKey)
		}
	}
}
