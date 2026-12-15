package agent

import (
	"strings"
	"testing"
)

func TestPlannerCompactViewEnvToggle(t *testing.T) {
	t.Setenv(PlannerCompactViewEnv, "")
	if plannerCompactViewEnabled() {
		t.Fatal("compact planner view must be off by default")
	}
	for _, value := range []string{"1", "true", "on", "yes"} {
		t.Setenv(PlannerCompactViewEnv, value)
		if !plannerCompactViewEnabled() {
			t.Fatalf("%s=%q did not enable compact planner view", PlannerCompactViewEnv, value)
		}
	}
	t.Setenv(PlannerCompactViewEnv, "0")
	if plannerCompactViewEnabled() {
		t.Fatal("0 must not enable compact planner view")
	}
}

func TestCompactPlannerControlOverviewKeepsControlStateDropsHistory(t *testing.T) {
	full := map[string]any{
		"task":                   map[string]any{"goal": "test"},
		"goals":                  []any{map[string]any{"id": 1}},
		"hints":                  []any{},
		"open_intents":           []any{map[string]any{"id": 2}},
		"running_intents":        []any{},
		"paused_intents":         []any{},
		"frontier_ready":         3,
		"frontier_open":          5,
		"done_intents_total":     8,
		"findings_total":         1,
		"finding_list":           []any{map[string]any{"id": 9}},
		"facts":                  12,
		"gate_constants":         []any{map[string]any{"id": 4}},
		"coverage":               map[string]any{"pct": 40},
		"recent_facts":           []any{map[string]any{"id": 10}},
		"recent_done_intents":    []any{map[string]any{"id": 11}},
		"cold_digests":           []any{map[string]any{"id": 12}},
		"cold_digests_more":      []any{13},
		"related_tasks":          []any{map[string]any{"id": 14}},
		"planning_continuations": []any{map[string]any{"id": 15}},
	}

	out := compactPlannerControlOverview(full)
	for _, key := range []string{"task", "goals", "open_intents", "frontier_open", "done_intents_total", "findings_total", "finding_list", "facts", "gate_constants", "coverage"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("compact overview lost control-state key %q", key)
		}
	}
	for _, key := range []string{"recent_facts", "recent_done_intents", "cold_digests", "cold_digests_more", "related_tasks", "planning_continuations"} {
		if _, ok := out[key]; ok {
			t.Fatalf("compact overview kept historical key %q", key)
		}
	}
	if len(out) >= len(full) {
		t.Fatalf("compact overview has %d keys, full has %d", len(out), len(full))
	}
	if full["recent_facts"] == nil {
		t.Fatal("input map was mutated")
	}
}

func TestAppendCompactPlannerLead(t *testing.T) {
	lead := "lead"
	if got := appendCompactPlannerLead(lead, false); got != lead {
		t.Fatalf("compact=false changed lead: %q", got)
	}
	got := appendCompactPlannerLead(lead, true)
	if !strings.HasPrefix(got, lead) || !strings.Contains(got, "Compact control-state view") || !strings.Contains(got, "graph_overview") {
		t.Fatalf("compact=true lead missing guidance: %q", got)
	}
}
