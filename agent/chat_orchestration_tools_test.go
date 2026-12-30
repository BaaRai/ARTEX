package agent

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func stubChatTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: name,
		Schema:      map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

// Regression: expansion bound every tool to auto (92 tools), burying
// spawn_task and making chat answer without tool calls. The orchestration
// chat surface must stay the dispatch allowlist regardless of DB bindings.
func TestFilterOrchestrationChatTools(t *testing.T) {
	in := []actool.CoreTool{
		stubChatTool("spawn_task"), stubChatTool("list_tasks"),
		stubChatTool("shodan_search"), stubChatTool("Bash"),
		stubChatTool("traffic_search"), stubChatTool("record_fact"),
		stubChatTool("add_task_hint"), stubChatTool("set_goals"),
		stubChatTool("set_finding_status"),
	}
	out := filterOrchestrationChatTools(in)
	got := map[string]bool{}
	for _, tool := range out {
		got[tool.Name()] = true
	}
	for _, want := range []string{"spawn_task", "list_tasks", "add_task_hint", "set_goals", "set_finding_status"} {
		if !got[want] {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"shodan_search", "Bash", "traffic_search", "record_fact"} {
		if got[bad] {
			t.Errorf("must not expose %q to auto chat", bad)
		}
	}
}

// Deferred metadata must be pruned with the tool list, else the system
// prompt advertises removed tools as available to Auto.
func TestPruneDeferredToTools(t *testing.T) {
	tools := filterOrchestrationChatTools([]actool.CoreTool{
		stubChatTool("spawn_task"), stubChatTool("custom_scanner"),
	})
	def := pruneDeferredToTools(DeferredInfo{
		Deferred:    []string{"custom_scanner", "spawn_task"},
		GlobalNames: []string{"custom_scanner"},
	}, tools)
	if len(def.Deferred) != 1 || def.Deferred[0] != "spawn_task" {
		t.Errorf("Deferred = %v, want [spawn_task]", def.Deferred)
	}
	if len(def.GlobalNames) != 0 {
		t.Errorf("GlobalNames = %v, want empty", def.GlobalNames)
	}
}
