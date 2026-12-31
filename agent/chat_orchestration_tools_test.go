package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type stubChatTool struct{ name string }

func (s stubChatTool) Name() string                           { return s.name }
func (s stubChatTool) Description() string                    { return s.name }
func (s stubChatTool) Prompt() string                         { return "" }
func (s stubChatTool) InputSchema() map[string]any            { return map[string]any{"type": "object"} }
func (s stubChatTool) IsReadOnly(json.RawMessage) bool        { return true }
func (s stubChatTool) IsConcurrencySafe(json.RawMessage) bool { return false }
func (s stubChatTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}
func (s stubChatTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	return actool.Text("ok"), nil
}

// Regression: expansion bound every tool to auto (92 tools), burying
// spawn_task and making chat answer without tool calls. The orchestration
// chat surface must stay the dispatch allowlist regardless of DB bindings.
func TestFilterOrchestrationChatTools(t *testing.T) {
	in := []actool.CoreTool{
		stubChatTool{"spawn_task"}, stubChatTool{"list_tasks"},
		stubChatTool{"shodan_search"}, stubChatTool{"Bash"},
		stubChatTool{"traffic_search"}, stubChatTool{"record_fact"},
		stubChatTool{"add_task_hint"}, stubChatTool{"set_goals"},
	}
	out := filterOrchestrationChatTools(in)
	got := map[string]bool{}
	for _, tool := range out {
		got[tool.Name()] = true
	}
	for _, want := range []string{"spawn_task", "list_tasks", "add_task_hint", "set_goals"} {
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
