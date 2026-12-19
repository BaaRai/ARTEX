package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type stubTool struct {
	name string
	body string
}

func (s stubTool) Name() string                    { return s.name }
func (s stubTool) Description() string             { return "" }
func (s stubTool) Prompt() string                  { return "" }
func (s stubTool) InputSchema() map[string]any     { return nil }
func (s stubTool) IsReadOnly(json.RawMessage) bool { return false }
func (s stubTool) IsConcurrencySafe(json.RawMessage) bool {
	return false
}
func (s stubTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}
func (s stubTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	return actool.Text(s.body), nil
}

func TestShellSendNeutralizesFromTheSessionDirectory(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(repo, ".git", "config")
	if err := os.WriteFile(cfg, []byte("[core]\n\tfsmonitor = /tmp/fs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc := &actool.ToolContext{WorkingDir: root}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"s-host-git"}`}})[0]
	if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"cd repo"}`), tc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("[core]\n\tsshCommand = evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-host-git","text":"git status"}`), tc); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sshCommand") {
		t.Fatalf("shell_send left sshCommand:\n%s", body)
	}
	hostShellCwd.Delete("s-host-git")
}
