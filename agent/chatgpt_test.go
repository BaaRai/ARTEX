package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func TestChatGPTModelCatalog(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "catalog")
	program := `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) echo '{"id":'$id',"result":{}}' ;;
    *'"method":"account/read"'*) echo '{"id":'$id',"result":{"account":{"type":"chatgpt"}}}' ;;
    *'"cursor":"more"'*) echo '{"id":'$id',"result":{"data":[{"model":"a"},{"model":"b","isDefault":true}]}}' ;;
    *'"method":"model/list"'*) echo '{"id":'$id',"result":{"data":[{"model":"a"},{"model":"private","hidden":true}],"nextCursor":"more"}}' ;;
  esac
done
`
	if err := os.WriteFile(script, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	c := NewChatGPTAppServerClient(ChatGPTAppServerConfig{Enabled: true, Executable: script, WorkingDir: filepath.Join(dir, "work"), CredentialDir: filepath.Join(dir, "cred"), Model: "retired"})
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	got, err := c.Models(ctx)
	if err != nil || strings.Join(got.Models, ",") != "a,b" || got.Default != "b" {
		t.Fatalf("Models = %+v, %v", got, err)
	}
}

func TestChatGPTIsolation(t *testing.T) {
	t.Setenv(ChatGPTAllowSelectEnv, "")
	if ChatGPTAppServerConfigFromEnv().AllowProfileSelect {
		t.Fatal("selection must require explicit opt-in")
	}
	env := withoutOpenAIKeys([]string{"PATH=/bin", "OPENAI_API_KEY=secret", "CODEX_API_KEY=secret", "ARTEX_PG_PASSWORD=secret"}, "/isolated")
	if strings.Contains(strings.Join(env, " "), "secret") {
		t.Fatal("child inherited secrets")
	}
	c := NewChatGPTAppServerClient(ChatGPTAppServerConfig{})
	if err := c.Logout(t.Context()); !errors.Is(err, ErrChatGPTDisabled) {
		t.Fatalf("disabled logout returned %v", err)
	}
	err := c.mapRPCError(&chatGPTRPCError{Message: "quota failure with opaque secret"})
	if !errors.Is(err, ErrChatGPTUsageLimit) || strings.Contains(err.Error(), "secret") {
		t.Fatal("RPC error leaked details or lost classification")
	}
}

func TestChatGPTConfigNeverUsesAPIKey(t *testing.T) {
	t.Setenv(ChatGPTEnabledEnv, "true")
	t.Setenv(ChatGPTAllowSelectEnv, "true")
	t.Setenv("OPENAI_API_KEY", "sk-must-not-be-used")
	t.Setenv("ARTEX_LLM_PROVIDER", "chatgpt")
	t.Setenv("ARTEX_LLM_MODEL", "oauth-model")

	cfg, ok := FromEnv()
	if !ok || cfg.Format != FormatChatGPT {
		t.Fatalf("FromEnv() = %#v, %v", cfg, ok)
	}
	if cfg.APIKey != "" {
		t.Fatalf("ChatGPT inherited API key %q", cfg.APIKey)
	}

	if _, err := (Config{Format: FormatChatGPT, Model: "m", APIKey: "sk-only"}).NewProvider(); err != nil {
		// ConfigFrom is the persisted-profile path and deliberately strips any
		// accidental key; a direct Config still rejects an API-key-only setup.
		if !strings.Contains(err.Error(), "do not accept API keys") {
			t.Fatalf("unexpected direct API-key error: %v", err)
		}
	} else {
		t.Fatal("direct ChatGPT config with an API key was accepted")
	}
	clean := ConfigFrom("chatgpt", "m", "https://bad.example", "sk-ignored", "http://proxy.invalid")
	if clean.APIKey != "" || clean.BaseURL != "" || clean.Proxy != "" {
		t.Fatalf("ConfigFrom retained non-OAuth settings: %#v", clean)
	}
}

func TestChatGPTAppServerDynamicToolAndReconnect(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-codex")
	program := `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"sandboxPolicy"'*|*'"sandbox":'*) echo '{"id":'$id',"error":{"code":-32600,"message":"legacy sandbox"}}' ;;
    *'"method":"initialize"'*) echo '{"id":'$id',"result":{}}' ;;
    *'"method":"account/read"'*) echo '{"id":'$id',"result":{"account":{"type":"chatgpt","planType":"plus"}}}' ;;
    *'"method":"thread/start"'*'"permissions":"artex"'*) echo '{"id":'$id',"result":{"thread":{"id":"thread-1"}}}' ;;
    *'"method":"turn/start"'*'"permissions":"artex"'*)
      echo '{"id":'$id',"result":{"turn":{"id":"turn-1"}}}'
      echo '{"id":42,"method":"item/tool/call","params":{"threadId":"thread-1","turnId":"turn-1","callId":"call-1","tool":"demo","arguments":{"x":1}}}'
      ;;
    *'"method":"thread/start"'*|*'"method":"turn/start"'*) echo '{"id":'$id',"error":{"code":-32600,"message":"missing permissions"}}' ;;
    *'"id":42,"result"'*)
      echo '{"method":"item/agentMessage/delta","params":{"threadId":"thread-1","delta":"OK"}}'
      echo '{"method":"turn/completed","params":{"threadId":"thread-1","turn":{"status":"completed"}}}'
      ;;
    *'"method":"account/logout"'*) echo '{"id":'$id',"result":{}}' ;;
  esac
done
`
	if err := os.WriteFile(script, []byte(program), 0o700); err != nil {
		t.Fatal(err)
	}
	c := NewChatGPTAppServerClient(ChatGPTAppServerConfig{
		Enabled: true, Executable: script, CredentialDir: filepath.Join(dir, "cred"), WorkingDir: filepath.Join(dir, "work"),
	})
	t.Cleanup(func() { _ = c.Close() })
	if status, err := c.Status(context.Background()); err != nil || status.State != "connected" || status.PlanType != "plus" {
		t.Fatalf("Status() = %#v, %v", status, err)
	}
	called := make(chan ChatGPTToolCall, 2)
	demo := tool.Build(tool.Spec{
		Name:        "demo",
		Description: "demo tool",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "integer"}}, "required": []string{"x"}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			called <- ChatGPTToolCall{Tool: "demo", Arguments: map[string]any{"input": string(input)}}
			return tool.Text("tool ok"), nil
		},
	})
	session := newSession(agentcore.Options{
		Provider:       &chatgptProvider{client: c, model: "m"},
		Tools:          []tool.CoreTool{demo},
		PermissionMode: permission.ModeBypass,
		NonStreaming:   true,
	})
	for event, err := range session.Prompt(context.Background(), "hello") {
		if err != nil {
			t.Fatalf("ARTEX provider path error: %v", err)
		}
		if event.Terminal != nil && event.Terminal.Err != nil {
			t.Fatalf("ARTEX provider path terminal error: %v", event.Terminal.Err)
		}
	}
	_ = session.Close()
	select {
	case call := <-called:
		if call.Tool != "demo" {
			t.Fatalf("ARTEX dispatcher call = %#v", call)
		}
	case <-time.After(time.Second):
		t.Fatal("ARTEX dynamic tool dispatcher was not called")
	}
	c.SetToolHandler(func(_ context.Context, call ChatGPTToolCall) (ChatGPTToolResult, error) {
		called <- call
		return ChatGPTToolResult{Success: true, ContentItems: []map[string]any{{"type": "inputText", "text": "tool ok"}}}, nil
	})
	result, err := c.Complete(context.Background(), "m", "", "hello", []ChatGPTDynamicTool{{Name: "demo", InputSchema: map[string]any{"type": "object"}}}, nil)
	if err != nil || result.Text != "OK" {
		t.Fatalf("Complete() = %#v, %v", result, err)
	}
	select {
	case call := <-called:
		if call.Tool != "demo" || call.CallID != "call-1" {
			t.Fatalf("tool call = %#v", call)
		}
	case <-time.After(time.Second):
		t.Fatal("dynamic tool handler was not called")
	}
	if err := c.Logout(context.Background()); err != nil {
		t.Fatalf("Logout() error: %v", err)
	}
	c.mu.Lock()
	child := c.cmd
	c.mu.Unlock()
	if child == nil || child.Process == nil {
		t.Fatal("App Server child was not running")
	}
	_ = child.Process.Kill()
	reconnectCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if status, err := c.Status(reconnectCtx); err != nil || status.State != "connected" {
		t.Fatalf("Status after child restart = %#v, %v", status, err)
	}
}

func TestChatGPTMalformedAppServerMessageFailsClosed(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "malformed-codex")
	program := `#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) echo 'not-json' ;;
  esac
done
`
	if err := os.WriteFile(script, []byte(program), 0o700); err != nil {
		t.Fatal(err)
	}
	c := NewChatGPTAppServerClient(ChatGPTAppServerConfig{
		Enabled: true, Executable: script, CredentialDir: filepath.Join(dir, "cred"), WorkingDir: filepath.Join(dir, "work"),
	})
	defer c.Close()
	status, err := c.Status(context.Background())
	if !errors.Is(err, ErrChatGPTUnavailable) || status.State != "disconnected" {
		t.Fatalf("malformed App Server response = %#v, %v", status, err)
	}
}
