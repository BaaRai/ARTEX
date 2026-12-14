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

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func TestChatGPTModelCatalog(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROXY", "http://127.0.0.1:18080")
	t.Setenv("NO_PROXY", "*")
	dir := t.TempDir()
	script := filepath.Join(dir, "catalog")
	program := `#!/bin/sh
[ "$HTTPS_PROXY" = "http://127.0.0.1:18080" ] && [ "$http_proxy" = "$HTTPS_PROXY" ] && [ "$ALL_PROXY" = "$HTTPS_PROXY" ] && [ -z "$NO_PROXY" ] || exit 1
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
	cfg := ChatGPTAppServerConfigFromEnv()
	t.Setenv("ARTEX_LLM_PROXY", "") // startup scrubs the process environment
	cfg.Enabled, cfg.Executable, cfg.ExecutableVersion = true, script, ""
	cfg.WorkingDir, cfg.CredentialDir, cfg.Model = filepath.Join(dir, "work"), filepath.Join(dir, "cred"), "retired"
	c := NewChatGPTAppServerClient(cfg)
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	got, err := c.Models(ctx)
	if err != nil || strings.Join(got.Models, ",") != "a,b" || got.Default != "b" {
		t.Fatalf("Models = %+v, %v", got, err)
	}
}

func TestChatGPTDivergentLegacyCredentials(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.enc")
	legacy := filepath.Join(dir, "auth.json")
	const current = `{"test":"secret-current"}`
	const other = `{"test":"secret-other"}`
	if err := db.WriteCodexAuth(path, []byte(current)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte(other), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := restoreCodexCredentials(dir); err == nil || !strings.Contains(err.Error(), "conflicting Codex credentials") {
			t.Fatalf("expected persistent conflict, got %v", err)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("expected two encrypted files, got %d: %v", len(files), err)
	}
	for _, file := range files {
		p := filepath.Join(dir, file.Name())
		raw, err := os.ReadFile(p)
		if err != nil || !strings.HasSuffix(p, ".enc") || strings.Contains(string(raw), "secret-") {
			t.Fatal("plaintext or invalid file in credential volume")
		}
		want := other
		if p == path {
			want = current
		}
		if got, err := db.ReadCodexAuth(p); err != nil || string(got) != want {
			t.Fatal("lost credential version")
		}
	}
}

func TestChatGPTEncryptedCredentials(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	dir := t.TempDir()
	legacy := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(legacy, []byte(`{"test":"secret-before"}`), 0600); err != nil {
		t.Fatal(err)
	}
	open := func() *codexCredentials {
		s, err := restoreCodexCredentials(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(s.home) })
		return s
	}
	s := open()
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("legacy plaintext present")
	}
	refreshed := `{"test":"secret-after"}`
	if err := os.WriteFile(filepath.Join(s.home, "auth.json"), []byte(refreshed), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.snapshot)
	if err != nil || strings.Contains(string(raw), "secret") {
		t.Fatal("invalid encrypted snapshot")
	}
	restored := open()
	path := filepath.Join(restored.home, "auth.json")
	if got, err := os.ReadFile(path); err != nil || string(got) != refreshed {
		t.Fatal("refresh did not survive restart")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := restored.sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.snapshot); !os.IsNotExist(err) {
		t.Fatal("snapshot survived logout")
	}
	if err := os.WriteFile(s.snapshot, raw[:len(raw)-3], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := restoreCodexCredentials(dir); err == nil {
		t.Fatal("accepted corrupt snapshot")
	}
}

func TestChatGPTIsolation(t *testing.T) {
	dir := t.TempDir()
	cfg := ChatGPTAppServerConfig{
		Enabled: true, Executable: "/does/not/exist", WorkingDir: filepath.Join(dir, "work"),
		CredentialDir: filepath.Join(dir, "cred"), proxy: "invalid://user:secret@localhost",
	}
	if err := NewChatGPTAppServerClient(cfg).ensure(t.Context()); !errors.Is(err, ErrChatGPTUnavailable) || !strings.Contains(err.Error(), "invalid LLM proxy") || strings.Contains(err.Error(), "secret") {
		t.Fatal("invalid proxy must fail before spawning Codex and must not expose credentials")
	}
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
    *'"method":"thread/start"'*'"dynamicTools"'*'"name":"demo"'*'"permissions":"artex"'*) echo '{"id":'$id',"result":{"thread":{"id":"thread-1"}}}' ;;
    *'"method":"turn/start"'*'"permissions":"artex"'*)
      echo '{"id":'$id',"result":{"turn":{"id":"turn-1"}}}'
      echo '{"id":42,"method":"item/tool/call","params":{"threadId":"thread-1","turnId":"turn-1","callId":"call-1","tool":"demo","arguments":{"x":1}}}'
      ;;
    *'"method":"thread/start"'*|*'"method":"turn/start"'*) echo '{"id":'$id',"error":{"code":-32600,"message":"missing permissions"}}' ;;
    *'"id":42,"result"'*'"tool ok"'*'"success":true'*|*'"id":42,"result"'*'tool call was not permitted: test denial'*'"success":false'*)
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
		Enabled: true, AllowProfileSelect: true, Executable: script, CredentialDir: filepath.Join(dir, "cred"), WorkingDir: filepath.Join(dir, "work"),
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
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("approve demo")
		},
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			called <- ChatGPTToolCall{Tool: "demo", Arguments: map[string]any{"input": string(input)}}
			return tool.Text("tool ok"), nil
		},
	})
	provider, err := (Config{Format: FormatChatGPT, Model: "m", ChatGPTClient: c}).NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	for _, allow := range []bool{false, true} {
		approved := make(chan string, 1)
		session := newSession(agentcore.Options{
			Provider:       provider,
			Tools:          []tool.CoreTool{demo},
			PermissionMode: permission.ModeDefault,
			CanUseTool: func(_ context.Context, name string, _ json.RawMessage, _ permission.Context) permission.Decision {
				approved <- name
				if !allow {
					return permission.Denied("test denial")
				}
				return permission.Allowed()
			},
			NonStreaming: allow,
		})
		ctx, cancelPrompt := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelPrompt()
		for event, err := range session.Prompt(ctx, "hello") {
			if err != nil {
				t.Fatalf("ARTEX provider path error: %v", err)
			}
			if event.Terminal != nil && event.Terminal.Err != nil {
				t.Fatalf("ARTEX provider path terminal error: %v", event.Terminal.Err)
			}
		}
		_ = session.Close()
		cancelPrompt()
		select {
		case name := <-approved:
			if name != "demo" {
				t.Fatalf("approved %q", name)
			}
		default:
			t.Fatal("demo bypassed the approval callback")
		}
		if !allow {
			if len(called) != 0 {
				t.Fatal("denied tool executed")
			}
			continue
		}
		select {
		case call := <-called:
			if call.Tool != "demo" {
				t.Fatalf("ARTEX dispatcher call = %#v", call)
			}
		case <-time.After(time.Second):
			t.Fatal("ARTEX dynamic tool dispatcher was not called")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c.SetToolHandler(func(_ context.Context, call ChatGPTToolCall) (ChatGPTToolResult, error) {
		called <- call
		return ChatGPTToolResult{Success: true, ContentItems: []map[string]any{{"type": "inputText", "text": "tool ok"}}}, nil
	})
	result, err := c.Complete(ctx, "m", "", "hello", []ChatGPTDynamicTool{{Name: "demo", InputSchema: map[string]any{"type": "object"}}}, nil)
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
