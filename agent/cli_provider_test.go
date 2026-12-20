package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestIsCLIFormat(t *testing.T) {
	for f, want := range map[string]bool{"claude-cli": true, "antigravity-cli": true, "ollama": false, "anthropic": false, "": false} {
		if got := IsCLIFormat(f); got != want {
			t.Errorf("IsCLIFormat(%q)=%v want %v", f, got, want)
		}
	}
}

func TestCLIConfigIsKeylessAndIgnoresURL(t *testing.T) {
	c := ConfigFrom("claude-cli", "opus", "http://evil.example/x", "sk-secret", "http://proxy")
	if c.Format != FormatClaudeCLI || c.BaseURL != "" || c.APIKey != "" {
		t.Fatalf("CLI config must drop URL and key: %+v", c)
	}
	if c.NeedsAPIKey() {
		t.Fatal("CLI formats must not need an API key")
	}
	if c.Provider() != "claude-cli" || ConfigFrom("antigravity-cli", "", "", "", "").Provider() != "antigravity-cli" {
		t.Fatal("Provider() name mismatch")
	}
}

func TestResolveCLIBinaryEnvMustBeAbsoluteFile(t *testing.T) {
	t.Setenv("ARTEX_CLAUDE_CLI", "claude")
	if _, err := ResolveCLIBinary(FormatClaudeCLI); err == nil {
		t.Fatal("relative path must be rejected")
	}
	t.Setenv("ARTEX_CLAUDE_CLI", filepath.Join(t.TempDir(), "missing"))
	if _, err := ResolveCLIBinary(FormatClaudeCLI); err == nil {
		t.Fatal("missing file must be rejected")
	}
}

func TestNewCLIProviderRejectsOddModel(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CLAUDE_CLI", bin)
	if _, err := newCLIProvider(Config{Format: FormatClaudeCLI, Model: "opus; rm -rf /"}); err == nil {
		t.Fatal("model with shell characters must be rejected")
	}
	if _, err := newCLIProvider(Config{Format: FormatClaudeCLI, Model: "claude-opus-5-5"}); err != nil {
		t.Fatalf("valid model rejected: %v", err)
	}
}

func TestCLIEnvStripsCredentials(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "k")
	t.Setenv("ARTEX_SECRET_THING", "v")
	t.Setenv("OPENAI_API_KEY", "k")
	t.Setenv("HARMLESS_VAR", "keep")
	env := strings.Join(cliEnv(), "\n")
	for _, bad := range []string{"ANTHROPIC_API_KEY", "ARTEX_SECRET_THING", "OPENAI_API_KEY"} {
		if strings.Contains(env, bad+"=") {
			t.Errorf("%s leaked into CLI env", bad)
		}
	}
	if !strings.Contains(env, "HARMLESS_VAR=keep") {
		t.Error("ordinary variables must pass through")
	}
}

func TestSplitToolCallsDropsUnknownTools(t *testing.T) {
	text := `Let me check.
<tool_call>{"name":"read","input":{"path":"a"}}</tool_call>
<tool_call>{"name":"rm_rf","input":{}}</tool_call>
<tool_call>{"name":"read"}</tool_call>`
	rest, calls := splitToolCalls(text, map[string]bool{"read": true})
	if rest != "Let me check." {
		t.Errorf("rest=%q", rest)
	}
	if len(calls) != 2 || calls[0].Name != "read" || string(calls[1].Input) != "{}" {
		t.Fatalf("calls=%+v", calls)
	}
}

func TestRenderCLIPromptIncludesToolsAndHistory(t *testing.T) {
	req := llm.CompletionRequest{
		System: []string{"be brief"},
		Tools:  []llm.ToolSchema{{Name: "read", Description: "read a file", InputSchema: map[string]any{"type": "object"}}},
		Messages: []llm.Message{
			llm.UserText("hi"),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "t1", Name: "read", Input: []byte(`{"path":"a"}`)}}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("t1", "contents", false)}},
		},
	}
	p := renderCLIPrompt(req)
	for _, want := range []string{"<system_instructions>", "be brief", `"name":"read"`, `<tool_call>{"id":"t1"`, `<tool_result id="t1">`, "contents", "[assistant]"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt missing %q:\n%s", want, p)
		}
	}
}

func TestParseClaudeLine(t *testing.T) {
	var res cliResult
	var got strings.Builder
	emit := func(s string) { got.WriteString(s) }
	done, err := parseClaudeLine([]byte(`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"OK"}}}`), emit, &res, false)
	if done || err != nil || got.String() != "OK" {
		t.Fatalf("delta: done=%v err=%v got=%q", done, err, got.String())
	}
	done, err = parseClaudeLine([]byte(`{"type":"result","is_error":false,"result":"OK","usage":{"input_tokens":3,"output_tokens":4,"cache_read_input_tokens":5,"cache_creation_input_tokens":6}}`), emit, &res, true)
	if !done || err != nil || res.usage != (llm.Usage{InputTokens: 3, OutputTokens: 4, CacheReadTokens: 5, CacheWriteTokens: 6}) || got.String() != "OK" {
		t.Fatalf("result: done=%v err=%v usage=%+v got=%q", done, err, res.usage, got.String())
	}
	if _, err = parseClaudeLine([]byte(`{"type":"result","is_error":true,"result":"Not logged in"}`), emit, &res, false); err == nil || !strings.Contains(err.Error(), "Not logged in") {
		t.Fatalf("error result: %v", err)
	}
}

func TestParseAgyLine(t *testing.T) {
	var res cliResult
	var got strings.Builder
	emit := func(s string) { got.WriteString(s) }
	_, _ = parseAgyLine([]byte(`{"event":"step_update","step_update":{"step_type":"user_input"}}`), emit, &res, false)
	_, _ = parseAgyLine([]byte(`{"event":"step_update","step_update":{"step_type":"agent_response","text_delta":"OK"}}`), emit, &res, false)
	if got.String() != "OK" {
		t.Fatalf("got=%q", got.String())
	}
	done, err := parseAgyLine([]byte(`{"event":"result","result":{"status":"SUCCESS","response":"OK\n","usage":{"input_tokens":10,"output_tokens":2,"thinking_tokens":3}}}`), emit, &res, true)
	if !done || err != nil || res.usage.OutputTokens != 5 || res.usage.InputTokens != 10 {
		t.Fatalf("result: done=%v err=%v usage=%+v", done, err, res.usage)
	}
	if _, err = parseAgyLine([]byte(`{"event":"result","result":{"status":"ERROR","error":"You are not logged into Antigravity."}}`), emit, &res, false); err == nil || !strings.Contains(err.Error(), "not logged") {
		t.Fatalf("error result: %v", err)
	}
}

// fakeCLI writes a shell script standing in for the vendor CLI.
func fakeCLI(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake CLI needs a POSIX shell")
	}
	p := filepath.Join(t.TempDir(), "fakecli")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClaudeProviderEndToEnd(t *testing.T) {
	// Reads stdin (the prompt), echoes a tool call back, and answers in stream-json.
	t.Setenv("ARTEX_CLAUDE_CLI", fakeCLI(t, `cat >/dev/null
printf '%s\n' '{"type":"system","subtype":"init"}'
printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Checking. <tool_call>{\"name\":\"read\",\"input\":{\"path\":\"a\"}}</tool_call>"}}}'
printf '%s\n' '{"type":"result","is_error":false,"result":"x","usage":{"input_tokens":7,"output_tokens":9}}'
`))
	t.Setenv("ANTHROPIC_API_KEY", "must-not-be-visible")
	prov, err := ConfigFrom("claude-cli", "opus", "", "", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	req := llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("read a")},
		Tools:    []llm.ToolSchema{{Name: "read", InputSchema: map[string]any{"type": "object"}}},
	}
	msg, stop, usage, err := prov.Complete(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if stop != "tool_use" || len(msg.ToolUses()) != 1 || msg.ToolUses()[0].Name != "read" {
		t.Fatalf("stop=%q msg=%+v", stop, msg)
	}
	if usage.InputTokens != 7 || usage.OutputTokens != 9 {
		t.Fatalf("usage=%+v", usage)
	}
	if got := strings.TrimSpace(msg.Text()); got != "Checking." {
		t.Fatalf("text=%q", got)
	}
}

func TestAntigravityProviderStreamsText(t *testing.T) {
	t.Setenv("ARTEX_AGY_CLI", fakeCLI(t, `printf '%s\n' '{"event":"init"}'
printf '%s\n' '{"event":"step_update","step_update":{"step_type":"agent_response","text_delta":"Hal"}}'
printf '%s\n' '{"event":"step_update","step_update":{"step_type":"agent_response","text_delta":"lo"}}'
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","response":"Hallo","usage":{"input_tokens":1,"output_tokens":2}}}'
`))
	prov, err := ConfigFrom("antigravity-cli", "gemini-4-neon-high", "", "", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	for ev, err := range prov.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Type == llm.SETextDelta {
			parts = append(parts, ev.Text)
		}
	}
	if strings.Join(parts, "|") != "Hal|lo" {
		t.Fatalf("parts=%v", parts)
	}
}

func TestCLIProviderSurfacesCLIError(t *testing.T) {
	t.Setenv("ARTEX_CLAUDE_CLI", fakeCLI(t, `cat >/dev/null
printf '%s\n' '{"type":"result","is_error":true,"result":"Not logged in · Please run /login"}'
`))
	prov, err := ConfigFrom("claude-cli", "", "", "", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}})
	if err == nil || !strings.Contains(err.Error(), "Not logged in") {
		t.Fatalf("err=%v", err)
	}
}
