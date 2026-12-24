package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

// fakeClaude puts a shell script named claude in PATH. It asks for the tool list
// like the CLI does, keeps what it received in dir, then runs reply.
func fakeClaude(t *testing.T, reply string) (dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir = t.TempDir()
	script := `#!/bin/sh
D='` + dir + `'
env > "$D/env"; printf '%s\n' "$@" > "$D/args"; pwd > "$D/cwd"; echo run >> "$D/runs"
while [ $# -gt 0 ]; do
  case "$1" in --resume) cp "$2" "$D/session" ;; --system-prompt-file) cp "$2" "$D/system" ;; esac
  shift
done
read -r init
echo '{"type":"control_request","request_id":"r1","request":{"subtype":"mcp_message","server_name":"artex","message":{"jsonrpc":"2.0","id":1,"method":"tools/list"}}}'
read -r tools; printf '%s\n' "$tools" > "$D/tools"
echo '{"type":"control_request","request_id":"r2","request":{"subtype":"mcp_message","server_name":"artex","message":{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"Bash"}}}}'
read -r call; printf '%s\n' "$call" > "$D/call"
` + reply
	if err := os.WriteFile(filepath.Join(dir, "claude"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func fakeClaudeFile(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const fakeClaudeToolReply = `cat <<'EOF'
not json
{"type":"stream_event","event":{"type":"message_start","message":{"usage":{"input_tokens":2,"cache_read_input_tokens":40,"output_tokens":1}}}}
{"type":"stream_event","event":{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}}
{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Looking."}}}
{"type":"assistant","message":{"content":[{"type":"text","text":"Looking."}]}}
{"type":"stream_event","event":{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_2","name":"mcp__artex__mcp__x__scan","input":{}}}}
{"type":"stream_event","event":{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"q\":1}"}}}
{"type":"assistant","message":{"content":[{"type":"tool_use","id":"toolu_2","name":"mcp__artex__mcp__x__scan","input":{"q":1}}]}}
{"type":"user","message":{"role":"user","content":"denied"}}
{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"input_tokens":2,"cache_read_input_tokens":40,"output_tokens":7}}}
{"type":"stream_event","event":{"type":"message_stop"}}
EOF
exec sleep 60
`

func claudeCLITestProvider(t *testing.T, edit func(*Config)) llm.Provider {
	t.Helper()
	c := ConfigFrom("claude-code-cli", "", "https://ignored.example", "ignored", "")
	c.Retry.ConnectAttempts = -1
	if edit != nil {
		edit(&c)
	}
	p, err := c.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func claudeCLITestRequest() llm.CompletionRequest {
	return llm.CompletionRequest{
		System: []string{"role prompt"},
		Tools: []llm.ToolSchema{
			{Name: "Bash", Description: "run", InputSchema: map[string]any{"type": "object"}},
			{Name: "Long", Description: strings.Repeat("d", 5000) + "END"},
		},
		Messages: []llm.Message{
			llm.UserText("start"),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "toolu_1", Name: "Bash", Input: json.RawMessage(`{"command":"id"}`)}}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("toolu_1", "uid=0", false)}},
		},
	}
}

func collectClaude(p llm.Provider, req llm.CompletionRequest) (llm.Message, *llm.Accumulator, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(context.Background(), req) {
		if err != nil {
			return llm.Message{}, acc, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc, nil
}

// One turn: the reply arrives as an ARTEX tool call, and the CLI cannot run it.
func TestClaudeCLITurn(t *testing.T) {
	dir := fakeClaude(t, fakeClaudeToolReply)
	t.Setenv("ANTHROPIC_API_KEY", "sk-must-not-leak")
	t.Setenv("ARTEX_RUNNER_TOKEN", "must-not-leak")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "oauth-token")
	KeepClaudeOAuthToken()
	t.Cleanup(func() { claudeOAuthToken = "" })
	os.Unsetenv("CLAUDE_CODE_OAUTH_TOKEN")

	start := time.Now()
	msg, acc, err := collectClaude(claudeCLITestProvider(t, func(c *Config) { c.ReasoningEffort, c.ThinkingType = "high", "disabled" }), claudeCLITestRequest())
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("the CLI was not stopped after the reply (%v)", d)
	}
	calls := msg.ToolUses()
	if len(calls) != 1 || calls[0].Name != "mcp__x__scan" || calls[0].ID != "toolu_2" || string(calls[0].Input) != `{"q":1}` {
		t.Fatalf("tool calls = %+v", calls)
	}
	if acc.StopReason != "tool_use" || acc.Usage.OutputTokens != 7 || acc.Usage.CacheReadTokens != 40 {
		t.Fatalf("stop=%q usage=%+v", acc.StopReason, acc.Usage)
	}

	args := strings.Split(fakeClaudeFile(t, dir, "args"), "\n")
	for _, want := range [][]string{{"--tools", ""}, {"--permission-mode", "dontAsk"}, {"--setting-sources", ""}, {"--max-turns", "1"}} {
		i := slices.Index(args, want[0])
		if i < 0 || args[i+1] != want[1] {
			t.Errorf("args lack %q: %q", want, args)
		}
	}
	for _, want := range []string{"--strict-mcp-config", "--no-session-persistence", "--model=sonnet", "--effort=high"} {
		if !slices.Contains(args, want) {
			t.Errorf("args lack %s: %q", want, args)
		}
	}
	if call := fakeClaudeFile(t, dir, "call"); !strings.Contains(call, `"error":{"code":-32601`) {
		t.Errorf("tools/call was not refused: %s", call)
	}
	env := fakeClaudeFile(t, dir, "env")
	if strings.Contains(env, "must-not-leak") {
		t.Error("a server secret reached the CLI")
	}
	for _, want := range []string{"CLAUDE_CODE_OAUTH_TOKEN=oauth-token", "CLAUDE_CODE_DISABLE_THINKING=1", "CLAUDE_CODE_RESUME_INTERRUPTED_TURN=1"} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %s", want)
		}
	}

	var session []string
	for l := range strings.Lines(fakeClaudeFile(t, dir, "session")) {
		var e struct {
			Type    string          `json:"type"`
			Message json.RawMessage `json:"message"`
		}
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatal(err)
		}
		session = append(session, e.Type+string(e.Message))
	}
	if len(session) != 3 || !strings.Contains(session[1], `"name":"mcp__artex__Bash"`) || !strings.Contains(session[2], `"tool_use_id":"toolu_1"`) {
		t.Errorf("session = %q", session)
	}
	if system, tools := fakeClaudeFile(t, dir, "system"), fakeClaudeFile(t, dir, "tools"); !strings.Contains(system, "role prompt") ||
		!strings.Contains(system, "dddEND") || strings.Contains(tools, "dddEND") || !strings.Contains(tools, `"name":"Bash"`) {
		t.Error("the system prompt or the tool list is incomplete")
	}
	if cwd := strings.TrimSpace(fakeClaudeFile(t, dir, "cwd")); cwd == "" {
		t.Error("no working directory")
	} else if _, err := os.Stat(cwd); !os.IsNotExist(err) {
		t.Errorf("the conversation is still on disk in %s", cwd)
	}
}

func TestClaudeCLIComplete(t *testing.T) {
	fakeClaude(t, fakeClaudeToolReply)
	msg, stop, usage, err := claudeCLITestProvider(t, nil).Complete(context.Background(), claudeCLITestRequest())
	if err != nil {
		t.Fatal(err)
	}
	if calls := msg.ToolUses(); len(calls) != 1 || calls[0].Name != "mcp__x__scan" || msg.Content[0].Text != "Looking." || stop != "tool_use" || usage.OutputTokens != 7 {
		t.Fatalf("msg=%+v stop=%q usage=%+v", msg, stop, usage)
	}
}

func TestClaudeCLIUsageFromMessageStart(t *testing.T) {
	fakeClaude(t, strings.Replace(fakeClaudeToolReply, `"usage":{"input_tokens":2,"cache_read_input_tokens":40,"output_tokens":7}`, `"usage":{"output_tokens":7}`, 1))
	_, _, usage, err := claudeCLITestProvider(t, nil).Complete(context.Background(), claudeCLITestRequest())
	if err != nil || usage.CacheReadTokens != 40 || usage.InputTokens != 42 || usage.OutputTokens != 7 {
		t.Fatalf("usage=%+v err=%v", usage, err)
	}
}

func TestClaudeCLINoStopReason(t *testing.T) {
	fakeClaude(t, `cat <<'EOF'
{"type":"stream_event","event":{"type":"message_start","message":{}}}
{"type":"stream_event","event":{"type":"message_stop"}}
EOF
`)
	p := claudeCLITestProvider(t, nil)
	if _, _, err := collectClaude(p, claudeCLITestRequest()); err == nil || !strings.Contains(err.Error(), "stop reason") {
		t.Fatalf("stream err = %v", err)
	}
	if _, _, _, err := p.Complete(context.Background(), claudeCLITestRequest()); err == nil || !strings.Contains(err.Error(), "stop reason") {
		t.Fatalf("complete err = %v", err)
	}
}

// The status in the error decides between retry, failover and compaction.
func TestClaudeCLIErrors(t *testing.T) {
	result := func(fields string) string {
		return "echo '{\"type\":\"result\",\"is_error\":true," + fields + "}'\n"
	}
	started := "echo '{\"type\":\"stream_event\",\"event\":{\"type\":\"message_start\",\"message\":{}}}'\n"
	for _, tc := range []struct {
		name, reply, want string
		status            int
		quota             bool
	}{
		{"usage limit", result(`"api_error_status":429,"api_error":"usage_limit_reached","result":"You have hit your 5-hour limit"`), "5-hour limit", 402, true},
		{"rate limit", result(`"api_error_status":429,"result":"slow down"`), "slow down", 429, false},
		{"never logged in", result(`"api_error_status":null,"api_error":"no_credential","result":"Not logged in"`), "Not logged in", 401, false},
		{"login expired", result(`"api_error_status":401,"result":"Not logged in"`), "Not logged in", 401, false},
		{"too long", result(`"api_error_status":400,"result":"Prompt is too long"`), "too long", 400, false},
		{"crash", "echo boom >&2; exit 3\n", "boom", 0, false},
		{"mid-stream", started + result(`"api_error_status":529,"result":"Overloaded"`), "Overloaded", 529, false},
		{"mid-stream usage limit", started + result(`"api_error_status":429,"api_error":"usage_limit_reached","result":"You have hit your 5-hour limit"`), "5-hour limit", 402, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeClaude(t, tc.reply)
			_, _, err := collectClaude(claudeCLITestProvider(t, nil), claudeCLITestRequest())
			if err == nil || !strings.Contains(err.Error(), tc.want) || llmpolicy.HTTPStatus(err.Error()) != tc.status || IsQuotaExhaustedMessage(err.Error()) != tc.quota {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestClaudeCLIMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, _, err := collectClaude(claudeCLITestProvider(t, nil), claudeCLITestRequest())
	if err == nil || llmpolicy.HTTPStatus(err.Error()) != 404 {
		t.Fatalf("err = %v", err)
	}
}

func TestClaudeCLIIdleTimeout(t *testing.T) {
	fakeClaude(t, "echo '{\"type\":\"stream_event\",\"event\":{\"type\":\"message_start\",\"message\":{\"usage\":{}}}}'\nexec sleep 60\n")
	start := time.Now()
	_, _, err := collectClaude(claudeCLITestProvider(t, func(c *Config) { c.RequestTimeout = 2 * time.Second }), claudeCLITestRequest())
	if err == nil || time.Since(start) > 20*time.Second {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}
}

func TestClaudeCLIConfig(t *testing.T) {
	c := ConfigFrom("claude-code-cli", "", "https://x.example", "key", "")
	if c.NeedsAPIKey() || c.Provider() != "claude-code-cli" || c.Model != "sonnet" || c.BaseURL != "" || c.APIKey != "" {
		t.Fatalf("config = %+v", c)
	}
	c.Proxy = "http://127.0.0.1:8080"
	if _, err := c.NewProvider(); err == nil {
		t.Fatal("a profile proxy must be refused, not ignored")
	}
	t.Setenv("ARTEX_LLM_PROVIDER", "claude-code-cli")
	t.Setenv("ANTHROPIC_API_KEY", "")
	if c, ok := FromEnv(); !ok || c.Format != FormatClaudeCodeCLI || c.APIKey != "" {
		t.Fatalf("FromEnv = %+v, %v", c, ok)
	}
}

// Uses the real CLI and its login: ARTEX_TEST_CLAUDE_CLI=1 go test ./agent -run TestClaudeCLILive -v
func TestClaudeCLILive(t *testing.T) {
	if os.Getenv("ARTEX_TEST_CLAUDE_CLI") == "" {
		t.Skip("set ARTEX_TEST_CLAUDE_CLI=1 to call the logged-in Claude Code CLI")
	}
	if _, err := exec.LookPath("claude"); err != nil {
		t.Skip(err)
	}
	// Run alone, nothing else has captured an exported token.
	old := claudeOAuthToken
	t.Cleanup(func() { claudeOAuthToken = old })
	KeepClaudeOAuthToken()
	c := ConfigFrom("claude-code-cli", "haiku", "", "", "")
	if _, reply, err := TestConnection(context.Background(), c); err != nil {
		t.Fatal(err)
	} else {
		t.Logf("connection test reply: %q", reply)
	}
	p, err := c.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	// Two dependent tool results, so a lost or reordered history shows.
	req := llm.CompletionRequest{
		System:   []string{"You are a test agent. " + strings.Repeat("Follow the user's instructions exactly. ", 600)},
		Tools:    []llm.ToolSchema{{Name: "Lookup", Description: "Look up the number stored under a key.", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string"}}, "required": []string{"key"}}}},
		Messages: []llm.Message{llm.UserText("Look up the key alpha. Its value is the next key: look that up too, in a separate step. Then reply with only the final number.")},
	}
	for i, want := range []struct{ key, value string }{{"alpha", "zeta"}, {"zeta", "7431"}} {
		msg, acc, err := collectClaude(p, req)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("turn %d usage %+v", i+1, acc.Usage)
		calls := msg.ToolUses()
		if len(calls) != 1 || calls[0].Name != "Lookup" || !strings.Contains(string(calls[0].Input), want.key) {
			t.Fatalf("turn %d: %+v", i+1, msg)
		}
		req.Messages = append(req.Messages, msg, llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText(calls[0].ID, want.value, false)}})
	}
	msg, acc, err := collectClaude(p, req)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("turn 3 usage %+v", acc.Usage)
	if text := fmt.Sprint(msg.Content); !strings.Contains(text, "7431") || len(msg.ToolUses()) != 0 {
		t.Fatalf("final reply = %s", text)
	}
	if acc.Usage.CacheReadTokens == 0 {
		t.Error("the prompt cache was not reused between turns")
	}
}
