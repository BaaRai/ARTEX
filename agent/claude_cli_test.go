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

func feedCLIWrapper(d *cliWrapperDecoder, s string, step int) string {
	var b strings.Builder
	for len(s) > 0 {
		n := step
		if n > len(s) {
			n = len(s)
		}
		b.WriteString(d.Feed(s[:n]))
		s = s[n:]
	}
	b.WriteString(d.Finish())
	return b.String()
}

func TestCLIWrapperDecoderStreamsText(t *testing.T) {
	dec := newCLIWrapperDecoder()
	prefix := `{"kind":"text","text":"Hello`
	got := dec.Feed(prefix)
	if got != "Hello" {
		t.Fatalf("before final fields = %q, want Hello", got)
	}
	rest := ` \"world\"\nπ 😀","tool_name":"","tool_input":{}}`
	var out strings.Builder
	out.WriteString(got)
	for i := 0; i < len(rest); i++ {
		out.WriteString(dec.Feed(rest[i : i+1]))
	}
	out.WriteString(dec.Finish())
	if got, want := out.String(), `Hello "world"`+"\n"+`π 😀`; got != want {
		t.Fatalf("streamed text = %q, want %q", got, want)
	}
}

func TestCLIWrapperDecoderEscapesAndNestedFields(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "unicode escapes",
			in:   `{"kind":"text","text":"\u00e9\uD83D\uDE00","tool_name":"","tool_input":{}}`,
			want: "é😀",
		},
		{
			name: "nested text field ignored",
			in:   `{"kind":"text","meta":{"text":"NOPE","nested":[{"text":"ALSO NOPE"}]},"text":"Yes","tool_input":{}}`,
			want: "Yes",
		},
		{
			name: "tool response not streamed",
			in:   `{"kind":"tool","text":"not streamed","tool_name":"Bash","tool_input":{"command":"id"}}`,
			want: "",
		},
		{
			name: "text before kind not streamed",
			in:   `{"text":"late","kind":"text","tool_name":"","tool_input":{}}`,
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, step := range []int{1, 2, 5, len(tc.in)} {
				dec := newCLIWrapperDecoder()
				if got := feedCLIWrapper(dec, tc.in, step); got != tc.want {
					t.Fatalf("step %d: got %q, want %q", step, got, tc.want)
				}
			}
		})
	}
}

func TestCLIResultMessage(t *testing.T) {
	req := llm.CompletionRequest{Tools: []llm.ToolSchema{{Name: "Bash"}}}
	result := claudeCLIResult{Subtype: "success"}
	result.StructuredOutput.Kind = "text"
	result.StructuredOutput.Text = "done"
	result.Usage = claudeCLIUsage{InputTokens: 2, OutputTokens: 122, CacheReadInputTokens: 1156, CacheCreationInputTokens: 1501}
	msg, stop, usage, err := cliResultMessage(req, result)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text() != "done" || stop != "end_turn" {
		t.Fatalf("msg=%q stop=%q", msg.Text(), stop)
	}
	if usage.InputTokens != 2659 || usage.OutputTokens != 122 || usage.CacheReadTokens != 1156 || usage.CacheWriteTokens != 1501 {
		t.Fatalf("usage = %+v", usage)
	}

	result.StructuredOutput.Kind = "tool"
	result.StructuredOutput.ToolName = "Bash"
	result.StructuredOutput.ToolInput = []byte(`{"command":"uname -a"}`)
	msg, stop, _, err = cliResultMessage(req, result)
	if err != nil {
		t.Fatal(err)
	}
	if stop != "tool_use" || len(msg.Content) != 1 || msg.Content[0].Type != llm.BlockToolUse || string(msg.Content[0].Input) != `{"command":"uname -a"}` {
		t.Fatalf("tool message = %+v, stop=%q", msg, stop)
	}

	result.StructuredOutput.ToolName = "Missing"
	if _, _, _, err = cliResultMessage(req, result); err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Fatalf("unknown tool error = %v", err)
	}
	result.StructuredOutput.ToolName = "Bash"
	result.StructuredOutput.ToolInput = []byte(`[]`)
	if _, _, _, err = cliResultMessage(req, result); err == nil || !strings.Contains(err.Error(), "invalid tool input") {
		t.Fatalf("invalid tool input error = %v", err)
	}
}

func TestClaudeCodeConfig(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "claude-code")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://ignored.example")
	t.Setenv("ANTHROPIC_API_KEY", "sk-must-not-be-used")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ARTEX_LLM_PROXY", "")
	cfg, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv did not accept claude-code")
	}
	if cfg.Format != FormatClaudeCode || cfg.Model != "sonnet" || cfg.BaseURL != DefaultClaudeCodeBaseURL || cfg.APIKey != "" || cfg.NeedsAPIKey() {
		t.Fatalf("config = %+v", cfg)
	}
	if p, err := cfg.NewProvider(); err != nil {
		t.Fatal(err)
	} else if _, ok := p.(*claudeCLIProvider); !ok {
		t.Fatalf("provider type = %T", p)
	}

	c := ConfigFrom("claude-code", "opus", "https://ignored.example", "secret", "socks5://127.0.0.1:1080")
	if c.Format != FormatClaudeCode || c.Model != "opus" || c.BaseURL != DefaultClaudeCodeBaseURL || c.APIKey != "" || c.Proxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("ConfigFrom = %+v", c)
	}
	if d := ConfigFrom("claude-code", "", "", "", ""); d.Model != "sonnet" {
		t.Fatalf("default model = %q", d.Model)
	}
}

func TestCLIEnvScrubsSecretsAndProxy(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"ANTHROPIC_API_KEY=secret",
		"ANTHROPIC_AUTH_TOKEN=secret",
		"ANTHROPIC_BASE_URL=https://evil.example",
		"CLAUDE_CODE_OAUTH_TOKEN=secret",
		"CLAUDE_CODE_USE_BEDROCK=1",
		"HTTP_PROXY=http://old.example",
		"https_proxy=http://old.example",
		"ALL_PROXY=socks5://old.example",
		"NO_PROXY=internal.example",
		"KEEP=me",
	}
	got := cliEnv(env, "http://127.0.0.1:8888")
	joined := strings.Join(got, "\n")
	for _, bad := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "old.example", "NO_PROXY"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("env leaked %q: %s", bad, joined)
		}
	}
	for _, want := range []string{"PATH=/usr/bin", "KEEP=me", "HTTP_PROXY=http://127.0.0.1:8888", "HTTPS_PROXY=http://127.0.0.1:8888", "ALL_PROXY=http://127.0.0.1:8888"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("env missing %q: %s", want, joined)
		}
	}

	direct := strings.Join(cliEnv(env, ""), "\n")
	for _, bad := range []string{"HTTP_PROXY", "https_proxy", "ALL_PROXY", "NO_PROXY", "KEEP=me"} {
		if bad == "KEEP=me" {
			if !strings.Contains(direct, bad) {
				t.Fatalf("direct env missing %q", bad)
			}
			continue
		}
		if strings.Contains(direct, bad) {
			t.Fatalf("direct env kept proxy %q: %s", bad, direct)
		}
	}
}

func fakeClaudeCLI(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake CLI uses a POSIX shell script")
	}
	script := `#!/bin/sh
cat >/dev/null
case "$FAKE_CLI_CASE" in
  text_json)
    printf '%s\n' '{"type":"result","subtype":"success","is_error":false,"result":"OK","structured_output":{"kind":"text","text":"OK","tool_name":"","tool_input":{}},"usage":{"input_tokens":2,"output_tokens":122,"cache_read_input_tokens":1156,"cache_creation_input_tokens":1501}}'
    ;;
  text_stream)
    printf '%s\n' '{"type":"stream_event","event":{"type":"message_start","message":{}}}'
    printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{\"kind\":\"text\",\"te"}}}'
    printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"xt\":\"Hi "}}}'
    printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"there\\n😀\",\"tool_name\":\"\",\"tool_input\":{}}"}}}'
    printf '%s\n' '{"type":"result","subtype":"success","is_error":false,"result":"{}","structured_output":{"kind":"text","text":"Hi there\n😀","tool_name":"","tool_input":{}},"usage":{"input_tokens":2,"output_tokens":10,"cache_read_input_tokens":3,"cache_creation_input_tokens":5}}'
    ;;
  tool_json)
    printf '%s\n' '{"type":"result","subtype":"success","is_error":false,"result":"{}","structured_output":{"kind":"tool","text":"","tool_name":"Bash","tool_input":{"command":"uname -a"}},"usage":{"input_tokens":5,"output_tokens":7}}'
    ;;
  tool_stream)
    printf '%s\n' '{"type":"stream_event","event":{"type":"message_start","message":{}}}'
    printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{\"kind\":\"tool\",\"text\":\"\",\"tool_name\":\"Bash\","}}}'
    printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"\"tool_input\":{\"command\":\"uname -a\"}}"}}}'
    printf '%s\n' '{"type":"result","subtype":"success","is_error":false,"result":"{}","structured_output":{"kind":"tool","text":"","tool_name":"Bash","tool_input":{"command":"uname -a"}},"usage":{"input_tokens":5,"output_tokens":7}}'
    ;;
  error_json)
    printf '%s\n' '{"type":"result","subtype":"error_during_execution","is_error":true,"result":"boom"}'
    exit 1
    ;;
  error_stream)
    printf '%s\n' '{"type":"result","subtype":"error_during_execution","is_error":true,"result":"overloaded"}'
    exit 1
    ;;
esac
`
	path := filepath.Join(t.TempDir(), "claude")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClaudeCLIProviderComplete(t *testing.T) {
	p := &claudeCLIProvider{model: "sonnet", path: fakeClaudeCLI(t)}
	req := llm.CompletionRequest{System: []string{"be brief"}, Messages: []llm.Message{llm.UserText("hi")}}

	t.Setenv("FAKE_CLI_CASE", "text_json")
	msg, stop, usage, err := p.Complete(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text() != "OK" || stop != "end_turn" || usage.InputTokens != 2659 || usage.OutputTokens != 122 {
		t.Fatalf("msg=%q stop=%q usage=%+v", msg.Text(), stop, usage)
	}

	t.Setenv("FAKE_CLI_CASE", "tool_json")
	req.Tools = []llm.ToolSchema{{Name: "Bash", Description: "run a command", InputSchema: map[string]any{"type": "object"}}}
	msg, stop, _, err = p.Complete(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if stop != "tool_use" || len(msg.Content) != 1 || msg.Content[0].Name != "Bash" || string(msg.Content[0].Input) != `{"command":"uname -a"}` {
		t.Fatalf("tool msg=%+v stop=%q", msg, stop)
	}

	t.Setenv("FAKE_CLI_CASE", "error_json")
	if _, _, _, err = p.Complete(context.Background(), req); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error = %v", err)
	}
}

func collectCLIStream(t *testing.T, p *claudeCLIProvider, req llm.CompletionRequest) ([]llm.StreamEvent, error) {
	t.Helper()
	var events []llm.StreamEvent
	for ev, err := range p.Stream(context.Background(), req) {
		if err != nil {
			return events, err
		}
		events = append(events, ev)
	}
	return events, nil
}

func TestClaudeCLIProviderStream(t *testing.T) {
	p := &claudeCLIProvider{model: "sonnet", path: fakeClaudeCLI(t)}
	req := llm.CompletionRequest{System: []string{"be brief"}, Messages: []llm.Message{llm.UserText("hi")}}

	t.Setenv("FAKE_CLI_CASE", "text_stream")
	events, err := collectCLIStream(t, p, req)
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	deltas := 0
	for _, ev := range events {
		if ev.Type == llm.SETextDelta {
			text.WriteString(ev.Text)
			deltas++
		}
	}
	if text.String() != "Hi there\n😀" || deltas < 2 {
		t.Fatalf("text=%q deltas=%d events=%+v", text.String(), deltas, events)
	}
	if events[0].Type != llm.SEMessageStart || events[len(events)-1].Type != llm.SEMessageStop {
		t.Fatalf("event bounds = %v .. %v", events[0].Type, events[len(events)-1].Type)
	}
	var delta *llm.StreamEvent
	for i := range events {
		if events[i].Type == llm.SEMessageDelta {
			delta = &events[i]
		}
	}
	if delta == nil || delta.StopReason != "end_turn" || delta.Usage.InputTokens != 10 || delta.Usage.OutputTokens != 10 {
		t.Fatalf("delta = %+v", delta)
	}

	t.Setenv("FAKE_CLI_CASE", "tool_stream")
	req.Tools = []llm.ToolSchema{{Name: "Bash"}}
	events, err = collectCLIStream(t, p, req)
	if err != nil {
		t.Fatal(err)
	}
	var start *llm.StreamEvent
	var input string
	for i := range events {
		switch events[i].Type {
		case llm.SETextDelta:
			t.Fatalf("tool stream emitted text %q", events[i].Text)
		case llm.SEToolUseStart:
			start = &events[i]
		case llm.SEToolInputJSON:
			input += events[i].Text
		}
	}
	if start == nil || start.ToolName != "Bash" || input != `{"command":"uname -a"}` {
		t.Fatalf("start=%+v input=%q events=%+v", start, input, events)
	}

	t.Setenv("FAKE_CLI_CASE", "error_stream")
	if _, err = collectCLIStream(t, p, req); err == nil || !strings.Contains(err.Error(), "overloaded") {
		t.Fatalf("stream error = %v", err)
	}
}
