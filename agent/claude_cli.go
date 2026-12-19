package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
)

// claudeCLIProvider delegates each completion to Claude Code's supported
// non-interactive CLI. Claude Code owns subscription authentication; ARTEX
// never reads OAuth tokens or impersonates the CLI in HTTP requests.
type claudeCLIProvider struct {
	model string
	path  string
	proxy string
}

type claudeCLIUsage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
}

// norm folds Anthropic's cache buckets into the total input count, matching
// norma's Anthropic adapter (InputTokens includes cached tokens).
func (u claudeCLIUsage) norm() llm.Usage {
	return llm.Usage{
		InputTokens:      u.InputTokens + u.CacheReadInputTokens + u.CacheCreationInputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadInputTokens,
		CacheWriteTokens: u.CacheCreationInputTokens,
	}
}

type claudeCLIResult struct {
	Type             string `json:"type"`
	Subtype          string `json:"subtype"`
	IsError          bool   `json:"is_error"`
	Result           string `json:"result"`
	StructuredOutput struct {
		Kind      string          `json:"kind"`
		Text      string          `json:"text"`
		ToolName  string          `json:"tool_name"`
		ToolInput json.RawMessage `json:"tool_input"`
	} `json:"structured_output"`
	Usage claudeCLIUsage `json:"usage"`
}

func (p *claudeCLIProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	result, err := p.invoke(ctx, req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return cliResultMessage(req, result)
}

func cliResultMessage(req llm.CompletionRequest, result claudeCLIResult) (llm.Message, string, llm.Usage, error) {
	usage := result.Usage.norm()
	out := result.StructuredOutput
	switch out.Kind {
	case "text":
		text := out.Text
		if text == "" {
			text = result.Result
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}, "end_turn", usage, nil
	case "tool":
		if !cliHasTool(req.Tools, out.ToolName) {
			return llm.Message{}, "", usage, fmt.Errorf("claude-code CLI selected unknown tool %q", out.ToolName)
		}
		if len(out.ToolInput) == 0 {
			out.ToolInput = json.RawMessage(`{}`)
		}
		var args map[string]any
		if err := json.Unmarshal(out.ToolInput, &args); err != nil || args == nil {
			return llm.Message{}, "", usage, errors.New("claude-code CLI returned invalid tool input")
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("cli_%d", time.Now().UnixNano()), Name: out.ToolName, Input: out.ToolInput}}}, "tool_use", usage, nil
	default:
		return llm.Message{}, "", usage, fmt.Errorf("claude-code CLI omitted structured output (subtype %q)", result.Subtype)
	}
}

func (p *claudeCLIProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.streamCLI(ctx, req, yield)
	}
}

func (p *claudeCLIProvider) streamCLI(ctx context.Context, req llm.CompletionRequest, yield func(llm.StreamEvent, error) bool) {
	cmd, prompt, cancel, err := p.cliCommand(ctx, req, true)
	if err != nil {
		yield(llm.StreamEvent{}, err)
		return
	}
	defer cancel()
	cmd.Stdin = bytes.NewReader(prompt)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		yield(llm.StreamEvent{}, fmt.Errorf("claude-code CLI stdout: %w", err))
		return
	}
	var stderr limitedBuffer
	stderr.limit = 1 << 20
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		yield(llm.StreamEvent{}, fmt.Errorf("claude-code CLI start: %w", err))
		return
	}
	waited := false
	cleanup := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		if !waited {
			_ = cmd.Wait()
			waited = true
		}
	}
	defer cleanup()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 32<<20)
	dec := newCLIWrapperDecoder()
	var streamed strings.Builder
	var final *claudeCLIResult
	started := false
	start := func() bool {
		if started {
			return true
		}
		started = true
		return yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil)
	}

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var env struct {
			Type  string          `json:"type"`
			Event json.RawMessage `json:"event"`
		}
		if err := json.Unmarshal(line, &env); err != nil {
			cleanup()
			yield(llm.StreamEvent{}, fmt.Errorf("claude-code CLI emitted invalid stream event: %w", err))
			return
		}
		switch env.Type {
		case "stream_event":
			if len(env.Event) == 0 {
				continue
			}
			var ev cliStreamEvent
			if err := json.Unmarshal(env.Event, &ev); err != nil {
				cleanup()
				yield(llm.StreamEvent{}, fmt.Errorf("claude-code CLI emitted invalid event payload: %w", err))
				return
			}
			if ev.Type == "message_start" && !start() {
				return
			}
			if ev.Type == "content_block_delta" && ev.Delta.Type == "input_json_delta" && ev.Delta.PartialJSON != "" {
				if chunk := dec.Feed(ev.Delta.PartialJSON); chunk != "" {
					streamed.WriteString(chunk)
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: chunk}, nil) {
						return
					}
				}
			}
		case "result":
			var r claudeCLIResult
			if err := json.Unmarshal(line, &r); err != nil {
				cleanup()
				yield(llm.StreamEvent{}, fmt.Errorf("claude-code CLI emitted invalid result: %w", err))
				return
			}
			final = &r
		}
	}
	if err := scanner.Err(); err != nil {
		cleanup()
		yield(llm.StreamEvent{}, fmt.Errorf("claude-code CLI stream read failed: %w", err))
		return
	}
	waitErr := cmd.Wait()
	waited = true
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if final != nil && strings.TrimSpace(final.Result) != "" {
			msg = final.Result
		}
		if msg == "" {
			msg = waitErr.Error()
		}
		yield(llm.StreamEvent{}, fmt.Errorf("claude-code CLI failed: %s", truncateCLIError(msg, 1200)))
		return
	}
	if final == nil {
		yield(llm.StreamEvent{}, errors.New("claude-code CLI returned no result"))
		return
	}
	if final.IsError || final.Subtype == "error" {
		yield(llm.StreamEvent{}, fmt.Errorf("claude-code CLI: %s", truncateCLIError(final.Result, 1200)))
		return
	}
	if !start() {
		return
	}
	if tail := dec.Finish(); tail != "" {
		streamed.WriteString(tail)
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: tail}, nil) {
			return
		}
	}
	msg, stop, usage, err := cliResultMessage(req, *final)
	if err != nil {
		yield(llm.StreamEvent{}, err)
		return
	}
	switch final.StructuredOutput.Kind {
	case "text":
		finalText := final.StructuredOutput.Text
		if finalText == "" {
			finalText = final.Result
		}
		have := streamed.String()
		if !strings.HasPrefix(finalText, have) {
			yield(llm.StreamEvent{}, errors.New("claude-code CLI streamed text did not match final result"))
			return
		}
		if rest := finalText[len(have):]; rest != "" {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: rest}, nil) {
				return
			}
		}
	case "tool":
		for _, b := range msg.Content {
			if b.Type != llm.BlockToolUse {
				continue
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil) {
				return
			}
		}
	}
	if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: usage}, nil) {
		return
	}
	yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
}

type cliStreamEvent struct {
	Type  string `json:"type"`
	Index int    `json:"index"`
	Delta struct {
		Type        string `json:"type"`
		PartialJSON string `json:"partial_json"`
		Text        string `json:"text"`
	} `json:"delta"`
}

func (p *claudeCLIProvider) invoke(ctx context.Context, req llm.CompletionRequest) (claudeCLIResult, error) {
	cmd, prompt, cancel, err := p.cliCommand(ctx, req, false)
	if err != nil {
		return claudeCLIResult{}, err
	}
	defer cancel()
	cmd.Stdin = bytes.NewReader(prompt)
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = 32<<20, 1<<20
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var result claudeCLIResult
		if json.Unmarshal(stdout.Bytes(), &result) == nil && strings.TrimSpace(result.Result) != "" {
			return result, fmt.Errorf("claude-code CLI: %s", truncateCLIError(result.Result, 1200))
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return claudeCLIResult{}, fmt.Errorf("claude-code CLI failed: %s", truncateCLIError(msg, 1200))
	}
	var result claudeCLIResult
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		return result, fmt.Errorf("claude-code CLI returned invalid JSON: %w", err)
	}
	if result.IsError || result.Subtype == "error" {
		return result, fmt.Errorf("claude-code CLI: %s", truncateCLIError(result.Result, 1200))
	}
	return result, nil
}

func (p *claudeCLIProvider) cliCommand(ctx context.Context, req llm.CompletionRequest, streaming bool) (*exec.Cmd, []byte, context.CancelFunc, error) {
	command := strings.TrimSpace(p.path)
	if command == "" {
		command = strings.TrimSpace(os.Getenv("CLAUDE_CODE_CLI"))
	}
	if command == "" {
		command = "claude"
	}
	model := p.model
	if model == "" {
		model = "sonnet"
	}
	schema, err := cliOutputSchema(req.Tools)
	if err != nil {
		return nil, nil, nil, err
	}
	prompt, err := cliPrompt(req)
	if err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	args := []string{"--print", "--no-session-persistence", "--safe-mode", "--strict-mcp-config", "--disable-slash-commands", "--permission-prompts", "none", "--tools", "", "--model", model, "--json-schema", string(schema)}
	if streaming {
		args = append(args, "--verbose", "--output-format", "stream-json", "--include-partial-messages")
	} else {
		args = append(args, "--output-format", "json")
	}
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Dir = os.TempDir()
	cmd.Env = cliEnv(os.Environ(), p.proxy)
	return cmd, prompt, cancel, nil
}

func cliPrompt(req llm.CompletionRequest) ([]byte, error) {
	var b strings.Builder
	b.WriteString("Act as the model for ARTEX. Follow the system instructions and answer the supplied conversation. Use one provided tool only when needed; never claim that you executed it. Return one structured text answer or one tool call.\n\nSYSTEM INSTRUCTIONS:\n")
	for _, part := range req.System {
		b.WriteString(part)
		b.WriteString("\n\n")
	}
	b.WriteString("AVAILABLE TOOLS (JSON schemas):\n")
	tools, err := json.Marshal(req.Tools)
	if err != nil {
		return nil, err
	}
	b.Write(tools)
	b.WriteString("\n\nCONVERSATION (JSON):\n")
	messages, err := json.Marshal(req.Messages)
	if err != nil {
		return nil, err
	}
	b.Write(messages)
	if b.Len() > 9<<20 {
		return nil, fmt.Errorf("claude-code CLI input is %d bytes; the CLI limit is 10 MB", b.Len())
	}
	return []byte(b.String()), nil
}

func cliOutputSchema(tools []llm.ToolSchema) ([]byte, error) {
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	if len(names) == 0 {
		names = []string{""}
	}
	return json.Marshal(map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"kind":       map[string]any{"type": "string", "enum": []string{"text", "tool"}},
		"text":       map[string]any{"type": "string"},
		"tool_name":  map[string]any{"type": "string", "enum": names},
		"tool_input": map[string]any{"type": "object"},
	}, "required": []string{"kind", "text", "tool_name", "tool_input"}})
}

func cliHasTool(tools []llm.ToolSchema, name string) bool {
	for _, t := range tools {
		if t.Name == name {
			return true
		}
	}
	return false
}

func cliIsProxyEnv(key string) bool {
	switch strings.ToUpper(key) {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
		return true
	}
	return false
}

func cliEnv(env []string, proxy string) []string {
	blocked := map[string]bool{
		"ANTHROPIC_API_KEY": true, "ANTHROPIC_AUTH_TOKEN": true,
		"ANTHROPIC_BASE_URL": true, "CLAUDE_CODE_OAUTH_TOKEN": true,
		"CLAUDE_CODE_USE_BEDROCK": true, "CLAUDE_CODE_USE_VERTEX": true,
		"CLAUDE_CODE_USE_FOUNDRY": true,
	}
	clean := make([]string, 0, len(env)+3)
	for _, item := range env {
		key, _, ok := strings.Cut(item, "=")
		if !ok || blocked[strings.ToUpper(key)] || cliIsProxyEnv(key) {
			continue
		}
		clean = append(clean, item)
	}
	if strings.TrimSpace(proxy) != "" {
		return append(clean, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy, "ALL_PROXY="+proxy)
	}
	return clean
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.Len() < b.limit {
		keep := b.limit - b.Len()
		if keep > n {
			keep = n
		}
		_, _ = b.Buffer.Write(p[:keep])
	}
	return n, nil
}

func truncateCLIError(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// cliWrapperDecoder incrementally extracts the top-level "text" string from
// Claude Code's StructuredOutput tool input JSON. Only text responses are
// forwarded while streaming; tool calls wait for the validated result.
type cliWrapperDecoder struct {
	state       int
	done        bool
	curKey      string
	strBuf      []byte
	strTarget   int
	captureText bool
	kind        string
	kindKnown   bool
	textOut     []byte
	esc         bool
	hexMode     bool
	hexDigits   []byte
	highSurr    rune
	depth       int
	skipInStr   bool
	skipEsc     bool
}

const (
	cliDecStart = iota
	cliDecKeyOrEnd
	cliDecColon
	cliDecValue
	cliDecString
	cliDecSkipContainer
	cliDecSkipScalar
	cliDecDone
)

const (
	cliStrKey = iota
	cliStrKind
	cliStrText
	cliStrSkip
)

func newCLIWrapperDecoder() *cliWrapperDecoder {
	return &cliWrapperDecoder{state: cliDecStart}
}

func (d *cliWrapperDecoder) Feed(chunk string) string {
	if d.done {
		return ""
	}
	for i := 0; i < len(chunk); i++ {
		b := chunk[i]
		if d.state == cliDecString {
			d.stringByte(b)
			continue
		}
		switch d.state {
		case cliDecStart:
			if b == '{' {
				d.state = cliDecKeyOrEnd
			}
		case cliDecKeyOrEnd:
			switch {
			case b == '"':
				d.strTarget = cliStrKey
				d.strBuf = d.strBuf[:0]
				d.state = cliDecString
				d.esc, d.hexMode, d.hexDigits, d.highSurr = false, false, d.hexDigits[:0], 0
			case b == '}':
				d.state = cliDecDone
				d.done = true
			}
		case cliDecColon:
			if b == ':' {
				d.state = cliDecValue
			}
		case cliDecValue:
			switch {
			case b == ' ' || b == '\t' || b == '\r' || b == '\n':
			case b == '"':
				d.strBuf = d.strBuf[:0]
				d.captureText = false
				switch d.curKey {
				case "kind":
					d.strTarget = cliStrKind
				case "text":
					if d.kindKnown && d.kind == "text" {
						d.strTarget = cliStrText
						d.captureText = true
						d.textOut = d.textOut[:0]
					} else {
						d.strTarget = cliStrSkip
					}
				default:
					d.strTarget = cliStrSkip
				}
				d.state = cliDecString
				d.esc, d.hexMode, d.hexDigits, d.highSurr = false, false, d.hexDigits[:0], 0
			case b == '{' || b == '[':
				d.depth = 1
				d.skipInStr = false
				d.skipEsc = false
				d.state = cliDecSkipContainer
			default:
				d.state = cliDecSkipScalar
			}
		case cliDecSkipContainer:
			if d.skipEsc {
				d.skipEsc = false
				continue
			}
			if d.skipInStr {
				if b == '\\' {
					d.skipEsc = true
				} else if b == '"' {
					d.skipInStr = false
				}
				continue
			}
			switch b {
			case '"':
				d.skipInStr = true
			case '{', '[':
				d.depth++
			case '}', ']':
				d.depth--
				if d.depth <= 0 {
					d.state = cliDecKeyOrEnd
				}
			}
		case cliDecSkipScalar:
			switch b {
			case ' ', '\t', '\r', '\n':
				d.state = cliDecKeyOrEnd
			case ',':
				d.state = cliDecKeyOrEnd
			case '}':
				d.state = cliDecDone
				d.done = true
			}
		}
	}
	return d.drain(false)
}

func (d *cliWrapperDecoder) Finish() string {
	return d.drain(true)
}

func (d *cliWrapperDecoder) drain(flush bool) string {
	b := d.textOut
	if len(b) == 0 {
		return ""
	}
	cut := len(b)
	if !flush {
		for i := 1; i <= 3 && i <= len(b); i++ {
			idx := len(b) - i
			if utf8.RuneStart(b[idx]) {
				if !utf8.FullRune(b[idx:]) {
					cut = idx
				}
				break
			}
		}
	}
	if cut == 0 {
		return ""
	}
	out := string(b[:cut])
	d.textOut = append([]byte(nil), b[cut:]...)
	return out
}

func (d *cliWrapperDecoder) stringByte(b byte) {
	if d.hexMode {
		d.hexDigits = append(d.hexDigits, b)
		if len(d.hexDigits) < 4 {
			return
		}
		v, err := strconv.ParseUint(string(d.hexDigits), 16, 16)
		d.hexMode = false
		d.hexDigits = d.hexDigits[:0]
		if err != nil {
			d.emitRune(utf8.RuneError)
			return
		}
		d.handleRune(rune(v))
		return
	}
	if d.esc {
		d.esc = false
		if b == 'u' {
			d.hexMode = true
			d.hexDigits = d.hexDigits[:0]
			return
		}
		d.flushHighSurrogate()
		switch b {
		case '"', '\\', '/':
			d.emitByte(b)
		case 'b':
			d.emitByte('\b')
		case 'f':
			d.emitByte('\f')
		case 'n':
			d.emitByte('\n')
		case 'r':
			d.emitByte('\r')
		case 't':
			d.emitByte('\t')
		default:
			d.emitByte(b)
		}
		return
	}
	switch b {
	case '\\':
		d.esc = true
	case '"':
		d.flushHighSurrogate()
		d.finishString()
	default:
		d.emitByte(b)
	}
}

func (d *cliWrapperDecoder) handleRune(r rune) {
	if d.highSurr != 0 {
		if r >= 0xDC00 && r <= 0xDFFF {
			d.emitRune(utf16.DecodeRune(d.highSurr, r))
			d.highSurr = 0
			return
		}
		d.emitRune(utf8.RuneError)
		d.highSurr = 0
	}
	if r >= 0xD800 && r <= 0xDBFF {
		d.highSurr = r
		return
	}
	d.emitRune(r)
}

func (d *cliWrapperDecoder) flushHighSurrogate() {
	if d.highSurr != 0 {
		d.emitRune(utf8.RuneError)
		d.highSurr = 0
	}
}

func (d *cliWrapperDecoder) emitRune(r rune) {
	switch d.strTarget {
	case cliStrKey, cliStrKind:
		d.strBuf = utf8.AppendRune(d.strBuf, r)
	case cliStrText:
		if d.captureText {
			d.textOut = utf8.AppendRune(d.textOut, r)
		}
	}
}

func (d *cliWrapperDecoder) emitByte(b byte) {
	switch d.strTarget {
	case cliStrKey, cliStrKind:
		d.strBuf = append(d.strBuf, b)
	case cliStrText:
		if d.captureText {
			d.textOut = append(d.textOut, b)
		}
	}
}

func (d *cliWrapperDecoder) finishString() {
	d.esc = false
	d.hexMode = false
	d.hexDigits = d.hexDigits[:0]
	d.highSurr = 0
	switch d.strTarget {
	case cliStrKey:
		d.curKey = string(d.strBuf)
		d.state = cliDecColon
	case cliStrKind:
		d.kind = string(d.strBuf)
		d.kindKnown = true
		d.state = cliDecKeyOrEnd
	case cliStrText:
		d.captureText = false
		d.state = cliDecKeyOrEnd
	case cliStrSkip:
		d.state = cliDecKeyOrEnd
	}
}
