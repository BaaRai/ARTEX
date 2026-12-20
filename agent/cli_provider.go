package agent

// CLI-backed LLM providers: the model is reached through a locally installed,
// already signed-in vendor CLI (a subscription / chat plan) instead of an API key.
//
//	claude-cli       -> `claude -p`  (Claude Code, Claude chat plan)
//	antigravity-cli  -> `agy -p`     (Antigravity CLI, Gemini)
//
// The CLI is used as a text backend only. Its own tools are switched off (Claude)
// or held in read-only plan mode inside an empty scratch directory (Antigravity),
// and ARTEX tools are offered to the model through a small <tool_call> text
// protocol so the ARTEX agent loop stays in charge of every action.
//
// The executable is NEVER taken from a profile: a profile is editable through the
// API, so a configurable path would turn "save a profile" into "run any program".
// It comes from ARTEX_CLAUDE_CLI / ARTEX_AGY_CLI (operator-owned) or auto-detection.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	FormatClaudeCLI      llm.Format = "claude-cli"
	FormatAntigravityCLI llm.Format = "antigravity-cli"
)

// IsCLIFormat reports whether a profile format is served by a local CLI (keyless,
// no base URL).
func IsCLIFormat(format string) bool {
	return format == string(FormatClaudeCLI) || format == string(FormatAntigravityCLI)
}

const (
	cliCallTimeout = 15 * time.Minute
	// A Windows command line holds ~32k UTF-16 units; leave room for the flags.
	cliMaxArgPrompt = 24000
	cliMaxLine      = 8 << 20
)

var cliModelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/\[\]-]{0,127}$`)

var cliEffortOK = map[string]bool{"none": true, "low": true, "medium": true, "high": true, "xhigh": true, "max": true}

// cliSlots bounds concurrent CLI processes per format: every call spawns a process
// and spends subscription quota, so an orchestrator fan-out must not start dozens.
var (
	cliSlotsMu sync.Mutex
	cliSlots   = map[llm.Format]chan struct{}{}
)

func cliSlot(f llm.Format) chan struct{} {
	cliSlotsMu.Lock()
	defer cliSlotsMu.Unlock()
	if ch, ok := cliSlots[f]; ok {
		return ch
	}
	n := 2
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_CLI_CONCURRENCY"))); err == nil && v > 0 && v <= 16 {
		n = v
	}
	ch := make(chan struct{}, n)
	cliSlots[f] = ch
	return ch
}

type cliProvider struct {
	format llm.Format
	bin    string
	model  string
	effort string
}

// ResolveCLIBinary finds the executable for a CLI format.
func ResolveCLIBinary(format llm.Format) (string, error) {
	var envName, name string
	var extra []string
	home, _ := os.UserHomeDir()
	switch format {
	case FormatClaudeCLI:
		envName, name = "ARTEX_CLAUDE_CLI", "claude"
		extra = []string{filepath.Join(home, ".local", "bin", "claude"+exeSuffix())}
	case FormatAntigravityCLI:
		envName, name = "ARTEX_AGY_CLI", "agy"
		extra = []string{filepath.Join(home, ".local", "bin", "agy"+exeSuffix())}
		if la := os.Getenv("LOCALAPPDATA"); la != "" {
			extra = append(extra, filepath.Join(la, "agy", "bin", "agy.exe"))
		}
	default:
		return "", fmt.Errorf("not a CLI format: %q", format)
	}
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		if !filepath.IsAbs(v) {
			return "", fmt.Errorf("%s must be an absolute path", envName)
		}
		if st, err := os.Stat(v); err != nil || st.IsDir() {
			return "", fmt.Errorf("%s points to %q, which is not a file", envName, v)
		}
		return v, nil
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, c := range extra {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("%s CLI not found: install it and sign in, or set %s to its absolute path", name, envName)
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func newCLIProvider(c Config) (llm.Provider, error) {
	bin, err := ResolveCLIBinary(c.Format)
	if err != nil {
		return nil, err
	}
	model := strings.TrimSpace(c.Model)
	if model != "" && !cliModelRE.MatchString(model) {
		return nil, errors.New("model name contains characters a CLI model id cannot have")
	}
	effort := strings.ToLower(strings.TrimSpace(c.ReasoningEffort))
	if effort != "" && !cliEffortOK[effort] {
		effort = ""
	}
	return &cliProvider{format: c.Format, bin: bin, model: model, effort: effort}, nil
}

// cliEnv drops credentials the CLI must not see. For Claude an API key in the
// environment would silently switch it from the chat plan to metered API billing.
func cliEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		u := strings.ToUpper(k)
		switch {
		case strings.HasPrefix(u, "ARTEX_"),
			strings.HasPrefix(u, "ANTHROPIC_"),
			strings.HasPrefix(u, "CLAUDE_CODE_USE_"),
			u == "DATABASE_URL", u == "PGPASSWORD",
			strings.HasSuffix(u, "_API_KEY"), strings.HasSuffix(u, "_SECRET"),
			strings.HasSuffix(u, "_PASSWORD"), strings.HasSuffix(u, "_DSN"):
			continue
		}
		out = append(out, kv)
	}
	return out
}

// ---- prompt rendering -------------------------------------------------------

const cliToolProtocol = `You are connected to a host program that can run tools for you.
To call a tool, write one block per call, exactly in this form, and then stop writing:
<tool_call>{"name":"TOOL_NAME","input":{...}}</tool_call>
The host runs the tool and answers in the next turn with <tool_result>. Never invent a tool result,
never describe a call instead of making it, and call only tools from this list. You may write a short
sentence before a call. If no tool is needed, answer normally without any <tool_call>.
Available tools (JSON):
`

func renderToolResult(b llm.ContentBlock) string {
	var sb strings.Builder
	for _, c := range b.Content {
		if c.Type == llm.BlockText {
			sb.WriteString(c.Text)
		}
	}
	errAttr := ""
	if b.IsError {
		errAttr = ` error="true"`
	}
	return fmt.Sprintf("<tool_result id=%q%s>\n%s\n</tool_result>", b.ToolUseID, errAttr, sb.String())
}

func renderCLIPrompt(req llm.CompletionRequest) string {
	var sb strings.Builder
	sys := strings.TrimSpace(strings.Join(req.System, "\n\n"))
	sb.WriteString("You are a stateless text-completion backend. Do not use any of your own tools, do not read or\n")
	sb.WriteString("write files, do not run commands. Continue the conversation below as the assistant.\n\n")
	if sys != "" {
		sb.WriteString("<system_instructions>\n" + sys + "\n</system_instructions>\n\n")
	}
	if len(req.Tools) > 0 {
		schemas, _ := json.Marshal(req.Tools)
		sb.WriteString(cliToolProtocol)
		sb.Write(schemas)
		sb.WriteString("\n\n")
	}
	sb.WriteString("<conversation>\n")
	for _, m := range req.Messages {
		role := "user"
		if m.Role == llm.RoleAssistant {
			role = "assistant"
		}
		var parts []string
		for _, b := range m.Content {
			switch b.Type {
			case llm.BlockText:
				if t := strings.TrimSpace(b.Text); t != "" {
					parts = append(parts, t)
				}
			case llm.BlockToolUse:
				in := string(b.Input)
				if strings.TrimSpace(in) == "" {
					in = "{}"
				}
				parts = append(parts, fmt.Sprintf(`<tool_call>{"id":%q,"name":%q,"input":%s}</tool_call>`, b.ID, b.Name, in))
			case llm.BlockToolResult:
				parts = append(parts, renderToolResult(b))
			}
		}
		if len(parts) == 0 {
			continue
		}
		sb.WriteString("[" + role + "]\n" + strings.Join(parts, "\n") + "\n\n")
	}
	sb.WriteString("</conversation>\n\nWrite only the next assistant turn.")
	return sb.String()
}

// ---- tool-call parsing ------------------------------------------------------

type cliToolCall struct {
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

var toolCallRE = regexp.MustCompile(`(?s)<tool_call>\s*(\{.*?\})\s*</tool_call>`)

// splitToolCalls separates the plain text from <tool_call> blocks. Calls naming a
// tool the request did not offer are dropped, never executed.
func splitToolCalls(text string, allowed map[string]bool) (string, []cliToolCall) {
	var calls []cliToolCall
	for _, m := range toolCallRE.FindAllStringSubmatch(text, -1) {
		var c cliToolCall
		if json.Unmarshal([]byte(m[1]), &c) != nil || !allowed[c.Name] {
			continue
		}
		if len(bytes.TrimSpace(c.Input)) == 0 {
			c.Input = json.RawMessage("{}")
		}
		calls = append(calls, c)
	}
	return strings.TrimSpace(toolCallRE.ReplaceAllString(text, "")), calls
}

func newCLIToolID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "cli_" + hex.EncodeToString(b)
}

// ---- running the CLI --------------------------------------------------------

type cliResult struct {
	text  string
	usage llm.Usage
}

// run executes one completion through the local CLI.
func (p *cliProvider) run(ctx context.Context, prompt string, onText func(string)) (cliResult, error) {
	return p.runLocal(ctx, prompt, onText)
}

// runLocal starts the CLI and calls onText for each streamed text fragment.
func (p *cliProvider) runLocal(ctx context.Context, prompt string, onText func(string)) (cliResult, error) {
	var res cliResult
	select {
	case cliSlot(p.format) <- struct{}{}:
		defer func() { <-cliSlot(p.format) }()
	case <-ctx.Done():
		return res, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, cliCallTimeout)
	defer cancel()

	dir, err := os.MkdirTemp("", "artex-cli-*")
	if err != nil {
		return res, fmt.Errorf("create scratch dir: %w", err)
	}
	defer os.RemoveAll(dir)

	var args []string
	var stdin io.Reader
	switch p.format {
	case FormatClaudeCLI:
		args = []string{"-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages",
			"--tools", "", "--no-session-persistence", "--setting-sources", "project", "--disable-slash-commands",
			"--system-prompt", "You are a text-completion backend. Follow the instructions in the user message."}
		if p.model != "" {
			args = append(args, "--model", p.model)
		}
		stdin = strings.NewReader(prompt)
	case FormatAntigravityCLI:
		arg := prompt
		if len(arg) > cliMaxArgPrompt {
			if err := os.WriteFile(filepath.Join(dir, "prompt.md"), []byte(prompt), 0o600); err != nil {
				return res, fmt.Errorf("write prompt file: %w", err)
			}
			arg = "Read the file prompt.md in the current directory completely and follow the instructions in it exactly. Reply only with the assistant turn it asks for."
		}
		args = []string{"--output-format", "stream-json", "--no-server", "--mode", "plan"}
		if p.model != "" {
			args = append(args, "--model", p.model)
		}
		if p.effort != "" {
			args = append(args, "--effort", p.effort)
		}
		// -p takes the prompt attached with '='; anything else is taken as its value.
		args = append(args, "-p="+arg)
	default:
		return res, fmt.Errorf("not a CLI format: %q", p.format)
	}

	cmd := exec.CommandContext(ctx, p.bin, args...)
	cmd.Dir = dir
	cmd.Env = cliEnv()
	cmd.Stdin = stdin
	cmd.WaitDelay = 5 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, max: 8 << 10}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return res, err
	}
	if err := cmd.Start(); err != nil {
		return res, fmt.Errorf("start %s: %w", filepath.Base(p.bin), err)
	}

	var streamed strings.Builder
	var parseErr error
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 0, 64<<10), cliMaxLine)
	emit := func(s string) {
		if s == "" {
			return
		}
		streamed.WriteString(s)
		onText(s)
	}
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var done bool
		switch p.format {
		case FormatClaudeCLI:
			done, parseErr = parseClaudeLine(line, emit, &res, streamed.Len() > 0)
		default:
			done, parseErr = parseAgyLine(line, emit, &res, streamed.Len() > 0)
		}
		if parseErr != nil || done {
			break
		}
	}
	scanErr := sc.Err()
	if parseErr != nil {
		cancel() // stop the process; the vendor message is the more useful error
	}
	waitErr := cmd.Wait()

	if parseErr != nil {
		return res, parseErr
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if scanErr != nil {
		return res, fmt.Errorf("read %s output: %w", filepath.Base(p.bin), scanErr)
	}
	res.text = streamed.String()
	if strings.TrimSpace(res.text) == "" {
		msg := strings.TrimSpace(stderr.String())
		if waitErr != nil {
			return res, fmt.Errorf("%s failed: %v %s", filepath.Base(p.bin), waitErr, clipCLI(msg))
		}
		return res, fmt.Errorf("%s returned no text %s", filepath.Base(p.bin), clipCLI(msg))
	}
	return res, nil
}

func clipCLI(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

type limitedWriter struct {
	w   *bytes.Buffer
	max int
}

func (l *limitedWriter) Write(b []byte) (int, error) {
	if room := l.max - l.w.Len(); room > 0 {
		if len(b) > room {
			l.w.Write(b[:room])
		} else {
			l.w.Write(b)
		}
	}
	return len(b), nil
}

// parseClaudeLine handles one `claude -p --output-format stream-json` line.
func parseClaudeLine(line []byte, emit func(string), res *cliResult, haveText bool) (bool, error) {
	var ev struct {
		Type   string `json:"type"`
		IsErr  bool   `json:"is_error"`
		Result string `json:"result"`
		Event  struct {
			Type  string `json:"type"`
			Delta struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
		} `json:"event"`
		Usage struct {
			In    int `json:"input_tokens"`
			Out   int `json:"output_tokens"`
			CRead int `json:"cache_read_input_tokens"`
			CWrit int `json:"cache_creation_input_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(line, &ev) != nil {
		return false, nil
	}
	switch ev.Type {
	case "stream_event":
		if ev.Event.Type == "content_block_delta" && ev.Event.Delta.Type == "text_delta" {
			emit(ev.Event.Delta.Text)
		}
	case "result":
		if ev.IsErr {
			return true, fmt.Errorf("claude CLI error: %s", clipCLI(ev.Result))
		}
		res.usage = llm.Usage{InputTokens: ev.Usage.In, OutputTokens: ev.Usage.Out, CacheReadTokens: ev.Usage.CRead, CacheWriteTokens: ev.Usage.CWrit}
		if !haveText {
			emit(ev.Result)
		}
		return true, nil
	}
	return false, nil
}

// parseAgyLine handles one `agy -p --output-format stream-json` line.
func parseAgyLine(line []byte, emit func(string), res *cliResult, haveText bool) (bool, error) {
	type usage struct {
		In    int `json:"input_tokens"`
		Out   int `json:"output_tokens"`
		Think int `json:"thinking_tokens"`
		CRead int `json:"cache_read_tokens"`
	}
	var ev struct {
		Event string `json:"event"`
		Step  struct {
			Type  string `json:"step_type"`
			Delta string `json:"text_delta"`
		} `json:"step_update"`
		Result struct {
			Status   string `json:"status"`
			Response string `json:"response"`
			Error    string `json:"error"`
			Usage    usage  `json:"usage"`
		} `json:"result"`
	}
	if json.Unmarshal(line, &ev) != nil {
		return false, nil
	}
	switch ev.Event {
	case "step_update":
		if ev.Step.Type == "agent_response" {
			emit(ev.Step.Delta)
		}
	case "result":
		if !strings.EqualFold(ev.Result.Status, "SUCCESS") {
			msg := ev.Result.Error
			if msg == "" {
				msg = ev.Result.Status
			}
			return true, fmt.Errorf("antigravity CLI error: %s", clipCLI(msg))
		}
		u := ev.Result.Usage
		res.usage = llm.Usage{InputTokens: u.In, OutputTokens: u.Out + u.Think, CacheReadTokens: u.CRead}
		if !haveText {
			emit(ev.Result.Response)
		}
		return true, nil
	}
	return false, nil
}

// ---- llm.Provider -----------------------------------------------------------

func (p *cliProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		prompt := renderCLIPrompt(req)
		allowed := make(map[string]bool, len(req.Tools))
		for _, t := range req.Tools {
			allowed[t.Name] = true
		}
		withTools := len(allowed) > 0
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		stopped := false
		onText := func(s string) {
			// With tools the text is parsed for <tool_call> blocks first, so it is
			// held back; without tools it streams straight through.
			if withTools || stopped {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: s}, nil) {
				stopped = true
			}
		}
		res, err := p.run(ctx, prompt, onText)
		if stopped {
			return
		}
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		stop := "end_turn"
		if withTools {
			text, calls := splitToolCalls(res.text, allowed)
			if text != "" && !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil) {
				return
			}
			for i, c := range calls {
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: newCLIToolID(), ToolName: c.Name, ToolIndex: i}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(c.Input), ToolIndex: i}, nil) {
					return
				}
			}
			if len(calls) > 0 {
				stop = "tool_use"
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: res.usage}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *cliProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// ListCLIModels returns the model ids a CLI offers: `agy models` for Antigravity,
// the stable aliases for Claude Code.
func ListCLIModels(ctx context.Context, format llm.Format) ([]string, error) {
	switch format {
	case FormatClaudeCLI:
		if _, err := ResolveCLIBinary(format); err != nil {
			return nil, err
		}
		return []string{"opus", "sonnet", "haiku"}, nil
	case FormatAntigravityCLI:
		bin, err := ResolveCLIBinary(format)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "models")
		cmd.Env = cliEnv()
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("agy models failed: %w", err)
		}
		var ids []string
		for _, ln := range strings.Split(string(out), "\n") {
			id, _, _ := strings.Cut(strings.TrimSpace(ln), "\t")
			if cliModelRE.MatchString(id) {
				ids = append(ids, id)
			}
		}
		return ids, nil
	}
	return nil, fmt.Errorf("not a CLI format: %q", format)
}
