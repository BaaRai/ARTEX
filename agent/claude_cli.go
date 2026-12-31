package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

// FormatClaudeCodeCLI runs each model turn through the locally installed,
// already logged-in Claude Code CLI. The CLI only proposes tool calls: it gets
// the names and schemas of ARTEX's tools and none of its own, and the process is
// stopped when the reply ends. The agent loop, and with it every gate, budget
// and approval, stays in ARTEX.
const FormatClaudeCodeCLI llm.Format = "claude-code-cli"

const (
	claudeCLIDefaultModel = "sonnet"
	claudeCLIToolPrefix   = "mcp__artex__"
	// The CLI cuts an MCP tool description at 4096 characters.
	claudeCLIMaxDescription = 4000
	claudeCLIMaxLine        = 64 << 20

	claudeCLISystemNote = "Your tools carry the prefix " + claudeCLIToolPrefix + ": a tool these instructions call by its plain name, such as Bash, is " + claudeCLIToolPrefix + "Bash. " +
		"The # Environment section added to this conversation (working directory, platform, shell) describes the process that relays it, not the place where your tools run. Ignore that section."
)

// ClaudeCLIModels are the CLI's own model aliases. Full model IDs work too.
var ClaudeCLIModels = []string{"sonnet", "opus", "haiku"}

var claudeOAuthToken string

// KeepClaudeOAuthToken holds the CLI's long-lived token (claude setup-token) for
// the CLI process alone. Call it before the server scrubs its environment.
func KeepClaudeOAuthToken() { claudeOAuthToken = os.Getenv("CLAUDE_CODE_OAUTH_TOKEN") }

// newClaudeCLIProvider puts the CLI under Norma's Anthropic adapter, which then
// supplies the retries, timeouts, rate limit and quota handling of an API profile.
func (c Config) newClaudeCLIProvider() (llm.Provider, error) {
	if strings.TrimSpace(c.Proxy) != "" {
		return nil, errors.New("claude-code-cli does not support a profile proxy; set HTTPS_PROXY for the ARTEX server instead")
	}
	if c.Model == "" {
		c.Model = claudeCLIDefaultModel
	}
	c.Format = llm.FormatAnthropic
	c.BaseURL = "https://claude-code-cli.invalid" // never dialed
	c.APIKey = "unused"
	c.Options, c.SessionHeaderKey = llmpolicy.Options{}, ""
	c.HTTPTransport = claudeCLITransport{}
	return c.NewProvider()
}

// claudeCLITransport answers one Anthropic Messages request with one CLI run.
type claudeCLITransport struct{}

type claudeCLIRequest struct {
	Model    string `json:"model"`
	Messages []struct {
		Role    string                       `json:"role"`
		Content []map[string]json.RawMessage `json:"content"`
	} `json:"messages"`
	System []struct {
		Text string `json:"text"`
	} `json:"system"`
	Tools []struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		InputSchema map[string]any `json:"input_schema"`
	} `json:"tools"`
	MaxTokens int  `json:"max_tokens"`
	Stream    bool `json:"stream"`
	Thinking  struct {
		Type string `json:"type"`
	} `json:"thinking"`
	OutputConfig struct {
		Effort string `json:"effort"`
	} `json:"output_config"`
}

// claudeCLIError is a failure the CLI reported. status is 0 when no API answered.
type claudeCLIError struct {
	status int
	msg    string
}

func (e *claudeCLIError) Error() string { return "claude-code-cli: " + e.msg }

func (claudeCLITransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body claudeCLIRequest
	err := json.NewDecoder(req.Body).Decode(&body)
	_ = req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("claude-code-cli: decode request: %w", err)
	}
	bin, err := exec.LookPath("claude")
	if err != nil {
		// A status, so that the profile fails over instead of retrying.
		return claudeCLIResponse(req, &claudeCLIError{http.StatusNotFound, "the claude command is not in the server's PATH"}), nil
	}
	s, err := startClaudeCLI(req.Context(), bin, body)
	if err != nil {
		return nil, fmt.Errorf("claude-code-cli: %w", err)
	}
	// An API failure precedes the first event, so it can still become a status.
	first, err := s.next()
	if err == nil && body.Stream {
		s.writeEvent(first)
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: s, Request: req}, nil
	}
	defer s.Close()
	if err == nil {
		var msg []byte
		if msg, err = s.message(first); err == nil {
			return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(msg)), Request: req}, nil
		}
	}
	var cliErr *claudeCLIError
	if errors.As(err, &cliErr) && cliErr.status >= 400 {
		return claudeCLIResponse(req, cliErr), nil
	}
	return nil, err
}

func claudeCLIErrorBody(err error) []byte {
	b, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]any{"type": "api_error", "message": err.Error()}})
	return b
}

func claudeCLIResponse(req *http.Request, err *claudeCLIError) *http.Response {
	return &http.Response{
		StatusCode: err.status, Status: fmt.Sprintf("%d %s", err.status, http.StatusText(err.status)),
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(claudeCLIErrorBody(err))), Request: req,
	}
}

// claudeCLIRun is one CLI process. As a response body it reads as the reply's SSE stream.
type claudeCLIRun struct {
	ctx     context.Context
	cancel  context.CancelFunc
	cmd     *exec.Cmd
	dir     string
	in      io.WriteCloser
	out     *bufio.Scanner
	tools   []map[string]any
	content []json.RawMessage // finished blocks, for a non-streaming reply
	buf     bytes.Buffer
	done    bool
	stopped bool // a stop reason arrived
}

func startClaudeCLI(ctx context.Context, bin string, body claudeCLIRequest) (_ *claudeCLIRun, err error) {
	// A fresh directory: no project settings to pick up, and the conversation
	// is gone from disk when the turn ends.
	dir, err := os.MkdirTemp("", "artex-claude-")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer func() {
		if err != nil {
			cancel()
			_ = os.RemoveAll(dir)
		}
	}()
	s := &claudeCLIRun{ctx: ctx, cancel: cancel, dir: dir}

	system := []string{claudeCLISystemNote}
	for _, seg := range body.System {
		system = append(system, seg.Text)
	}
	for _, t := range body.Tools {
		desc, schema := t.Description, t.InputSchema
		if len(desc) > claudeCLIMaxDescription {
			system = append(system, "Full description of the tool "+claudeCLIToolPrefix+t.Name+":\n"+desc)
			desc = "See the full description of this tool in the system prompt."
		}
		if schema == nil {
			schema = map[string]any{"type": "object"}
		}
		s.tools = append(s.tools, map[string]any{"name": t.Name, "description": desc, "inputSchema": schema})
	}
	systemFile, sessionFile := filepath.Join(dir, "system.txt"), filepath.Join(dir, "session.jsonl")
	if err = os.WriteFile(systemFile, []byte(strings.Join(system, "\n\n")), 0o600); err != nil {
		return nil, err
	}
	session, err := claudeCLISession(body, dir)
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(sessionFile, session, 0o600); err != nil {
		return nil, err
	}

	args := []string{
		"-p", "--verbose", "--input-format", "stream-json", "--output-format", "stream-json", "--include-partial-messages",
		"--resume", sessionFile, "--no-session-persistence", "--max-turns", "1",
		"--tools", "", "--permission-mode", "dontAsk", "--strict-mcp-config", "--setting-sources", "", "--disable-slash-commands",
		"--system-prompt-file", systemFile, "--model=" + body.Model,
	}
	if len(s.tools) > 0 {
		args = append(args, "--mcp-config", `{"mcpServers":{"artex":{"type":"sdk","name":"artex"}}}`)
	}
	if body.OutputConfig.Effort != "" {
		args = append(args, "--effort="+body.OutputConfig.Effort)
	}
	s.cmd = exec.CommandContext(ctx, bin, args...)
	s.cmd.Dir = dir
	s.cmd.Env = claudeCLIEnv(body)
	s.cmd.WaitDelay = 2 * time.Second
	stderr, err := os.OpenFile(filepath.Join(dir, "stderr"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer stderr.Close()
	s.cmd.Stderr = stderr
	if s.in, err = s.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	out, err := s.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	s.out = bufio.NewScanner(out)
	s.out.Buffer(nil, claudeCLIMaxLine)
	if err = s.cmd.Start(); err != nil {
		return nil, err
	}
	s.send(map[string]any{"type": "control_request", "request_id": "init", "request": map[string]any{"subtype": "initialize"}})
	return s, nil
}

// claudeCLISession writes the conversation as a CLI session file, which keeps the
// tool calls and results native. The CLI's input stream cannot carry them.
func claudeCLISession(body claudeCLIRequest, dir string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	id, now := uuid.NewString(), time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	var parent any
	for _, m := range body.Messages {
		for _, b := range m.Content {
			if string(b["type"]) != `"tool_use"` {
				continue
			}
			var name string
			if err := json.Unmarshal(b["name"], &name); err != nil {
				return nil, err
			}
			b["name"], _ = json.Marshal(claudeCLIToolPrefix + name)
		}
		msg := map[string]any{"role": m.Role, "content": m.Content}
		if m.Role == "assistant" {
			msg["id"], msg["type"], msg["model"] = "msg_"+uuid.NewString(), "message", body.Model
			msg["usage"] = map[string]int{"input_tokens": 0, "output_tokens": 0}
		}
		self := uuid.NewString()
		if err := enc.Encode(map[string]any{
			"type": m.Role, "message": msg, "uuid": self, "parentUuid": parent, "sessionId": id,
			"timestamp": now, "cwd": dir, "isSidechain": false, "userType": "external", "version": "2.1.353",
		}); err != nil {
			return nil, err
		}
		parent = self
	}
	return buf.Bytes(), nil
}

// claudeCLIEnv is an allowlist: the CLI needs its login, not the server's secrets.
// Without ANTHROPIC_API_KEY the CLI can only use that login.
func claudeCLIEnv(body claudeCLIRequest) []string {
	env := []string{
		"CLAUDE_CODE_RESUME_INTERRUPTED_TURN=1", // answer the session's last message
		"CLAUDE_CODE_MAX_RETRIES=0",             // the profile's retry policy applies
		"CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK=1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"CLAUDE_CODE_DISABLE_AUTO_MEMORY=1",
		"DISABLE_AUTO_COMPACT=1", // ARTEX compacts
		"ENABLE_TOOL_SEARCH=false",
	}
	if body.MaxTokens > 0 {
		env = append(env, fmt.Sprintf("CLAUDE_CODE_MAX_OUTPUT_TOKENS=%d", body.MaxTokens))
	}
	if body.Thinking.Type == "disabled" {
		env = append(env, "CLAUDE_CODE_DISABLE_THINKING=1")
	}
	if claudeOAuthToken != "" {
		env = append(env, "CLAUDE_CODE_OAUTH_TOKEN="+claudeOAuthToken)
	}
	for _, k := range []string{
		"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "COMSPEC", "PATHEXT", "TEMP", "TMP",
	} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (s *claudeCLIRun) send(v any) {
	b, _ := json.Marshal(v)
	// A failed write means the process is gone; next reports why.
	_, _ = s.in.Write(append(b, '\n'))
}

// next returns the reply's next Anthropic stream event.
func (s *claudeCLIRun) next() (json.RawMessage, error) {
	for s.out.Scan() {
		var line struct {
			Type      string          `json:"type"`
			Event     json.RawMessage `json:"event"`
			Message   json.RawMessage `json:"message"`
			RequestID string          `json:"request_id"`
			Request   struct {
				Subtype string `json:"subtype"`
				Message struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
					Params struct {
						ProtocolVersion string `json:"protocolVersion"`
					} `json:"params"`
				} `json:"message"`
			} `json:"request"`
			Status   int      `json:"api_error_status"`
			APIError string   `json:"api_error"`
			Result   string   `json:"result"`
			Errors   []string `json:"errors"`
		}
		if json.Unmarshal(s.out.Bytes(), &line) != nil {
			continue
		}
		switch line.Type {
		case "stream_event":
			var ev struct {
				Type  string `json:"type"`
				Delta struct {
					StopReason string `json:"stop_reason"`
				} `json:"delta"`
			}
			_ = json.Unmarshal(line.Event, &ev)
			s.stopped = s.stopped || ev.Delta.StopReason != ""
			if ev.Type == "message_stop" && !s.stopped {
				return nil, &claudeCLIError{msg: "the reply was interrupted: it ended without a stop reason"}
			}
			return line.Event, nil
		case "assistant":
			var m struct {
				Content []json.RawMessage `json:"content"`
			}
			_ = json.Unmarshal(line.Message, &m)
			s.content = append(s.content, m.Content...)
		case "control_request":
			// The CLI asks for the tool list over its own stdio. A tools/call is
			// refused like any other method: nothing runs outside ARTEX's loop.
			rpc := map[string]any{"jsonrpc": "2.0"}
			if m := line.Request.Message; line.Request.Subtype != "mcp_message" {
				s.send(map[string]any{"type": "control_response", "response": map[string]any{"subtype": "error", "request_id": line.RequestID, "error": "not supported"}})
				continue
			} else if m.ID == nil {
				rpc["result"] = map[string]any{}
			} else {
				rpc["id"] = m.ID
				switch m.Method {
				case "initialize":
					rpc["result"] = map[string]any{"protocolVersion": m.Params.ProtocolVersion, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "artex", "version": "1"}}
				case "tools/list":
					rpc["result"] = map[string]any{"tools": s.tools}
				default:
					rpc["error"] = map[string]any{"code": -32601, "message": "not supported"}
				}
			}
			s.send(map[string]any{"type": "control_response", "response": map[string]any{"subtype": "success", "request_id": line.RequestID, "response": map[string]any{"mcp_response": rpc}}})
		case "result":
			e := &claudeCLIError{line.Status, strings.Join(append(line.Errors, line.Result), " ")}
			switch line.APIError {
			case "usage_limit_reached":
				e.status = http.StatusPaymentRequired // moves a task to its next profile, unlike a passing 429
			case "no_credential":
				e.status = http.StatusUnauthorized // the CLI never reached the API
			}
			return nil, e
		}
	}
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	stderr, _ := os.ReadFile(filepath.Join(s.dir, "stderr"))
	return nil, &claudeCLIError{msg: fmt.Sprintf("the CLI stopped without a reply: %v %s", s.out.Err(), stderr[:min(len(stderr), 2048)])}
}

// writeEvent queues one event as SSE, with ARTEX's own tool name in it.
func (s *claudeCLIRun) writeEvent(event json.RawMessage) {
	var ev struct {
		Type  string          `json:"type"`
		Block json.RawMessage `json:"content_block"`
	}
	_ = json.Unmarshal(event, &ev)
	if ev.Type == "content_block_start" {
		event, _ = json.Marshal(map[string]any{"type": ev.Type, "content_block": claudeCLIPlainBlock(ev.Block)})
	}
	s.done = ev.Type == "message_stop"
	fmt.Fprintf(&s.buf, "data: %s\n\n", event)
}

func claudeCLIPlainBlock(raw json.RawMessage) json.RawMessage {
	var b map[string]json.RawMessage
	var name string
	if json.Unmarshal(raw, &b) != nil || json.Unmarshal(b["name"], &name) != nil {
		return raw
	}
	b["name"], _ = json.Marshal(strings.TrimPrefix(name, claudeCLIToolPrefix))
	out, _ := json.Marshal(b)
	return out
}

func (s *claudeCLIRun) Read(p []byte) (int, error) {
	for s.buf.Len() == 0 {
		if s.done {
			return 0, io.EOF
		}
		event, err := s.next()
		switch {
		case s.ctx.Err() != nil:
			return 0, s.ctx.Err()
		case err != nil:
			s.done = true
			// The response is already a 200, and only the message survives:
			// the status must be in it for quota failover to see it.
			var cliErr *claudeCLIError
			if errors.As(err, &cliErr) && cliErr.status >= 400 {
				err = fmt.Errorf("status %d: %w", cliErr.status, err)
			}
			fmt.Fprintf(&s.buf, "data: %s\n\n", claudeCLIErrorBody(err))
		default:
			s.writeEvent(event)
		}
	}
	return s.buf.Read(p)
}

// message reads the whole reply as one Anthropic message.
func (s *claudeCLIRun) message(event json.RawMessage) ([]byte, error) {
	var stopReason string
	// message_delta need not repeat message_start's input and cache counts.
	usage := map[string]any{}
	for {
		var ev struct {
			Type  string `json:"type"`
			Delta struct {
				StopReason string `json:"stop_reason"`
			} `json:"delta"`
			Usage   json.RawMessage `json:"usage"`
			Message struct {
				Usage json.RawMessage `json:"usage"`
			} `json:"message"`
		}
		_ = json.Unmarshal(event, &ev)
		if ev.Type == "message_start" {
			_ = json.Unmarshal(ev.Message.Usage, &usage)
		}
		if ev.Type == "message_delta" {
			stopReason = ev.Delta.StopReason
			_ = json.Unmarshal(ev.Usage, &usage) // overlays the counts it carries
		}
		if ev.Type == "message_stop" {
			break
		}
		var err error
		if event, err = s.next(); err != nil {
			return nil, err
		}
	}
	for i, b := range s.content {
		s.content[i] = claudeCLIPlainBlock(b)
	}
	return json.Marshal(map[string]any{"type": "message", "role": "assistant", "content": s.content, "stop_reason": stopReason, "usage": usage})
}

func (s *claudeCLIRun) Close() error {
	s.cancel()
	_ = s.cmd.Wait()
	return os.RemoveAll(s.dir)
}
