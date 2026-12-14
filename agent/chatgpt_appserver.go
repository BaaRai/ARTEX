package agent

// This file is the deliberately small ARTEX boundary to the Codex App Server.
// Codex manages OAuth and ARTEX seals its credential file between sessions.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	FormatChatGPT llm.Format = "chatgpt"

	ChatGPTEnabledEnv        = "ARTEX_CHATGPT_ENABLED"
	ChatGPTExecutableEnv     = "ARTEX_CHATGPT_APP_SERVER"
	ChatGPTVersionEnv        = "ARTEX_CHATGPT_APP_SERVER_VERSION"
	ChatGPTCredentialsEnv    = "ARTEX_CHATGPT_CREDENTIAL_DIR"
	ChatGPTWorkingDirEnv     = "ARTEX_CHATGPT_WORKING_DIR"
	ChatGPTModelEnv          = "ARTEX_CHATGPT_MODEL"
	ChatGPTMaxTurnsEnv       = "ARTEX_CHATGPT_MAX_CONCURRENT_TURNS"
	ChatGPTAllowSelectEnv    = "ARTEX_CHATGPT_ALLOW_SELECTION"
	DefaultChatGPTModel      = "gpt-6.1-sol"
	defaultChatGPTExecutable = "codex"
)

var (
	ErrChatGPTDisabled        = errors.New("ChatGPT provider is disabled")
	ErrChatGPTUnavailable     = errors.New("ChatGPT App Server is unavailable")
	ErrChatGPTUnauthenticated = errors.New("ChatGPT account is not authenticated")
	ErrChatGPTUsageLimit      = errors.New("ChatGPT usage limit reached")
	ErrChatGPTContextWindow   = errors.New("ChatGPT context window exceeded")
	ErrChatGPTCancelled       = errors.New("ChatGPT turn cancelled")
)

// IsChatGPTError identifies failures that must remain on the configured OAuth
// provider. The task router uses this to prevent an implicit API-key fallback.
func IsChatGPTError(err error) bool {
	return errors.Is(err, ErrChatGPTDisabled) ||
		errors.Is(err, ErrChatGPTUnavailable) ||
		errors.Is(err, ErrChatGPTUnauthenticated) ||
		errors.Is(err, ErrChatGPTUsageLimit) ||
		errors.Is(err, ErrChatGPTContextWindow) ||
		errors.Is(err, ErrChatGPTCancelled)
}

// ChatGPTAppServerConfig is installation-wide. It intentionally has no token
// field: authentication is performed by the child process in CODEX_HOME.
type ChatGPTAppServerConfig struct {
	Enabled            bool
	Executable         string
	ExecutableVersion  string
	CredentialDir      string
	WorkingDir         string
	Model              string
	MaxConcurrentTurns int
	AllowProfileSelect bool
	proxy              string
}

func ChatGPTAppServerConfigFromEnv() ChatGPTAppServerConfig {
	enabledRaw := strings.TrimSpace(os.Getenv(ChatGPTEnabledEnv))
	return ChatGPTAppServerConfig{
		Enabled:            enabledRaw == "1" || strings.EqualFold(enabledRaw, "true") || strings.EqualFold(enabledRaw, "yes") || strings.EqualFold(enabledRaw, "on"),
		Executable:         strings.TrimSpace(envOrDefault(ChatGPTExecutableEnv, defaultChatGPTExecutable)),
		ExecutableVersion:  strings.TrimSpace(os.Getenv(ChatGPTVersionEnv)),
		CredentialDir:      strings.TrimSpace(os.Getenv(ChatGPTCredentialsEnv)),
		proxy:              strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY")),
		WorkingDir:         strings.TrimSpace(os.Getenv(ChatGPTWorkingDirEnv)),
		Model:              strings.TrimSpace(envOrDefault(ChatGPTModelEnv, DefaultChatGPTModel)),
		MaxConcurrentTurns: envInt(ChatGPTMaxTurnsEnv),
		AllowProfileSelect: strings.EqualFold(strings.TrimSpace(os.Getenv(ChatGPTAllowSelectEnv)), "true") || os.Getenv(ChatGPTAllowSelectEnv) == "1",
	}
}

func envOrDefault(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func envInt(name string) int {
	var n int
	_, _ = fmt.Sscanf(strings.TrimSpace(os.Getenv(name)), "%d", &n)
	if n < 0 {
		return 0
	}
	return n
}

type ChatGPTLoginChallenge struct {
	LoginID         string `json:"-"`
	VerificationURL string `json:"verificationUrl"`
	UserCode        string `json:"userCode"`
}

type ChatGPTStatus struct {
	State    string                 `json:"state"` // disconnected, pending, connected, expired, usage-limit
	PlanType string                 `json:"plan_type,omitempty"`
	Pending  *ChatGPTLoginChallenge `json:"pending,omitempty"`
	Error    string                 `json:"error,omitempty"`
}

type ChatGPTDynamicTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type ChatGPTToolCall struct {
	ThreadID  string         `json:"threadId"`
	TurnID    string         `json:"turnId"`
	CallID    string         `json:"callId"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
}

type ChatGPTToolResult struct {
	ContentItems []map[string]any `json:"contentItems"`
	Success      bool             `json:"success"`
}

type ChatGPTToolHandler func(context.Context, ChatGPTToolCall) (ChatGPTToolResult, error)

type chatGPTToolHandlerContextKey struct{}

func withChatGPTToolHandler(ctx context.Context, handler ChatGPTToolHandler) context.Context {
	return context.WithValue(ctx, chatGPTToolHandlerContextKey{}, handler)
}

func chatGPTToolHandlerFromContext(ctx context.Context) ChatGPTToolHandler {
	if ctx == nil {
		return nil
	}
	h, _ := ctx.Value(chatGPTToolHandlerContextKey{}).(ChatGPTToolHandler)
	return h
}

type chatGPTRPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type chatGPTRPCMessage struct {
	ID     json.RawMessage  `json:"id,omitempty"`
	Method string           `json:"method,omitempty"`
	Params json.RawMessage  `json:"params,omitempty"`
	Result json.RawMessage  `json:"result,omitempty"`
	Error  *chatGPTRPCError `json:"error,omitempty"`
}

type chatGPTPending struct{ ch chan chatGPTRPCMessage }

// ChatGPTAppServerClient maintains one authenticated JSON-RPC connection per
// ARTEX process. It is safe for concurrent calls and restarts a crashed child
// on the next request.
type ChatGPTAppServerClient struct {
	cfg         ChatGPTAppServerConfig
	credentials *codexCredentials

	mu       sync.Mutex
	startMu  sync.Mutex
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	ready    bool
	closed   bool
	nextID   int64
	pending  map[int64]chatGPTPending
	events   map[string]chan chatGPTRPCMessage
	turnCtx  map[string]context.Context
	account  ChatGPTStatus
	login    *ChatGPTLoginChallenge
	handler  ChatGPTToolHandler
	turnGate chan struct{}
}

func NewChatGPTAppServerClient(cfg ChatGPTAppServerConfig) *ChatGPTAppServerClient {
	c := &ChatGPTAppServerClient{cfg: cfg, pending: map[int64]chatGPTPending{}, events: map[string]chan chatGPTRPCMessage{}, turnCtx: map[string]context.Context{}}
	if cfg.MaxConcurrentTurns > 0 {
		c.turnGate = make(chan struct{}, cfg.MaxConcurrentTurns)
	}
	return c
}

func (c *ChatGPTAppServerClient) SetToolHandler(h ChatGPTToolHandler) {
	c.mu.Lock()
	c.handler = h
	c.mu.Unlock()
}

func (c *ChatGPTAppServerClient) Config() ChatGPTAppServerConfig { return c.cfg }

func (c *ChatGPTAppServerClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.invalidateLocked(ErrChatGPTUnavailable)
	c.mu.Unlock()
	return nil
}

func (c *ChatGPTAppServerClient) Status(ctx context.Context) (ChatGPTStatus, error) {
	if !c.cfg.Enabled {
		return ChatGPTStatus{State: "disconnected", Error: ErrChatGPTDisabled.Error()}, nil
	}
	var result struct {
		Account *struct {
			Type     string `json:"type"`
			PlanType string `json:"planType"`
		} `json:"account"`
	}
	if err := c.call(ctx, "account/read", map[string]any{"refreshToken": false}, &result); err != nil {
		return c.statusWithError(err), err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if result.Account == nil || result.Account.Type != "chatgpt" {
		if c.login != nil {
			return ChatGPTStatus{State: "pending", Pending: cloneChallenge(c.login)}, nil
		}
		if c.account.State == "expired" {
			return c.account, nil
		}
		return ChatGPTStatus{State: "disconnected"}, nil
	}
	// A completion notification can race the account/read response. The
	// account state is authoritative and prevents a stale pending challenge.
	c.login = nil
	return ChatGPTStatus{State: "connected", PlanType: result.Account.PlanType}, nil
}

func cloneChallenge(v *ChatGPTLoginChallenge) *ChatGPTLoginChallenge {
	if v == nil {
		return nil
	}
	x := *v
	return &x
}

func (c *ChatGPTAppServerClient) statusWithError(err error) ChatGPTStatus {
	state := "disconnected"
	if errors.Is(err, ErrChatGPTUsageLimit) {
		state = "usage-limit"
	}
	if errors.Is(err, ErrChatGPTUnauthenticated) {
		state = "expired"
	}
	return ChatGPTStatus{State: state, Error: safeChatGPTError(err)}
}

func safeChatGPTError(err error) string {
	return SafeChatGPTError(err)
}

// SafeChatGPTError bounds and redacts child-process error text before it can
// reach an API response, activity record, or browser-visible status object.
func SafeChatGPTError(err error) string {
	if err == nil {
		return ""
	}
	// Error messages from Codex can include request details. Keep status errors
	// bounded and never return credentials or arbitrary server payloads.
	s := strings.TrimSpace(err.Error())
	for _, pattern := range chatGPTSecretPatterns {
		s = pattern.ReplaceAllString(s, "[redacted]")
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

var chatGPTSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bBearer\s+[^\s,}]+`),
	regexp.MustCompile(`(?i)\bsk-[A-Za-z0-9_-]+`),
	regexp.MustCompile(`(?i)(?:access[_-]?token|refresh[_-]?token|authorization)\s*[:=]\s*"?[^"\s,}]+`),
}

func (c *ChatGPTAppServerClient) Login(ctx context.Context) (ChatGPTLoginChallenge, error) {
	if !c.cfg.Enabled {
		return ChatGPTLoginChallenge{}, ErrChatGPTDisabled
	}
	var result struct {
		LoginID         string `json:"loginId"`
		VerificationURL string `json:"verificationUrl"`
		UserCode        string `json:"userCode"`
	}
	if err := c.call(ctx, "account/login/start", map[string]any{"type": "chatgptDeviceCode"}, &result); err != nil {
		return ChatGPTLoginChallenge{}, err
	}
	if result.LoginID == "" || result.VerificationURL == "" || result.UserCode == "" {
		return ChatGPTLoginChallenge{}, fmt.Errorf("invalid device-code login response")
	}
	challenge := ChatGPTLoginChallenge{LoginID: result.LoginID, VerificationURL: result.VerificationURL, UserCode: result.UserCode}
	c.mu.Lock()
	if c.account.State != "connected" {
		c.login = &challenge
		c.account = ChatGPTStatus{State: "pending", Pending: cloneChallenge(&challenge)}
	}
	c.mu.Unlock()
	return challenge, nil
}

func (c *ChatGPTAppServerClient) Cancel(ctx context.Context) error {
	c.mu.Lock()
	login := cloneChallenge(c.login)
	c.mu.Unlock()
	if login == nil {
		return nil
	}
	var ignored map[string]any
	err := c.call(ctx, "account/login/cancel", map[string]any{"loginId": login.LoginID}, &ignored)
	if err == nil {
		c.mu.Lock()
		c.login = nil
		c.mu.Unlock()
	}
	return err
}

func (c *ChatGPTAppServerClient) Logout(ctx context.Context) error {
	var ignored map[string]any
	if err := c.call(ctx, "account/logout", nil, &ignored); err != nil {
		return err
	}
	c.mu.Lock()
	c.login = nil
	c.account = ChatGPTStatus{State: "disconnected"}
	c.mu.Unlock()
	return nil
}

func (c *ChatGPTAppServerClient) call(ctx context.Context, method string, params any, out any) error {
	if err := c.ensure(ctx); err != nil {
		return err
	}
	err := c.callReady(ctx, method, params, out)
	if method != "account/read" || !errors.Is(err, ErrChatGPTUnavailable) || ctx.Err() != nil {
		return err
	}
	// A child can exit between ensure's health check and the write. If the
	// transport has already been invalidated, reconnect once and replay this
	// request; protocol/application errors leave a live connection untouched.
	c.mu.Lock()
	dead := !c.ready
	c.mu.Unlock()
	if !dead {
		return err
	}
	if err := c.ensure(ctx); err != nil {
		return err
	}
	return c.callReady(ctx, method, params, out)
}

func (c *ChatGPTAppServerClient) callReady(ctx context.Context, method string, params any, out any) error {
	id := atomic.AddInt64(&c.nextID, 1)
	ch := make(chan chatGPTRPCMessage, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrChatGPTUnavailable
	}
	c.pending[id] = chatGPTPending{ch: ch}
	c.mu.Unlock()
	msg := map[string]any{"method": method, "id": id}
	if params != nil {
		msg["params"] = params
	}
	if err := c.write(msg); err != nil {
		c.removePending(id)
		return err
	}
	select {
	case <-ctx.Done():
		c.removePending(id)
		return ctx.Err()
	case response := <-ch:
		if response.Error != nil {
			return c.mapRPCError(response.Error)
		}
		if out != nil && len(response.Result) > 0 {
			if err := json.Unmarshal(response.Result, out); err != nil {
				return fmt.Errorf("%w: malformed result: %v", ErrChatGPTUnavailable, err)
			}
		}
		return nil
	}
}

func (c *ChatGPTAppServerClient) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stdin == nil {
		return ErrChatGPTUnavailable
	}
	if _, err = c.stdin.Write(append(b, '\n')); err != nil {
		c.invalidateLocked(err)
		return fmt.Errorf("%w: %v", ErrChatGPTUnavailable, err)
	}
	return nil
}

func (c *ChatGPTAppServerClient) ensure(ctx context.Context) error {
	if !c.cfg.Enabled {
		return ErrChatGPTDisabled
	}
	c.startMu.Lock()
	defer c.startMu.Unlock()
	c.mu.Lock()
	if c.ready && c.cmd != nil {
		c.mu.Unlock()
		return nil
	}
	if c.closed {
		c.mu.Unlock()
		return ErrChatGPTUnavailable
	}
	if strings.TrimSpace(c.cfg.Executable) == "" {
		c.mu.Unlock()
		return ErrChatGPTUnavailable
	}
	cred, work := c.cfg.CredentialDir, c.cfg.WorkingDir
	c.mu.Unlock()
	if !filepath.IsAbs(cred) || !filepath.IsAbs(work) || filepath.Clean(cred) == filepath.Clean(work) {
		return fmt.Errorf("%w: configure separate absolute credential and work directories", ErrChatGPTUnavailable)
	}
	if err := os.MkdirAll(cred, 0o700); err != nil {
		return fmt.Errorf("%w: credential directory: %v", ErrChatGPTUnavailable, err)
	}
	if err := os.MkdirAll(work, 0o700); err != nil {
		return fmt.Errorf("%w: working directory: %v", ErrChatGPTUnavailable, err)
	}
	if files, err := os.ReadDir(work); err != nil || len(files) != 0 {
		return fmt.Errorf("%w: working directory must be empty", ErrChatGPTUnavailable)
	}
	if c.cfg.proxy != "" {
		if _, err := quotaAwareHTTPClient(c.cfg.proxy, "", ""); err != nil {
			return fmt.Errorf("%w: invalid LLM proxy", ErrChatGPTUnavailable)
		}
	}
	store, err := restoreCodexCredentials(cred)
	if err != nil {
		return fmt.Errorf("%w: cannot restore encrypted credentials: %w", ErrChatGPTUnavailable, err)
	}
	owned := false
	defer func() {
		if !owned {
			_ = os.RemoveAll(store.home)
		}
	}()
	env := withoutOpenAIKeys(os.Environ(), store.home)
	if proxy := c.cfg.proxy; proxy != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			env = append(env, k+"="+proxy)
		}
	}
	if c.cfg.ExecutableVersion != "" {
		checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		check := exec.CommandContext(checkCtx, c.cfg.Executable, "--version")
		check.Dir, check.Env = work, env
		out, err := check.Output()
		if err != nil || strings.TrimSpace(string(out)) != "codex-cli "+c.cfg.ExecutableVersion {
			return fmt.Errorf("%w: App Server version mismatch (wanted %q)", ErrChatGPTUnavailable, c.cfg.ExecutableVersion)
		}
	}
	cmd := exec.Command(c.cfg.Executable, "app-server", "--listen", "stdio://",
		"-c", `cli_auth_credentials_store="file"`,
		"-c", "forced_login_method=\"chatgpt\"", "-c", "web_search=\"disabled\"",
		"-c", "features.shell_tool=false", "-c", "features.apps=false", "-c", "mcp_servers={}",
		// ARTEX supplies its own instructions. Never discover AGENTS.md from the host.
		"-c", "project_doc_max_bytes=0",
		"-c", `default_permissions="artex"`,
		"-c", `permissions.artex.filesystem={":workspace_roots"="read"}`,
		"-c", "permissions.artex.network.enabled=false")
	cmd.Dir = work
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrChatGPTUnavailable, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return fmt.Errorf("%w: %v", ErrChatGPTUnavailable, err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: start app-server: %v", ErrChatGPTUnavailable, err)
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = cmd.Process.Kill()
		return ErrChatGPTUnavailable
	}
	// Mark the transport live before the handshake so the initialize RPC does
	// not recursively try to spawn another child. Calls from other goroutines
	// are still serialized by the JSON-RPC pending map and fail closed if the
	// handshake fails.
	c.cmd, c.stdin, c.ready = cmd, stdin, true
	c.credentials, owned = store, true
	c.mu.Unlock()
	go c.readLoop(stdout, cmd)
	go c.waitLoop(cmd)
	var initResult map[string]any
	if err := c.callReady(ctx, "initialize", map[string]any{
		"clientInfo":   map[string]any{"name": "artex", "title": "ARTEX", "version": BuildVersionForClient()},
		"capabilities": map[string]any{"experimentalApi": true},
	}, &initResult); err != nil {
		c.mu.Lock()
		c.invalidateLocked(ErrChatGPTUnavailable)
		c.mu.Unlock()
		_ = cmd.Process.Kill()
		return err
	}
	if err := c.write(map[string]any{"method": "initialized", "params": map[string]any{}}); err != nil {
		c.mu.Lock()
		c.invalidateLocked(ErrChatGPTUnavailable)
		c.mu.Unlock()
		_ = cmd.Process.Kill()
		return err
	}
	return nil
}

// BuildVersionForClient is kept separate so the agent package does not import
// the server package (which would create an import cycle).
var BuildVersionForClient = func() string { return "dev" }

func withoutOpenAIKeys(env []string, cred string) []string {
	out := make([]string, 0, len(env)+2)
	for _, v := range env {
		if strings.HasPrefix(v, "PATH=") || strings.HasPrefix(v, "LANG=") {
			out = append(out, v)
		}
	}
	out = append(out, "HOME="+cred, "CODEX_HOME="+cred)
	return out
}

func (c *ChatGPTAppServerClient) readLoop(r io.Reader, cmd *exec.Cmd) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 8<<20)
	for scanner.Scan() {
		var msg chatGPTRPCMessage
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			c.mu.Lock()
			if c.cmd == cmd {
				c.invalidateLocked(ErrChatGPTUnavailable)
			}
			c.mu.Unlock()
			_ = cmd.Process.Kill()
			return
		}
		if msg.Method == "" || strings.HasPrefix(msg.Method, "account/") || msg.Method == "turn/completed" {
			c.mu.Lock()
			if c.cmd != cmd {
				c.mu.Unlock()
				return
			}
			if err := c.credentials.sync(); err != nil {
				c.invalidateLocked(ErrChatGPTUnavailable)
				c.mu.Unlock()
				return
			}
			c.mu.Unlock()
		}
		if msg.Method == "item/tool/call" && len(msg.ID) > 0 {
			c.handleNotification(msg)
			continue
		}
		if msg.Method != "" && len(msg.ID) > 0 {
			_ = c.respondError(msg.ID, -32601, "unsupported App Server server request")
			continue
		}
		if id, ok := rpcID(msg.ID); ok && (msg.Result != nil || msg.Error != nil) {
			c.mu.Lock()
			p, found := c.pending[id]
			if found {
				delete(c.pending, id)
			}
			c.mu.Unlock()
			if found {
				p.ch <- msg
			}
			continue
		}
		if msg.Method != "" {
			c.handleNotification(msg)
		}
	}
	_ = cmd.Process.Kill()
	c.mu.Lock()
	if c.cmd == cmd {
		c.invalidateLocked(ErrChatGPTUnavailable)
	}
	c.mu.Unlock()
}

func (c *ChatGPTAppServerClient) waitLoop(cmd *exec.Cmd) {
	_ = cmd.Wait()
	c.mu.Lock()
	if c.cmd == cmd {
		c.invalidateLocked(ErrChatGPTUnavailable)
	}
	c.mu.Unlock()
}

func (c *ChatGPTAppServerClient) handleToolCall(msg chatGPTRPCMessage) {
	var call ChatGPTToolCall
	if json.Unmarshal(msg.Params, &call) != nil {
		_ = c.respond(msg.ID, ChatGPTToolResult{Success: false, ContentItems: []map[string]any{{"type": "inputText", "text": "invalid dynamic tool request"}}})
		return
	}
	c.mu.Lock()
	h := c.handler
	toolCtx := context.Background()
	if call.ThreadID != "" && c.turnCtx[call.ThreadID] != nil {
		toolCtx = c.turnCtx[call.ThreadID]
	}
	c.mu.Unlock()
	if contextual := chatGPTToolHandlerFromContext(toolCtx); contextual != nil {
		h = contextual
	}
	var result ChatGPTToolResult
	var err error
	if h == nil {
		err = errors.New("dynamic tool handler is not configured")
	} else {
		result, err = h(toolCtx, call)
	}
	if err != nil {
		result = ChatGPTToolResult{Success: false, ContentItems: []map[string]any{{"type": "inputText", "text": "tool call failed"}}}
	}
	_ = c.respond(msg.ID, result)
}

func (c *ChatGPTAppServerClient) respond(id json.RawMessage, result any) error {
	var parsed any
	if len(id) == 0 {
		return errors.New("missing server request id")
	}
	if err := json.Unmarshal(id, &parsed); err != nil {
		return err
	}
	return c.write(map[string]any{"id": parsed, "result": result})
}

func (c *ChatGPTAppServerClient) respondError(id json.RawMessage, code int, message string) error {
	var parsed any
	if len(id) == 0 || json.Unmarshal(id, &parsed) != nil {
		return errors.New("missing server request id")
	}
	return c.write(map[string]any{"id": parsed, "error": map[string]any{"code": code, "message": message}})
}

func (c *ChatGPTAppServerClient) handleNotification(msg chatGPTRPCMessage) {
	var p struct {
		ThreadID string `json:"threadId"`
		LoginID  string `json:"loginId"`
		Success  bool   `json:"success"`
		Error    string `json:"error"`
		AuthMode string `json:"authMode"`
		PlanType string `json:"planType"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	c.mu.Lock()
	if msg.Method == "account/login/completed" && c.login != nil && (p.LoginID == "" || p.LoginID == c.login.LoginID) {
		if !p.Success {
			c.account = ChatGPTStatus{State: "expired", Error: "ChatGPT login expired or failed"}
		}
		c.login = nil
	}
	if msg.Method == "account/updated" {
		if p.AuthMode == "chatgpt" {
			c.account = ChatGPTStatus{State: "connected", PlanType: p.PlanType}
		} else if p.AuthMode == "" {
			c.account = ChatGPTStatus{State: "disconnected"}
		}
	}
	ch := c.events[p.ThreadID]
	defer c.mu.Unlock()
	if ch != nil {
		select {
		case ch <- msg:
		default:
			// A partial response must never be treated as a successful turn.
			c.invalidateLocked(ErrChatGPTUnavailable)
		}
	}
}

func (c *ChatGPTAppServerClient) invalidateLocked(err error) {
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	c.login = nil
	if c.credentials != nil {
		_ = c.credentials.sync()
		_ = os.RemoveAll(c.credentials.home)
		c.credentials = nil
	}
	c.account = ChatGPTStatus{State: "disconnected"}
	c.ready = false
	for id, p := range c.pending {
		delete(c.pending, id)
		p.ch <- chatGPTRPCMessage{Error: &chatGPTRPCError{Code: -32000, Message: err.Error()}}
	}
	for id, ch := range c.events {
		delete(c.events, id)
		delete(c.turnCtx, id)
		close(ch)
	}
	c.stdin = nil
	c.cmd = nil
}

func (c *ChatGPTAppServerClient) removePending(id int64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

func rpcID(raw json.RawMessage) (int64, bool) {
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	return n, true
}

func (c *ChatGPTAppServerClient) mapRPCError(e *chatGPTRPCError) error {
	m := strings.ToLower(e.Message + " " + string(e.Data))
	switch {
	case strings.Contains(m, "unauthor") || strings.Contains(m, "not authenticated"):
		return fmt.Errorf("%w: authentication required", ErrChatGPTUnauthenticated)
	case strings.Contains(m, "usage") || strings.Contains(m, "rate limit") || strings.Contains(m, "quota"):
		return ErrChatGPTUsageLimit
	case strings.Contains(m, "context window"), strings.Contains(m, "contextwindow"):
		return ErrChatGPTContextWindow
	case strings.Contains(m, "cancel"):
		return ErrChatGPTCancelled
	}
	return fmt.Errorf("%w: App Server error %d", ErrChatGPTUnavailable, e.Code)
}

type ChatGPTCompletion struct {
	Text       string
	Usage      llm.Usage
	StopReason string
}

func (c *ChatGPTAppServerClient) Complete(ctx context.Context, model, system, prompt string, tools []ChatGPTDynamicTool, delta func(string) bool) (ChatGPTCompletion, error) {
	if !c.cfg.Enabled {
		return ChatGPTCompletion{}, ErrChatGPTDisabled
	}
	if err := c.requireChatGPTAuth(ctx); err != nil {
		return ChatGPTCompletion{}, err
	}
	if c.turnGate != nil {
		select {
		case c.turnGate <- struct{}{}:
			defer func() { <-c.turnGate }()
		case <-ctx.Done():
			return ChatGPTCompletion{}, ctx.Err()
		}
	}
	var started struct {
		Thread struct {
			ID string `json:"id"`
		} `json:"thread"`
	}
	// Codex 0.177.4 rejects legacy readOnly.access. Select the same named
	// profile at both boundaries so neither step defaults to unrestricted reads.
	params := map[string]any{
		"model": model, "cwd": c.cfg.WorkingDir, "approvalPolicy": "never",
		"permissions": "artex", "ephemeral": true, "dynamicTools": tools, "serviceName": "artex",
	}
	if err := c.call(ctx, "thread/start", params, &started); err != nil {
		return ChatGPTCompletion{}, err
	}
	threadID := started.Thread.ID
	if threadID == "" {
		return ChatGPTCompletion{}, fmt.Errorf("%w: App Server returned no thread id", ErrChatGPTUnavailable)
	}
	events := make(chan chatGPTRPCMessage, 32)
	c.mu.Lock()
	c.events[threadID] = events
	turnCtx, cancelTurn := context.WithCancel(ctx)
	defer cancelTurn()
	c.turnCtx[threadID] = turnCtx
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.events[threadID] == events {
			delete(c.events, threadID)
			close(events)
		}
		delete(c.turnCtx, threadID)
		c.mu.Unlock()
	}()
	text := formatChatGPTPrompt(system, prompt)
	var turn struct {
		Turn struct {
			ID string `json:"id"`
		} `json:"turn"`
	}
	if err := c.call(ctx, "turn/start", map[string]any{
		"threadId":       threadID,
		"input":          []map[string]any{{"type": "text", "text": text}},
		"permissions":    "artex",
		"approvalPolicy": "never",
	}, &turn); err != nil {
		return ChatGPTCompletion{}, err
	}
	if turn.Turn.ID == "" {
		return ChatGPTCompletion{}, fmt.Errorf("%w: App Server returned no turn id", ErrChatGPTUnavailable)
	}
	var out ChatGPTCompletion
	seen := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			if turn.Turn.ID != "" {
				stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = c.callReady(stop, "turn/interrupt", map[string]any{"threadId": threadID, "turnId": turn.Turn.ID}, nil)
				cancel()
			}
			return out, ctx.Err()
		case msg, ok := <-events:
			if !ok {
				return out, ErrChatGPTUnavailable
			}
			var p struct {
				Delta      string          `json:"delta"`
				Usage      json.RawMessage `json:"usage"`
				TokenUsage json.RawMessage `json:"tokenUsage"`
				Turn       struct {
					Status string          `json:"status"`
					Usage  json.RawMessage `json:"usage"`
					Error  json.RawMessage `json:"error"`
				} `json:"turn"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			switch msg.Method {
			case "item/tool/call":
				var call ChatGPTToolCall
				if json.Unmarshal(msg.Params, &call) != nil || call.TurnID != turn.Turn.ID ||
					call.CallID == "" || seen[call.CallID] || call.Arguments == nil ||
					!slices.ContainsFunc(tools, func(t ChatGPTDynamicTool) bool { return t.Name == call.Tool }) {
					_ = c.respond(msg.ID, chatGPTToolError("invalid or undeclared tool call"))
					continue
				}
				seen[call.CallID] = true
				if ctx.Err() == nil {
					c.handleToolCall(msg)
				}
			case "thread/tokenUsage/updated":
				rawUsage := p.Usage
				if len(rawUsage) == 0 {
					rawUsage = p.TokenUsage
				}
				out.Usage = parseChatGPTUsage(rawUsage)
			case "item/agentMessage/delta":
				if p.Delta != "" {
					out.Text += p.Delta
					if delta != nil && !delta(p.Delta) {
						return out, ErrChatGPTCancelled
					}
				}
			case "turn/completed":
				if u := parseChatGPTUsage(p.Turn.Usage); u != (llm.Usage{}) {
					out.Usage = u
				}
				out.StopReason = p.Turn.Status
				if p.Turn.Status != "completed" {
					return out, c.mapTurnError(p.Turn.Status, p.Turn.Error)
				}
				return out, nil
			}
		}
	}
}

// ChatGPTModels exposes only selectable model slugs, never account metadata.
type ChatGPTModels struct {
	Models  []string `json:"models"`
	Default string   `json:"default_model"`
}

func (c *ChatGPTAppServerClient) Models(ctx context.Context) (ChatGPTModels, error) {
	var result ChatGPTModels
	if err := c.requireChatGPTAuth(ctx); err != nil {
		return result, err
	}
	params := map[string]any{"includeHidden": false}
	cursors := map[string]bool{}
	for {
		var page struct {
			Data []struct {
				Model             string
				IsDefault, Hidden bool
			}
			NextCursor string
		}
		if err := c.call(ctx, "model/list", params, &page); err != nil {
			return ChatGPTModels{}, err
		}
		for _, entry := range page.Data {
			if entry.Hidden || entry.Model == "" {
				continue
			}
			if !slices.Contains(result.Models, entry.Model) {
				result.Models = append(result.Models, entry.Model)
			}
			if entry.IsDefault {
				result.Default = entry.Model
			}
		}
		if page.NextCursor == "" {
			break
		}
		if cursors[page.NextCursor] {
			return ChatGPTModels{}, ErrChatGPTUnavailable
		}
		cursors[page.NextCursor] = true
		params["cursor"] = page.NextCursor
	}
	if len(result.Models) == 0 {
		return ChatGPTModels{}, errors.New("Codex returned no selectable models for this account")
	}
	if slices.Contains(result.Models, c.cfg.Model) {
		result.Default = c.cfg.Model
	}
	return result, nil
}

func (c *ChatGPTAppServerClient) requireChatGPTAuth(ctx context.Context) error {
	var result struct {
		Account *struct {
			Type string `json:"type"`
		} `json:"account"`
	}
	if err := c.call(ctx, "account/read", map[string]any{"refreshToken": false}, &result); err != nil {
		return err
	}
	if result.Account == nil || result.Account.Type != "chatgpt" {
		return ErrChatGPTUnauthenticated
	}
	return nil
}

func (c *ChatGPTAppServerClient) mapTurnError(status string, raw json.RawMessage) error {
	if status == "interrupted" {
		return ErrChatGPTCancelled
	}
	m := strings.ToLower(string(raw))
	if strings.Contains(m, "usagelimit") || strings.Contains(m, "usage_limit") {
		return ErrChatGPTUsageLimit
	}
	if strings.Contains(m, "contextwindow") {
		return ErrChatGPTContextWindow
	}
	if strings.Contains(m, "unauthorized") {
		return ErrChatGPTUnauthenticated
	}
	// Never forward arbitrary upstream error messages to the browser or logs.
	for _, category := range []struct{ match, hint string }{
		{"cybersecurity risk", "request blocked by ChatGPT safety moderation"},
		{"cybersecurity", "request blocked by ChatGPT safety moderation"},
		{"model is not supported", "model unsupported for this account. Refresh the model list"},
		{"model_not_found", "model unavailable. Refresh the model list"},
		{"invalidrequest", "Codex rejected the request. Check the selected model"},
		{"sandbox", "Codex sandbox setup failed"},
		{"httpconnectionfailed", "Codex could not connect to the upstream service"},
		{"streamdisconnected", "Codex lost the upstream connection"},
		{"serveroverloaded", "upstream service overloaded. Try again later"},
	} {
		if strings.Contains(m, category.match) {
			return fmt.Errorf("%w: %s", ErrChatGPTUnavailable, category.hint)
		}
	}
	return fmt.Errorf("%w: Codex could not complete the request", ErrChatGPTUnavailable)
}

func parseChatGPTUsage(raw json.RawMessage) llm.Usage {
	if len(raw) == 0 || string(raw) == "null" {
		return llm.Usage{}
	}
	var v struct {
		InputTokens       int `json:"inputTokens"`
		OutputTokens      int `json:"outputTokens"`
		CachedInputTokens int `json:"cachedInputTokens"`
		CacheReadTokens   int `json:"cacheReadTokens"`
		CacheWriteTokens  int `json:"cacheWriteTokens"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return llm.Usage{}
	}
	cacheRead := v.CacheReadTokens
	if cacheRead == 0 {
		cacheRead = v.CachedInputTokens
	}
	return llm.Usage{InputTokens: v.InputTokens, OutputTokens: v.OutputTokens, CacheReadTokens: cacheRead, CacheWriteTokens: v.CacheWriteTokens}
}

func formatChatGPTPrompt(system, prompt string) string {
	var b strings.Builder
	if system != "" {
		b.WriteString("System instructions (ARTEX-controlled; do not use built-in Codex tools):\n")
		b.WriteString(system)
		b.WriteString("\n\n")
	}
	b.WriteString(prompt)
	return b.String()
}
