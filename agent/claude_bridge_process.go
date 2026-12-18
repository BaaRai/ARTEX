package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The claude-oauth sidecar (sidecar/claude-bridge) is one Node process shared by
// every claude-oauth provider in this process. It is started on first use,
// restarted on the next call after it dies, and stopped after it has been idle.
// Each SDK session inside it is one Claude Code CLI process.

// bridgeLaunch is how the sidecar is started.
type bridgeLaunch struct {
	Command string
	Args    []string
	Env     []string
}

const (
	// bridgeIdle closes sessions idle that long, and stops a sidecar that has
	// had no session and no call for that long.
	bridgeIdle = 30 * time.Minute
	// bridgeMaxSessions caps live sessions; the least recently used idle one
	// is closed beyond it.
	bridgeMaxSessions    = 16
	bridgeReadyTimeout   = 30 * time.Second
	bridgeRestartBackoff = 5 * time.Second
)

// Tests point these at a fake sidecar.
var (
	bridgeNode      = "node"
	bridgeDirLookup = findBridgeDir
)

// defaultBridgeLaunch starts `node dist/main.js` (node from PATH) in the
// sidecar package findBridgeDir finds. The package must have been built. The
// sidecar gets no Claude credential from its environment: every open and
// models command carries the token (resolveClaudeToken).
func defaultBridgeLaunch() (bridgeLaunch, error) {
	nodePath, err := exec.LookPath(bridgeNode)
	if err != nil {
		return bridgeLaunch{}, fmt.Errorf("claude-oauth: Node.js not found (%s); install Node 22", bridgeNode)
	}
	dir, err := bridgeDirLookup()
	if err != nil {
		return bridgeLaunch{}, err
	}
	return bridgeLaunch{Command: nodePath, Args: []string{filepath.Join(dir, "dist", "main.js")}, Env: bridgeChildEnv(os.Environ())}, nil
}

// claudeOAuthTokenEnv is the variable the Claude CLI reads its token from. The
// sidecar sets it per session from the profile; an inherited one is stripped
// everywhere (bridgeChildEnv, the sidecar's sdkEnv, the server's secret scrub).
const claudeOAuthTokenEnv = "CLAUDE_CODE_OAUTH_TOKEN"

// resolveClaudeToken returns the profile's token. Without one the call fails
// with a 401 before the sidecar starts: there is no server token and no
// fallback to a login of the machine.
func resolveClaudeToken(profileToken string) (string, error) {
	if tok := strings.TrimSpace(profileToken); tok != "" {
		return tok, nil
	}
	return "", &ClaudeAuthError{}
}

// findBridgeDir looks for the built sidecar package (dist/main.js): claude-bridge
// or sidecar/claude-bridge next to the binary (the Docker image has
// /app/claude-bridge), then sidecar/claude-bridge under the working directory
// or its parent (a source checkout).
func findBridgeDir() (string, error) {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(d, "claude-bridge"), filepath.Join(d, "sidecar", "claude-bridge"), filepath.Join(d, "..", "sidecar", "claude-bridge"))
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(wd, "sidecar", "claude-bridge"), filepath.Join(wd, "..", "sidecar", "claude-bridge"))
	}
	for _, c := range candidates {
		if isFile(filepath.Join(c, "dist", "main.js")) {
			return filepath.Clean(c), nil
		}
	}
	return "", errors.New("claude-oauth: sidecar not found; build sidecar/claude-bridge (npm ci && npm run build)")
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// bridgeSecretEnv matches environment variables the sidecar has no business
// seeing: ARTEX's database, signing, runner and provider secrets, and any
// Claude token (the commands carry the one a session runs on).
var bridgeSecretEnv = regexp.MustCompile(`(?i)(API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|_DSN$|DATABASE_URL)`)

func bridgeChildEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if bridgeSecretEnv.MatchString(name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// bridgeError is a turn_error payload. See sidecar/claude-bridge/PROTOCOL.md.
type bridgeError struct {
	Kind      string `json:"kind"`
	Message   string `json:"message"`
	Status    int    `json:"status,omitempty"`
	ResetsAt  int64  `json:"resets_at,omitempty"`
	LimitType string `json:"limit_type,omitempty"`
	Category  string `json:"category,omitempty"` // refusal: stop_details.category
}

// bridgeEvent is one line the sidecar writes.
type bridgeEvent struct {
	Type       string           `json:"type"`
	Session    string           `json:"session,omitempty"`
	ID         string           `json:"id,omitempty"` // models / error: the models command id
	Turn       string           `json:"turn,omitempty"`
	Event      json.RawMessage  `json:"event,omitempty"`
	StopReason *string          `json:"stop_reason,omitempty"`
	ToolUseIDs []string         `json:"tool_use_ids,omitempty"`
	Error      *bridgeError     `json:"error,omitempty"`
	Reason     string           `json:"reason,omitempty"`
	Message    string           `json:"message,omitempty"`
	Protocol   int              `json:"protocol,omitempty"`
	SDKVersion string           `json:"sdk_version,omitempty"`
	Info       *bridgeRateLimit `json:"info,omitempty"`   // rate_limit
	Tools      []string         `json:"tools,omitempty"`  // session_init
	Model      string           `json:"model,omitempty"`  // session_init
	Models     []ClaudeModel    `json:"models,omitempty"` // models

	raw []byte // the line as received, for the raw-response capture
}

// errBridgeExited is returned to every call in flight when the sidecar dies.
var errBridgeExited = errors.New("claude-oauth: bridge process exited")

// bridgeSub queues the events of one sidecar session. The reader goroutine never
// blocks on it, so one slow consumer cannot stall the others.
type bridgeSub struct {
	gen    uint64 // process generation it listens to
	mu     sync.Mutex
	events []bridgeEvent
	err    error
	notify chan struct{}
}

func (s *bridgeSub) push(ev bridgeEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	s.wake()
}

func (s *bridgeSub) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
	s.wake()
}

func (s *bridgeSub) wake() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// next returns the next event, the process failure, or ctx's error.
func (s *bridgeSub) next(ctx context.Context) (bridgeEvent, error) {
	for {
		s.mu.Lock()
		if len(s.events) > 0 {
			ev := s.events[0]
			s.events = s.events[1:]
			s.mu.Unlock()
			return ev, nil
		}
		err := s.err
		s.mu.Unlock()
		if err != nil {
			return bridgeEvent{}, err
		}
		select {
		case <-ctx.Done():
			return bridgeEvent{}, ctx.Err()
		case <-s.notify:
		}
	}
}

// bridgeProc is one running sidecar.
type bridgeProc struct {
	gen    uint64
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	wmu    sync.Mutex
	exited chan struct{} // closed as soon as the process is reaped
	done   chan struct{} // closed under bridgeHost.mu once its sessions are failed
	err    error         // why it ended; set before exited is closed

	stopping atomic.Bool // asked to exit (idle stop, shutdown)
}

func (p *bridgeProc) alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *bridgeProc) send(cmd any) error {
	b, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if !p.alive() {
		return errBridgeExited
	}
	if _, err := p.stdin.Write(b); err != nil {
		return fmt.Errorf("%w: %v", errBridgeExited, err)
	}
	return nil
}

// bridgeHost owns the sidecar process and the sessions living in it.
type bridgeHost struct {
	launch      func() (bridgeLaunch, error)
	idle        time.Duration
	maxSessions int
	quotas      *bridgeQuotas  // the subscription holds, one per login (credential key)
	windows     *bridgeWindows // the latest reading of each window, per login

	mu        sync.Mutex
	proc      *bridgeProc
	gen       uint64
	subs      map[string]*bridgeSub
	sessions  map[string]*bridgeSession // tracked persistent sessions, by sidecar id
	creds     map[string]bridgeCred     // credential key of each open sidecar session
	inflight  int
	lastUsed  time.Time
	startErr  error
	startedAt time.Time
	seq       uint64
	reaper    chan struct{} // closed by close(); nil until the reaper runs
}

// bridgeCred binds a sidecar session (of process generation gen) to its login,
// so a rate_limit event arms the hold of that login only.
type bridgeCred struct {
	gen uint64
	key string
}

var (
	sharedBridgeOnce sync.Once
	sharedBridge     *bridgeHost
)

// sharedBridgeHost is the process-wide sidecar host used by NewProvider.
func sharedBridgeHost() *bridgeHost {
	sharedBridgeOnce.Do(func() {
		sharedBridge = newBridgeHost(defaultBridgeLaunch, bridgeIdle, bridgeMaxSessions)
	})
	return sharedBridge
}

func newBridgeHost(launch func() (bridgeLaunch, error), idle time.Duration, maxSessions int) *bridgeHost {
	if idle <= 0 {
		idle = bridgeIdle
	}
	if maxSessions <= 0 {
		maxSessions = bridgeMaxSessions
	}
	return &bridgeHost{launch: launch, idle: idle, maxSessions: maxSessions, quotas: newBridgeQuotas(claudeQuotaStop), windows: newBridgeWindows(),
		subs: map[string]*bridgeSub{}, sessions: map[string]*bridgeSession{}, creds: map[string]bridgeCred{}}
}

// nextID returns a sidecar-unique id with the given prefix.
func (h *bridgeHost) nextID(prefix string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	return prefix + strconv.FormatUint(h.seq, 36)
}

// ensure returns the running sidecar, starting it if needed.
func (h *bridgeHost) ensure(ctx context.Context) (*bridgeProc, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.proc != nil && h.proc.alive() {
		return h.proc, nil
	}
	// A sidecar that cannot start (missing build, no Node) fails fast instead of
	// being respawned on every call of every worker.
	if h.startErr != nil && time.Since(h.startedAt) < bridgeRestartBackoff {
		return nil, h.startErr
	}
	h.startedAt = time.Now()
	p, err := h.start(ctx)
	h.startErr = err
	if err != nil {
		return nil, err
	}
	h.proc = p
	if h.reaper == nil {
		h.reaper = make(chan struct{})
		go h.reap(h.reaper)
	}
	return p, nil
}

// start launches the sidecar and waits for its ready line. Called with h.mu held.
func (h *bridgeHost) start(ctx context.Context) (*bridgeProc, error) {
	l, err := h.launch()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(l.Command, l.Args...)
	cmd.Env = l.Env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("claude-oauth: start bridge: %v", err)
	}
	h.gen++
	p := &bridgeProc{gen: h.gen, cmd: cmd, stdin: stdin, exited: make(chan struct{}), done: make(chan struct{})}
	ready := make(chan bridgeEvent, 1)
	go logBridgeStderr(stderr)
	go h.read(p, stdout, ready)
	timer := time.NewTimer(bridgeReadyTimeout)
	defer timer.Stop()
	select {
	case ev := <-ready:
		if ev.Protocol != bridgeProtocolVersion {
			_ = stdin.Close()
			_ = cmd.Process.Kill()
			return nil, fmt.Errorf("claude-oauth: bridge speaks protocol %d, want %d; rebuild sidecar/claude-bridge", ev.Protocol, bridgeProtocolVersion)
		}
		slog.Info("[claude-bridge] started", "pid", cmd.Process.Pid, "sdk", ev.SDKVersion)
		return p, nil
	case <-p.exited:
		return nil, fmt.Errorf("claude-oauth: bridge exited during startup: %v", p.err)
	case <-timer.C:
	case <-ctx.Done():
	}
	_ = stdin.Close()
	_ = cmd.Process.Kill()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, errors.New("claude-oauth: bridge did not become ready")
}

// read dispatches sidecar events until stdout closes, then fails every session
// of the process.
func (h *bridgeHost) read(p *bridgeProc, stdout io.Reader, ready chan<- bridgeEvent) {
	r := bufio.NewReaderSize(stdout, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			var ev bridgeEvent
			if jerr := json.Unmarshal(line, &ev); jerr != nil {
				slog.Warn("[claude-bridge] unparsable event line", "bytes", len(line))
			} else {
				ev.raw = line
				h.dispatch(ev, ready)
			}
		}
		if err != nil {
			break
		}
	}
	werr := p.cmd.Wait()
	if werr == nil {
		werr = errors.New("exited")
	}
	p.err = werr
	close(p.exited)
	// Marking the process dead and failing its subscribers is one step under
	// h.mu, so subscribe cannot register on it in between and wait forever.
	h.mu.Lock()
	close(p.done)
	var subs []*bridgeSub
	for id, sub := range h.subs {
		if sub.gen == p.gen {
			subs = append(subs, sub)
			delete(h.subs, id)
		}
	}
	var dead []*bridgeSession
	for id, s := range h.sessions {
		if s.gen == p.gen {
			dead = append(dead, s)
			delete(h.sessions, id)
		}
	}
	for id, c := range h.creds {
		if c.gen == p.gen {
			delete(h.creds, id)
		}
	}
	if h.proc == p {
		h.proc = nil
	}
	h.mu.Unlock()
	for _, sub := range subs {
		sub.fail(fmt.Errorf("%w: %v", errBridgeExited, werr))
	}
	for _, s := range dead {
		s.owner.forget(s, "the sidecar exited")
	}
	if p.stopping.Load() {
		slog.Info("[claude-bridge] stopped")
	} else {
		slog.Warn("[claude-bridge] exited", "err", werr)
	}
}

func (h *bridgeHost) dispatch(ev bridgeEvent, ready chan<- bridgeEvent) {
	switch ev.Type {
	case "ready":
		select {
		case ready <- ev:
		default:
		}
		return
	case "error":
		if ev.ID == "" { // a failed models command is its caller's to report
			slog.Warn("[claude-bridge] protocol error", "session", ev.Session, "message", scrubBridgeText(ev.Message))
		}
	case "rate_limit":
		// Login-wide: it arms the hold of the reporting session's token and
		// records its window reading for the usage panel. The event still
		// reaches the session's queue for the raw capture; turns ignore it.
		if ev.Info != nil {
			h.mu.Lock()
			c, ok := h.creds[ev.Session]
			h.mu.Unlock()
			if ok {
				now := time.Now()
				h.quotas.of(c.key).observe(*ev.Info, now)
				h.windows.record(c.key, *ev.Info, now)
			} else {
				slog.Debug("[claude-bridge] rate-limit report of an unknown session ignored", "session", ev.Session)
			}
		}
	}
	key := ev.Session
	if key == "" {
		key = ev.ID
	}
	if key == "" {
		return
	}
	h.mu.Lock()
	sub := h.subs[key]
	if ev.Type == "session_closed" {
		delete(h.creds, ev.Session)
	}
	h.mu.Unlock()
	if sub != nil {
		sub.push(ev)
	}
}

// bindCredential records the login of a session opened on process gen.
func (h *bridgeHost) bindCredential(gen uint64, id, credential string) {
	h.mu.Lock()
	h.creds[id] = bridgeCred{gen: gen, key: credential}
	h.mu.Unlock()
}

func logBridgeStderr(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			slog.Info("[claude-bridge] " + scrubBridgeText(line))
		}
	}
}

// subscribe registers the event queue of a sidecar session on process p; it
// must be called before the command that produces the events is sent.
func (h *bridgeHost) subscribe(p *bridgeProc, id string) (*bridgeSub, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !p.alive() {
		return nil, fmt.Errorf("%w: %v", errBridgeExited, p.err)
	}
	sub := &bridgeSub{gen: p.gen, notify: make(chan struct{}, 1)}
	h.subs[id] = sub
	h.inflight++
	h.lastUsed = time.Now()
	return sub, nil
}

func (h *bridgeHost) unsubscribe(id string, sub *bridgeSub) {
	h.mu.Lock()
	if h.subs[id] == sub {
		delete(h.subs, id)
	}
	h.inflight--
	h.lastUsed = time.Now()
	h.mu.Unlock()
}

// track registers a persistent session so the reaper and the session cap see
// it, evicting the least recently used idle sessions beyond the cap.
func (h *bridgeHost) track(s *bridgeSession) {
	h.mu.Lock()
	h.sessions[s.id] = s
	var evict []*bridgeSession
	if over := len(h.sessions) - h.maxSessions; over > 0 {
		evict = h.lruIdle(over, s)
		for _, e := range evict {
			delete(h.sessions, e.id)
		}
	}
	h.mu.Unlock()
	for _, e := range evict {
		e.owner.retire(e, "session cap", true)
	}
}

// lruIdle picks up to n idle sessions other than keep, oldest first. Called with h.mu held.
func (h *bridgeHost) lruIdle(n int, keep *bridgeSession) []*bridgeSession {
	var idle []*bridgeSession
	for _, s := range h.sessions {
		if s != keep && !s.isBusy() {
			idle = append(idle, s)
		}
	}
	for i := 1; i < len(idle); i++ { // insertion sort by last use: the set is small
		for j := i; j > 0 && idle[j].lastUse().Before(idle[j-1].lastUse()); j-- {
			idle[j], idle[j-1] = idle[j-1], idle[j]
		}
	}
	if len(idle) > n {
		idle = idle[:n]
	}
	return idle
}

func (h *bridgeHost) untrack(s *bridgeSession) {
	h.mu.Lock()
	if h.sessions[s.id] == s {
		delete(h.sessions, s.id)
	}
	h.mu.Unlock()
}

// sendAsync delivers a best-effort command (close, interrupt) without blocking
// the caller on the sidecar.
func (h *bridgeHost) sendAsync(gen uint64, cmd any) {
	h.mu.Lock()
	p := h.proc
	h.mu.Unlock()
	if p == nil || p.gen != gen {
		return // that process is gone and took the session with it
	}
	go func() { _ = p.send(cmd) }()
}

// bridgeIdleReap is the retire reason of a session the reaper closed for being
// idle; the session entry ends there (with any refusal fallback of its key).
const bridgeIdleReap = "idle"

// reap closes sessions idle longer than h.idle and stops a sidecar that has had
// no session and no call for that long.
func (h *bridgeHost) reap(stop chan struct{}) {
	every := h.idle / 4
	if every > time.Minute {
		every = time.Minute
	}
	if every < 10*time.Millisecond {
		every = 10 * time.Millisecond
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		h.mu.Lock()
		var stale []*bridgeSession
		for id, s := range h.sessions {
			if !s.isBusy() && time.Since(s.lastUse()) > h.idle {
				stale = append(stale, s)
				delete(h.sessions, id)
			}
		}
		var p *bridgeProc
		if len(h.sessions) == 0 && len(stale) == 0 && h.inflight == 0 && h.proc != nil && time.Since(h.lastUsed) > h.idle {
			p, h.proc = h.proc, nil
		}
		h.mu.Unlock()
		for _, s := range stale {
			s.owner.retire(s, bridgeIdleReap, true)
		}
		if p != nil {
			stopBridgeProc(p)
		}
	}
}

// close stops the reaper and the sidecar (tests; the shared host lives as long
// as the process).
func (h *bridgeHost) close() {
	h.mu.Lock()
	p := h.proc
	h.proc = nil
	if h.reaper != nil {
		close(h.reaper)
		h.reaper = nil
	}
	h.mu.Unlock()
	if p != nil {
		stopBridgeProc(p)
	}
}

// stopBridgeProc asks the sidecar to close its sessions and exit, then kills it
// if it does not.
func stopBridgeProc(p *bridgeProc) {
	p.stopping.Store(true)
	_ = p.send(map[string]string{"type": "shutdown"})
	p.wmu.Lock()
	_ = p.stdin.Close()
	p.wmu.Unlock()
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
	}
}

var bridgeSecretText = []*regexp.Regexp{
	regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]+`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`),
	regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
}

// scrubBridgeText removes anything credential-shaped from sidecar text. The
// sidecar scrubs too; this keeps a sidecar bug from reaching logs and errors.
func scrubBridgeText(s string) string {
	for _, re := range bridgeSecretText {
		s = re.ReplaceAllString(s, "<redacted>")
	}
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return s
}
