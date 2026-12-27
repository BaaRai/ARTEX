package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxInteractiveShellEnv opts a deployment into tmux-backed interactive
// PTY tools (shell_open/send/read/close/list) inside ARTEX_SANDBOX=required
// worker containers. Off by default so sandbox deployments keep the Bash-only
// interception surface unless an operator explicitly opts in.
const SandboxInteractiveShellEnv = "ARTEX_SANDBOX_INTERACTIVE_SHELL"

// SandboxInteractiveShellEnabled reports whether ARTEX_SANDBOX_INTERACTIVE_SHELL
// is explicitly enabled (1/true/on/yes, case-insensitive).
func SandboxInteractiveShellEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(SandboxInteractiveShellEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

const (
	sandboxShellMaxSessions        = 8
	sandboxShellDefRows            = 24
	sandboxShellDefCols            = 80
	sandboxShellMinRows            = 8
	sandboxShellMaxRows            = 120
	sandboxShellMinCols            = 40
	sandboxShellMaxCols            = 240
	sandboxShellDefLines           = 200
	sandboxShellMaxLines           = 500
	sandboxShellDefBytes           = 8192
	sandboxShellMaxBytes           = 65536
	sandboxShellDefQuietMS         = 1500
	sandboxShellMaxQuietMS         = 10000
	sandboxShellDefTimeoutMS       = 15000
	sandboxShellMaxTimeoutMS       = 30000
	sandboxShellPollInterval       = 250 * time.Millisecond
	sandboxShellMaxHexBytes        = 1024
	sandboxShellHexChunkSize       = 256
	sandboxShellMaxPendingRunes    = 16384
	sandboxShellMaxTrackedSessions = 4096
)

var (
	sandboxShellSessionSeq atomic.Uint64
	sandboxShellIDRe       = regexp.MustCompile(`^s[0-9]{1,8}$`)
	sandboxShellTaskIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)
)

// sandboxShellKeyMap translates norma's named interactive keys into tmux
// send-keys names. Unknown keys are rejected.
var sandboxShellKeyMap = map[string]string{
	"ctrl+c":    "C-c",
	"ctrl+d":    "C-d",
	"ctrl+z":    "C-z",
	"ctrl+l":    "C-l",
	"ctrl+a":    "C-a",
	"ctrl+e":    "C-e",
	"ctrl+u":    "C-u",
	"ctrl+k":    "C-k",
	"enter":     "Enter",
	"return":    "Enter",
	"tab":       "Tab",
	"esc":       "Escape",
	"escape":    "Escape",
	"up":        "Up",
	"down":      "Down",
	"left":      "Left",
	"right":     "Right",
	"backspace": "BSpace",
	"delete":    "DC",
	"home":      "Home",
	"end":       "End",
	"pageup":    "PPage",
	"pagedown":  "NPage",
	"space":     "Space",
}

// SandboxShellSessionTools returns the five interactive-shell tools
// (shell_open, shell_send, shell_read, shell_close, shell_list) backed by tmux
// running inside the task's isolated worker container via ExecInSandbox.
//
// Unlike actool.ShellSessionTools (which spawns local PTYs on the panel host),
// every call here executes inside the worker container (uid 10001, read-only
// rootfs, per-task network and egress proxy) and fails closed if sandbox mode
// is not active or no task sandbox context is present.
func SandboxShellSessionTools() []actool.CoreTool {
	return []actool.CoreTool{
		newSandboxShellOpen(),
		newSandboxShellSend(),
		newSandboxShellRead(),
		newSandboxShellClose(),
		newSandboxShellList(),
	}
}

func sandboxShellSocket(taskID string) string {
	if sandboxShellTaskIDRe.MatchString(taskID) {
		return "/tmp/artex-shell-" + taskID + ".sock"
	}
	sum := sha256.Sum256([]byte(taskID))
	return "/tmp/artex-shell-" + hex.EncodeToString(sum[:8]) + ".sock"
}

// exactSessionTarget returns tmux's exact-match session selector ("=s1"),
// preventing prefix collisions (e.g. "s1" matching "s10").
func exactSessionTarget(sid string) string { return "=" + sid }

// exactPaneTarget returns tmux's exact-match session-pane selector ("=s1:").
func exactPaneTarget(sid string) string { return "=" + sid + ":" }

func sandboxShellContext(ctx context.Context) (SandboxRunInfo, string, error) {
	if actool.InteractiveShellDisabled() {
		return SandboxRunInfo{}, "", errors.New("interactive shell is globally disabled (AGENT_CORE_DISABLE_INTERACTIVE_SHELL)")
	}
	if !SandboxRequired() {
		return SandboxRunInfo{}, "", errors.New("sandbox interactive shell requires ARTEX_SANDBOX=required")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return SandboxRunInfo{}, "", fmt.Errorf("%w: interactive shell requires a task sandbox context (no local fallback)", sandbox.ErrMissingSandboxContext)
	}
	return info, sandboxShellSocket(info.TaskID), nil
}

// One tool call can span several worker responses. Keep the warning local
// to this call and separate from both the pane and untrusted stderr text.
type shellDegradedKey struct{}

func sandboxShellExec(ctx context.Context, argv []string, tc *actool.ToolContext, timeoutMS int) (sandbox.ExecResponse, error) {
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	if timeoutMS <= 0 {
		timeoutMS = 10000
	}
	// tmux can outlive the request. Its server, panes and cleanup must
	// never inherit or require temporary task directory approvals.
	if info, ok := SandboxRunInfoFromContext(ctx); ok {
		info.PinPathGrants = nil
		ctx = context.WithValue(ctx, sandboxCtxKey{}, info)
	}
	resp, err := ExecInSandbox(ctx, argv, workDir, timeoutMS, env)
	if err == nil && strings.Contains(resp.Stderr, landlock.DegradedNotice) {
		if flag, ok := ctx.Value(shellDegradedKey{}).(*atomic.Bool); ok {
			flag.Store(true)
		}
		noteWorkerDegradation(ctx)
	}
	return resp, err
}

// sandboxRefusal reports the worker wrapper's own refusal when the command never
// ran, so a stricter mode on a host that cannot enforce it is not reported as a
// missing tmux session. It returns nil for an ordinary tmux result.
func sandboxRefusal(resp sandbox.ExecResponse) error {
	if !strings.Contains(resp.Stderr, landlock.RefusedNotice) {
		return nil
	}
	line := strings.TrimSpace(resp.Stderr)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if line == "" {
		line = "the worker refused to run the command"
	}
	return errors.New(line)
}

// degradedNoticeLog keeps the per-task warning to one line. Interactive tmux
// results drop stderr (the pane is the payload), so without this the operator
// would never learn that a worker on an incapable host runs unconfined; the
// warning goes to the panel log, never into the terminal contents. The set is
// bounded so a long runner lifetime cannot grow it without limit.
var degradedNoticeLog = struct {
	mu    sync.Mutex
	seen  map[string]bool
	order []string
}{seen: map[string]bool{}}

const degradedNoticeLimit = 512

func noteWorkerDegradation(ctx context.Context) {
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok {
		return
	}
	l := &degradedNoticeLog
	l.mu.Lock()
	if l.seen[info.TaskID] {
		l.mu.Unlock()
		return
	}
	l.seen[info.TaskID] = true
	l.order = append(l.order, info.TaskID)
	if len(l.order) > degradedNoticeLimit {
		delete(l.seen, l.order[0])
		l.order = l.order[1:]
	}
	l.mu.Unlock()
	log.Printf("[sandbox] task %s: the worker cannot enforce the filesystem policy; its commands run without confinement (set ARTEX_LANDLOCK=required to fail closed)", info.TaskID)
}

// sandboxCatastrophicShell mirrors Norma's catastrophicBash safety floor so
// sandbox tmux interactive shell tools hard-deny irreversibly destructive
// commands regardless of permission mode (including ModeBypass).
var sandboxCatastrophicShell = []*regexp.Regexp{
	regexp.MustCompile(`\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+(-[a-zA-Z]+\s+)*/(\s|$)`), // rm -rf /
	regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;`),                               // fork bomb
	regexp.MustCompile(`\bmkfs\.\w+\s+/dev/`),                                                      // format a device
	regexp.MustCompile(`\bdd\b[^\n]*\bof=/dev/(sd|nvme|hd)`),                                       // overwrite a disk
}

var sandboxShellNamedKeyBytes = map[string]string{
	"enter": "\r", "return": "\r", "tab": "\t", "esc": "\x1b", "escape": "\x1b",
	"backspace": "\x7f", "space": " ", "up": "\x1b[A", "down": "\x1b[B",
	"right": "\x1b[C", "left": "\x1b[D", "home": "\x1b[H", "end": "\x1b[F",
	"pageup": "\x1b[5~", "pagedown": "\x1b[6~", "delete": "\x1b[3~",
}

func sandboxShellKeyToBytes(k string) (string, bool) {
	k = strings.ToLower(strings.TrimSpace(k))
	if v, ok := sandboxShellNamedKeyBytes[k]; ok {
		return v, true
	}
	if strings.HasPrefix(k, "ctrl+") && len(k) == 6 {
		c := k[5]
		if c >= 'a' && c <= 'z' {
			return string([]byte{c & 0x1f}), true
		}
	}
	return "", false
}

const (
	sandboxShellFloorDenyMsg         = "denied: input appears irreversibly destructive and is blocked by the safety floor"
	sandboxShellUncheckableEditMsg   = "denied: interactive shell input contains terminal editing or control sequences that cannot be verified by the safety floor"
	sandboxShellIndeterminateDenyMsg = "denied: pending interactive shell input cannot be determined safely; send ctrl+c to reset the line or close the session"
	sandboxShellTrackerFullDenyMsg   = "denied: interactive shell safety tracker capacity is full with active sends; retry once in-flight sends complete or close unused sessions"
)

type sandboxShellSessionKey struct {
	taskID    string
	sessionID string
}

type sandboxShellLineState struct {
	continued          []rune
	buf                []rune
	cursor             int
	hasPastedNewline   bool
	editingEstablished bool
	indeterminate      bool
}

func (s sandboxShellLineState) clone() sandboxShellLineState {
	var continued []rune
	if len(s.continued) > 0 {
		continued = make([]rune, len(s.continued))
		copy(continued, s.continued)
	}
	var buf []rune
	if len(s.buf) > 0 {
		buf = make([]rune, len(s.buf))
		copy(buf, s.buf)
	}
	return sandboxShellLineState{
		continued:          continued,
		buf:                buf,
		cursor:             s.cursor,
		hasPastedNewline:   s.hasPastedNewline,
		editingEstablished: s.editingEstablished,
		indeterminate:      s.indeterminate,
	}
}

func (s *sandboxShellLineState) effectiveRunes() []rune {
	if len(s.continued) == 0 {
		return s.buf
	}
	if len(s.buf) == 0 {
		return s.continued
	}
	full := make([]rune, 0, len(s.continued)+len(s.buf))
	full = append(full, s.continued...)
	full = append(full, s.buf...)
	return full
}

func (s *sandboxShellLineState) effectiveCommand() string {
	return string(s.effectiveRunes())
}

func (s *sandboxShellLineState) pendingLen() int {
	return len(s.continued) + len(s.buf)
}

func (s *sandboxShellLineState) canEdit() bool {
	return s.editingEstablished && !s.hasPastedNewline
}

type shellLexKind uint8

const (
	shellLexUnquoted    shellLexKind = iota
	shellLexCmdSubst                 // $(...)
	shellLexSingleQuote              // '...'
	shellLexAnsiCQuote               // $'...'
	shellLexDoubleQuote              // "..." or $"..."
	shellLexBacktick                 // `...`
	shellLexParamExp                 // ${...} outside double quotes
	shellLexParamExpDQ               // ${...} inside double quotes
)

type shellLexFrame struct {
	kind        shellLexKind
	atWordStart bool
	parenDepth  int
}

func isShellMetaChar(r rune) bool {
	switch r {
	case '|', '&', ';', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

func consumeShellEscape(buf []rune, i int) int {
	if buf[i+1] == '\r' && i+2 < len(buf) && buf[i+2] == '\n' {
		return i + 2
	}
	return i + 1
}

// hasShellLineContinuation reports whether buf ends with an unescaped trailing
// backslash that Bash/POSIX shells treat as a line continuation (`\<newline>`).
// Trailing backslashes inside comments (unquoted '#' at word start), single
// quotes ('...'), or ANSI-C quotes ($'...') are never line continuations;
// unescaped trailing backslashes in unquoted, double-quoted, backtick, or
// expansion contexts are.
func hasShellLineContinuation(buf []rune) bool {
	if len(buf) == 0 || buf[len(buf)-1] != '\\' {
		return false
	}
	stack := make([]shellLexFrame, 1, 8)
	stack[0] = shellLexFrame{kind: shellLexUnquoted, atWordStart: true}
	inComment := false

	for i := 0; i < len(buf); i++ {
		r := buf[i]
		top := &stack[len(stack)-1]
		if inComment {
			if r == '\n' || r == '\r' {
				inComment = false
				top.atWordStart = true
			}
			continue
		}
		switch top.kind {
		case shellLexUnquoted, shellLexCmdSubst:
			switch r {
			case ' ', '\t', '\n', '\r':
				top.atWordStart = true
			case '#':
				if top.atWordStart {
					// Unquoted '#' at word start begins a shell comment extending
					// to the newline; its trailing '\' is never a continuation.
					inComment = true
					continue
				}
				top.atWordStart = false
			case '\\':
				if i == len(buf)-1 {
					return true
				}
				if buf[i+1] == '\r' || buf[i+1] == '\n' {
					// `\<newline>` is stripped without introducing a word boundary.
					i = consumeShellEscape(buf, i)
					continue
				}
				i++ // escape next rune; escaped char is part of the current word
				top.atWordStart = false
			case '\'':
				top.atWordStart = false
				stack = append(stack, shellLexFrame{kind: shellLexSingleQuote})
			case '"':
				top.atWordStart = false
				stack = append(stack, shellLexFrame{kind: shellLexDoubleQuote})
			case '`':
				top.atWordStart = false
				stack = append(stack, shellLexFrame{kind: shellLexBacktick})
			case '$':
				top.atWordStart = false
				if i+1 < len(buf) {
					switch buf[i+1] {
					case '\'':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexAnsiCQuote})
					case '"':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexDoubleQuote})
					case '(':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexCmdSubst, atWordStart: true})
					case '{':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexParamExp})
					}
				}
			default:
				if isShellMetaChar(r) {
					if top.kind == shellLexCmdSubst {
						if r == '(' {
							top.parenDepth++
							top.atWordStart = true
							continue
						}
						if r == ')' {
							if top.parenDepth > 0 {
								top.parenDepth--
								top.atWordStart = true
							} else {
								stack = stack[:len(stack)-1]
							}
							continue
						}
					}
					top.atWordStart = true
				} else {
					top.atWordStart = false
				}
			}

		case shellLexSingleQuote:
			if r == '\'' {
				stack = stack[:len(stack)-1]
			}

		case shellLexAnsiCQuote:
			switch r {
			case '\\':
				if i == len(buf)-1 {
					return false
				}
				i++
			case '\'':
				stack = stack[:len(stack)-1]
			}

		case shellLexDoubleQuote:
			switch r {
			case '\\':
				if i == len(buf)-1 {
					return true
				}
				i = consumeShellEscape(buf, i)
			case '"':
				stack = stack[:len(stack)-1]
			case '`':
				stack = append(stack, shellLexFrame{kind: shellLexBacktick})
			case '$':
				if i+1 < len(buf) {
					switch buf[i+1] {
					case '(':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexCmdSubst, atWordStart: true})
					case '{':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexParamExpDQ})
					}
				}
			}

		case shellLexBacktick:
			switch r {
			case '\\':
				if i == len(buf)-1 {
					return true
				}
				i = consumeShellEscape(buf, i)
			case '`':
				stack = stack[:len(stack)-1]
			}

		case shellLexParamExp:
			switch r {
			case '\\':
				if i == len(buf)-1 {
					return true
				}
				i = consumeShellEscape(buf, i)
			case '}':
				stack = stack[:len(stack)-1]
			case '\'':
				stack = append(stack, shellLexFrame{kind: shellLexSingleQuote})
			case '"':
				stack = append(stack, shellLexFrame{kind: shellLexDoubleQuote})
			case '`':
				stack = append(stack, shellLexFrame{kind: shellLexBacktick})
			case '$':
				if i+1 < len(buf) {
					switch buf[i+1] {
					case '\'':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexAnsiCQuote})
					case '"':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexDoubleQuote})
					case '(':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexCmdSubst, atWordStart: true})
					case '{':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexParamExp})
					}
				}
			}

		case shellLexParamExpDQ:
			switch r {
			case '\\':
				if i == len(buf)-1 {
					return true
				}
				i = consumeShellEscape(buf, i)
			case '}':
				stack = stack[:len(stack)-1]
			case '"':
				stack = append(stack, shellLexFrame{kind: shellLexDoubleQuote})
			case '`':
				stack = append(stack, shellLexFrame{kind: shellLexBacktick})
			case '$':
				if i+1 < len(buf) {
					switch buf[i+1] {
					case '(':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexCmdSubst, atWordStart: true})
					case '{':
						i++
						stack = append(stack, shellLexFrame{kind: shellLexParamExpDQ})
					}
				}
			}
		}
	}
	return false
}

func (s *sandboxShellLineState) submitLine() string {
	if s.indeterminate {
		return sandboxShellIndeterminateDenyMsg
	}
	full := s.effectiveRunes()
	if _, hit := sandboxShellFloor(string(full)); hit {
		return sandboxShellFloorDenyMsg
	}
	if len(s.continued) > 0 {
		if _, hit := sandboxShellFloor(string(s.buf)); hit {
			return sandboxShellFloorDenyMsg
		}
	}
	// Preserve genuine shell backslash line continuations outside the editable
	// line buffer so commands split across `\<Enter>` stay joined for safety
	// checks and cannot be cleared by current-line edits, while never retaining
	// trailing backslashes from comments, single quotes, or ANSI-C quotes.
	if len(s.buf) > 0 && s.buf[len(s.buf)-1] == '\\' && hasShellLineContinuation(full) {
		s.continued = append(s.continued, s.buf[:len(s.buf)-1]...)
		s.buf = nil
		s.cursor = 0
		s.hasPastedNewline = false
		if _, hit := sandboxShellFloor(s.effectiveCommand()); hit {
			return sandboxShellFloorDenyMsg
		}
		return ""
	}
	s.continued = nil
	s.buf = nil
	s.cursor = 0
	s.hasPastedNewline = false
	return ""
}

func (s *sandboxShellLineState) insertRune(r rune) string {
	if s.indeterminate {
		return sandboxShellIndeterminateDenyMsg
	}
	if s.pendingLen() >= sandboxShellMaxPendingRunes {
		return sandboxShellIndeterminateDenyMsg
	}
	if s.cursor == len(s.buf) {
		s.buf = append(s.buf, r)
	} else {
		s.buf = append(s.buf, 0)
		copy(s.buf[s.cursor+1:], s.buf[s.cursor:])
		s.buf[s.cursor] = r
	}
	s.cursor++
	return ""
}

func (s *sandboxShellLineState) backspace() string {
	if s.indeterminate {
		return sandboxShellIndeterminateDenyMsg
	}
	if s.cursor > 0 {
		s.buf = append(s.buf[:s.cursor-1], s.buf[s.cursor:]...)
		s.cursor--
	}
	return ""
}

func (s *sandboxShellLineState) deleteChar() string {
	if s.indeterminate {
		return sandboxShellIndeterminateDenyMsg
	}
	if s.cursor < len(s.buf) {
		s.buf = append(s.buf[:s.cursor], s.buf[s.cursor+1:]...)
	}
	return ""
}

func (s *sandboxShellLineState) resetInterrupt() {
	s.continued = nil
	s.buf = nil
	s.cursor = 0
	s.hasPastedNewline = false
	s.indeterminate = false
}

type sandboxShellTrackedSession struct {
	execMu  sync.Mutex
	state   sandboxShellLineState
	refs    int
	deleted bool
}

type sandboxShellSessionTracker struct {
	mu       sync.Mutex
	sessions map[sandboxShellSessionKey]*sandboxShellTrackedSession
	order    []sandboxShellSessionKey
	maxCap   int
}

var sandboxShellInputTracker = &sandboxShellSessionTracker{
	sessions: map[sandboxShellSessionKey]*sandboxShellTrackedSession{},
}

func (t *sandboxShellSessionTracker) limit() int {
	if t.maxCap > 0 {
		return t.maxCap
	}
	return sandboxShellMaxTrackedSessions
}

func (t *sandboxShellSessionTracker) removeLocked(key sandboxShellSessionKey) {
	delete(t.sessions, key)
	for i, k := range t.order {
		if k == key {
			t.order = append(t.order[:i], t.order[i+1:]...)
			break
		}
	}
}

func (t *sandboxShellSessionTracker) hasIdleEntryLocked() bool {
	for _, k := range t.order {
		if sess, ok := t.sessions[k]; ok && sess.refs == 0 {
			return true
		}
	}
	return false
}

func (t *sandboxShellSessionTracker) evictOneIdleLocked() bool {
	for i, k := range t.order {
		sess, ok := t.sessions[k]
		if !ok {
			t.order = append(t.order[:i], t.order[i+1:]...)
			return true
		}
		if sess.refs == 0 {
			delete(t.sessions, k)
			t.order = append(t.order[:i], t.order[i+1:]...)
			return true
		}
	}
	return false
}

func (t *sandboxShellSessionTracker) ensureLocked(key sandboxShellSessionKey) (*sandboxShellTrackedSession, bool) {
	if t.sessions == nil {
		t.sessions = map[sandboxShellSessionKey]*sandboxShellTrackedSession{}
	}
	if sess, ok := t.sessions[key]; ok {
		return sess, true
	}
	for len(t.sessions) >= t.limit() {
		if !t.evictOneIdleLocked() {
			return nil, false
		}
	}
	// Unknown sessions fail closed until shell_open establishes clean state
	// or an explicit ctrl+c interrupt resets the remote terminal line.
	sess := &sandboxShellTrackedSession{
		state: sandboxShellLineState{indeterminate: true},
	}
	t.sessions[key] = sess
	t.order = append(t.order, key)
	return sess, true
}

func (t *sandboxShellSessionTracker) acquire(taskID, sessionID string) (*sandboxShellTrackedSession, bool) {
	key := sandboxShellSessionKey{taskID: taskID, sessionID: sessionID}
	t.mu.Lock()
	defer t.mu.Unlock()
	sess, ok := t.ensureLocked(key)
	if !ok {
		return nil, false
	}
	sess.refs++
	return sess, true
}

func (t *sandboxShellSessionTracker) release(taskID, sessionID string, sess *sandboxShellTrackedSession) {
	key := sandboxShellSessionKey{taskID: taskID, sessionID: sessionID}
	t.mu.Lock()
	defer t.mu.Unlock()
	if sess.refs > 0 {
		sess.refs--
	}
	if sess.refs == 0 && sess.deleted {
		if cur, ok := t.sessions[key]; ok && cur == sess {
			t.removeLocked(key)
		}
	}
}

func (t *sandboxShellSessionTracker) snapshotSession(sess *sandboxShellTrackedSession) sandboxShellLineState {
	t.mu.Lock()
	defer t.mu.Unlock()
	return sess.state.clone()
}

func (t *sandboxShellSessionTracker) commitSession(sess *sandboxShellTrackedSession, next sandboxShellLineState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if sess.deleted {
		return
	}
	sess.state = next.clone()
}

func (t *sandboxShellSessionTracker) markSessionIndeterminate(sess *sandboxShellTrackedSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sess.state = sandboxShellLineState{indeterminate: true}
}

func (t *sandboxShellSessionTracker) snapshot(taskID, sessionID string) (sandboxShellLineState, bool) {
	key := sandboxShellSessionKey{taskID: taskID, sessionID: sessionID}
	t.mu.Lock()
	defer t.mu.Unlock()
	if sess, ok := t.sessions[key]; ok {
		return sess.state.clone(), true
	}
	if len(t.sessions) >= t.limit() && !t.hasIdleEntryLocked() {
		return sandboxShellLineState{indeterminate: true}, false
	}
	return sandboxShellLineState{indeterminate: true}, true
}

func (t *sandboxShellSessionTracker) reset(taskID, sessionID string) {
	key := sandboxShellSessionKey{taskID: taskID, sessionID: sessionID}
	t.mu.Lock()
	defer t.mu.Unlock()
	sess, ok := t.ensureLocked(key)
	if !ok {
		return
	}
	sess.deleted = false
	sess.state = sandboxShellLineState{}
}

func (t *sandboxShellSessionTracker) delete(taskID, sessionID string) {
	key := sandboxShellSessionKey{taskID: taskID, sessionID: sessionID}
	t.mu.Lock()
	defer t.mu.Unlock()
	sess, ok := t.sessions[key]
	if !ok {
		return
	}
	if sess.refs == 0 {
		t.removeLocked(key)
		return
	}
	sess.deleted = true
	sess.state = sandboxShellLineState{indeterminate: true}
}

type sandboxShellSendArgs struct {
	SessionID string   `json:"session_id"`
	Text      string   `json:"text"`
	Paste     string   `json:"paste"`
	Submit    bool     `json:"submit"`
	Keys      []string `json:"keys"`
	Hex       []string `json:"hex"`
}

func parseHexRawBytes(hexArgs []string) ([]byte, error) {
	if len(hexArgs) > sandboxShellMaxHexBytes {
		return nil, fmt.Errorf("hex payload exceeds max %d bytes", sandboxShellMaxHexBytes)
	}
	out := make([]byte, 0, len(hexArgs))
	for _, raw := range hexArgs {
		s := strings.TrimSpace(raw)
		s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
		if len(s) == 0 || len(s) > 2 {
			return nil, fmt.Errorf("invalid hex byte: %q", raw)
		}
		v, err := strconv.ParseUint(s, 16, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid hex byte: %q", raw)
		}
		out = append(out, byte(v))
	}
	return out, nil
}

func applySandboxShellEscape(s *sandboxShellLineState, rest []byte) (int, bool) {
	// Permit only exact, complete, single-step cursor-movement and forward-delete
	// sequences. Reject bare ESC, history keys, parameterized CSI, Meta/Alt
	// editing chords, OSC, and bracketed paste delimiters.
	switch {
	case bytes.HasPrefix(rest, []byte("\x1b[D")), bytes.HasPrefix(rest, []byte("\x1bOD")):
		if s.cursor > 0 {
			s.cursor--
		}
		return 3, true
	case bytes.HasPrefix(rest, []byte("\x1b[C")), bytes.HasPrefix(rest, []byte("\x1bOC")):
		if s.cursor < len(s.buf) {
			s.cursor++
		}
		return 3, true
	case bytes.HasPrefix(rest, []byte("\x1b[H")), bytes.HasPrefix(rest, []byte("\x1bOH")):
		s.cursor = 0
		return 3, true
	case bytes.HasPrefix(rest, []byte("\x1b[1~")):
		s.cursor = 0
		return 4, true
	case bytes.HasPrefix(rest, []byte("\x1b[F")), bytes.HasPrefix(rest, []byte("\x1bOF")):
		s.cursor = len(s.buf)
		return 3, true
	case bytes.HasPrefix(rest, []byte("\x1b[4~")):
		s.cursor = len(s.buf)
		return 4, true
	case bytes.HasPrefix(rest, []byte("\x1b[3~")):
		s.deleteChar()
		return 4, true
	default:
		return 0, false
	}
}

func applySandboxShellBytes(s *sandboxShellLineState, data []byte) string {
	for i := 0; i < len(data); {
		b := data[i]
		if b < utf8.RuneSelf {
			switch b {
			case '\r', '\n':
				// Reject `\<CR><LF>` because CRLF-aware programs treat it as a
				// single continuation while Unix PTY ICRNL splits it into two
				// newlines.
				if b == '\r' && i+1 < len(data) && data[i+1] == '\n' {
					if len(s.buf) > 0 && s.buf[len(s.buf)-1] == '\\' && hasShellLineContinuation(s.effectiveRunes()) {
						return sandboxShellUncheckableEditMsg
					}
				}
				if msg := s.submitLine(); msg != "" {
					return msg
				}
				i++
			case 0x03: // Ctrl-C (raw byte; require explicit named ctrl+c unless editor/bindings are established)
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				if !s.indeterminate {
					if _, hit := sandboxShellFloor(s.effectiveCommand()); hit {
						return sandboxShellFloorDenyMsg
					}
				}
				s.resetInterrupt()
				i++
			case 0x01: // Ctrl-A (home within current editable line)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				s.cursor = 0
				i++
			case 0x04: // Ctrl-D (EOF on empty line, forward-delete before EOL)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				if s.pendingLen() == 0 {
					// EOF on empty line.
				} else if s.cursor < len(s.buf) {
					s.deleteChar()
				} else {
					return sandboxShellUncheckableEditMsg
				}
				i++
			case 0x05: // Ctrl-E (end within current editable line)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				s.cursor = len(s.buf)
				i++
			case 0x08, 0x7f: // BS / DEL (backward-delete-char)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				if msg := s.backspace(); msg != "" {
					return msg
				}
				i++
			case 0x0b: // Ctrl-K (kill to EOL within current editable line)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				s.buf = s.buf[:s.cursor]
				i++
			case 0x0c: // Ctrl-L (redraw screen)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				i++
			case 0x15: // Ctrl-U (clear current editable line only at EOL; leaves continued prefix intact)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				if s.cursor != len(s.buf) {
					return sandboxShellUncheckableEditMsg
				}
				s.buf = nil
				s.cursor = 0
				i++
			case 0x1a: // Ctrl-Z (suspend; allowed only on empty line)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				if s.pendingLen() != 0 {
					return sandboxShellUncheckableEditMsg
				}
				i++
			case 0x1b: // ESC
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				consumed, ok := applySandboxShellEscape(s, data[i:])
				if !ok {
					return sandboxShellUncheckableEditMsg
				}
				i += consumed
			default:
				if b < 0x20 {
					return sandboxShellUncheckableEditMsg
				}
				if msg := s.insertRune(rune(b)); msg != "" {
					return msg
				}
				i++
			}
			continue
		}
		// Reject invalid UTF-8 bytes and C1 controls (U+0080..U+009F) because
		// raw high-bit bytes can act as Meta editing chords or 8-bit CSI.
		r, sz := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && sz == 1 {
			return sandboxShellUncheckableEditMsg
		}
		if r <= 0x9f {
			return sandboxShellUncheckableEditMsg
		}
		if msg := s.insertRune(r); msg != "" {
			return msg
		}
		i += sz
	}
	return ""
}

// applySandboxShellPaste appends bracketed-paste bytes into the current buffer,
// preserving literal CR/LF characters instead of treating them as submissions
// because Readline retains pasted newlines inside the editable buffer.
func applySandboxShellPaste(s *sandboxShellLineState, data []byte) string {
	if s.indeterminate {
		return sandboxShellIndeterminateDenyMsg
	}
	for i := 0; i < len(data); {
		b := data[i]
		if b < utf8.RuneSelf {
			switch b {
			case '\r', '\n':
				if msg := s.insertRune(rune(b)); msg != "" {
					return msg
				}
				s.hasPastedNewline = true
				i++
			default:
				if b < 0x20 || b == 0x7f {
					return sandboxShellUncheckableEditMsg
				}
				if msg := s.insertRune(rune(b)); msg != "" {
					return msg
				}
				i++
			}
			continue
		}
		r, sz := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && sz == 1 {
			return sandboxShellUncheckableEditMsg
		}
		if r <= 0x9f {
			return sandboxShellUncheckableEditMsg
		}
		if msg := s.insertRune(r); msg != "" {
			return msg
		}
		i += sz
	}
	return ""
}

func applySandboxShellNamedKey(s *sandboxShellLineState, rawKey string) string {
	switch strings.ToLower(strings.TrimSpace(rawKey)) {
	case "enter", "return":
		return s.submitLine()
	case "ctrl+c":
		if !s.indeterminate {
			if _, hit := sandboxShellFloor(s.effectiveCommand()); hit {
				return sandboxShellFloorDenyMsg
			}
		}
		s.resetInterrupt()
		return ""
	case "ctrl+d":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if s.pendingLen() == 0 {
			return ""
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		if s.cursor < len(s.buf) {
			s.deleteChar()
			return ""
		}
		return sandboxShellUncheckableEditMsg
	case "ctrl+z":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if s.pendingLen() != 0 {
			return sandboxShellUncheckableEditMsg
		}
		return ""
	case "ctrl+l":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		return ""
	case "ctrl+a", "home":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		s.cursor = 0
		return ""
	case "ctrl+e", "end":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		s.cursor = len(s.buf)
		return ""
	case "ctrl+u":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		if s.cursor != len(s.buf) {
			return sandboxShellUncheckableEditMsg
		}
		s.buf = nil
		s.cursor = 0
		return ""
	case "ctrl+k":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		s.buf = s.buf[:s.cursor]
		return ""
	case "left":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		if s.cursor > 0 {
			s.cursor--
		}
		return ""
	case "right":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		if s.cursor < len(s.buf) {
			s.cursor++
		}
		return ""
	case "backspace":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		return s.backspace()
	case "delete":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.canEdit() {
			return sandboxShellUncheckableEditMsg
		}
		return s.deleteChar()
	case "space":
		return s.insertRune(' ')
	default:
		// Reject tab completion, bare ESC, history recall (up/down/pageup/pagedown),
		// and unknown keys that cannot be checked safely.
		return sandboxShellUncheckableEditMsg
	}
}

// evalSandboxShellSend applies the incoming shell_send fields in exact tmux
// transmission order (text -> submit -> keys -> hex -> paste) onto a copy of
// cur, enforcing the safety floor on every submitted and resulting pending line
// and failing closed on uncheckable editing sequences or indeterminate state.
func evalSandboxShellSend(cur sandboxShellLineState, a sandboxShellSendArgs) (sandboxShellLineState, string) {
	next := cur.clone()
	if a.Text != "" {
		if msg := applySandboxShellBytes(&next, []byte(a.Text)); msg != "" {
			return cur, msg
		}
	}
	if a.Submit {
		if msg := next.submitLine(); msg != "" {
			return cur, msg
		}
	}
	for _, k := range a.Keys {
		if msg := applySandboxShellNamedKey(&next, k); msg != "" {
			return cur, msg
		}
	}
	if len(a.Hex) > 0 {
		hexRaw, err := parseHexRawBytes(a.Hex)
		if err != nil {
			return cur, sandboxShellUncheckableEditMsg
		}
		if msg := applySandboxShellBytes(&next, hexRaw); msg != "" {
			return cur, msg
		}
	}
	if a.Paste != "" {
		if _, hit := sandboxShellFloor(a.Paste); hit {
			return cur, sandboxShellFloorDenyMsg
		}
		if msg := applySandboxShellPaste(&next, []byte(a.Paste)); msg != "" {
			return cur, msg
		}
	}
	if _, hit := sandboxShellFloor(next.effectiveCommand()); hit {
		return cur, sandboxShellFloorDenyMsg
	}
	if len(next.continued) > 0 {
		if _, hit := sandboxShellFloor(string(next.buf)); hit {
			return cur, sandboxShellFloorDenyMsg
		}
	}
	return next, ""
}

// foldShellLineContinuations strips unescaped shell line continuations
// (an odd number of '\' immediately followed by \r\n, \n, or \r) so the
// safety floor still catches commands split across pasted or continued lines.
func foldShellLineContinuations(text string) string {
	if !strings.ContainsRune(text, '\\') || (!strings.ContainsRune(text, '\n') && !strings.ContainsRune(text, '\r')) {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		if text[i] == '\\' {
			start := i
			for i < len(text) && text[i] == '\\' {
				i++
			}
			count := i - start
			if count%2 == 1 && i < len(text) && (text[i] == '\n' || text[i] == '\r') {
				b.WriteString(text[start : i-1])
				if text[i] == '\r' && i+1 < len(text) && text[i+1] == '\n' {
					i += 2
				} else {
					i++
				}
				continue
			}
			b.WriteString(text[start:i])
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

func sandboxShellFloor(text string) (permission.Decision, bool) {
	for _, re := range sandboxCatastrophicShell {
		if re.MatchString(text) {
			return permission.Denied(sandboxShellFloorDenyMsg), true
		}
	}
	if folded := foldShellLineContinuations(text); folded != text {
		for _, re := range sandboxCatastrophicShell {
			if re.MatchString(folded) {
				return permission.Denied(sandboxShellFloorDenyMsg), true
			}
		}
	}
	return permission.Decision{}, false
}

func sandboxShellOpenPermissions(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
	var in struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return permission.AskUser("open interactive shell session: malformed arguments")
	}
	if d, hit := sandboxShellFloor(in.Command); hit {
		return d
	}
	return permission.AskUser("open interactive shell session: " + strconv.Quote(in.Command))
}

func sandboxShellSendPermissions(ctx context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
	var a sandboxShellSendArgs
	if err := json.Unmarshal(input, &a); err != nil {
		return permission.AskUser("send to interactive shell session: malformed arguments")
	}
	var cur sandboxShellLineState
	if info, ok := SandboxRunInfoFromContext(ctx); ok && info.TaskID != "" && validSandboxSessionID(a.SessionID) {
		var trackable bool
		cur, trackable = sandboxShellInputTracker.snapshot(info.TaskID, a.SessionID)
		if !trackable {
			return permission.Denied(sandboxShellTrackerFullDenyMsg)
		}
	}
	if _, denyMsg := evalSandboxShellSend(cur, a); denyMsg != "" {
		return permission.Denied(denyMsg)
	}
	if a.Text == "" && a.Paste == "" && len(a.Hex) == 0 {
		return permission.Allowed() // verified safe named keys / Enter only
	}
	hexBytes, _ := parseHexRawBytes(a.Hex)
	var b strings.Builder
	b.WriteString(a.Text)
	if a.Submit {
		b.WriteByte('\r')
	}
	for _, k := range a.Keys {
		if s, ok := sandboxShellKeyToBytes(k); ok {
			b.WriteString(s)
		}
	}
	b.Write(hexBytes)
	b.WriteString(a.Paste)
	return permission.AskUser("send to interactive shell session " + a.SessionID + ": " + strconv.Quote(b.String()))
}

func sandboxShellTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return sandboxShellToolGated(name, desc, schema, readOnly, nil, run)
}

func sandboxShellToolGated(name, desc string, schema map[string]any, readOnly bool,
	perm func(context.Context, json.RawMessage, permission.Context) permission.Decision,
	run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	if perm == nil {
		perm = func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		}
	}
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return readOnly },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: perm,
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return run(context.WithValue(ctx, shellDegradedKey{}, new(atomic.Bool)), input, tc)
		},
	})
}

func sandboxShellJSON(ctx context.Context, v map[string]any) (actool.Result, error) {
	if flag, ok := ctx.Value(shellDegradedKey{}).(*atomic.Bool); ok && flag.Load() {
		v["landlock_warning"] = "Worker reported that Landlock was not applied. Filesystem confinement may be unavailable."
	}
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf("marshal: " + err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func clampInt(v, def, lo, hi int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func validSandboxSessionID(id string) bool {
	return sandboxShellIDRe.MatchString(id)
}

func parseHexBytesArg(hexArgs []string) ([]string, error) {
	if len(hexArgs) > sandboxShellMaxHexBytes {
		return nil, fmt.Errorf("hex payload exceeds max %d bytes", sandboxShellMaxHexBytes)
	}
	out := make([]string, 0, len(hexArgs))
	for _, raw := range hexArgs {
		s := strings.TrimSpace(raw)
		s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
		if len(s) == 0 || len(s) > 2 {
			return nil, fmt.Errorf("invalid hex byte: %q", raw)
		}
		v, err := strconv.ParseUint(s, 16, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid hex byte: %q", raw)
		}
		out = append(out, fmt.Sprintf("%02x", v))
	}
	return out, nil
}

// bytesToTmuxHex encodes raw bytes as two-digit lowercase hex tokens for
// `tmux send-keys -H`, which bypasses tmux's command-separator (trailing ';')
// and key-name parsers completely.
func bytesToTmuxHex(data []byte) []string {
	out := make([]string, len(data))
	for i, b := range data {
		out[i] = fmt.Sprintf("%02x", b)
	}
	return out
}

// buildEncodedBashLaunch returns a bash -c launcher string that decodes a
// base64-encoded command and execs it. Using base64 guarantees the argv passed
// to tmux new-session contains no ';' or '\;' tokens for tmux to strip.
func buildEncodedBashLaunch(command string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(command))
	return fmt.Sprintf(`cmd=$(printf %%s %s | base64 -d) && exec bash -c "$cmd"`, b64)
}

type sandboxTmuxSession struct {
	SessionID string `json:"session_id"`
	Running   bool   `json:"running"`
	Command   string `json:"command,omitempty"`
}

func hasSandboxTmuxSession(ctx context.Context, sock, sid string, tc *actool.ToolContext) (bool, error) {
	resp, err := sandboxShellExec(ctx, []string{"tmux", "-S", sock, "has-session", "-t", exactSessionTarget(sid)}, tc, 5000)
	if err != nil {
		return false, err
	}
	if refusal := sandboxRefusal(resp); refusal != nil {
		return false, refusal
	}
	return resp.ExitCode == 0, nil
}

func listSandboxTmuxSessions(ctx context.Context, sock string, tc *actool.ToolContext) ([]sandboxTmuxSession, error) {
	resp, err := sandboxShellExec(ctx, []string{
		"tmux", "-S", sock, "list-sessions", "-F", "#{session_name}\t#{pane_dead}\t#{pane_current_command}",
	}, tc, 5000)
	if err != nil {
		return nil, err
	}
	if resp.ExitCode != 0 {
		combined := strings.ToLower(resp.Stderr + resp.Stdout)
		if strings.Contains(combined, "no server running") || strings.Contains(combined, "no such file") || strings.Contains(combined, "failed to connect") {
			return nil, nil
		}
		return nil, fmt.Errorf("tmux list-sessions failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	var out []sandboxTmuxSession
	for _, line := range strings.Split(strings.TrimSpace(resp.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		sid := parts[0]
		if !validSandboxSessionID(sid) {
			continue
		}
		dead := len(parts) > 1 && parts[1] == "1"
		cmd := ""
		if len(parts) > 2 {
			cmd = parts[2]
		}
		out = append(out, sandboxTmuxSession{
			SessionID: sid,
			Running:   !dead,
			Command:   cmd,
		})
	}
	return out, nil
}

func captureSandboxTmuxPane(ctx context.Context, sock, sid string, tc *actool.ToolContext, screen bool, maxLines, maxBytes int) (output string, running bool, exitCode *int, truncated bool, err error) {
	exists, err := hasSandboxTmuxSession(ctx, sock, sid, tc)
	if err != nil {
		return "", false, nil, false, err
	}
	if !exists {
		return "", false, nil, false, fmt.Errorf("session not found: %s", sid)
	}
	stResp, err := sandboxShellExec(ctx, []string{
		"tmux", "-S", sock, "display-message", "-p", "-t", exactPaneTarget(sid), "#{pane_dead}\t#{pane_dead_status}",
	}, tc, 5000)
	if err != nil {
		return "", false, nil, false, err
	}
	if refusal := sandboxRefusal(stResp); refusal != nil {
		return "", false, nil, false, refusal
	}
	if stResp.ExitCode != 0 || strings.TrimSpace(stResp.Stdout) == "" {
		return "", false, nil, false, fmt.Errorf("session not found: %s", sid)
	}
	parts := strings.SplitN(strings.TrimSpace(stResp.Stdout), "\t", 2)
	dead := len(parts) > 0 && parts[0] == "1"
	running = !dead
	if dead && len(parts) > 1 && parts[1] != "" {
		if n, parseErr := strconv.Atoi(parts[1]); parseErr == nil {
			exitCode = &n
		}
	}

	argv := []string{"tmux", "-S", sock, "capture-pane", "-p", "-J", "-t", exactPaneTarget(sid)}
	if !screen {
		argv = append(argv, "-S", fmt.Sprintf("-%d", maxLines))
	}
	capResp, err := sandboxShellExec(ctx, argv, tc, 5000)
	if err != nil {
		return "", running, exitCode, false, err
	}
	if capResp.ExitCode != 0 {
		return "", running, exitCode, false, fmt.Errorf("capture-pane failed (exit %d): %s", capResp.ExitCode, strings.TrimSpace(capResp.Stderr))
	}
	out := capResp.Stdout
	if len(out) > maxBytes {
		out = out[len(out)-maxBytes:]
		truncated = true
	}
	return out, running, exitCode, truncated, nil
}

func waitSandboxTmuxSettled(ctx context.Context, sock, sid string, tc *actool.ToolContext, pr *regexp.Regexp, quietMS, timeoutMS int) (output string, doneBy string, running bool, exitCode *int, truncated bool, err error) {
	deadline := time.Now().Add(time.Duration(timeoutMS) * time.Millisecond)
	quietDur := time.Duration(quietMS) * time.Millisecond
	var lastOut string
	lastChange := time.Now()
	first := true
	for {
		out, run, ec, trunc, capErr := captureSandboxTmuxPane(ctx, sock, sid, tc, false, sandboxShellDefLines, sandboxShellDefBytes)
		if capErr != nil {
			return "", "error", false, nil, false, capErr
		}
		if first || out != lastOut {
			lastOut = out
			lastChange = time.Now()
			first = false
		}
		if !run {
			return out, "exit", false, ec, trunc, nil
		}
		if pr != nil && pr.MatchString(strings.TrimRight(out, "\r\n")) {
			return out, "prompt", true, nil, trunc, nil
		}
		if time.Since(lastChange) >= quietDur {
			return out, "quiet", true, nil, trunc, nil
		}
		if time.Now().After(deadline) {
			return out, "timeout", true, nil, trunc, nil
		}
		select {
		case <-ctx.Done():
			return out, "cancelled", run, ec, trunc, ctx.Err()
		case <-time.After(sandboxShellPollInterval):
		}
	}
}

func sendTmuxHexChunks(ctx context.Context, sock, sid string, hexTokens []string, tc *actool.ToolContext) error {
	for i := 0; i < len(hexTokens); i += sandboxShellHexChunkSize {
		end := min(i+sandboxShellHexChunkSize, len(hexTokens))
		argv := append([]string{"tmux", "-S", sock, "send-keys", "-t", exactPaneTarget(sid), "-H"}, hexTokens[i:end]...)
		resp, err := sandboxShellExec(ctx, argv, tc, 5000)
		if err != nil {
			return err
		}
		if resp.ExitCode != 0 {
			return fmt.Errorf("tmux send-keys failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
		}
	}
	return nil
}

func newSandboxShellOpen() actool.CoreTool {
	desc := "Open a persistent interactive PTY session inside the task's isolated worker container (for ssh, python3 REPL, interactive nc, or installed interactive CLIs). Returns session_id. Use Bash for one-shot commands. mode: interactive (wait for initial prompt/silence) | hands-free (default, return immediately and poll with shell_read). Always call shell_close when done."
	schema := obj(map[string]any{
		"command":          str("interactive program to run inside the worker container, e.g. 'python3 -i', 'ssh user@host', or 'nc host port'"),
		"mode":             str("interactive | hands-free (default)"),
		"prompt_regex":     str("optional regex matching the prompt at the end of output to stop waiting early"),
		"rows":             map[string]any{"type": "integer", "description": "optional PTY rows (8-120, default 24)"},
		"cols":             map[string]any{"type": "integer", "description": "optional PTY columns (40-240, default 80)"},
		"quiet_ms":         map[string]any{"type": "integer", "description": "optional silence threshold in ms for interactive mode (default 1500, max 10000)"},
		"startup_grace_ms": map[string]any{"type": "integer", "description": "optional wait cap in ms for interactive mode (default 15000, max 30000)"},
	}, "command")
	return sandboxShellToolGated("shell_open", desc, schema, false, sandboxShellOpenPermissions, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		info, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			Command        string `json:"command"`
			Mode           string `json:"mode"`
			PromptRegex    string `json:"prompt_regex"`
			Rows           int    `json:"rows"`
			Cols           int    `json:"cols"`
			QuietMs        int    `json:"quiet_ms"`
			StartupGraceMs int    `json:"startup_grace_ms"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_open arguments: " + err.Error()), nil
		}
		if strings.TrimSpace(a.Command) == "" {
			return actool.Errorf("command is required"), nil
		}
		if d, hit := sandboxShellFloor(a.Command); hit {
			return actool.Errorf(d.Message), nil
		}
		mode := strings.TrimSpace(a.Mode)
		if mode == "" {
			mode = "hands-free"
		}
		switch mode {
		case "hands-free", "interactive":
		case "dispatch", "monitor":
			return actool.Errorf("mode " + mode + " is not supported in sandbox mode; use interactive or hands-free"), nil
		default:
			return actool.Errorf("mode must be interactive or hands-free"), nil
		}
		var pr *regexp.Regexp
		if a.PromptRegex != "" {
			re, reErr := regexp.Compile(a.PromptRegex)
			if reErr != nil {
				return actool.Errorf("invalid prompt_regex: " + reErr.Error()), nil
			}
			pr = re
		}
		existing, err := listSandboxTmuxSessions(ctx, sock, tc)
		if err != nil {
			return actool.Errorf("failed to inspect interactive sessions: " + err.Error()), nil
		}
		if len(existing) >= sandboxShellMaxSessions {
			return actool.Errorf(fmt.Sprintf("maximum concurrent interactive sessions reached (%d); close an existing session with shell_close first", sandboxShellMaxSessions)), nil
		}

		sid := fmt.Sprintf("s%d", sandboxShellSessionSeq.Add(1))
		rows := clampInt(a.Rows, sandboxShellDefRows, sandboxShellMinRows, sandboxShellMaxRows)
		cols := clampInt(a.Cols, sandboxShellDefCols, sandboxShellMinCols, sandboxShellMaxCols)
		workDir := ""
		if tc != nil {
			workDir = tc.WorkingDir
		}
		cWorkdir := containerWorkdir(info.TaskDir, workDir)

		// Atomically enable global window remain-on-exit BEFORE spawning the
		// session so commands that exit immediately stay readable via shell_read,
		// and pass the command base64-encoded so tmux never strips trailing ';'.
		resp, err := sandboxShellExec(ctx, []string{
			"tmux", "-S", sock, "-f", "/dev/null",
			"set-option", "-gw", "remain-on-exit", "on", ";",
			"new-session", "-d",
			"-s", sid,
			"-x", strconv.Itoa(cols),
			"-y", strconv.Itoa(rows),
			"-c", cWorkdir,
			"--", "bash", "-c", buildEncodedBashLaunch(a.Command),
		}, tc, 10000)
		if err != nil {
			return actool.Errorf("failed to open sandbox session: " + err.Error()), nil
		}
		if resp.ExitCode != 0 {
			return actool.Errorf(fmt.Sprintf("failed to open sandbox session (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))), nil
		}
		sandboxShellInputTracker.reset(info.TaskID, sid)

		if mode == "hands-free" {
			_, running, ec, _, capErr := captureSandboxTmuxPane(ctx, sock, sid, tc, false, 10, 1024)
			res := map[string]any{"session_id": sid, "state": "running", "running": true}
			if capErr == nil && !running {
				res["state"] = "exited"
				res["running"] = false
				if ec != nil {
					res["exit_code"] = *ec
				}
			}
			return sandboxShellJSON(ctx, res)
		}
		quietMS := clampInt(a.QuietMs, sandboxShellDefQuietMS, 250, sandboxShellMaxQuietMS)
		waitCapMS := clampInt(a.StartupGraceMs, sandboxShellDefTimeoutMS, 500, sandboxShellMaxTimeoutMS)
		out, by, running, ec, trunc, err := waitSandboxTmuxSettled(ctx, sock, sid, tc, pr, quietMS, waitCapMS)
		if err != nil {
			return actool.Errorf("session opened (" + sid + ") but initial read failed: " + err.Error()), nil
		}
		res := map[string]any{
			"session_id": sid,
			"state":      "running",
			"done_by":    by,
			"output":     out,
			"running":    running,
			"truncated":  trunc,
		}
		if !running {
			res["state"] = "exited"
			if ec != nil {
				res["exit_code"] = *ec
			}
		}
		return sandboxShellJSON(ctx, res)
	})
}

func newSandboxShellSend() actool.CoreTool {
	desc := "Send input or keys to a sandbox interactive session. Supports text (byte-exact), submit (Enter), named keys (ctrl+c/ctrl+d/enter/tab/esc/up/down/left/right), hex bytes, and bracketed paste. wait=true (default) waits for prompt/silence and returns the updated pane output."
	schema := obj(map[string]any{
		"session_id":   str("session id returned by shell_open"),
		"text":         str("literal text to type (no automatic Enter)"),
		"submit":       map[string]any{"type": "boolean", "description": "append Enter after text"},
		"keys":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "named keys: ctrl+c, ctrl+d, enter, tab, esc, up, down, left, right"},
		"hex":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "raw bytes in hex, e.g. ['0x1b','0x5b','0x41']"},
		"paste":        str("multi-line bracketed paste payload"),
		"wait":         map[string]any{"type": "boolean", "description": "wait synchronously for prompt or silence (default true)"},
		"prompt_regex": str("optional prompt regex to stop waiting early"),
		"quiet_ms":     map[string]any{"type": "integer", "description": "silence threshold in ms (default 1500, max 10000)"},
		"timeout_ms":   map[string]any{"type": "integer", "description": "hard wait timeout in ms (default 15000, max 30000)"},
	}, "session_id")
	return sandboxShellToolGated("shell_send", desc, schema, false, sandboxShellSendPermissions, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		info, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID   string   `json:"session_id"`
			Text        string   `json:"text"`
			Paste       string   `json:"paste"`
			PromptRegex string   `json:"prompt_regex"`
			Submit      bool     `json:"submit"`
			Keys        []string `json:"keys"`
			Hex         []string `json:"hex"`
			Wait        *bool    `json:"wait"`
			QuietMs     int      `json:"quiet_ms"`
			TimeoutMs   int      `json:"timeout_ms"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_send arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		if a.Text == "" && !a.Submit && len(a.Keys) == 0 && len(a.Hex) == 0 && a.Paste == "" {
			return actool.Errorf("nothing to send (give at least one of text/submit/keys/hex/paste)"), nil
		}
		var pr *regexp.Regexp
		if a.PromptRegex != "" {
			re, reErr := regexp.Compile(a.PromptRegex)
			if reErr != nil {
				return actool.Errorf("invalid prompt_regex: " + reErr.Error()), nil
			}
			pr = re
		}
		tmuxKeys := make([]string, 0, len(a.Keys))
		for _, k := range a.Keys {
			mapped, ok := sandboxShellKeyMap[strings.ToLower(strings.TrimSpace(k))]
			if !ok {
				return actool.Errorf("unknown key: " + k), nil
			}
			tmuxKeys = append(tmuxKeys, mapped)
		}
		hexBytes, err := parseHexBytesArg(a.Hex)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}

		// Verify exact session exists and is running before sending input.
		_, running, ec, _, err := captureSandboxTmuxPane(ctx, sock, a.SessionID, tc, false, 10, 1024)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if !running {
			codeStr := "unknown"
			if ec != nil {
				codeStr = strconv.Itoa(*ec)
			}
			return actool.Errorf("session has ended (exit " + codeStr + "); use shell_read to read the tail of the output, or shell_close"), nil
		}

		sendArgv := func(argv []string) error {
			resp, execErr := sandboxShellExec(ctx, argv, tc, 5000)
			if execErr != nil {
				return execErr
			}
			if resp.ExitCode != 0 {
				return fmt.Errorf("tmux send-keys failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
			}
			return nil
		}

		// Pin the tracked session entry and serialize check -> tmux send -> state
		// commit per (task, session) so eviction cannot split locks or state while
		// a send is active.
		sess, ok := sandboxShellInputTracker.acquire(info.TaskID, a.SessionID)
		if !ok {
			return actool.Errorf(sandboxShellTrackerFullDenyMsg), nil
		}
		sendDenyOrErr := func() string {
			defer sandboxShellInputTracker.release(info.TaskID, a.SessionID, sess)
			sess.execMu.Lock()
			defer sess.execMu.Unlock()

			curState := sandboxShellInputTracker.snapshotSession(sess)
			nextState, denyMsg := evalSandboxShellSend(curState, sandboxShellSendArgs{
				SessionID: a.SessionID,
				Text:      a.Text,
				Paste:     a.Paste,
				Submit:    a.Submit,
				Keys:      a.Keys,
				Hex:       a.Hex,
			})
			if denyMsg != "" {
				return denyMsg
			}

			var sendErr error
			if a.Text != "" {
				sendErr = sendTmuxHexChunks(ctx, sock, a.SessionID, bytesToTmuxHex([]byte(a.Text)), tc)
			}
			if sendErr == nil && a.Submit {
				sendErr = sendArgv([]string{"tmux", "-S", sock, "send-keys", "-t", exactPaneTarget(a.SessionID), "Enter"})
			}
			if sendErr == nil && len(tmuxKeys) > 0 {
				argv := append([]string{"tmux", "-S", sock, "send-keys", "-t", exactPaneTarget(a.SessionID)}, tmuxKeys...)
				sendErr = sendArgv(argv)
			}
			if sendErr == nil && len(hexBytes) > 0 {
				sendErr = sendTmuxHexChunks(ctx, sock, a.SessionID, hexBytes, tc)
			}
			if sendErr == nil && a.Paste != "" {
				bracketed := "\x1b[200~" + a.Paste + "\x1b[201~"
				sendErr = sendTmuxHexChunks(ctx, sock, a.SessionID, bytesToTmuxHex([]byte(bracketed)), tc)
			}
			if sendErr != nil {
				sandboxShellInputTracker.markSessionIndeterminate(sess)
				return sendErr.Error()
			}
			sandboxShellInputTracker.commitSession(sess, nextState)
			return ""
		}()
		if sendDenyOrErr != "" {
			return actool.Errorf(sendDenyOrErr), nil
		}

		wait := a.Wait == nil || *a.Wait
		if !wait {
			return sandboxShellJSON(ctx, map[string]any{"session_id": a.SessionID, "sent": true, "running": true})
		}
		quietMS := clampInt(a.QuietMs, sandboxShellDefQuietMS, 250, sandboxShellMaxQuietMS)
		timeoutMS := clampInt(a.TimeoutMs, sandboxShellDefTimeoutMS, 500, sandboxShellMaxTimeoutMS)
		out, by, run, exitC, trunc, err := waitSandboxTmuxSettled(ctx, sock, a.SessionID, tc, pr, quietMS, timeoutMS)
		if err != nil {
			return actool.Errorf("input sent but reading output failed: " + err.Error()), nil
		}
		res := map[string]any{
			"session_id": a.SessionID,
			"output":     out,
			"done_by":    by,
			"running":    run,
			"truncated":  trunc,
		}
		if exitC != nil {
			res["exit_code"] = *exitC
		}
		return sandboxShellJSON(ctx, res)
	})
}

func newSandboxShellRead() actool.CoreTool {
	desc := "Read output from a sandbox interactive session without sending input. view=stream (default) captures recent scrollback lines; view=screen captures the visible terminal viewport."
	schema := obj(map[string]any{
		"session_id": str("session id"),
		"view":       str("stream (default) | screen"),
		"max_lines":  map[string]any{"type": "integer", "description": "maximum scrollback lines in stream view (1-500, default 200)"},
		"max_bytes":  map[string]any{"type": "integer", "description": "maximum bytes to return (256-65536, default 8192)"},
	}, "session_id")
	return sandboxShellTool("shell_read", desc, schema, true, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID string `json:"session_id"`
			View      string `json:"view"`
			MaxLines  int    `json:"max_lines"`
			MaxBytes  int    `json:"max_bytes"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_read arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		view := strings.TrimSpace(a.View)
		if view == "" {
			view = "stream"
		}
		if view != "stream" && view != "screen" {
			return actool.Errorf("view must be stream or screen"), nil
		}
		maxLines := clampInt(a.MaxLines, sandboxShellDefLines, 1, sandboxShellMaxLines)
		maxBytes := clampInt(a.MaxBytes, sandboxShellDefBytes, 256, sandboxShellMaxBytes)
		out, running, ec, trunc, err := captureSandboxTmuxPane(ctx, sock, a.SessionID, tc, view == "screen", maxLines, maxBytes)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		res := map[string]any{
			"session_id": a.SessionID,
			"view":       view,
			"output":     out,
			"running":    running,
			"truncated":  trunc,
		}
		if ec != nil {
			res["exit_code"] = *ec
		}
		return sandboxShellJSON(ctx, res)
	})
}

func newSandboxShellClose() actool.CoreTool {
	schema := obj(map[string]any{"session_id": str("session id")}, "session_id")
	return sandboxShellTool("shell_close", "Close a sandbox interactive session (kills the tmux session and its processes inside the worker container).", schema, false, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		info, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_close arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		exists, err := hasSandboxTmuxSession(ctx, sock, a.SessionID, tc)
		if err != nil {
			return actool.Errorf("failed to inspect session: " + err.Error()), nil
		}
		if !exists {
			return actool.Errorf("session not found: " + a.SessionID), nil
		}
		resp, err := sandboxShellExec(ctx, []string{"tmux", "-S", sock, "kill-session", "-t", exactSessionTarget(a.SessionID)}, tc, 5000)
		if err != nil {
			return actool.Errorf("failed to close session: " + err.Error()), nil
		}
		if refusal := sandboxRefusal(resp); refusal != nil {
			return actool.Errorf("failed to close session: " + refusal.Error()), nil
		}
		if resp.ExitCode != 0 {
			return actool.Errorf("session not found: " + a.SessionID), nil
		}
		sandboxShellInputTracker.delete(info.TaskID, a.SessionID)
		return sandboxShellJSON(ctx, map[string]any{"session_id": a.SessionID, "closed": true})
	})
}

func newSandboxShellList() actool.CoreTool {
	schema := obj(map[string]any{})
	return sandboxShellTool("shell_list", "List active sandbox interactive sessions for the current task.", schema, true, func(ctx context.Context, _ json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		sessions, err := listSandboxTmuxSessions(ctx, sock, tc)
		if err != nil {
			return actool.Errorf("failed to list sessions: " + err.Error()), nil
		}
		if sessions == nil {
			sessions = []sandboxTmuxSession{}
		}
		return sandboxShellJSON(ctx, map[string]any{"sessions": sessions})
	})
}
