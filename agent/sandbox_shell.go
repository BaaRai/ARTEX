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
	"path"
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
	maxSandboxShellTrackBytes      = 16384
	sandboxShellMaxFloorScanBytes  = 16 * maxSandboxShellTrackBytes
	sandboxShellMaxLexDepth        = 32
	sandboxShellMaxHeredocs        = 4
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
// Root-targeted `rm` invocations are checked separately by
// sandboxShellHasCatastrophicRm via static shell tokenization, unquoting, and
// POSIX path normalization so quoting, escaping, and dot-normalized root
// variants cannot bypass the floor.
var sandboxCatastrophicShell = []*regexp.Regexp{
	regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;`), // fork bomb
	regexp.MustCompile(`\bmkfs\.\w+\s+/dev/`),                        // format a device
	regexp.MustCompile(`\bdd\b[^\n]*\bof=/dev/(sd|nvme|hd)`),         // overwrite a disk
}

const (
	sandboxShellRmEvalMaxDepth = 8
	sandboxShellRmLexMaxDepth  = 64
	sandboxShellMaxBraceExpand = 32
)

// sandboxShellHasCatastrophicRm reports whether text contains a static
// recursive/force `rm` invocation targeting "/" or a root-level glob after
// POSIX/Bash command splitting, wrapper/assignment stripping, quote/escape
// decoding, brace expansion, and path.Clean normalization.
func sandboxShellHasCatastrophicRm(text string) bool {
	return sandboxShellHasCatastrophicRmDepth(text, 0)
}

func sandboxShellHasCatastrophicRmDepth(text string, evalDepth int) bool {
	return sandboxShellScanForRm(text, evalDepth, 0, nil)
}

type compoundHereStrings struct {
	closePos    int
	hereStrings []string
}

type compoundFrameKind uint8

const (
	compoundParen compoundFrameKind = iota
	compoundNonSubshellParen
	compoundBrace
	compoundIf
	compoundLoop
	compoundCase
)

type compoundFrame struct {
	kind            compoundFrameKind
	openPos         int
	inCaseBody      bool
	caseInSeen      bool
	expectForVar    bool
	expectForInOrDo bool
}

// indexCompoundHereStrings maps the opening byte offset of compound shell
// commands (`(...)`, `{ ...; }`, `if ... fi`, `for/while/until/select ... done`,
// `case ... esac`) to any trailing `<<<` here-strings attached to their closing
// token, in a single O(N) pass. When text contains no `<<<`, it returns nil
// immediately without allocating.
func indexCompoundHereStrings(text string) map[int]compoundHereStrings {
	if !strings.Contains(text, "<<<") {
		return nil
	}
	var out map[int]compoundHereStrings
	pos := 0
	scanCompoundHereStrings(text, &pos, 0, 0, &out)
	return out
}

func scanCompoundHereStrings(text string, pos *int, stop byte, depth int, out *map[int]compoundHereStrings) {
	if depth >= sandboxShellRmLexMaxDepth {
		return
	}
	var stack []compoundFrame
	atCmdStart := true
	skipNextWord := false
	expectFuncName := false
	afterFuncName := false

	record := func(openPos, closePos int, hs []string) {
		if len(hs) == 0 {
			return
		}
		if *out == nil {
			*out = make(map[int]compoundHereStrings)
		}
		(*out)[openPos] = compoundHereStrings{
			closePos:    closePos,
			hereStrings: hs,
		}
	}

	for *pos < len(text) {
		c := text[*pos]
		if c == ' ' || c == '\t' {
			*pos++
			continue
		}
		if c == ')' {
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.kind == compoundCase && top.caseInSeen && !top.inCaseBody {
					top.inCaseBody = true
					atCmdStart = true
					skipNextWord = false
					*pos++
					continue
				}
				if top.kind == compoundParen {
					frame := *top
					stack = stack[:len(stack)-1]
					*pos++
					closePos := *pos
					hs := scanTrailingHereStrings(text, pos, depth, out)
					record(frame.openPos, closePos, hs)
					atCmdStart = false
					skipNextWord = false
					continue
				}
				if top.kind == compoundNonSubshellParen {
					stack = stack[:len(stack)-1]
					*pos++
					atCmdStart = true
					continue
				}
			}
			if stop == ')' {
				*pos++
				return
			}
			*pos++
			atCmdStart = false
			continue
		}
		switch c {
		case ';':
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.kind == compoundCase && top.inCaseBody && *pos+1 < len(text) && (text[*pos+1] == ';' || text[*pos+1] == '&') {
					next := text[*pos+1]
					*pos += 2
					if next == ';' && *pos < len(text) && text[*pos] == '&' {
						*pos++
					}
					top.inCaseBody = false
					atCmdStart = true
					skipNextWord = false
					continue
				}
			}
			*pos++
			atCmdStart = true
			skipNextWord = false
			continue
		case '\n', '\r', '|':
			*pos++
			atCmdStart = true
			skipNextWord = false
			continue
		case '&':
			if *pos+1 < len(text) && text[*pos+1] == '>' {
				*pos += 2
				if *pos < len(text) && text[*pos] == '>' {
					*pos++
				}
				skipNextWord = true
				continue
			}
			*pos++
			if *pos < len(text) && text[*pos] == '&' {
				*pos++
			}
			atCmdStart = true
			skipNextWord = false
			continue
		case '(':
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.kind == compoundCase && top.caseInSeen && !top.inCaseBody {
					*pos++
					continue
				}
			}
			if atCmdStart {
				stack = append(stack, compoundFrame{kind: compoundParen, openPos: *pos})
				*pos++
				atCmdStart = true
				skipNextWord = false
				continue
			}
			stack = append(stack, compoundFrame{kind: compoundNonSubshellParen, openPos: *pos})
			afterFuncName = false
			*pos++
			continue
		case '<', '>':
			if *pos+1 < len(text) && text[*pos+1] == '(' {
				*pos += 2
				scanCompoundHereStrings(text, pos, ')', depth+1, out)
				atCmdStart = false
				continue
			}
			*pos++
			if *pos < len(text) {
				switch text[*pos] {
				case '<':
					if c == '<' {
						*pos++
						if *pos < len(text) && (text[*pos] == '<' || text[*pos] == '-') {
							*pos++
						}
					}
				case '>', '&', '|':
					*pos++
				}
			}
			skipNextWord = true
			continue
		}

		wordStart := *pos
		scanCompoundWord(text, pos, depth, out)
		if *pos == wordStart {
			*pos++
			continue
		}
		rawWord := text[wordStart:*pos]
		if skipNextWord {
			skipNextWord = false
			continue
		}
		if *pos < len(text) && (text[*pos] == '<' || text[*pos] == '>') && isAllASCIIDigits(rawWord) {
			continue
		}

		if expectFuncName {
			expectFuncName = false
			afterFuncName = true
			atCmdStart = false
			continue
		}
		if afterFuncName {
			afterFuncName = false
			if rawWord == "{" {
				stack = append(stack, compoundFrame{kind: compoundBrace, openPos: wordStart})
				atCmdStart = true
				continue
			}
		}

		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.kind == compoundCase {
				if !top.caseInSeen && rawWord == "in" {
					top.caseInSeen = true
					atCmdStart = false
					continue
				}
				if rawWord == "esac" && (atCmdStart || !top.inCaseBody) {
					frame := *top
					stack = stack[:len(stack)-1]
					closePos := *pos
					hs := scanTrailingHereStrings(text, pos, depth, out)
					record(frame.openPos, closePos, hs)
					atCmdStart = false
					continue
				}
			} else if top.kind == compoundLoop {
				if top.expectForVar {
					top.expectForVar = false
					top.expectForInOrDo = true
					atCmdStart = false
					continue
				}
				if top.expectForInOrDo {
					top.expectForInOrDo = false
					if rawWord == "do" {
						atCmdStart = true
						continue
					}
					atCmdStart = false
					continue
				}
			}
		}

		if atCmdStart {
			switch rawWord {
			case "{":
				stack = append(stack, compoundFrame{kind: compoundBrace, openPos: wordStart})
				continue
			case "if":
				stack = append(stack, compoundFrame{kind: compoundIf, openPos: wordStart})
				continue
			case "while", "until":
				stack = append(stack, compoundFrame{kind: compoundLoop, openPos: wordStart})
				continue
			case "for", "select":
				stack = append(stack, compoundFrame{kind: compoundLoop, openPos: wordStart, expectForVar: true})
				atCmdStart = false
				continue
			case "case":
				stack = append(stack, compoundFrame{kind: compoundCase, openPos: wordStart})
				atCmdStart = false
				continue
			case "function":
				expectFuncName = true
				atCmdStart = false
				continue
			case "!", "then", "elif", "else", "do", "coproc", "time":
				continue
			case "}":
				if len(stack) > 0 && stack[len(stack)-1].kind == compoundBrace {
					frame := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					closePos := *pos
					hs := scanTrailingHereStrings(text, pos, depth, out)
					record(frame.openPos, closePos, hs)
				}
				atCmdStart = false
				continue
			case "fi":
				if len(stack) > 0 && stack[len(stack)-1].kind == compoundIf {
					frame := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					closePos := *pos
					hs := scanTrailingHereStrings(text, pos, depth, out)
					record(frame.openPos, closePos, hs)
				}
				atCmdStart = false
				continue
			case "done":
				if len(stack) > 0 && stack[len(stack)-1].kind == compoundLoop {
					frame := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					closePos := *pos
					hs := scanTrailingHereStrings(text, pos, depth, out)
					record(frame.openPos, closePos, hs)
				}
				atCmdStart = false
				continue
			}
			atCmdStart = false
		}
	}
}

func scanTrailingHereStrings(text string, pos *int, depth int, out *map[int]compoundHereStrings) []string {
	var hs []string
	for {
		saved := *pos
		for *pos < len(text) && (text[*pos] == ' ' || text[*pos] == '\t') {
			*pos++
		}
		if *pos >= len(text) {
			return hs
		}
		fdEnd := *pos
		for fdEnd < len(text) && text[fdEnd] >= '0' && text[fdEnd] <= '9' {
			fdEnd++
		}
		redirStart := *pos
		if fdEnd > *pos && fdEnd < len(text) && (text[fdEnd] == '<' || text[fdEnd] == '>') {
			redirStart = fdEnd
		}
		c := text[redirStart]
		isHereString := false
		if c == '&' && redirStart == *pos && redirStart+1 < len(text) && text[redirStart+1] == '>' {
			*pos = redirStart + 2
			if *pos < len(text) && text[*pos] == '>' {
				*pos++
			}
		} else if c == '<' || c == '>' {
			if redirStart+1 < len(text) && text[redirStart+1] == '(' {
				*pos = saved
				return hs
			}
			*pos = redirStart + 1
			if *pos < len(text) {
				switch text[*pos] {
				case '<':
					if c == '<' {
						*pos++
						if *pos < len(text) && (text[*pos] == '<' || text[*pos] == '-') {
							if text[*pos] == '<' {
								isHereString = true
							}
							*pos++
						}
					}
				case '>', '&', '|':
					*pos++
				}
			}
		} else {
			*pos = saved
			return hs
		}
		for *pos < len(text) && (text[*pos] == ' ' || text[*pos] == '\t') {
			*pos++
		}
		wordStart := *pos
		scanCompoundWord(text, pos, depth, out)
		if *pos == wordStart {
			if *pos+1 < len(text) && (text[*pos] == '<' || text[*pos] == '>') && text[*pos+1] == '(' {
				*pos += 2
				scanCompoundHereStrings(text, pos, ')', depth+1, out)
				continue
			}
			return hs
		}
		if isHereString {
			hs = append(hs, text[wordStart:*pos])
		}
	}
}

func scanCompoundWord(text string, pos *int, depth int, out *map[int]compoundHereStrings) {
	prevExtglobPrefix := false
	for *pos < len(text) {
		ch := text[*pos]
		if ch == ' ' || ch == '\t' || ch == ';' || ch == '&' || ch == '|' ||
			ch == '\n' || ch == '\r' || ch == '<' || ch == '>' || ch == ')' {
			break
		}
		if ch == '(' {
			if prevExtglobPrefix {
				scanCompoundDelimited(text, pos, '(', ')', false, depth+1, out)
				prevExtglobPrefix = false
				continue
			}
			break
		}
		prevExtglobPrefix = false
		if ch == '?' || ch == '*' || ch == '+' || ch == '@' || ch == '!' {
			prevExtglobPrefix = true
			*pos++
			continue
		}
		if scanCompoundWordQuoteOrSubst(text, pos, false, depth, out) {
			continue
		}
		*pos++
	}
}

func scanCompoundWordQuoteOrSubst(text string, pos *int, inDoubleQuote bool, depth int, out *map[int]compoundHereStrings) bool {
	switch text[*pos] {
	case '\\':
		*pos++
		if *pos < len(text) {
			if text[*pos] == '\r' && *pos+1 < len(text) && text[*pos+1] == '\n' {
				*pos += 2
			} else {
				*pos++
			}
		}
		return true
	case '\'':
		if inDoubleQuote {
			return false
		}
		*pos++
		for *pos < len(text) && text[*pos] != '\'' {
			*pos++
		}
		if *pos < len(text) {
			*pos++
		}
		return true
	case '"':
		scanCompoundDoubleQuoted(text, pos, depth+1, out)
		return true
	case '`':
		*pos++
		for *pos < len(text) {
			if text[*pos] == '\\' && *pos+1 < len(text) {
				*pos += 2
				continue
			}
			if text[*pos] == '`' {
				*pos++
				break
			}
			*pos++
		}
		return true
	case '$':
		if *pos+1 >= len(text) {
			return false
		}
		switch text[*pos+1] {
		case '\'':
			if inDoubleQuote {
				return false
			}
			*pos += 2
			for *pos < len(text) {
				if text[*pos] == '\\' && *pos+1 < len(text) {
					*pos += 2
					continue
				}
				if text[*pos] == '\'' {
					*pos++
					break
				}
				*pos++
			}
			return true
		case '"':
			if inDoubleQuote {
				return false
			}
			*pos++
			scanCompoundDoubleQuoted(text, pos, depth+1, out)
			return true
		case '(':
			*pos += 2
			scanCompoundHereStrings(text, pos, ')', depth+1, out)
			return true
		case '{':
			*pos += 2
			scanCompoundDelimited(text, pos, '{', '}', inDoubleQuote, depth+1, out)
			return true
		}
	}
	return false
}

func scanCompoundDelimited(text string, pos *int, openCh, closeCh byte, inDoubleQuote bool, depth int, out *map[int]compoundHereStrings) {
	if depth >= sandboxShellRmLexMaxDepth {
		return
	}
	if openCh == '(' {
		*pos++
	}
	d := 1
	for *pos < len(text) && d > 0 {
		ch := text[*pos]
		if ch == closeCh {
			d--
			*pos++
			continue
		}
		if ch == openCh && openCh == '(' {
			d++
			*pos++
			continue
		}
		if scanCompoundWordQuoteOrSubst(text, pos, inDoubleQuote, depth, out) {
			continue
		}
		*pos++
	}
}

func scanCompoundDoubleQuoted(text string, pos *int, depth int, out *map[int]compoundHereStrings) {
	if depth >= sandboxShellRmLexMaxDepth {
		return
	}
	*pos++
	for *pos < len(text) {
		if text[*pos] == '"' {
			*pos++
			return
		}
		if scanCompoundWordQuoteOrSubst(text, pos, true, depth, out) {
			continue
		}
		*pos++
	}
}

func sandboxShellScanForRm(text string, evalDepth, lexDepth int, inheritedHereStrings []string) bool {
	if text == "" {
		return false
	}
	compoundHS := indexCompoundHereStrings(text)
	pos := 0
	return scanShellCommandsForRm(text, &pos, 0, evalDepth, lexDepth, inheritedHereStrings, compoundHS)
}

// scanShellCommandsForRm scans simple shell commands in a single O(N) pass,
// advancing *pos monotonically. When stop is ')', it returns at the matching
// closing parenthesis of a command/process substitution.
func scanShellCommandsForRm(text string, pos *int, stop byte, evalDepth, lexDepth int, inheritedHereStrings []string, compoundHS map[int]compoundHereStrings) bool {
	var words []string
	var hereStrings []string
	var activeCompound []compoundHereStrings
	cachedScopeHS := inheritedHereStrings
	scopeDirty := false
	skipNextWord := false
	nextWordIsHereString := false
	parenDepth := 0

	scopeHS := func() []string {
		if !scopeDirty {
			return cachedScopeHS
		}
		scopeDirty = false
		if len(activeCompound) == 0 {
			cachedScopeHS = inheritedHereStrings
			return cachedScopeHS
		}
		total := len(inheritedHereStrings)
		for _, ac := range activeCompound {
			total += len(ac.hereStrings)
		}
		out := make([]string, 0, total)
		out = append(out, inheritedHereStrings...)
		for _, ac := range activeCompound {
			out = append(out, ac.hereStrings...)
		}
		cachedScopeHS = out
		return cachedScopeHS
	}

	flush := func() bool {
		if len(words) == 0 {
			hereStrings = hereStrings[:0]
			skipNextWord = false
			nextWordIsHereString = false
			return false
		}
		scope := scopeHS()
		effectiveHS := hereStrings
		if len(scope) > 0 {
			if len(hereStrings) == 0 {
				effectiveHS = scope
			} else {
				effectiveHS = make([]string, 0, len(hereStrings)+len(scope))
				effectiveHS = append(effectiveHS, hereStrings...)
				effectiveHS = append(effectiveHS, scope...)
			}
		}
		hit := evalShellSimpleCommandForRm(words, effectiveHS, evalDepth, lexDepth)
		words = words[:0]
		hereStrings = hereStrings[:0]
		skipNextWord = false
		nextWordIsHereString = false
		return hit
	}

	for *pos < len(text) {
		for len(activeCompound) > 0 && *pos >= activeCompound[len(activeCompound)-1].closePos {
			activeCompound = activeCompound[:len(activeCompound)-1]
			scopeDirty = true
		}
		c := text[*pos]
		if c == ' ' || c == '\t' {
			*pos++
			continue
		}
		if stop == ')' && c == ')' {
			if flush() {
				return true
			}
			if parenDepth == 0 {
				*pos++
				return false
			}
			parenDepth--
			*pos++
			continue
		}
		switch c {
		case ';', '\n', '\r', '|':
			if flush() {
				return true
			}
			*pos++
			continue
		case '&':
			if *pos+1 < len(text) && text[*pos+1] == '>' {
				*pos += 2
				if *pos < len(text) && text[*pos] == '>' {
					*pos++
				}
				skipNextWord = true
				nextWordIsHereString = false
				continue
			}
			if flush() {
				return true
			}
			*pos++
			if *pos < len(text) && text[*pos] == '&' {
				*pos++
			}
			continue
		case '(':
			openPos := *pos
			if flush() {
				return true
			}
			if ch, ok := compoundHS[openPos]; ok {
				activeCompound = append(activeCompound, ch)
				scopeDirty = true
			}
			if stop == ')' {
				parenDepth++
			}
			*pos++
			continue
		case ')':
			if flush() {
				return true
			}
			*pos++
			continue
		case '<', '>':
			if *pos+1 < len(text) && text[*pos+1] == '(' {
				*pos += 2
				if lexDepth >= sandboxShellRmLexMaxDepth {
					return true
				}
				if scanShellCommandsForRm(text, pos, ')', evalDepth, lexDepth+1, scopeHS(), compoundHS) {
					return true
				}
				continue
			}
			isHereString := false
			*pos++
			if *pos < len(text) {
				switch text[*pos] {
				case '<':
					if c == '<' {
						*pos++
						if *pos < len(text) && (text[*pos] == '<' || text[*pos] == '-') {
							if text[*pos] == '<' {
								isHereString = true
							}
							*pos++
						}
					}
				case '>', '&', '|':
					*pos++
				}
			}
			skipNextWord = true
			nextWordIsHereString = isHereString
			continue
		}

		// Scan a single shell word while recursively inspecting embedded
		// command substitutions $(...) and `...`.
		wordStart := *pos
		wordInherited := scopeHS()
		prevExtglobPrefix := false
		for *pos < len(text) {
			ch := text[*pos]
			if ch == ' ' || ch == '\t' || ch == ';' || ch == '&' || ch == '|' ||
				ch == '\n' || ch == '\r' || ch == '<' || ch == '>' || ch == ')' {
				break
			}
			if ch == '(' {
				if prevExtglobPrefix {
					if lexDepth >= sandboxShellRmLexMaxDepth {
						return true
					}
					if scanShellDelimitedForRm(text, pos, '(', ')', false, evalDepth, lexDepth+1, wordInherited, compoundHS) {
						return true
					}
					prevExtglobPrefix = false
					continue
				}
				break
			}
			prevExtglobPrefix = false
			if ch == '?' || ch == '*' || ch == '+' || ch == '@' || ch == '!' {
				prevExtglobPrefix = true
				*pos++
				continue
			}
			if hit, consumed := scanShellWordQuoteOrSubst(text, pos, false, evalDepth, lexDepth, wordInherited, compoundHS); hit {
				return true
			} else if consumed {
				continue
			}
			*pos++
		}

		if *pos == wordStart {
			*pos++
			continue
		}

		rawWord := text[wordStart:*pos]
		if skipNextWord {
			if nextWordIsHereString {
				hereStrings = append(hereStrings, rawWord)
				nextWordIsHereString = false
			}
			skipNextWord = false
			continue
		}
		// Do not record an fd number immediately preceding `<` or `>` (e.g. `2>/dev/null`).
		if *pos < len(text) && (text[*pos] == '<' || text[*pos] == '>') && isAllASCIIDigits(rawWord) {
			continue
		}
		if ch, ok := compoundHS[wordStart]; ok {
			activeCompound = append(activeCompound, ch)
			scopeDirty = true
		}
		words = append(words, rawWord)
	}
	return flush()
}

// scanShellWordQuoteOrSubst advances *pos past one quoted segment, escape, or
// substitution starting at text[*pos], returning hit=true if any nested command
// substitution contains a catastrophic `rm`.
func scanShellWordQuoteOrSubst(text string, pos *int, inDoubleQuote bool, evalDepth, lexDepth int, inheritedHereStrings []string, compoundHS map[int]compoundHereStrings) (hit bool, consumed bool) {
	switch text[*pos] {
	case '\\':
		*pos++
		if *pos < len(text) {
			if text[*pos] == '\r' && *pos+1 < len(text) && text[*pos+1] == '\n' {
				*pos += 2
			} else {
				*pos++
			}
		}
		return false, true
	case '\'':
		if inDoubleQuote {
			return false, false
		}
		*pos++
		for *pos < len(text) && text[*pos] != '\'' {
			*pos++
		}
		if *pos < len(text) {
			*pos++
		}
		return false, true
	case '"':
		if lexDepth >= sandboxShellRmLexMaxDepth {
			return true, true
		}
		return scanShellDoubleQuotedForRm(text, pos, evalDepth, lexDepth+1, inheritedHereStrings, compoundHS), true
	case '`':
		return scanShellBacktickForRm(text, pos, inDoubleQuote, evalDepth, lexDepth+1, inheritedHereStrings), true
	case '$':
		if *pos+1 >= len(text) {
			return false, false
		}
		switch text[*pos+1] {
		case '\'':
			if inDoubleQuote {
				return false, false
			}
			*pos += 2
			for *pos < len(text) {
				if text[*pos] == '\\' && *pos+1 < len(text) {
					*pos += 2
					continue
				}
				if text[*pos] == '\'' {
					*pos++
					break
				}
				*pos++
			}
			return false, true
		case '"':
			if inDoubleQuote {
				return false, false
			}
			*pos++
			if lexDepth >= sandboxShellRmLexMaxDepth {
				return true, true
			}
			return scanShellDoubleQuotedForRm(text, pos, evalDepth, lexDepth+1, inheritedHereStrings, compoundHS), true
		case '(':
			*pos += 2
			if lexDepth >= sandboxShellRmLexMaxDepth {
				return true, true
			}
			return scanShellCommandsForRm(text, pos, ')', evalDepth, lexDepth+1, inheritedHereStrings, compoundHS), true
		case '{':
			*pos += 2
			if lexDepth >= sandboxShellRmLexMaxDepth {
				return true, true
			}
			return scanShellDelimitedForRm(text, pos, '{', '}', inDoubleQuote, evalDepth, lexDepth+1, inheritedHereStrings, compoundHS), true
		}
	}
	return false, false
}

// scanShellDelimitedForRm scans a balanced openCh/closeCh group (extglob `(...)`
// or parameter expansion `${...}`) while inspecting nested command substitutions.
func scanShellDelimitedForRm(text string, pos *int, openCh, closeCh byte, inDoubleQuote bool, evalDepth, lexDepth int, inheritedHereStrings []string, compoundHS map[int]compoundHereStrings) bool {
	if openCh == '(' {
		*pos++ // skip opening '('
	}
	depth := 1
	for *pos < len(text) && depth > 0 {
		ch := text[*pos]
		if ch == closeCh {
			depth--
			*pos++
			continue
		}
		if ch == openCh && openCh == '(' {
			depth++
			*pos++
			continue
		}
		if hit, consumed := scanShellWordQuoteOrSubst(text, pos, inDoubleQuote, evalDepth, lexDepth, inheritedHereStrings, compoundHS); hit {
			return true
		} else if consumed {
			continue
		}
		*pos++
	}
	return false
}

func scanShellDoubleQuotedForRm(text string, pos *int, evalDepth, lexDepth int, inheritedHereStrings []string, compoundHS map[int]compoundHereStrings) bool {
	*pos++ // skip opening '"'
	for *pos < len(text) {
		if text[*pos] == '"' {
			*pos++
			return false
		}
		if hit, consumed := scanShellWordQuoteOrSubst(text, pos, true, evalDepth, lexDepth, inheritedHereStrings, compoundHS); hit {
			return true
		} else if consumed {
			continue
		}
		*pos++
	}
	return false
}

func scanShellBacktickForRm(text string, pos *int, inDoubleQuote bool, evalDepth, lexDepth int, inheritedHereStrings []string) bool {
	if lexDepth >= sandboxShellRmLexMaxDepth || evalDepth >= sandboxShellRmEvalMaxDepth {
		return true
	}
	*pos++ // skip opening '`'
	start := *pos
	var b strings.Builder
	hasEsc := false
	end := len(text)
	for *pos < len(text) {
		ch := text[*pos]
		if ch == '\\' && *pos+1 < len(text) {
			next := text[*pos+1]
			if next == '$' || next == '`' || next == '\\' || (inDoubleQuote && next == '"') || next == '\n' {
				if !hasEsc {
					b.WriteString(text[start:*pos])
					hasEsc = true
				}
				if next != '\n' {
					b.WriteByte(next)
				}
				*pos += 2
				continue
			}
			if hasEsc {
				b.WriteByte('\\')
				b.WriteByte(next)
			}
			*pos += 2
			continue
		}
		if ch == '`' {
			end = *pos
			*pos++
			break
		}
		if hasEsc {
			b.WriteByte(ch)
		}
		*pos++
	}
	body := text[start:end]
	if hasEsc {
		body = b.String()
	}
	return sandboxShellScanForRm(body, evalDepth+1, lexDepth+1, inheritedHereStrings)
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isShellEnvAssignment(raw string) bool {
	eq := strings.IndexByte(raw, '=')
	if eq <= 0 {
		return false
	}
	name := raw[:eq]
	if name[len(name)-1] == '+' {
		name = name[:len(name)-1]
	}
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if (i == 0 && !isAlpha) || (!isAlpha && !isDigit) {
			return false
		}
	}
	return true
}

func evalHereStringsForRm(hereStrings []string, evalDepth, lexDepth int) bool {
	for _, rawHS := range hereStrings {
		if evalDepth >= sandboxShellRmEvalMaxDepth {
			return true
		}
		if sandboxShellScanForRm(unquoteShellWord(rawHS), evalDepth+1, lexDepth, nil) {
			return true
		}
	}
	return false
}

func hasDoubleDashCommand(args []string) bool {
	for i := 0; i < len(args); i++ {
		if unquoteShellWord(args[i]) == "--" {
			return i+1 < len(args)
		}
	}
	return false
}

func evalShellSimpleCommandForRm(words, hereStrings []string, evalDepth, lexDepth int) bool {
	for i := 0; i < len(words); {
		switch words[i] {
		case "for", "select":
			if i+2 < len(words) && words[i+2] == "do" {
				i += 3
				continue
			}
			return false
		case "case", "fi", "done", "esac":
			return false
		}
		w := unquoteShellWord(words[i])
		switch w {
		case "{", "}", "!", "if", "then", "elif", "else", "do", "while", "until", "coproc":
			i++
			continue
		}
		if isShellEnvAssignment(words[i]) {
			i++
			continue
		}
		if w == "" || strings.HasSuffix(w, "/") {
			return false
		}
		base := path.Base(path.Clean(w))
		switch base {
		case "rm":
			return hasCatastrophicRmArgs(words[i+1:])
		case "eval":
			j := i + 1
			if j < len(words) && unquoteShellWord(words[j]) == "--" {
				j++
			}
			if j >= len(words) {
				return false
			}
			if evalDepth >= sandboxShellRmEvalMaxDepth {
				return true
			}
			var b strings.Builder
			for k := j; k < len(words); k++ {
				if k > j {
					b.WriteByte(' ')
				}
				b.WriteString(unquoteShellWord(words[k]))
			}
			return sandboxShellScanForRm(b.String(), evalDepth+1, lexDepth, hereStrings)
		case "sh", "bash", "dash", "zsh", "ash", "ksh", "mksh":
			if script, ok := extractShellDashCScript(words[i+1:]); ok {
				if evalDepth >= sandboxShellRmEvalMaxDepth {
					return true
				}
				return sandboxShellScanForRm(script, evalDepth+1, lexDepth, hereStrings)
			}
			return evalHereStringsForRm(hereStrings, evalDepth, lexDepth)
		case "source", ".":
			if len(hereStrings) > 0 && i+1 < len(words) {
				target := unquoteShellWord(words[i+1])
				if target == "--" && i+2 < len(words) {
					target = unquoteShellWord(words[i+2])
				}
				switch path.Clean(target) {
				case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
					return evalHereStringsForRm(hereStrings, evalDepth, lexDepth)
				}
			}
			return false
		case "command":
			next, execs := unwrapCommandFlags(words, i+1)
			if !execs {
				return false
			}
			i = next
		case "builtin", "nohup", "busybox":
			i++
			if i < len(words) && unquoteShellWord(words[i]) == "--" {
				i++
			}
		case "time":
			i++
			for i < len(words) {
				fw := unquoteShellWord(words[i])
				if fw == "--" {
					i++
					break
				}
				if fw != "-p" {
					break
				}
				i++
			}
		case "exec":
			i = unwrapShellWrapperFlags(words, i+1, shellExecFlagsWithArg)
		case "nice":
			i = unwrapShellWrapperFlags(words, i+1, shellNiceFlagsWithArg)
		case "sudo":
			i = unwrapShellWrapperFlags(words, i+1, shellSudoFlagsWithArg)
		case "env":
			return evalEnvCommandForRm(words[i+1:], hereStrings, evalDepth, lexDepth)
		case "timeout":
			next := unwrapShellWrapperFlags(words, i+1, shellTimeoutFlagsWithArg)
			if next < len(words) {
				next++ // skip duration argument
			}
			i = next
		case "xargs":
			i = unwrapShellWrapperFlags(words, i+1, shellXargsFlagsWithArg)
		case "find":
			return evalFindExecForRm(words[i+1:], hereStrings, evalDepth, lexDepth)
		case "su", "runuser", "script":
			if script, ok := extractCommandFlagScript(words[i+1:]); ok {
				if evalDepth >= sandboxShellRmEvalMaxDepth {
					return true
				}
				return sandboxShellScanForRm(script, evalDepth+1, lexDepth, hereStrings)
			}
			if evalTrailingLauncherArgsForRm(words[i+1:], hereStrings, evalDepth, lexDepth) {
				return true
			}
			if len(hereStrings) > 0 && (base != "runuser" || !hasDoubleDashCommand(words[i+1:])) {
				return evalHereStringsForRm(hereStrings, evalDepth, lexDepth)
			}
			return false
		case "watch":
			next := unwrapShellWrapperFlags(words, i+1, shellWatchFlagsWithArg)
			if next >= len(words) {
				return false
			}
			if evalDepth >= sandboxShellRmEvalMaxDepth {
				return true
			}
			if evalShellSimpleCommandForRm(words[next:], hereStrings, evalDepth+1, lexDepth) {
				return true
			}
			var b strings.Builder
			for k := next; k < len(words); k++ {
				if k > next {
					b.WriteByte(' ')
				}
				b.WriteString(unquoteShellWord(words[k]))
			}
			return sandboxShellScanForRm(b.String(), evalDepth+1, lexDepth, hereStrings)
		case "ssh":
			next := unwrapShellWrapperFlags(words, i+1, shellSshFlagsWithArg)
			if next >= len(words) {
				return false
			}
			if next+1 >= len(words) {
				return evalHereStringsForRm(hereStrings, evalDepth, lexDepth)
			}
			if evalDepth >= sandboxShellRmEvalMaxDepth {
				return true
			}
			if evalShellSimpleCommandForRm(words[next+1:], hereStrings, evalDepth+1, lexDepth) {
				return true
			}
			var b strings.Builder
			for k := next + 1; k < len(words); k++ {
				if k > next+1 {
					b.WriteByte(' ')
				}
				b.WriteString(unquoteShellWord(words[k]))
			}
			return sandboxShellScanForRm(b.String(), evalDepth+1, lexDepth, hereStrings)
		case "echo", "printf", ":", "true", "false", "cat", "grep", "egrep", "fgrep", "head", "tail", "wc", "tr", "cut", "uniq", "tee", "test", "[":
			return false
		default:
			return evalTrailingLauncherArgsForRm(words[i+1:], hereStrings, evalDepth, lexDepth)
		}
	}
	return false
}

func isEnvArgAssignment(w string) bool {
	return strings.IndexByte(w, '=') > 0
}

func shellQuoteLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// splitEnvSplitString splits a GNU coreutils `env -S` / `--split-string`
// argument into argv tokens following GNU `env` escape, quoting, comment,
// and `\_` separator rules.
func splitEnvSplitString(s string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inWord := false

	flushWord := func() {
		if inWord {
			out = append(out, cur.String())
			cur.Reset()
			inWord = false
		}
	}

	for i := 0; i < len(s); {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
				i++
				continue
			}
			if c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\') {
				cur.WriteByte(s[i+1])
				i += 2
				continue
			}
			cur.WriteByte(c)
			i++
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				i++
				continue
			}
			if c == '\\' {
				if i+1 >= len(s) {
					return nil, false
				}
				switch s[i+1] {
				case '_':
					cur.WriteByte(' ')
				case 't':
					cur.WriteByte('\t')
				case 'n':
					cur.WriteByte('\n')
				case 'r':
					cur.WriteByte('\r')
				case 'f':
					cur.WriteByte('\f')
				case 'v':
					cur.WriteByte('\v')
				case '#', '$', '\'', '"', '\\':
					cur.WriteByte(s[i+1])
				default:
					return nil, false
				}
				i += 2
				continue
			}
			cur.WriteByte(c)
			i++
			continue
		}

		switch c {
		case ' ', '\t', '\n', '\r', '\f', '\v':
			flushWord()
			i++
		case '#':
			if !inWord {
				return out, true
			}
			cur.WriteByte('#')
			i++
		case '\'':
			inSingle = true
			inWord = true
			i++
		case '"':
			inDouble = true
			inWord = true
			i++
		case '\\':
			if i+1 >= len(s) {
				return nil, false
			}
			switch s[i+1] {
			case '_':
				flushWord()
			case 'c':
				flushWord()
				return out, true
			case 't':
				inWord = true
				cur.WriteByte('\t')
			case 'n':
				inWord = true
				cur.WriteByte('\n')
			case 'r':
				inWord = true
				cur.WriteByte('\r')
			case 'f':
				inWord = true
				cur.WriteByte('\f')
			case 'v':
				inWord = true
				cur.WriteByte('\v')
			case '#', '$', '\'', '"', '\\':
				inWord = true
				cur.WriteByte(s[i+1])
			default:
				return nil, false
			}
			i += 2
		default:
			inWord = true
			cur.WriteByte(c)
			i++
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	flushWord()
	return out, true
}

func evalEnvSplitForRm(splitScript string, trailing, hereStrings []string, evalDepth, lexDepth int) bool {
	tokens, ok := splitEnvSplitString(splitScript)
	if !ok {
		return false
	}
	combined := make([]string, 0, len(tokens)+len(trailing))
	for _, tok := range tokens {
		combined = append(combined, shellQuoteLiteral(tok))
	}
	combined = append(combined, trailing...)
	return evalEnvCommandForRm(combined, hereStrings, evalDepth, lexDepth)
}

func evalEnvCommandForRm(args, hereStrings []string, evalDepth, lexDepth int) bool {
	next, splitScript, hasSplit := unwrapEnvFlags(args, 0)
	if hasSplit {
		if evalDepth >= sandboxShellRmEvalMaxDepth {
			return true
		}
		return evalEnvSplitForRm(splitScript, args[next:], hereStrings, evalDepth+1, lexDepth)
	}
	for next < len(args) && isEnvArgAssignment(unquoteShellWord(args[next])) {
		next++
	}
	if next >= len(args) {
		return false
	}
	return evalShellSimpleCommandForRm(args[next:], hereStrings, evalDepth, lexDepth)
}

func evalFindExecForRm(args, hereStrings []string, evalDepth, lexDepth int) bool {
	for k := 0; k < len(args); k++ {
		switch unquoteShellWord(args[k]) {
		case "-exec", "-execdir", "-ok", "-okdir":
			start := k + 1
			end := start
			for end < len(args) {
				t := unquoteShellWord(args[end])
				if t == ";" || t == "+" {
					break
				}
				end++
			}
			if start < end {
				if evalDepth >= sandboxShellRmEvalMaxDepth {
					return true
				}
				if evalShellSimpleCommandForRm(args[start:end], hereStrings, evalDepth+1, lexDepth) {
					return true
				}
			}
			k = end
		}
	}
	return false
}

func evalTrailingLauncherArgsForRm(args, hereStrings []string, evalDepth, lexDepth int) bool {
	skipRmUntil := -1
	checkedFind := false
	checkedHereStrings := false
	nestedEvals := 0
	for k := 0; k < len(args); k++ {
		w := unquoteShellWord(args[k])
		if w == "" || strings.HasSuffix(w, "/") {
			continue
		}
		base := path.Base(path.Clean(w))
		switch base {
		case "rm":
			if k < skipRmUntil {
				continue
			}
			hit, firstDash := hasCatastrophicRmArgsTracked(args[k+1:])
			if hit {
				return true
			}
			if firstDash < 0 {
				skipRmUntil = len(args)
			} else {
				skipRmUntil = k + 1 + firstDash
			}
		case "eval":
			j := k + 1
			if j < len(args) && unquoteShellWord(args[j]) == "--" {
				j++
			}
			if j < len(args) {
				if evalDepth+nestedEvals >= sandboxShellRmEvalMaxDepth {
					return true
				}
				nestedEvals++
				var b strings.Builder
				for m := j; m < len(args); m++ {
					if m > j {
						b.WriteByte(' ')
					}
					b.WriteString(unquoteShellWord(args[m]))
				}
				if sandboxShellScanForRm(b.String(), evalDepth+1, lexDepth, hereStrings) {
					return true
				}
			}
		case "sh", "bash", "dash", "zsh", "ash", "ksh", "mksh":
			if script, ok := extractShellDashCScript(args[k+1:]); ok {
				if evalDepth+nestedEvals >= sandboxShellRmEvalMaxDepth {
					return true
				}
				nestedEvals++
				if sandboxShellScanForRm(script, evalDepth+1, lexDepth, hereStrings) {
					return true
				}
			} else if len(hereStrings) > 0 && !checkedHereStrings {
				checkedHereStrings = true
				if evalDepth+nestedEvals >= sandboxShellRmEvalMaxDepth {
					return true
				}
				nestedEvals++
				if evalHereStringsForRm(hereStrings, evalDepth, lexDepth) {
					return true
				}
			}
		case "su", "runuser", "script":
			if script, ok := extractCommandFlagScript(args[k+1:]); ok {
				if evalDepth+nestedEvals >= sandboxShellRmEvalMaxDepth {
					return true
				}
				nestedEvals++
				if sandboxShellScanForRm(script, evalDepth+1, lexDepth, hereStrings) {
					return true
				}
			} else if len(hereStrings) > 0 && !checkedHereStrings && (base != "runuser" || !hasDoubleDashCommand(args[k+1:])) {
				checkedHereStrings = true
				if evalDepth+nestedEvals >= sandboxShellRmEvalMaxDepth {
					return true
				}
				nestedEvals++
				if evalHereStringsForRm(hereStrings, evalDepth, lexDepth) {
					return true
				}
			}
		case "env":
			next, splitScript, hasSplit := unwrapEnvFlags(args, k+1)
			if hasSplit {
				if evalDepth+nestedEvals >= sandboxShellRmEvalMaxDepth {
					return true
				}
				nestedEvals++
				if evalEnvSplitForRm(splitScript, args[next:], hereStrings, evalDepth+1, lexDepth) {
					return true
				}
			}
			if next > k+1 {
				k = next - 1
			}
		case "find":
			if !checkedFind {
				checkedFind = true
				if evalFindExecForRm(args[k+1:], hereStrings, evalDepth, lexDepth) {
					return true
				}
			}
		}
	}
	return false
}

func extractCommandFlagScript(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		w := unquoteShellWord(args[i])
		if w == "--" {
			return "", false
		}
		if w == "-c" || w == "--command" {
			if i+1 < len(args) {
				return unquoteShellWord(args[i+1]), true
			}
			return "", false
		}
		if strings.HasPrefix(w, "--command=") {
			return strings.TrimPrefix(w, "--command="), true
		}
		if len(w) > 2 && w[0] == '-' && w[1] != '-' {
			for j := 1; j < len(w); j++ {
				if w[j] == 'c' {
					if j < len(w)-1 {
						return w[j+1:], true
					}
					if i+1 < len(args) {
						return unquoteShellWord(args[i+1]), true
					}
					return "", false
				}
				if w[j] == 's' || w[j] == 'g' || w[j] == 'G' || w[j] == 'u' {
					if j == len(w)-1 {
						i++
					}
					break
				}
			}
			continue
		}
		if w == "-s" || w == "--shell" || w == "-g" || w == "--group" || w == "-G" || w == "--supp-group" || w == "-u" || w == "--user" {
			i++
		}
	}
	return "", false
}

var (
	shellExecFlagsWithArg    = map[string]bool{"-a": true}
	shellNiceFlagsWithArg    = map[string]bool{"-n": true, "--adjustment": true}
	shellTimeoutFlagsWithArg = map[string]bool{"-k": true, "--kill-after": true, "-s": true, "--signal": true}
	shellWatchFlagsWithArg   = map[string]bool{"-n": true, "--interval": true}
	shellSshFlagsWithArg     = map[string]bool{
		"-B": true, "-b": true, "-c": true, "-D": true, "-E": true,
		"-e": true, "-F": true, "-I": true, "-i": true, "-J": true,
		"-L": true, "-l": true, "-m": true, "-O": true, "-o": true,
		"-p": true, "-P": true, "-Q": true, "-R": true, "-S": true,
		"-W": true, "-w": true,
	}
	shellSudoFlagsWithArg = map[string]bool{
		"-u": true, "-g": true, "-C": true, "-D": true, "-h": true,
		"-p": true, "-r": true, "-t": true, "-T": true, "-U": true,
		"--user": true, "--group": true, "--chdir": true, "--host": true,
		"--prompt": true, "--role": true, "--type": true,
		"--command-timeout": true, "--other-user": true,
	}
	shellXargsFlagsWithArg = map[string]bool{
		"-a": true, "-d": true, "-E": true, "-I": true, "-L": true,
		"-n": true, "-P": true, "-s": true,
		"--arg-file": true, "--delimiter": true, "--eof": true,
		"--replace": true, "--max-lines": true, "--max-args": true,
		"--max-procs": true, "--max-chars": true,
	}
	shellEnvFlagsWithArg = map[string]bool{
		"-a": true, "--argv0": true, "-u": true, "--unset": true, "-C": true, "--chdir": true, "-P": true,
	}
)

func unwrapShellWrapperFlags(words []string, start int, takesArg map[string]bool) int {
	i := start
	for i < len(words) {
		w := unquoteShellWord(words[i])
		if w == "--" {
			return i + 1
		}
		if len(w) <= 1 || w[0] != '-' {
			return i
		}
		i++
		if takesArg[w] {
			if i < len(words) {
				i++
			}
			continue
		}
		if !strings.HasPrefix(w, "--") && len(w) > 2 {
			for j := 1; j < len(w); j++ {
				if takesArg["-"+w[j:j+1]] {
					if j == len(w)-1 && i < len(words) {
						i++
					}
					break
				}
			}
		}
	}
	return i
}

func unwrapCommandFlags(words []string, start int) (int, bool) {
	i := start
	for i < len(words) {
		w := unquoteShellWord(words[i])
		if w == "--" {
			return i + 1, true
		}
		if len(w) <= 1 || w[0] != '-' {
			return i, true
		}
		if !strings.HasPrefix(w, "--") && strings.ContainsAny(w[1:], "vV") {
			return i, false
		}
		i++
	}
	return i, true
}

func unwrapEnvFlags(words []string, start int) (int, string, bool) {
	i := start
	for i < len(words) {
		w := unquoteShellWord(words[i])
		if w == "--" {
			return i + 1, "", false
		}
		if w == "-" {
			i++
			continue
		}
		if len(w) <= 1 || w[0] != '-' {
			return i, "", false
		}
		i++
		if w == "-S" || w == "--split-string" {
			if i < len(words) {
				splitScript := unquoteShellWord(words[i])
				return i + 1, splitScript, true
			}
			continue
		}
		if strings.HasPrefix(w, "--split-string=") {
			return i, strings.TrimPrefix(w, "--split-string="), true
		}
		if shellEnvFlagsWithArg[w] {
			if i < len(words) {
				i++
			}
			continue
		}
		if !strings.HasPrefix(w, "--") && len(w) > 2 {
			for j := 1; j < len(w); j++ {
				if w[j] == 'S' {
					if j < len(w)-1 {
						return i, w[j+1:], true
					}
					if i < len(words) {
						splitScript := unquoteShellWord(words[i])
						return i + 1, splitScript, true
					}
					break
				}
				if shellEnvFlagsWithArg["-"+w[j:j+1]] {
					if j == len(w)-1 && i < len(words) {
						i++
					}
					break
				}
			}
		}
	}
	return i, "", false
}

func extractShellDashCScript(args []string) (string, bool) {
	hasC := false
	i := 0
	for i < len(args) {
		w := unquoteShellWord(args[i])
		if w == "--" || w == "-" {
			i++
			break
		}
		if len(w) <= 1 || (w[0] != '-' && w[0] != '+') {
			break
		}
		i++
		if strings.HasPrefix(w, "--") {
			if (w == "--rcfile" || w == "--init-file") && i < len(args) {
				i++
			}
			continue
		}
		for j := 1; j < len(w); j++ {
			if w[j] == 'o' || w[j] == 'O' {
				if i < len(args) {
					i++
				}
				continue
			}
			if w[0] == '-' && w[j] == 'c' {
				hasC = true
			}
		}
	}
	if !hasC || i >= len(args) {
		return "", false
	}
	return unquoteShellWord(args[i]), true
}

func hasCatastrophicRmArgs(args []string) bool {
	hit, _ := hasCatastrophicRmArgsTracked(args)
	return hit
}

func hasCatastrophicRmArgsTracked(args []string) (bool, int) {
	recursiveOrForce := false
	endOfOpts := false
	firstDashDash := -1
	var operands []string
	for idx, raw := range args {
		if endOfOpts {
			operands = append(operands, raw)
			continue
		}
		w := unquoteShellWord(raw)
		if w == "--" {
			endOfOpts = true
			firstDashDash = idx
			continue
		}
		if len(w) > 1 && w[0] == '-' {
			if strings.HasPrefix(w, "--") {
				opt := w[2:]
				if opt != "" && (strings.HasPrefix("recursive", opt) || strings.HasPrefix("force", opt)) {
					recursiveOrForce = true
				}
				continue
			}
			if isShortOptionLetters(w[1:]) {
				if strings.ContainsAny(w[1:], "rRf") {
					recursiveOrForce = true
				}
				continue
			}
		}
		operands = append(operands, raw)
	}
	if !recursiveOrForce {
		return false, firstDashDash
	}
	for _, raw := range operands {
		if isCatastrophicRmOperand(raw) {
			return true, firstDashDash
		}
	}
	return false, firstDashDash
}

func isShortOptionLetters(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
			return false
		}
	}
	return true
}

func isCatastrophicRmOperand(raw string) bool {
	if !strings.ContainsRune(raw, '{') {
		return isRootOrRootGlobPath(unquoteShellWord(raw))
	}
	expanded, truncated := expandShellBraces(raw, sandboxShellMaxBraceExpand)
	if truncated {
		return true
	}
	for _, cand := range expanded {
		if isRootOrRootGlobPath(unquoteShellWord(cand)) {
			return true
		}
	}
	return false
}

// isRootOrRootGlobPath reports whether a statically unquoted operand resolves
// to "/" via POSIX path.Clean or places a glob/extglob wildcard immediately
// after a path prefix that normalizes to "/".
func isRootOrRootGlobPath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	if path.Clean(p) == "/" {
		return true
	}
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '*', '?', '[':
			if i > 0 && path.Clean(p[:i]) == "/" {
				return true
			}
		case '+', '@', '!':
			if i > 0 && i+1 < len(p) && p[i+1] == '(' && path.Clean(p[:i]) == "/" {
				return true
			}
		}
	}
	return false
}

// skipShellRawAtom advances past a single quoted, escaped, or expansion atom
// starting at s[i] (without entering brace expansion `{...}`).
func skipShellRawAtom(s string, i int, inDoubleQuote bool, depth int) (int, bool) {
	if depth >= sandboxShellRmLexMaxDepth {
		return i, false
	}
	switch s[i] {
	case '\\':
		if i+2 <= len(s) {
			return i + 2, true
		}
		return len(s), true
	case '\'':
		if inDoubleQuote {
			return i, false
		}
		i++
		for i < len(s) && s[i] != '\'' {
			i++
		}
		if i < len(s) {
			i++
		}
		return i, true
	case '"', '`':
		delim := s[i]
		i++
		for i < len(s) {
			if s[i] == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if s[i] == delim {
				return i + 1, true
			}
			if delim == '"' && s[i] == '$' && i+1 < len(s) && (s[i+1] == '(' || s[i+1] == '{') {
				if next, ok := skipShellRawAtom(s, i, true, depth+1); ok {
					i = next
					continue
				}
			}
			i++
		}
		return i, true
	case '$':
		if i+1 >= len(s) {
			return i, false
		}
		switch s[i+1] {
		case '\'', '"':
			if inDoubleQuote {
				return i, false
			}
			delim := s[i+1]
			i += 2
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				if s[i] == delim {
					return i + 1, true
				}
				i++
			}
			return i, true
		case '{', '(':
			openCh := s[i+1]
			closeCh := byte('}')
			subInDQ := inDoubleQuote
			if openCh == '(' {
				closeCh = ')'
				subInDQ = false
			}
			i += 2
			depth := 1
			for i < len(s) && depth > 0 {
				switch s[i] {
				case '\\':
					if i+2 <= len(s) {
						i += 2
					} else {
						i = len(s)
					}
					continue
				case '\'':
					if !subInDQ {
						i++
						for i < len(s) && s[i] != '\'' {
							i++
						}
						if i < len(s) {
							i++
						}
						continue
					}
				case '"':
					i++
					for i < len(s) {
						if s[i] == '\\' && i+1 < len(s) {
							i += 2
							continue
						}
						if s[i] == '"' {
							i++
							break
						}
						i++
					}
					continue
				}
				if s[i] == openCh {
					depth++
				} else if s[i] == closeCh {
					depth--
				}
				i++
			}
			return i, true
		}
	}
	return i, false
}

type shellBraceFrame struct {
	openIdx int
	commas  []int
}

func findUnquotedBraceGroup(s string) (openIdx, closeIdx int, commas []int, ok bool) {
	var stack []shellBraceFrame
	for i := 0; i < len(s); {
		if next, skipped := skipShellRawAtom(s, i, false, 0); skipped {
			i = next
			continue
		}
		switch s[i] {
		case '{':
			stack = append(stack, shellBraceFrame{openIdx: i})
		case ',':
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				top.commas = append(top.commas, i)
			}
		case '}':
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if len(top.commas) > 0 {
					return top.openIdx, i, top.commas, true
				}
			}
		}
		i++
	}
	return 0, 0, nil, false
}

func expandShellBraces(raw string, maxOut int) ([]string, bool) {
	queue := []string{raw}
	var done []string
	truncated := false
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		openIdx, closeIdx, commas, ok := findUnquotedBraceGroup(cur)
		if !ok {
			done = append(done, cur)
			continue
		}
		prefix, suffix := cur[:openIdx], cur[closeIdx+1:]
		prev := openIdx + 1
		for k := 0; k <= len(commas); k++ {
			end := closeIdx
			if k < len(commas) {
				end = commas[k]
			}
			if len(done)+len(queue) >= maxOut {
				truncated = true
				break
			}
			queue = append(queue, prefix+cur[prev:end]+suffix)
			prev = end + 1
		}
		if truncated {
			break
		}
	}
	if truncated {
		done = append(done, queue...)
	}
	return done, truncated
}

// unquoteShellWord statically removes POSIX/Bash quoting ('...', "...",
// $"...", $'...', and unquoted \c escapes) from a single shell word.
func unquoteShellWord(raw string) string {
	if !strings.ContainsAny(raw, `'"\$`) {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		switch raw[i] {
		case '\\':
			if i+1 >= len(raw) {
				i++
				continue
			}
			if raw[i+1] == '\n' {
				i += 2
				continue
			}
			if raw[i+1] == '\r' && i+2 < len(raw) && raw[i+2] == '\n' {
				i += 3
				continue
			}
			b.WriteByte(raw[i+1])
			i += 2
		case '\'':
			i++
			start := i
			for i < len(raw) && raw[i] != '\'' {
				i++
			}
			b.WriteString(raw[start:i])
			if i < len(raw) {
				i++
			}
		case '"':
			i = unquoteDoubleQuoted(raw, i+1, &b)
		case '$':
			if i+1 < len(raw) && raw[i+1] == '\'' {
				i = unquoteAnsiC(raw, i+2, &b)
			} else if i+1 < len(raw) && raw[i+1] == '"' {
				i = unquoteDoubleQuoted(raw, i+2, &b)
			} else if i+1 < len(raw) && (raw[i+1] == '(' || raw[i+1] == '{') {
				next, _ := skipShellRawAtom(raw, i, false, 0)
				b.WriteString(raw[i:next])
				i = next
			} else {
				b.WriteByte('$')
				i++
			}
		default:
			b.WriteByte(raw[i])
			i++
		}
	}
	return b.String()
}

func unquoteDoubleQuoted(s string, i int, b *strings.Builder) int {
	for i < len(s) {
		if s[i] == '"' {
			return i + 1
		}
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '\n' {
				i += 2
				continue
			}
			if next == '\r' && i+2 < len(s) && s[i+2] == '\n' {
				i += 3
				continue
			}
			if next == '"' || next == '\\' || next == '$' || next == '`' {
				b.WriteByte(next)
				i += 2
				continue
			}
			b.WriteByte('\\')
			b.WriteByte(next)
			i += 2
			continue
		}
		if s[i] == '$' && i+1 < len(s) && (s[i+1] == '(' || s[i+1] == '{') {
			next, _ := skipShellRawAtom(s, i, true, 0)
			b.WriteString(s[i:next])
			i = next
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return i
}

func unquoteAnsiC(s string, i int, b *strings.Builder) int {
	nulHit := false
	writeByte := func(v byte) {
		if v == 0 {
			nulHit = true
			return
		}
		if !nulHit {
			b.WriteByte(v)
		}
	}
	writeRune := func(r rune) {
		if r == 0 {
			nulHit = true
			return
		}
		if !nulHit {
			b.WriteRune(r)
		}
	}
	writeString := func(str string) {
		if !nulHit {
			b.WriteString(str)
		}
	}
	for i < len(s) {
		if s[i] == '\'' {
			return i + 1
		}
		if s[i] != '\\' || i+1 >= len(s) {
			writeByte(s[i])
			i++
			continue
		}
		i++
		c := s[i]
		i++
		switch c {
		case 'a':
			writeByte('\a')
		case 'b':
			writeByte('\b')
		case 'e', 'E':
			writeByte(0x1b)
		case 'f':
			writeByte('\f')
		case 'n':
			writeByte('\n')
		case 'r':
			writeByte('\r')
		case 't':
			writeByte('\t')
		case 'v':
			writeByte('\v')
		case '\\', '\'', '"', '?':
			writeByte(c)
		case 'x':
			if v, n := parseShellHexDigits(s[i:], 2); n > 0 {
				writeByte(byte(v))
				i += n
			} else {
				writeString(`\x`)
			}
		case 'u':
			if v, n := parseShellHexDigits(s[i:], 4); n > 0 {
				writeRune(rune(v))
				i += n
			} else {
				writeString(`\u`)
			}
		case 'U':
			if v, n := parseShellHexDigits(s[i:], 8); n > 0 {
				if v == 0 {
					nulHit = true
				} else if utf8.ValidRune(rune(v)) {
					writeRune(rune(v))
				}
				i += n
			} else {
				writeString(`\U`)
			}
		case 'c':
			if i >= len(s) || s[i] == '\'' {
				writeString(`\c`)
			} else if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '\'') {
				writeByte('\\' & 0x1f)
				if s[i+1] == '\'' {
					writeByte('\'')
				}
				i += 2
			} else {
				ch := s[i]
				i++
				if ch == '?' {
					writeByte(0x7f)
				} else {
					writeByte(ch & 0x1f)
				}
			}
		default:
			if c >= '0' && c <= '7' {
				v := uint32(c - '0')
				for digits := 1; digits < 3 && i < len(s) && s[i] >= '0' && s[i] <= '7'; digits++ {
					v = v*8 + uint32(s[i]-'0')
					i++
				}
				writeByte(byte(v))
			} else {
				writeByte('\\')
				writeByte(c)
			}
		}
	}
	return i
}

func parseShellHexDigits(s string, maxDigits int) (uint32, int) {
	var v uint32
	n := 0
	for n < len(s) && n < maxDigits {
		c := s[n]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return v, n
		}
		v = v*16 + d
		n++
	}
	return v, n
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

type shellLexKind uint8

const (
	shellLexUnquoted    shellLexKind = iota
	shellLexCmdSubst                 // $(...)
	shellLexArith                    // $((...)) or ((...))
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
	isArithCmd  bool
}

type shellHeredoc struct {
	delim     string
	stripTabs bool
}

type shellLexState struct {
	stack     []shellLexFrame
	heredocs  []shellHeredoc
	inHeredoc bool
	inComment bool
}

func (l shellLexState) clone() shellLexState {
	var stack []shellLexFrame
	if len(l.stack) > 0 {
		stack = make([]shellLexFrame, len(l.stack))
		copy(stack, l.stack)
	}
	var heredocs []shellHeredoc
	if len(l.heredocs) > 0 {
		heredocs = make([]shellHeredoc, len(l.heredocs))
		copy(heredocs, l.heredocs)
	}
	return shellLexState{
		stack:     stack,
		heredocs:  heredocs,
		inHeredoc: l.inHeredoc,
		inComment: l.inComment,
	}
}

func (l *shellLexState) ensureInit() {
	if len(l.stack) == 0 {
		l.stack = []shellLexFrame{{kind: shellLexUnquoted, atWordStart: true}}
	}
}

func (l *shellLexState) pushFrame(f shellLexFrame) bool {
	if len(l.stack) >= sandboxShellMaxLexDepth {
		return false
	}
	l.stack = append(l.stack, f)
	return true
}

func (l *shellLexState) isCompleteAtNewline() bool {
	if l.inHeredoc || len(l.heredocs) > 0 {
		return false
	}
	if len(l.stack) == 0 {
		return true
	}
	return len(l.stack) == 1 && l.stack[0].kind == shellLexUnquoted
}

func (l *shellLexState) isClean() bool {
	if l.inHeredoc || len(l.heredocs) > 0 || l.inComment {
		return false
	}
	if len(l.stack) == 0 {
		return true
	}
	return len(l.stack) == 1 && l.stack[0].kind == shellLexUnquoted && l.stack[0].atWordStart
}

func (l *shellLexState) finishNonContinuedLine() {
	l.ensureInit()
	l.inComment = false
	top := &l.stack[len(l.stack)-1]
	if top.kind == shellLexUnquoted || top.kind == shellLexCmdSubst {
		top.atWordStart = true
		if len(l.heredocs) > 0 {
			l.inHeredoc = true
		}
	}
}

type sandboxShellTrack struct {
	continued   []rune
	byteLen     int
	lex         shellLexState
	heredocBody *sandboxShellTrack
}

func (t sandboxShellTrack) clone() sandboxShellTrack {
	var continued []rune
	if len(t.continued) > 0 {
		continued = make([]rune, len(t.continued))
		copy(continued, t.continued)
	}
	var body *sandboxShellTrack
	if t.heredocBody != nil {
		c := t.heredocBody.clone()
		body = &c
	}
	return sandboxShellTrack{
		continued:   continued,
		byteLen:     t.byteLen,
		lex:         t.lex.clone(),
		heredocBody: body,
	}
}

func (t *sandboxShellTrack) reset() {
	t.continued = nil
	t.byteLen = 0
	t.lex = shellLexState{}
	t.heredocBody = nil
}

func (t *sandboxShellTrack) isPending() bool {
	return len(t.continued) > 0 || !t.lex.isClean()
}

func (t *sandboxShellTrack) effectiveCommand(buf []rune) string {
	return t.effectiveCommandWithStr(buf, "")
}

func (t *sandboxShellTrack) effectiveCommandWithStr(buf []rune, bufStr string) string {
	if len(t.continued) == 0 {
		if len(buf) == 0 {
			return ""
		}
		if bufStr != "" {
			return bufStr
		}
		return string(buf)
	}
	if len(buf) == 0 {
		return string(t.continued)
	}
	full := make([]rune, 0, len(t.continued)+len(buf))
	full = append(full, t.continued...)
	full = append(full, buf...)
	return string(full)
}

func utf8RunesByteLen(rs []rune) int {
	n := 0
	for _, r := range rs {
		n += utf8.RuneLen(r)
	}
	return n
}

func (t *sandboxShellTrack) appendContinued(rs []rune, addNewline bool) bool {
	addRunes := len(rs)
	addBytes := utf8RunesByteLen(rs)
	if addNewline {
		addRunes++
		addBytes++
	}
	if len(t.continued)+addRunes > sandboxShellMaxPendingRunes || t.byteLen+addBytes > maxSandboxShellTrackBytes {
		return false
	}
	t.continued = append(t.continued, rs...)
	if addNewline {
		t.continued = append(t.continued, '\n')
	}
	t.byteLen += addBytes
	return true
}

func (t *sandboxShellTrack) submitSingleLine(line []rune, interactiveComments, allowHeredoc bool) bool {
	_, ok := t.submitSingleLineChecked(line, interactiveComments, allowHeredoc, nil)
	return ok
}

// submitSingleLineChecked advances t across one newline-free line segment,
// invoking check only when a track buffer is about to be flushed/reset (on
// command completion or heredoc body completion/close) or before failing on
// ambiguity/overflow. This keeps cumulative floor scanning strictly O(N)
// across multiline inputs while preserving detection of cross-line commands.
func (t *sandboxShellTrack) submitSingleLineChecked(line []rune, interactiveComments, allowHeredoc bool, check func(string) bool) (hitFloor bool, ok bool) {
	if t.lex.inHeredoc && len(t.lex.heredocs) > 0 {
		hd := t.lex.heredocs[0]
		lineStr := string(line)
		matched := lineStr == hd.delim
		if !matched && hd.stripTabs {
			matched = strings.TrimLeft(lineStr, "\t") == hd.delim
		}
		if matched {
			if t.heredocBody != nil && len(t.heredocBody.continued) > 0 && check != nil {
				if check(t.heredocBody.effectiveCommand(nil)) {
					return true, false
				}
			}
			t.lex.heredocs = t.lex.heredocs[1:]
			t.heredocBody = nil
			if len(t.lex.heredocs) > 0 {
				t.heredocBody = &sandboxShellTrack{}
				if !t.appendContinued(line, true) {
					if check != nil && check(t.effectiveCommandWithStr(line, lineStr)) {
						return true, false
					}
					return false, false
				}
				return false, true
			}
			t.lex.inHeredoc = false
			if t.lex.isCompleteAtNewline() {
				if check != nil && check(t.effectiveCommandWithStr(line, lineStr)) {
					return true, false
				}
				t.reset()
				return false, true
			}
			t.lex.ensureInit()
			top := &t.lex.stack[len(t.lex.stack)-1]
			if top.kind == shellLexUnquoted || top.kind == shellLexCmdSubst {
				top.atWordStart = true
			}
			if !t.appendContinued(line, true) {
				if check != nil && check(t.effectiveCommandWithStr(line, lineStr)) {
					return true, false
				}
				return false, false
			}
			return false, true
		}
		if !t.appendContinued(line, true) {
			if check != nil && check(t.effectiveCommandWithStr(line, lineStr)) {
				return true, false
			}
			return false, false
		}
		if t.heredocBody == nil {
			t.heredocBody = &sandboxShellTrack{}
		}
		return t.heredocBody.submitSingleLineChecked(line, interactiveComments, false, check)
	}

	cont, ambig := scanShellLineSegment(&t.lex, line, interactiveComments, allowHeredoc)
	if ambig {
		if check != nil && check(t.effectiveCommand(line)) {
			return true, false
		}
		return false, false
	}
	if cont {
		if !t.appendContinued(line[:len(line)-1], false) {
			if check != nil && check(t.effectiveCommand(line[:len(line)-1])) {
				return true, false
			}
			return false, false
		}
		return false, true
	}
	t.lex.finishNonContinuedLine()
	if t.lex.isCompleteAtNewline() {
		if check != nil && check(t.effectiveCommand(line)) {
			return true, false
		}
		t.reset()
		return false, true
	}
	if t.lex.inHeredoc && t.heredocBody == nil {
		t.heredocBody = &sandboxShellTrack{}
	}
	if !t.appendContinued(line, true) {
		if check != nil && check(t.effectiveCommand(line)) {
			return true, false
		}
		return false, false
	}
	return false, true
}

func (t *sandboxShellTrack) endsWithContinuation(buf []rune, interactiveComments bool) bool {
	if len(buf) == 0 || buf[len(buf)-1] != '\\' {
		return false
	}
	hasNewline := false
	for _, r := range buf {
		if r == '\r' || r == '\n' {
			hasNewline = true
			break
		}
	}
	if !hasNewline {
		if t.lex.inHeredoc {
			if t.heredocBody != nil {
				return t.heredocBody.endsWithContinuation(buf, interactiveComments)
			}
			return false
		}
		lex := t.lex.clone()
		cont, ambig := scanShellLineSegment(&lex, buf, interactiveComments, false)
		return cont || ambig
	}
	clone := t.clone()
	lines := splitShellBufLines(buf)
	for i := 0; i < len(lines)-1; i++ {
		if !clone.submitSingleLine(lines[i], interactiveComments, true) {
			return true
		}
	}
	last := lines[len(lines)-1]
	if clone.lex.inHeredoc {
		if clone.heredocBody != nil {
			return clone.heredocBody.endsWithContinuation(last, interactiveComments)
		}
		return false
	}
	cont, ambig := scanShellLineSegment(&clone.lex, last, interactiveComments, false)
	return cont || ambig
}

// sandboxShellLineState tracks pending interactive shell input across two
// bounded lexical tracks: trackComments (interactive_comments enabled, default
// in interactive Bash) and trackNoComments (interactive_comments disabled via
// `shopt -u interactive_comments`).
type sandboxShellLineState struct {
	trackComments      sandboxShellTrack
	trackNoComments    sandboxShellTrack
	buf                []rune
	bufBytes           int
	cursor             int
	hasPastedNewline   bool
	editingEstablished bool
	indeterminate      bool
}

func (s sandboxShellLineState) clone() sandboxShellLineState {
	var buf []rune
	if len(s.buf) > 0 {
		buf = make([]rune, len(s.buf))
		copy(buf, s.buf)
	}
	return sandboxShellLineState{
		trackComments:      s.trackComments.clone(),
		trackNoComments:    s.trackNoComments.clone(),
		buf:                buf,
		bufBytes:           s.bufBytes,
		cursor:             s.cursor,
		hasPastedNewline:   s.hasPastedNewline,
		editingEstablished: s.editingEstablished,
		indeterminate:      s.indeterminate,
	}
}

func (s *sandboxShellLineState) effectiveCommand() string {
	return s.trackComments.effectiveCommand(s.buf)
}

func (s *sandboxShellLineState) maxTrackPendingRunes() int {
	n := len(s.trackComments.continued)
	if len(s.trackNoComments.continued) > n {
		n = len(s.trackNoComments.continued)
	}
	if s.trackComments.heredocBody != nil && len(s.trackComments.heredocBody.continued) > n {
		n = len(s.trackComments.heredocBody.continued)
	}
	if s.trackNoComments.heredocBody != nil && len(s.trackNoComments.heredocBody.continued) > n {
		n = len(s.trackNoComments.heredocBody.continued)
	}
	return n
}

func (s *sandboxShellLineState) maxTrackPendingBytes() int {
	n := s.trackComments.byteLen
	if s.trackNoComments.byteLen > n {
		n = s.trackNoComments.byteLen
	}
	if s.trackComments.heredocBody != nil && s.trackComments.heredocBody.byteLen > n {
		n = s.trackComments.heredocBody.byteLen
	}
	if s.trackNoComments.heredocBody != nil && s.trackNoComments.heredocBody.byteLen > n {
		n = s.trackNoComments.heredocBody.byteLen
	}
	return n
}

func (s *sandboxShellLineState) pendingLen() int {
	return s.maxTrackPendingRunes() + len(s.buf)
}

func (s *sandboxShellLineState) hasPendingState() bool {
	return len(s.buf) > 0 || s.trackComments.isPending() || s.trackNoComments.isPending()
}

func (s *sandboxShellLineState) canEdit() bool {
	return s.editingEstablished && !s.hasPastedNewline
}

func (s *sandboxShellLineState) hasLineContinuationOnAnyTrack() bool {
	return s.trackComments.endsWithContinuation(s.buf, true) ||
		s.trackNoComments.endsWithContinuation(s.buf, false)
}

// sandboxShellFloorBudget caps cumulative bytes scanned by sandboxShellFloor
// within a single checkSafetyFloor or submitLine pass so evaluation fails
// closed rather than exceeding linear work.
type sandboxShellFloorBudget struct {
	scannedBytes int
	limit        int
	exceeded     bool
}

func newSandboxShellFloorBudget() *sandboxShellFloorBudget {
	return &sandboxShellFloorBudget{limit: sandboxShellMaxFloorScanBytes}
}

// sandboxShellFloorStep deduplicates candidates only within a single step
// (Track A vs Track B and standalone line) without retaining historical
// prefixes across pasted lines.
type sandboxShellFloorStep struct {
	budget *sandboxShellFloorBudget
	seen   [8]string
	n      int
}

func (st *sandboxShellFloorStep) check(cmd string) bool {
	if cmd == "" {
		return false
	}
	for i := 0; i < st.n; i++ {
		if st.seen[i] == cmd {
			return false
		}
	}
	if st.n < len(st.seen) {
		st.seen[st.n] = cmd
		st.n++
	}
	if st.budget != nil {
		if st.budget.exceeded || st.budget.scannedBytes+len(cmd) > st.budget.limit {
			st.budget.exceeded = true
			return false
		}
		st.budget.scannedBytes += len(cmd)
	}
	_, hit := sandboxShellFloor(cmd)
	return hit
}

func checkDualTracksWithBufStep(trackComments, trackNoComments *sandboxShellTrack, buf []rune, budget *sandboxShellFloorBudget) bool {
	var step sandboxShellFloorStep
	step.budget = budget
	bufStr := string(buf)
	if step.check(trackComments.effectiveCommandWithStr(buf, bufStr)) {
		return true
	}
	if trackComments.heredocBody != nil && step.check(trackComments.heredocBody.effectiveCommandWithStr(buf, bufStr)) {
		return true
	}
	if step.check(trackNoComments.effectiveCommandWithStr(buf, bufStr)) {
		return true
	}
	if trackNoComments.heredocBody != nil && step.check(trackNoComments.heredocBody.effectiveCommandWithStr(buf, bufStr)) {
		return true
	}
	return step.check(bufStr)
}

func submitDualTracksLineChecked(trackComments, trackNoComments *sandboxShellTrack, line []rune, budget *sandboxShellFloorBudget) (hitFloor bool, ok bool) {
	var step sandboxShellFloorStep
	step.budget = budget
	if step.check(string(line)) {
		return true, false
	}
	if budget != nil && budget.exceeded {
		return false, false
	}
	hitA, okA := trackComments.submitSingleLineChecked(line, true, true, step.check)
	if hitA {
		return true, false
	}
	if !okA || (budget != nil && budget.exceeded) {
		return false, false
	}
	hitB, okB := trackNoComments.submitSingleLineChecked(line, false, true, step.check)
	if hitB {
		return true, false
	}
	if !okB || (budget != nil && budget.exceeded) {
		return false, false
	}
	return false, true
}

func (s *sandboxShellLineState) checkSafetyFloor() (hitFloor bool, indeterminate bool) {
	budget := newSandboxShellFloorBudget()
	if checkDualTracksWithBufStep(&s.trackComments, &s.trackNoComments, s.buf, budget) {
		return true, false
	}
	if budget.exceeded {
		return false, true
	}
	if s.hasPastedNewline {
		parts := splitShellBufLines(s.buf)
		if len(parts) > 1 {
			simComments := s.trackComments.clone()
			simNoComments := s.trackNoComments.clone()
			for i := 0; i < len(parts)-1; i++ {
				hit, ok := submitDualTracksLineChecked(&simComments, &simNoComments, parts[i], budget)
				if hit {
					return true, false
				}
				if !ok {
					return false, true
				}
			}
			tail := parts[len(parts)-1]
			if checkDualTracksWithBufStep(&simComments, &simNoComments, tail, budget) {
				return true, false
			}
			if budget.exceeded {
				return false, true
			}
		}
	}
	return false, false
}

func isShellMetaChar(r rune) bool {
	switch r {
	case '|', '&', ';', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

func splitShellBufLines(buf []rune) [][]rune {
	var lines [][]rune
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] == '\r' || buf[i] == '\n' {
			lines = append(lines, buf[start:i])
			if buf[i] == '\r' && i+1 < len(buf) && buf[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	lines = append(lines, buf[start:])
	return lines
}

// parseShellHeredocOperator parses a Bash/POSIX heredoc operator (`<<` or
// `<<-`) starting at line[start] (where line[start:start+2] == "<<").
// Syntax errors such as an empty delimiter at EOL or before a metacharacter
// return ok=false, ambig=false. Ambiguous delimiters (unclosed quote, trailing
// line continuation, ANSI-C/expansion syntax) return ambig=true.
func parseShellHeredocOperator(line []rune, start int, interactiveComments bool) (endIdx int, hd shellHeredoc, ok bool, ambig bool) {
	j := start + 2
	stripTabs := false
	if j < len(line) && line[j] == '-' {
		stripTabs = true
		j++
	}
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	if j >= len(line) {
		return len(line) - 1, shellHeredoc{}, false, false
	}
	if isShellMetaChar(line[j]) || (interactiveComments && line[j] == '#') {
		return j - 1, shellHeredoc{}, false, false
	}
	var delim strings.Builder
	for j < len(line) {
		c := line[j]
		if c == ' ' || c == '\t' || isShellMetaChar(c) {
			break
		}
		switch c {
		case '\\':
			if j == len(line)-1 {
				return j, shellHeredoc{}, false, true
			}
			j++
			delim.WriteRune(line[j])
			j++
		case '\'':
			j++
			closed := false
			for j < len(line) {
				if line[j] == '\'' {
					j++
					closed = true
					break
				}
				delim.WriteRune(line[j])
				j++
			}
			if !closed {
				return len(line) - 1, shellHeredoc{}, false, true
			}
		case '"':
			j++
			closed := false
			for j < len(line) {
				if line[j] == '\\' {
					if j == len(line)-1 {
						return j, shellHeredoc{}, false, true
					}
					if line[j+1] == '"' || line[j+1] == '\\' || line[j+1] == '$' || line[j+1] == '`' {
						j++
						delim.WriteRune(line[j])
						j++
						continue
					}
					delim.WriteRune('\\')
					j++
					continue
				}
				if line[j] == '"' {
					j++
					closed = true
					break
				}
				delim.WriteRune(line[j])
				j++
			}
			if !closed {
				return len(line) - 1, shellHeredoc{}, false, true
			}
		case '`':
			return j, shellHeredoc{}, false, true
		case '$':
			if j+1 < len(line) && (line[j+1] == '\'' || line[j+1] == '"' || line[j+1] == '(' || line[j+1] == '{') {
				return j, shellHeredoc{}, false, true
			}
			delim.WriteRune(c)
			j++
		default:
			delim.WriteRune(c)
			j++
		}
	}
	return j - 1, shellHeredoc{delim: delim.String(), stripTabs: stripTabs}, true, false
}

// scanShellLineSegment advances l across a single newline-free line segment.
// It returns continued=true when the line ends with an unescaped shell line
// continuation backslash (`\<newline>`), and ambig=true when the lexical depth
// or heredoc bounds are exceeded or an ambiguous heredoc header is encountered.
func scanShellLineSegment(l *shellLexState, line []rune, interactiveComments, allowHeredoc bool) (continued bool, ambig bool) {
	l.ensureInit()

	for i := 0; i < len(line); i++ {
		if l.inComment {
			continue
		}
		r := line[i]
		top := &l.stack[len(l.stack)-1]

		switch top.kind {
		case shellLexUnquoted, shellLexCmdSubst:
			switch r {
			case ' ', '\t':
				top.atWordStart = true
			case '#':
				if interactiveComments && top.atWordStart {
					l.inComment = true
					continue
				}
				top.atWordStart = false
			case '\\':
				if i == len(line)-1 {
					return true, false
				}
				i++
				top.atWordStart = false
			case '\'':
				top.atWordStart = false
				if !l.pushFrame(shellLexFrame{kind: shellLexSingleQuote}) {
					return false, true
				}
			case '"':
				top.atWordStart = false
				if !l.pushFrame(shellLexFrame{kind: shellLexDoubleQuote}) {
					return false, true
				}
			case '`':
				top.atWordStart = false
				if !l.pushFrame(shellLexFrame{kind: shellLexBacktick}) {
					return false, true
				}
			case '$':
				top.atWordStart = false
				if i+1 < len(line) {
					switch line[i+1] {
					case '\'':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexAnsiCQuote}) {
							return false, true
						}
					case '"':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexDoubleQuote}) {
							return false, true
						}
					case '(':
						if i+2 < len(line) && line[i+2] == '(' {
							i += 2
							if !l.pushFrame(shellLexFrame{kind: shellLexArith}) {
								return false, true
							}
						} else {
							i++
							if !l.pushFrame(shellLexFrame{kind: shellLexCmdSubst, atWordStart: true}) {
								return false, true
							}
						}
					case '{':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexParamExp}) {
							return false, true
						}
					}
				}
			case '<':
				if allowHeredoc && i+1 < len(line) && line[i+1] == '<' {
					if i+2 < len(line) && line[i+2] == '<' {
						// Here-string `<<<`: not a heredoc.
						i += 2
						top.atWordStart = true
						continue
					}
					nextIdx, hd, ok, hdAmbig := parseShellHeredocOperator(line, i, interactiveComments)
					if hdAmbig {
						return false, true
					}
					if ok {
						if len(l.heredocs) >= sandboxShellMaxHeredocs {
							return false, true
						}
						l.heredocs = append(l.heredocs, hd)
					}
					i = nextIdx
					top.atWordStart = true
					continue
				}
				top.atWordStart = true
			case '(':
				if top.atWordStart && i+1 < len(line) && line[i+1] == '(' {
					i++
					top.atWordStart = true
					if !l.pushFrame(shellLexFrame{kind: shellLexArith, isArithCmd: true}) {
						return false, true
					}
					continue
				}
				if top.kind == shellLexCmdSubst {
					top.parenDepth++
				}
				top.atWordStart = true
			case ')':
				if top.kind == shellLexCmdSubst {
					if top.parenDepth > 0 {
						top.parenDepth--
						top.atWordStart = true
					} else {
						l.stack = l.stack[:len(l.stack)-1]
					}
					continue
				}
				top.atWordStart = true
			default:
				if isShellMetaChar(r) {
					top.atWordStart = true
				} else {
					top.atWordStart = false
				}
			}

		case shellLexArith:
			switch r {
			case '\\':
				if i == len(line)-1 {
					return true, false
				}
				i++
			case '(':
				top.parenDepth++
			case ')':
				if top.parenDepth > 0 {
					top.parenDepth--
				} else if i+1 < len(line) && line[i+1] == ')' {
					i++
					l.stack = l.stack[:len(l.stack)-1]
				} else if top.isArithCmd {
					l.stack = l.stack[:len(l.stack)-1]
				} else {
					top.kind = shellLexCmdSubst
					top.parenDepth = 0
					top.atWordStart = true
				}
			case '\'':
				if !l.pushFrame(shellLexFrame{kind: shellLexSingleQuote}) {
					return false, true
				}
			case '"':
				if !l.pushFrame(shellLexFrame{kind: shellLexDoubleQuote}) {
					return false, true
				}
			case '`':
				if !l.pushFrame(shellLexFrame{kind: shellLexBacktick}) {
					return false, true
				}
			case '$':
				if i+1 < len(line) {
					switch line[i+1] {
					case '\'':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexAnsiCQuote}) {
							return false, true
						}
					case '"':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexDoubleQuote}) {
							return false, true
						}
					case '(':
						if i+2 < len(line) && line[i+2] == '(' {
							i += 2
							if !l.pushFrame(shellLexFrame{kind: shellLexArith}) {
								return false, true
							}
						} else {
							i++
							if !l.pushFrame(shellLexFrame{kind: shellLexCmdSubst, atWordStart: true}) {
								return false, true
							}
						}
					case '{':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexParamExp}) {
							return false, true
						}
					}
				}
			}

		case shellLexSingleQuote:
			if r == '\'' {
				l.stack = l.stack[:len(l.stack)-1]
			}

		case shellLexAnsiCQuote:
			switch r {
			case '\\':
				if i == len(line)-1 {
					return false, false
				}
				i++
			case '\'':
				l.stack = l.stack[:len(l.stack)-1]
			}

		case shellLexDoubleQuote:
			switch r {
			case '\\':
				if i == len(line)-1 {
					return true, false
				}
				i++
			case '"':
				l.stack = l.stack[:len(l.stack)-1]
			case '`':
				if !l.pushFrame(shellLexFrame{kind: shellLexBacktick}) {
					return false, true
				}
			case '$':
				if i+1 < len(line) {
					switch line[i+1] {
					case '(':
						if i+2 < len(line) && line[i+2] == '(' {
							i += 2
							if !l.pushFrame(shellLexFrame{kind: shellLexArith}) {
								return false, true
							}
						} else {
							i++
							if !l.pushFrame(shellLexFrame{kind: shellLexCmdSubst, atWordStart: true}) {
								return false, true
							}
						}
					case '{':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexParamExpDQ}) {
							return false, true
						}
					}
				}
			}

		case shellLexBacktick:
			switch r {
			case '\\':
				if i == len(line)-1 {
					return true, false
				}
				i++
			case '`':
				l.stack = l.stack[:len(l.stack)-1]
			}

		case shellLexParamExp:
			switch r {
			case '\\':
				if i == len(line)-1 {
					return true, false
				}
				i++
			case '}':
				l.stack = l.stack[:len(l.stack)-1]
			case '\'':
				if !l.pushFrame(shellLexFrame{kind: shellLexSingleQuote}) {
					return false, true
				}
			case '"':
				if !l.pushFrame(shellLexFrame{kind: shellLexDoubleQuote}) {
					return false, true
				}
			case '`':
				if !l.pushFrame(shellLexFrame{kind: shellLexBacktick}) {
					return false, true
				}
			case '$':
				if i+1 < len(line) {
					switch line[i+1] {
					case '\'':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexAnsiCQuote}) {
							return false, true
						}
					case '"':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexDoubleQuote}) {
							return false, true
						}
					case '(':
						if i+2 < len(line) && line[i+2] == '(' {
							i += 2
							if !l.pushFrame(shellLexFrame{kind: shellLexArith}) {
								return false, true
							}
						} else {
							i++
							if !l.pushFrame(shellLexFrame{kind: shellLexCmdSubst, atWordStart: true}) {
								return false, true
							}
						}
					case '{':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexParamExp}) {
							return false, true
						}
					}
				}
			}

		case shellLexParamExpDQ:
			switch r {
			case '\\':
				if i == len(line)-1 {
					return true, false
				}
				i++
			case '}':
				l.stack = l.stack[:len(l.stack)-1]
			case '"':
				if !l.pushFrame(shellLexFrame{kind: shellLexDoubleQuote}) {
					return false, true
				}
			case '`':
				if !l.pushFrame(shellLexFrame{kind: shellLexBacktick}) {
					return false, true
				}
			case '$':
				if i+1 < len(line) {
					switch line[i+1] {
					case '(':
						if i+2 < len(line) && line[i+2] == '(' {
							i += 2
							if !l.pushFrame(shellLexFrame{kind: shellLexArith}) {
								return false, true
							}
						} else {
							i++
							if !l.pushFrame(shellLexFrame{kind: shellLexCmdSubst, atWordStart: true}) {
								return false, true
							}
						}
					case '{':
						i++
						if !l.pushFrame(shellLexFrame{kind: shellLexParamExpDQ}) {
							return false, true
						}
					}
				}
			}
		}
	}
	return false, false
}

// hasShellLineContinuation reports whether buf ends with an unescaped trailing
// backslash that Bash/POSIX shells (with interactive_comments enabled) treat as
// a line continuation (`\<newline>`). Trailing backslashes inside comments
// (unquoted '#' at word start), single quotes ('...'), or ANSI-C quotes ($'...')
// are never line continuations; unescaped trailing backslashes in unquoted,
// double-quoted, backtick, or expansion contexts are.
func hasShellLineContinuation(buf []rune) bool {
	if len(buf) == 0 || buf[len(buf)-1] != '\\' {
		return false
	}
	var lex shellLexState
	lex.ensureInit()
	lines := splitShellBufLines(buf)
	for i, line := range lines {
		cont, ambig := scanShellLineSegment(&lex, line, true, false)
		if ambig {
			return false
		}
		if i == len(lines)-1 {
			return cont
		}
		if !cont {
			lex.finishNonContinuedLine()
		}
	}
	return false
}

func (s *sandboxShellLineState) submitLine() string {
	if s.indeterminate {
		return sandboxShellIndeterminateDenyMsg
	}
	budget := newSandboxShellFloorBudget()
	if s.hasPastedNewline {
		if checkDualTracksWithBufStep(&s.trackComments, &s.trackNoComments, s.buf, budget) {
			return sandboxShellFloorDenyMsg
		}
		if budget.exceeded {
			return sandboxShellIndeterminateDenyMsg
		}
		lines := splitShellBufLines(s.buf)
		for _, line := range lines {
			hit, ok := submitDualTracksLineChecked(&s.trackComments, &s.trackNoComments, line, budget)
			if hit {
				return sandboxShellFloorDenyMsg
			}
			if !ok {
				return sandboxShellIndeterminateDenyMsg
			}
		}
	} else {
		hit, ok := submitDualTracksLineChecked(&s.trackComments, &s.trackNoComments, s.buf, budget)
		if hit {
			return sandboxShellFloorDenyMsg
		}
		if !ok {
			return sandboxShellIndeterminateDenyMsg
		}
	}
	s.buf = nil
	s.bufBytes = 0
	s.cursor = 0
	s.hasPastedNewline = false
	return ""
}

func (s *sandboxShellLineState) insertRune(r rune) string {
	if s.indeterminate {
		return sandboxShellIndeterminateDenyMsg
	}
	rLen := utf8.RuneLen(r)
	if s.pendingLen() >= sandboxShellMaxPendingRunes || s.maxTrackPendingBytes()+s.bufBytes+rLen > maxSandboxShellTrackBytes {
		return sandboxShellIndeterminateDenyMsg
	}
	if s.cursor == len(s.buf) {
		s.buf = append(s.buf, r)
	} else {
		s.buf = append(s.buf, 0)
		copy(s.buf[s.cursor+1:], s.buf[s.cursor:])
		s.buf[s.cursor] = r
	}
	s.bufBytes += rLen
	s.cursor++
	return ""
}

func (s *sandboxShellLineState) backspace() string {
	if s.indeterminate {
		return sandboxShellIndeterminateDenyMsg
	}
	if s.cursor > 0 {
		s.bufBytes -= utf8.RuneLen(s.buf[s.cursor-1])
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
		s.bufBytes -= utf8.RuneLen(s.buf[s.cursor])
		s.buf = append(s.buf[:s.cursor], s.buf[s.cursor+1:]...)
	}
	return ""
}

func (s *sandboxShellLineState) resetInterrupt() {
	s.trackComments.reset()
	s.trackNoComments.reset()
	s.buf = nil
	s.bufBytes = 0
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
					if len(s.buf) > 0 && s.buf[len(s.buf)-1] == '\\' && s.hasLineContinuationOnAnyTrack() {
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
					if hit, _ := s.checkSafetyFloor(); hit {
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
				if !s.hasPendingState() {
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
				s.bufBytes = utf8RunesByteLen(s.buf)
				i++
			case 0x0c: // Ctrl-L (redraw screen)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				i++
			case 0x15: // Ctrl-U (clear current editable line only at EOL; leaves continued/open-quote tracks intact)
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
				s.bufBytes = 0
				s.cursor = 0
				i++
			case 0x1a: // Ctrl-Z (suspend; allowed only on empty line)
				if s.indeterminate {
					return sandboxShellIndeterminateDenyMsg
				}
				if !s.canEdit() {
					return sandboxShellUncheckableEditMsg
				}
				if s.hasPendingState() {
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
			if hit, _ := s.checkSafetyFloor(); hit {
				return sandboxShellFloorDenyMsg
			}
		}
		s.resetInterrupt()
		return ""
	case "ctrl+d":
		if s.indeterminate {
			return sandboxShellIndeterminateDenyMsg
		}
		if !s.hasPendingState() {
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
		if s.hasPendingState() {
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
		s.bufBytes = 0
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
		s.bufBytes = utf8RunesByteLen(s.buf)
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
	if hit, indet := next.checkSafetyFloor(); hit {
		return cur, sandboxShellFloorDenyMsg
	} else if indet {
		return cur, sandboxShellIndeterminateDenyMsg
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

func sandboxShellMatchesCatastrophic(text string) bool {
	if sandboxShellHasCatastrophicRm(text) {
		return true
	}
	for _, re := range sandboxCatastrophicShell {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

func sandboxShellFloor(text string) (permission.Decision, bool) {
	if sandboxShellMatchesCatastrophic(text) {
		return permission.Denied(sandboxShellFloorDenyMsg), true
	}
	if folded := foldShellLineContinuations(text); folded != text {
		if sandboxShellMatchesCatastrophic(folded) {
			return permission.Denied(sandboxShellFloorDenyMsg), true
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
	return permission.AskUser(formatSandboxShellSendPrompt(a.SessionID, b.String(), cur))
}

func formatSandboxShellSendPrompt(sessionID, payload string, cur sandboxShellLineState) string {
	msg := "send to interactive shell session " + sessionID + ": " + strconv.Quote(payload)
	var parts []string
	commentsCont := string(cur.trackComments.continued)
	noCommentsCont := string(cur.trackNoComments.continued)
	if commentsCont != "" {
		parts = append(parts, "continued "+strconv.Quote(commentsCont))
	}
	if noCommentsCont != "" && noCommentsCont != commentsCont {
		if commentsCont != "" {
			parts = append(parts, "continued (no-comments) "+strconv.Quote(noCommentsCont))
		} else {
			parts = append(parts, "continued "+strconv.Quote(noCommentsCont))
		}
	}
	if len(cur.buf) > 0 {
		parts = append(parts, "pending line "+strconv.Quote(string(cur.buf)))
	}
	if len(parts) == 0 {
		return msg
	}
	return msg + " (" + strings.Join(parts, "; ") + ")"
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
