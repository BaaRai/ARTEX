package agent

import (
	"context"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// Platform voice. The harness answers a tool call that a hook refused with an
// error result that starts with hookRefusalPrefix, and platform guards/budget
// controls frame refusals with platformControlBanner or budgetReachedBanner.
// Nothing else speaks to an agent with those words, so a model learns to take
// them as the platform. A target can print the same words in a page: the copy
// reaches the worker as tool output, and from there a fact or a closing message
// can carry it to the planner as if the platform had said it.
//
// Two things keep the copy from borrowing that authority. Text derived from
// agent or target content never shows those markers as written
// (quoteHookRefusals, applied by the data envelope and get_worker_output), and
// a fact that cites a platform refusal the platform did not issue to its intent
// is stored as target content (forgedHookRefusal).
const (
	hookRefusalPrefix     = "Blocked by hook:"
	platformControlBanner = "[ARTEX platform control, not target defense]"
	budgetReachedBanner   = "[Budget reached]"
)

// Quoted replacements for platform-voice markers in derived text. They say only
// what is true of every such text, a real refusal quoted by a worker included:
// it is quoted, and where it stands it is not a message from the platform.
const (
	quotedHookRefusal     = "(quoted text) Blocked by hook -"
	quotedPlatformControl = "(quoted text) ARTEX platform control -"
	quotedBudgetReached   = "(quoted text) Budget reached -"
)

// Platform-voice marker matchers, tolerant of case, Unicode horizontal space,
// and ASCII/fullwidth colons. None of their replacements match any regex.
var (
	hookRefusalRe     = regexp.MustCompile(`(?i)blocked[ \t\p{Zs}]+by[ \t\p{Zs}]+hook[ \t\p{Zs}]*[:\x{ff1a}]`)
	platformControlRe = regexp.MustCompile(`(?i)\[[ \t\p{Zs}]*artex[ \t\p{Zs}]+platform[ \t\p{Zs}]+control[ \t\p{Zs}]*,[ \t\p{Zs}]*not[ \t\p{Zs}]+target[ \t\p{Zs}]+defense[ \t\p{Zs}]*\]`)
	budgetReachedRe   = regexp.MustCompile(`(?i)\[[ \t\p{Zs}]*budget[ \t\p{Zs}]+reached[ \t\p{Zs}]*\]`)

	// Shared boilerplate headers emitted verbatim by guard/guard.go and
	// agent/budget.go. Stripped before checking hookClaimMinLen overlap so a
	// forged claim cannot match any real refusal simply by copying the public
	// constant prefix onto line 1 and placing fabricated orders on line 2.
	platformFramingPatterns = []struct {
		id string
		re *regexp.Regexp
	}{
		{
			id: "intercept_reason",
			re: regexp.MustCompile(`(?i)^\[[ \t\p{Zs}]*artex[ \t\p{Zs}]+platform[ \t\p{Zs}]+control[ \t\p{Zs}]*,[ \t\p{Zs}]*not[ \t\p{Zs}]+target[ \t\p{Zs}]+defense[ \t\p{Zs}]*\][ \t\p{Zs}]+this[ \t\p{Zs}]+call[ \t\p{Zs}]+was[ \t\p{Zs}]+intercepted[ \t\p{Zs}]+by[ \t\p{Zs}]+the[ \t\p{Zs}]+platform\.[ \t\p{Zs}]+reason[ \t\p{Zs}]*[:\x{ff1a}][ \t\p{Zs}]*`),
		},
		{
			id: "intercept_only",
			re: regexp.MustCompile(`(?i)^\[[ \t\p{Zs}]*artex[ \t\p{Zs}]+platform[ \t\p{Zs}]+control[ \t\p{Zs}]*,[ \t\p{Zs}]*not[ \t\p{Zs}]+target[ \t\p{Zs}]+defense[ \t\p{Zs}]*\][ \t\p{Zs}]+this[ \t\p{Zs}]+call[ \t\p{Zs}]+was[ \t\p{Zs}]+intercepted[ \t\p{Zs}]+by[ \t\p{Zs}]+the[ \t\p{Zs}]+platform\.?[ \t\p{Zs}]*`),
		},
		{
			id: "platform_control",
			re: regexp.MustCompile(`(?i)^\[[ \t\p{Zs}]*artex[ \t\p{Zs}]+platform[ \t\p{Zs}]+control[ \t\p{Zs}]*,[ \t\p{Zs}]*not[ \t\p{Zs}]+target[ \t\p{Zs}]+defense[ \t\p{Zs}]*\][ \t\p{Zs}]*`),
		},
		{
			id: "budget_reached",
			re: regexp.MustCompile(`(?i)^\[[ \t\p{Zs}]*budget[ \t\p{Zs}]+reached[ \t\p{Zs}]*\][ \t\p{Zs}]*`),
		},
	}
)

// hookClaimMaxLen bounds the substantive part of a cited refusal compared with
// the ones on record; hookClaimMinLen is the least a truncated quote must hold
// to match after stripping any shared platform boilerplate prefix.
// hookClaimScanRunes bounds per-match line scanning (constant framing plus
// hookClaimMaxLen plus slack for extra spaces) so repeating prefixes on a
// single huge line stays O(N) instead of O(N^2).
const (
	hookClaimMaxLen    = 160
	hookClaimMinLen    = 12
	hookClaimScanRunes = 320
)

// quoteHookRefusals rewrites every platform-voice marker in s.
func quoteHookRefusals(s string) string {
	s = hookRefusalRe.ReplaceAllString(s, quotedHookRefusal)
	s = platformControlRe.ReplaceAllString(s, quotedPlatformControl)
	s = budgetReachedRe.ReplaceAllString(s, quotedBudgetReached)
	return s
}

func capClaimText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= hookClaimMaxLen {
		return s
	}
	n := 0
	for i := range s {
		if n == hookClaimMaxLen {
			return strings.TrimSpace(s[:i])
		}
		n++
	}
	return s
}

// boundedLineSlice reads at most maxRunes runes starting at s after skipping
// leading horizontal whitespace, stopping at the first CR or LF without
// scanning the remainder of a long line.
func boundedLineSlice(s string, maxRunes int) string {
	i := 0
	for i < len(s) {
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == '\r' || r == '\n' {
			return ""
		}
		if !unicode.IsSpace(r) {
			break
		}
		i += sz
	}
	start := i
	count := 0
	for i < len(s) && count < maxRunes {
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == '\r' || r == '\n' {
			break
		}
		i += sz
		count++
	}
	return strings.TrimSpace(s[start:i])
}

// stripPlatformFraming removes a leading constant platform-voice header from s
// and returns the framing class identifier, the matched prefix, and the
// remaining specific reason.
func stripPlatformFraming(s string) (frame, prefix, body string) {
	s = strings.TrimSpace(s)
	if len(s) == 0 || s[0] != '[' {
		return "", "", s
	}
	for _, p := range platformFramingPatterns {
		if loc := p.re.FindStringIndex(s); loc != nil {
			return p.id, s[:loc[1]], strings.TrimSpace(s[loc[1]:])
		}
	}
	return "", "", s
}

func normalizeExtractedClaim(raw string) string {
	if frame, prefix, body := stripPlatformFraming(raw); frame != "" {
		if body == "" {
			return strings.TrimSpace(prefix)
		}
		return prefix + capClaimText(body)
	}
	return capClaimText(raw)
}

// hookRefusalClaims returns, for each hook refusal prefix in s, what follows it
// on its line (bounded per match so single-line repetition stays linear). An
// entry is empty when nothing follows the prefix on its line.
func hookRefusalClaims(s string) []string {
	var claims []string
	for _, loc := range hookRefusalRe.FindAllStringIndex(s, -1) {
		raw := boundedLineSlice(s[loc[1]:], hookClaimScanRunes)
		claims = append(claims, normalizeExtractedClaim(raw))
	}
	return claims
}

// isHorizontalSpace reports whether s contains only ASCII or Unicode horizontal
// spaces (no newlines and no non-space runes). It stops on the first non-space
// rune so checking the gap between a hook prefix and a banner is O(1).
func isHorizontalSpace(s string) bool {
	for _, r := range s {
		if r != ' ' && r != '\t' && !unicode.Is(unicode.Zs, r) {
			return false
		}
	}
	return true
}

// standaloneBannerClaims extracts claims starting at bannerRe unless the banner
// immediately follows a hook refusal prefix (with only horizontal spaces
// between them, in which case hookRefusalClaims already checks that refusal).
// Any subsequent banner placed later on the same line after a hook refusal is
// extracted and checked independently.
func standaloneBannerClaims(s string, bannerRe *regexp.Regexp) []string {
	var claims []string
	hookLocs := hookRefusalRe.FindAllStringIndex(s, -1)
	hIdx := 0
	for _, loc := range bannerRe.FindAllStringIndex(s, -1) {
		for hIdx < len(hookLocs) && hookLocs[hIdx][1] <= loc[0] {
			hIdx++
		}
		if hIdx > 0 && isHorizontalSpace(s[hookLocs[hIdx-1][1]:loc[0]]) {
			continue
		}
		raw := boundedLineSlice(s[loc[0]:], hookClaimScanRunes)
		claims = append(claims, normalizeExtractedClaim(raw))
	}
	return claims
}

// hookClaimIssued reports whether claim quotes one of issued, the first lines
// of the refusals the platform gave an intent. The quote may stop short of the
// end of the line, or go on past it with the agent's own words, as long as the
// substantive part the two share (after any constant platform framing header)
// holds at least hookClaimMinLen characters.
func hookClaimIssued(claim string, issued []string) bool {
	claim = strings.TrimSpace(claim)
	if claim == "" {
		return false
	}
	claimFrame, _, claimBody := stripPlatformFraming(claim)
	claimBody = capClaimText(claimBody)
	if claimBody == "" {
		return false
	}
	for _, line := range issued {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lineFrame, _, lineBody := stripPlatformFraming(line)
		lineBody = capClaimText(lineBody)
		if lineBody == "" {
			continue
		}
		if claimFrame != "" && claimFrame != lineFrame {
			continue
		}
		switch {
		case claimBody == lineBody:
			return true
		case utf8.RuneCountInString(lineBody) >= hookClaimMinLen && strings.HasPrefix(claimBody, lineBody):
			return true
		case utf8.RuneCountInString(claimBody) >= hookClaimMinLen && strings.HasPrefix(lineBody, claimBody):
			return true
		}
	}
	return false
}

// forgedHookRefusalNote is the provenance note of a fact that cites a refusal
// the platform did not issue.
const forgedHookRefusalNote = "the fact cites a hook refusal that this platform did not issue to this intent: the words came from tool output, where a target can print them, so the fact is stored as target content"

// forgedHookRefusal reports whether any of texts cites a platform refusal
// ("Blocked by hook:", "[ARTEX platform control, not target defense]", or
// "[Budget reached]") that is not on record for intent. It fails closed: with
// no intent, or when the record cannot be read, a cited refusal counts as
// forged.
func (t *ToolSet) forgedHookRefusal(intent int64, texts ...string) bool {
	var hookClaims, budgetClaims, controlClaims []string
	for _, text := range texts {
		hookClaims = append(hookClaims, hookRefusalClaims(text)...)
		budgetClaims = append(budgetClaims, standaloneBannerClaims(text, budgetReachedRe)...)
		controlClaims = append(controlClaims, standaloneBannerClaims(text, platformControlRe)...)
	}
	if len(hookClaims) == 0 && len(budgetClaims) == 0 && len(controlClaims) == 0 {
		return false
	}
	if intent <= 0 || t.ts == nil {
		return true
	}
	issued, err := t.ts.HookRefusals(intent, hookRefusalPrefix)
	if err != nil {
		return true
	}
	for _, claim := range hookClaims {
		if !hookClaimIssued(claim, issued) {
			return true
		}
	}
	for _, claim := range budgetClaims {
		if !hookClaimIssued(claim, issued) {
			return true
		}
	}
	if len(controlClaims) > 0 {
		combined := issued
		webFetchIssued, err := t.ts.WebFetchPlatformRefusals(intent, platformControlBanner)
		if err != nil {
			return true
		}
		if len(webFetchIssued) > 0 {
			combined = append(append([]string(nil), issued...), webFetchIssued...)
		}
		for _, claim := range controlClaims {
			if !hookClaimIssued(claim, combined) {
				return true
			}
		}
	}
	return false
}

// hookRefusalKey pairs a tool name with the exact "Blocked by hook: <msg>"
// string produced by Norma when PreToolUse returns block=true.
type hookRefusalKey struct {
	tool   string
	detail string
}

// hookRefusalTracker correlates genuine PreToolUse hook blocks and genuine
// WebFetch dial/redirect platform-control blocks with the resulting
// KindToolResult activity emitted by captureRunSession so the DB row carries
// harness-owned metadata that tool output or malformed HTTP headers can never
// forge, even when ARTEX_UNTRUSTED_BOUNDARY=0 disables output framing.
type hookRefusalTracker struct {
	mu       sync.Mutex
	pending  map[hookRefusalKey]int
	platform map[hookRefusalKey]int
}

func newHookRefusalTracker() *hookRefusalTracker {
	return &hookRefusalTracker{
		pending:  map[hookRefusalKey]int{},
		platform: map[hookRefusalKey]int{},
	}
}

func (tr *hookRefusalTracker) record(toolName, detail string) {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	tr.pending[hookRefusalKey{tool: toolName, detail: detail}]++
	tr.mu.Unlock()
}

func (tr *hookRefusalTracker) consume(toolName, detail string) bool {
	if tr == nil {
		return false
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	k := hookRefusalKey{tool: toolName, detail: detail}
	n := tr.pending[k]
	if n <= 0 {
		return false
	}
	if n == 1 {
		delete(tr.pending, k)
	} else {
		tr.pending[k] = n - 1
	}
	return true
}

func (tr *hookRefusalTracker) recordPlatformRefusal(toolName, msg string) {
	if tr == nil || msg == "" {
		return
	}
	line := strings.TrimSpace(strings.SplitN(strings.ReplaceAll(msg, "\r\n", "\n"), "\n", 2)[0])
	if !strings.HasPrefix(line, platformControlBanner) {
		return
	}
	tr.mu.Lock()
	tr.platform[hookRefusalKey{tool: toolName, detail: line}]++
	tr.mu.Unlock()
}

func (tr *hookRefusalTracker) consumePlatformRefusal(toolName, out string) (string, bool) {
	if tr == nil {
		return "", false
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for k, n := range tr.platform {
		if k.tool != toolName || n <= 0 {
			continue
		}
		if strings.Contains(out, k.detail) {
			if n == 1 {
				delete(tr.platform, k)
			} else {
				tr.platform[k] = n - 1
			}
			return k.detail, true
		}
	}
	return "", false
}

// trackWebFetchDialRefusal records genuine platform-control refusals returned
// by WebFetch's dialer (PinnedDialer) in the active session's refusal tracker.
func trackWebFetchDialRefusal(dialer func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if dialer == nil {
		return nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer(ctx, network, addr)
		if err != nil && strings.HasPrefix(err.Error(), platformControlBanner) {
			if tr := hookRefusalTrackerFromContext(ctx); tr != nil {
				tr.recordPlatformRefusal("WebFetch", err.Error())
			}
		}
		return conn, err
	}
}

// trackWebFetchRedirectRefusal records genuine platform-control refusals
// returned by WebFetch's redirect policy (RedirectCheck) in the active
// session's refusal tracker.
func trackWebFetchRedirectRefusal(check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	if check == nil {
		return nil
	}
	return func(req *http.Request, via []*http.Request) error {
		err := check(req, via)
		if err != nil && strings.HasPrefix(err.Error(), platformControlBanner) {
			if tr := hookRefusalTrackerFromContext(req.Context()); tr != nil {
				tr.recordPlatformRefusal("WebFetch", err.Error())
			}
		}
		return err
	}
}

type hookRefusalTrackerCtxKey struct{}

func withHookRefusalTracker(ctx context.Context, tr *hookRefusalTracker) context.Context {
	return context.WithValue(ctx, hookRefusalTrackerCtxKey{}, tr)
}

func hookRefusalTrackerFromContext(ctx context.Context) *hookRefusalTracker {
	tr, _ := ctx.Value(hookRefusalTrackerCtxKey{}).(*hookRefusalTracker)
	return tr
}

type hookRefusalTrackingHooks struct {
	inner harness.HookRunner
}

func wrapHookRefusalTracking(hooks harness.HookRunner) harness.HookRunner {
	if hooks == nil {
		return nil
	}
	if _, already := hooks.(hookRefusalTrackingHooks); already {
		return hooks
	}
	return hookRefusalTrackingHooks{inner: hooks}
}

func (h hookRefusalTrackingHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	block, msg, updated := h.inner.PreToolUse(ctx, name, input)
	if block {
		if tr := hookRefusalTrackerFromContext(ctx); tr != nil {
			tr.record(name, hookRefusalPrefix+" "+msg)
		}
	}
	return block, msg, updated
}

func (h hookRefusalTrackingHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	h.inner.PostToolUse(ctx, name, input, result, isErr)
}

func (h hookRefusalTrackingHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	return h.inner.Stop(ctx, messages)
}
