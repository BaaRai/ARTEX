package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"
)

// A claude-oauth profile runs on the operator's Claude subscription: usage
// windows (five-hour, weekly, per model) with paid extra usage possibly behind
// them. Its work never moves to another profile (an API key costs money) and
// never runs on extra usage. When the sidecar reports that a window is used up,
// close to it, or that requests are being served from extra usage, the bridge
// holds: the turns already running finish, no new turn starts, and every call
// fails at once with a *ClaudeQuotaError until the window resets. The task
// router turns that error into a checkpoint (the task waits and resumes on its
// own after the reset); see server/task_llm_wait.go.
//
// The hold belongs to one login: every claude-oauth session on the same token
// (ClaudeCredentialKey) shares it, profiles on other tokens do not.

const (
	// claudeQuotaStop is the share of a usage window at which new work stops:
	// early enough that running turns end before the hard limit, late enough
	// not to idle on a window with room left.
	claudeQuotaStop = 0.9
	// claudeQuotaFallbackWait is how long to hold when the reset time is not
	// known. After it the next call probes the window (a refused call is free).
	claudeQuotaFallbackWait = 30 * time.Minute
	// claudeQuotaResetGrace is added to a reported reset so the first call
	// after it does not race the window's own clock.
	claudeQuotaResetGrace = time.Minute
)

// Hold reasons, in ClaudeQuotaError.Reason.
const (
	ClaudeQuotaExhausted  = "exhausted"   // the window is used up (requests refused)
	ClaudeQuotaNearLimit  = "near_limit"  // past the stop threshold of a window
	ClaudeQuotaExtraUsage = "extra_usage" // requests are being served from paid extra usage
	ClaudeQuotaManual     = "restored"    // seeded from a persisted wait at startup
)

// ClaudeQuotaError is the error of a claude-oauth call that could not run, or
// was refused, because the subscription is held. Its text carries "status 402"
// so code that only reads error text (IsQuotaExhaustedMessage, the same-provider
// retry filter) treats it as quota, never as a transient fault. PinnedToProfile
// tells llmpool and the task router that it must not move work to another
// profile.
type ClaudeQuotaError struct {
	Reason    string    // ClaudeQuotaExhausted, ClaudeQuotaNearLimit, ClaudeQuotaExtraUsage or ClaudeQuotaManual
	LimitType string    // the window: five_hour, seven_day, seven_day_opus, ...; "" when unknown
	Used      float64   // fraction of the window used (near_limit only)
	Stop      float64   // the configured stop threshold (near_limit only)
	ResetsAt  time.Time // when the window resets; zero when unknown
	Until     time.Time // when calls are accepted again
	// Credential is the held login's ClaudeCredentialKey (never the token).
	Credential string
}

func (e *ClaudeQuotaError) Error() string {
	var b strings.Builder
	b.WriteString("claude-oauth: status 402: ")
	switch e.Reason {
	case ClaudeQuotaNearLimit:
		fmt.Fprintf(&b, "Claude subscription paused near its usage limit (%.0f%% of the %s window used, stop threshold %.0f%%", e.Used*100, e.window(), e.Stop*100)
	case ClaudeQuotaExtraUsage:
		fmt.Fprintf(&b, "Claude subscription paused: requests were being served from paid extra usage (%s window", e.window())
	default:
		b.WriteString("Claude subscription usage limit reached (quota exhausted")
		if e.LimitType != "" {
			b.WriteString(", " + e.LimitType + " window")
		}
	}
	if !e.ResetsAt.IsZero() {
		b.WriteString(", resets " + e.ResetsAt.UTC().Format(time.RFC3339))
	} else if !e.Until.IsZero() {
		b.WriteString(", reset time unknown, retrying after " + e.Until.UTC().Format(time.RFC3339))
	}
	b.WriteString("); no other LLM profile is used, work resumes after the reset")
	return b.String()
}

func (e *ClaudeQuotaError) window() string {
	if e.LimitType == "" {
		return "current"
	}
	return e.LimitType
}

// PinnedToProfile marks the error as one that must stay with the profile that
// produced it (see llmpool.Pinned).
func (e *ClaudeQuotaError) PinnedToProfile() bool { return true }

// ClaudeQuotaFrom reports whether err is (or wraps) a subscription hold.
func ClaudeQuotaFrom(err error) (*ClaudeQuotaError, bool) {
	var qe *ClaudeQuotaError
	if errors.As(err, &qe) && qe != nil {
		return qe, true
	}
	return nil, false
}

// bridgeRateLimit is the sidecar's rate_limit event payload (PROTOCOL.md).
type bridgeRateLimit struct {
	Status             string   `json:"status"`
	ResetsAt           int64    `json:"resets_at,omitempty"`
	RateLimitType      string   `json:"rate_limit_type,omitempty"`
	Utilization        *float64 `json:"utilization,omitempty"`
	SurpassedThreshold *float64 `json:"surpassed_threshold,omitempty"`
	IsUsingOverage     bool     `json:"is_using_overage,omitempty"`
	OverageInUse       bool     `json:"overage_in_use,omitempty"`
	OverageStatus      string   `json:"overage_status,omitempty"`
}

// ClaudeCredentialKey names the login a token belongs to without carrying it:
// "token:" and a SHA-256 prefix of the token; "" for no token.
func ClaudeCredentialKey(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return "token:" + hex.EncodeToString(sum[:8])
}

// bridgeQuota is the subscription hold of one login.
type bridgeQuota struct {
	credential string
	stop       float64 // fraction of a window at which new work stops; 1 = only at the hard limit

	mu   sync.Mutex
	hold *ClaudeQuotaError
}

func newBridgeQuota(stop float64) *bridgeQuota {
	if !(stop > 0 && stop <= 1) {
		stop = claudeQuotaStop
	}
	return &bridgeQuota{stop: stop}
}

// bridgeQuotas holds one bridgeQuota per login (credential key).
type bridgeQuotas struct {
	stop float64

	mu sync.Mutex
	by map[string]*bridgeQuota
}

func newBridgeQuotas(stop float64) *bridgeQuotas {
	return &bridgeQuotas{stop: stop, by: map[string]*bridgeQuota{}}
}

func (qs *bridgeQuotas) of(credential string) *bridgeQuota {
	qs.mu.Lock()
	defer qs.mu.Unlock()
	q := qs.by[credential]
	if q == nil {
		q = newBridgeQuota(qs.stop)
		q.credential = credential
		qs.by[credential] = q
	}
	return q
}

// check returns the active hold, or nil. An expired hold is dropped.
func (q *bridgeQuota) check(now time.Time) *ClaudeQuotaError {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.hold == nil {
		return nil
	}
	if !now.Before(q.hold.Until) {
		slog.Info("[claude-bridge] subscription hold expired, accepting calls again", "credential", q.credential, "reason", q.hold.Reason, "window", q.hold.LimitType)
		q.hold = nil
		return nil
	}
	cp := *q.hold
	return &cp
}

// set arms the hold, keeping the later of an existing and the new one: a
// five-hour window that resets sooner does not lift a weekly hold.
func (q *bridgeQuota) set(h *ClaudeQuotaError) *ClaudeQuotaError {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.hold != nil && !h.Until.After(q.hold.Until) {
		cp := *q.hold
		return &cp
	}
	h.Credential = q.credential
	q.hold = h
	slog.Warn("[claude-bridge] subscription held: no new turns until the window resets",
		"credential", q.credential, "reason", h.Reason, "window", h.LimitType, "resets_at", timeOrEmpty(h.ResetsAt), "until", h.Until.UTC().Format(time.RFC3339))
	cp := *h
	return &cp
}

func (q *bridgeQuota) release() {
	q.mu.Lock()
	had := q.hold != nil
	q.hold = nil
	q.mu.Unlock()
	if had {
		slog.Info("[claude-bridge] subscription hold released by the operator", "credential", q.credential)
	}
}

// observe applies one rate-limit report. It only ever arms the hold: a report
// that looks fine (often about a different window) never lifts one; time or
// the operator does.
func (q *bridgeQuota) observe(info bridgeRateLimit, now time.Time) {
	h := &ClaudeQuotaError{LimitType: info.RateLimitType}
	if info.ResetsAt > 0 {
		h.ResetsAt = time.Unix(info.ResetsAt, 0)
	}
	switch {
	case info.IsUsingOverage || info.OverageInUse || info.RateLimitType == "overage":
		// The CLI keeps a refused window going on extra usage (status
		// rejected, is_using_overage). That spends money: stop.
		h.Reason = ClaudeQuotaExtraUsage
	case info.Status == "rejected":
		h.Reason = ClaudeQuotaExhausted
	case info.Status == "allowed_warning" || info.Status == "allowed":
		// The figure decides, whichever status carries it: the CLI derives
		// allowed_warning from per-window readings, so a high utilization can
		// also arrive on a plain allowed report.
		used, ok := info.used()
		if !ok {
			if info.Status == "allowed_warning" {
				// A warning without a number: the server's warning thresholds
				// are not documented, so stopping on it could idle for days on
				// a window that is half used. Logged, not acted on.
				slog.Info("[claude-bridge] subscription usage warning without a utilization figure", "window", info.RateLimitType, "resets_at", info.ResetsAt)
			}
			return
		}
		if used < q.stop {
			return
		}
		h.Reason, h.Used, h.Stop = ClaudeQuotaNearLimit, used, q.stop
	default:
		return
	}
	h.Until = holdUntil(h.ResetsAt, now)
	q.set(h)
}

// used is the fraction of the limiting window consumed: the utilization when
// the server sent it, else the highest warning threshold passed.
func (i bridgeRateLimit) used() (float64, bool) {
	best, ok := 0.0, false
	for _, v := range []*float64{i.Utilization, i.SurpassedThreshold} {
		if v != nil && !math.IsNaN(*v) && *v >= 0 {
			best, ok = math.Max(best, *v), true
		}
	}
	return best, ok
}

// exhausted arms the hold from a quota_exhausted turn error.
func (q *bridgeQuota) exhausted(e *bridgeError, now time.Time) *ClaudeQuotaError {
	h := &ClaudeQuotaError{Reason: ClaudeQuotaExhausted, LimitType: scrubBridgeText(e.LimitType)}
	if e.ResetsAt > 0 {
		h.ResetsAt = time.Unix(e.ResetsAt, 0)
	}
	h.Until = holdUntil(h.ResetsAt, now)
	return q.set(h)
}

func holdUntil(resetsAt, now time.Time) time.Time {
	if resetsAt.After(now) {
		return resetsAt.Add(claudeQuotaResetGrace)
	}
	return now.Add(claudeQuotaFallbackWait)
}

func timeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// HoldClaudeSubscription arms the hold of one login (credential key) until the
// given time, e.g. from a task wait persisted before a restart, so the first
// call after startup does not probe a window that is known to be used up.
func HoldClaudeSubscription(credential string, until time.Time, limitType string) {
	if !until.After(time.Now()) {
		return
	}
	sharedBridgeHost().quotas.of(credential).set(&ClaudeQuotaError{Reason: ClaudeQuotaManual, LimitType: limitType, ResetsAt: until, Until: until})
}

// ClaudeSubscriptionHold returns the active hold of one login, or nil.
func ClaudeSubscriptionHold(credential string) *ClaudeQuotaError {
	return sharedBridgeHost().quotas.of(credential).check(time.Now())
}

// ReleaseClaudeSubscription lifts the hold: the operator resumed by hand. If
// the window is still used up, the next call is refused and the hold re-arms.
func ReleaseClaudeSubscription(credential string) {
	sharedBridgeHost().quotas.of(credential).release()
}

// bridgeCallError marks every other failure of a claude-oauth call as pinned
// to its profile: a local bridge fault, an auth problem or an overloaded API
// must not send the subscription's work to a paid profile either.
type bridgeCallError struct{ err error }

func (e *bridgeCallError) Error() string         { return e.err.Error() }
func (e *bridgeCallError) Unwrap() error         { return e.err }
func (e *bridgeCallError) PinnedToProfile() bool { return true }

func pinBridgeError(err error) error {
	// A cancelled call is the caller's own doing and already never fails over;
	// it stays the bare context error callers compare against.
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pinned interface{ PinnedToProfile() bool }
	if errors.As(err, &pinned) {
		return err
	}
	return &bridgeCallError{err: err}
}
