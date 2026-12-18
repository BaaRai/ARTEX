package agent

import (
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// ClaudeUsageWindow is the latest rate-limit report of one subscription
// window (five_hour, seven_day, seven_day_opus, ...), as the sidecar relayed
// it. Utilization is a fraction of the limit (0..1), nil when the report had
// none or the window has reset since; Reset is true once ResetsAt has passed.
type ClaudeUsageWindow struct {
	Window        string
	Utilization   *float64
	ResetsAt      *time.Time
	Status        string
	Reset         bool
	UsingOverage  bool
	OverageStatus string
	ObservedAt    time.Time
}

// ClaudeUsageStop is the share of a window at which the bridge stops new work.
const ClaudeUsageStop = claudeQuotaStop

// ClaudeUsageCredential is every window reported for one login
// (ClaudeCredentialKey).
type ClaudeUsageCredential struct {
	Credential string
	Windows    []ClaudeUsageWindow
}

// bridgeWindows keeps the latest reading per login and window.
type bridgeWindows struct {
	mu sync.Mutex
	by map[string]map[string]ClaudeUsageWindow
}

func newBridgeWindows() *bridgeWindows {
	return &bridgeWindows{by: map[string]map[string]ClaudeUsageWindow{}}
}

func (u *bridgeWindows) record(credential string, info bridgeRateLimit, now time.Time) {
	window := strings.TrimSpace(info.RateLimitType)
	if credential == "" || window == "" {
		return
	}
	w := ClaudeUsageWindow{
		Window:        window,
		Status:        info.Status,
		UsingOverage:  info.IsUsingOverage || info.OverageInUse,
		OverageStatus: info.OverageStatus,
		ObservedAt:    now.UTC(),
	}
	if v := info.Utilization; v != nil && !math.IsNaN(*v) && !math.IsInf(*v, 0) && *v >= 0 {
		f := *v
		w.Utilization = &f
	}
	if info.ResetsAt > 0 {
		t := time.Unix(info.ResetsAt, 0).UTC()
		w.ResetsAt = &t
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	m := u.by[credential]
	if m == nil {
		m = map[string]ClaudeUsageWindow{}
		u.by[credential] = m
	}
	m[window] = w
}

// claudeUsageWindowOrder puts the windows in the order the panel lists them.
var claudeUsageWindowOrder = map[string]int{
	"five_hour": 0, "seven_day": 1, "seven_day_opus": 2, "seven_day_sonnet": 3,
	"seven_day_overage_included": 4, "overage": 5,
}

func (u *bridgeWindows) snapshot(now time.Time) []ClaudeUsageCredential {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]ClaudeUsageCredential, 0, len(u.by))
	for cred, m := range u.by {
		c := ClaudeUsageCredential{Credential: cred, Windows: make([]ClaudeUsageWindow, 0, len(m))}
		for _, w := range m {
			if w.ResetsAt != nil && !now.Before(*w.ResetsAt) {
				w = ClaudeUsageWindow{Window: w.Window, Reset: true, ObservedAt: w.ObservedAt}
			} else {
				w.Utilization, w.ResetsAt = clonePtr(w.Utilization), clonePtr(w.ResetsAt)
			}
			c.Windows = append(c.Windows, w)
		}
		sort.Slice(c.Windows, func(i, j int) bool {
			oi, iok := claudeUsageWindowOrder[c.Windows[i].Window]
			oj, jok := claudeUsageWindowOrder[c.Windows[j].Window]
			switch {
			case iok && jok:
				return oi < oj
			case iok != jok:
				return iok
			}
			return c.Windows[i].Window < c.Windows[j].Window
		})
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Credential < out[j].Credential })
	return out
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// ClaudeUsageSnapshot returns the latest reading of every window of every
// login that reported one since the process started.
func ClaudeUsageSnapshot() []ClaudeUsageCredential {
	return sharedBridgeHost().windows.snapshot(time.Now())
}
