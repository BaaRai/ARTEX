package server

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// Onda 21 XBOW — health monitoring unificado.
//
// XBOW keeps a live health picture per target (target-unhealthy, account-locked,
// captcha-blocked, waf-blocked, site-unavailable). ARTEX already has the five
// detectors scattered around (sharedbrowser captcha, guard blocked attribution,
// target-gate pending requests, egress 429/503 counters); this file UNIFIES them
// into one per-task snapshot the panel can read, instead of five separate places.
//
// Design (medir antes de afirmar): every signal carries the measured Count plus a
// Detail naming its source, so a number is never shown without what produced it.
// target_unhealthy and waf_blocked are per-task. captcha_blocked, account_locked
// and site_unavailable are PROCESS-WIDE — the shared browser and the egress
// governor are singletons — and say so in their Detail rather than pretending to
// be per-task.

// healthTick is the cadence of the health watcher. The signals are cheap reads
// (one COUNT, a guard map, a browser status, an egress snapshot), so a 30s tick
// keeps the snapshot fresh without measurable load.
const healthTick = 30 * time.Second

// Signal states.
const (
	healthOK      = "ok"
	healthWarn    = "warn"
	healthBlocked = "blocked"
	healthUnknown = "unknown"
)

// TaskHealthSignal is one of the five health signals. State is ok|warn|blocked|
// unknown; Count is the measured number behind the state (0 when the source is a
// boolean); Detail names the source and scope so the number is read in context.
type TaskHealthSignal struct {
	State  string `json:"state"`
	Count  int    `json:"count"`
	Detail string `json:"detail,omitempty"`
}

// TaskHealth is the unified per-task health snapshot: the five XBOW-style
// signals read from the detectors ARTEX already has.
type TaskHealth struct {
	TaskID          string           `json:"task_id"`
	CheckedAt       time.Time        `json:"checked_at"`
	TargetUnhealthy TaskHealthSignal `json:"target_unhealthy"`
	AccountLocked   TaskHealthSignal `json:"account_locked"`
	CaptchaBlocked  TaskHealthSignal `json:"captcha_blocked"`
	WafBlocked      TaskHealthSignal `json:"waf_blocked"`
	SiteUnavailable TaskHealthSignal `json:"site_unavailable"`
}

// healthStore caches the watcher's per-task snapshots so the endpoint is a cheap
// read. Written by runHealthWatch, read (and written on miss) by taskHealth.
type healthStore struct {
	mu sync.RWMutex
	m  map[string]*TaskHealth
}

func newHealthStore() *healthStore { return &healthStore{m: map[string]*TaskHealth{}} }

func (h *healthStore) get(id string) (*TaskHealth, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	th, ok := h.m[id]
	return th, ok
}

func (h *healthStore) put(id string, th *TaskHealth) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]*TaskHealth{}
	}
	h.m[id] = th
}

// prune drops snapshots for tasks no longer in keep (finished, archived, deleted).
func (h *healthStore) prune(keep map[string]bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id := range h.m {
		if !keep[id] {
			delete(h.m, id)
		}
	}
}

// runHealthWatch refreshes the per-task health snapshot on a ticker so the panel
// reads a current health map instead of computing on every request. Same shape as
// runSandboxWatch; a cancelled ctx (tests) makes it exit at once, and the endpoint
// still computes on demand.
func (s *Server) runHealthWatch(ctx context.Context) {
	ticker := time.NewTicker(healthTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.healthWatchTick()
		}
	}
}

// healthWatchTick recomputes the snapshot for every live (non-terminal) task and
// prunes the ones that finished. Runs on the watcher goroutine.
func (s *Server) healthWatchTick() {
	if s.healthCache == nil {
		return
	}
	s.m.mu.RLock()
	live := make([]*Task, 0, len(s.m.tasks))
	for _, t := range s.m.tasks {
		if !isTerminalStatus(t.lifecycleSnapshot().Status) {
			live = append(live, t)
		}
	}
	s.m.mu.RUnlock()

	keep := make(map[string]bool, len(live))
	for _, t := range live {
		keep[t.ID] = true
		s.healthCache.put(t.ID, s.computeTaskHealth(t))
	}
	s.healthCache.prune(keep)
}

// computeTaskHealth reads the five signals from the existing detectors. The egress
// 429/503 totals are read once and shared by account_locked + site_unavailable.
func (s *Server) computeTaskHealth(t *Task) *TaskHealth {
	n429, n503 := egressPressure()
	th := &TaskHealth{TaskID: t.ID, CheckedAt: time.Now().UTC()}
	th.TargetUnhealthy = s.signalTargetUnhealthy(t)
	th.AccountLocked = accountLockedSignal(n429)
	th.CaptchaBlocked = s.signalCaptcha()
	th.WafBlocked = signalWaf(t)
	th.SiteUnavailable = siteUnavailableSignal(n503)
	return th
}

// egressPressure sums the process-wide egress governor's 429 and 503 counters over
// every host it has seen. The governor is a singleton (egress.Current) and the
// counters are cumulative, so this is a process-wide pressure reading, not per-task.
func egressPressure() (n429, n503 int) {
	for _, h := range egress.Current().Snapshot() {
		n429 += h.Count429
		n503 += h.Count503
	}
	return
}

// signalTargetUnhealthy is per-task: a target-approval request still pending means
// the target is gated (waiting on the operator), which is the "unhealthy" state for
// a target-gated task. decision_source='target' + target_key IS NOT NULL is the
// target gate's own discriminator (schema.sql partial index).
func (s *Server) signalTargetUnhealthy(t *Task) TaskHealthSignal {
	pg := s.m.PG()
	if pg == nil {
		return TaskHealthSignal{State: healthUnknown, Detail: "no database"}
	}
	var n int
	err := pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND status='pending' AND decision_source='target' AND target_key IS NOT NULL`, t.ID).Scan(&n)
	if err != nil {
		return TaskHealthSignal{State: healthUnknown, Detail: "intercept_pending read failed"}
	}
	if n > 0 {
		return TaskHealthSignal{State: healthBlocked, Count: n, Detail: fmt.Sprintf("%d target request(s) awaiting approval", n)}
	}
	return TaskHealthSignal{State: healthOK, Detail: "no target approval pending"}
}

// accountLockedSignal reads the egress governor's 429 counter — its own "lockout
// watch" (egress.go anti-lockout) — process-wide.
func accountLockedSignal(n429 int) TaskHealthSignal {
	if n429 > 0 {
		return TaskHealthSignal{State: healthWarn, Count: n429, Detail: fmt.Sprintf("process-wide egress 429 count = %d (lockout watch)", n429)}
	}
	return TaskHealthSignal{State: healthOK, Detail: "no egress 429 (lockout watch)"}
}

// signalCaptcha reads the shared browser's captcha detector. The browser is a
// singleton, so this is process-wide; nil browser (shared-browser=false) is unknown.
func (s *Server) signalCaptcha() TaskHealthSignal {
	if s.browser == nil {
		return TaskHealthSignal{State: healthUnknown, Detail: "shared browser off"}
	}
	st := s.browser.Status()
	if st.Captcha == nil {
		return TaskHealthSignal{State: healthOK, Detail: "no captcha detected in the shared browser"}
	}
	c := st.Captcha
	return TaskHealthSignal{State: healthBlocked, Detail: fmt.Sprintf("CAPTCHA %s on %s since %s", c.Kind, c.URL, c.Since.Format(time.RFC3339))}
}

// signalWaf is per-task: the guard's "blocked" attribution counts the task's Bash
// results that hit 403/forbidden/waf/rate-limit/429/captcha/denied (guard.go
// reBlocked). A nonzero count means the target's edge pushed back on this task.
func signalWaf(t *Task) TaskHealthSignal {
	if t.Guard == nil {
		return TaskHealthSignal{State: healthUnknown, Detail: "no guard for task"}
	}
	n := t.Guard.Attributions()["blocked"]
	if n > 0 {
		return TaskHealthSignal{State: healthWarn, Count: n, Detail: fmt.Sprintf("%d blocked tool result(s) (403/waf/rate-limit/denied)", n)}
	}
	return TaskHealthSignal{State: healthOK, Detail: "no blocked tool results"}
}

// siteUnavailableSignal reads the egress governor's 503 counter, process-wide.
func siteUnavailableSignal(n503 int) TaskHealthSignal {
	if n503 > 0 {
		return TaskHealthSignal{State: healthWarn, Count: n503, Detail: fmt.Sprintf("process-wide egress 503 count = %d", n503)}
	}
	return TaskHealthSignal{State: healthOK, Detail: "no egress 503"}
}

// taskHealth serves GET /api/tasks/{id}/health. It reads the watcher's cached
// snapshot when present, else computes on demand, so the endpoint works for any
// task even before the first tick or when the watcher is not running.
func (s *Server) taskHealth(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, 400, "invalid task id")
		return
	}
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if s.healthCache != nil {
		if th, ok := s.healthCache.get(id); ok {
			writeJSON(w, 200, th)
			return
		}
	}
	th := s.computeTaskHealth(t)
	if s.healthCache != nil {
		s.healthCache.put(id, th)
	}
	writeJSON(w, 200, th)
}
