// Task CRUD, categories, admission, pause/queue and status transitions, plus the
// task lookups and the hydration helpers. Extracted verbatim from server/manager.go
// during the onda 9 god-file split. Byte-exact move.

package server

import (
	"context"
	"log"
	"sort"
	"strconv"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	t := &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:       pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID, LLMRotate: pt.LLMRotate,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:  append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds,
		PlanQuietMode:       pt.PlanQuietMode,
		CoverageEnabled:     pt.CoverageEnabled,
		TaskMode:            pt.TaskMode,
		CoverageProfile:     pt.CoverageProfile,
		CoverageRiskClasses: append([]string(nil), pt.CoverageRiskClasses...),
		FirstRunAt:          unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: guard.NewWithInterceptor(ic), TargetGuard: guard.NewTargetOnly(ic), notify: make(chan struct{}, 1),
		interceptor: ic,
	}
	t.targetGate.Store(pt.TargetGate)
	t.turbo.Store(pt.Turbo)
	return t
}

func (m *Manager) taskFromPG(pt *pgdb.Task) *Task {
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	t.assessmentIdentity = m.taskUserAgents[t.ID]
	return t
}

// targetScope is the approval scope of this task's tool calls for the target
// gate. wait bounds how long a gated call may wait for a human decision.
// Enabled reads the task's opt-in flag on every call, so a switch through the
// API takes effect on the next tool call. Turbo reads the task's Turbo mode
// the same way, and a call that is already waiting sees it on its next poll.
func (t *Task) targetScope(wait time.Duration) intercept.TargetScope {
	return intercept.TargetScope{
		TaskID: t.ID, Enabled: t.targetGate.Load, Turbo: t.turbo.Load, WaitBound: wait, Interceptor: t.interceptor,
		AssessmentIdentity: t.assessmentIdentity,
	}
}

// extractLessons derives RSI candidate lessons from a task that just reached a
// terminal status. It is best-effort: a lesson failure must never fail a status
// update. The extraction is idempotent (evidence unique key), so a restart or a
// manual backfill cannot inflate support.
func (m *Manager) extractLessons(taskID int64) {
	if _, err := m.pg.ExtractLessonsForTask(context.Background(), taskID); err != nil {
		log.Printf("[rsi] lesson extraction failed for task %d: %v", taskID, err)
	}
}
func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	// Pinned tasks come first, ordered by pin time descending within the group;
	// ordinary tasks by id descending. m.tasks is a map, so every poll must re-sort, and id is the stable, unique tiebreaker for same-instant tasks.
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// ExtendTaskTimeout adds addSeconds to the task's timeout budget and updates its
// live lifecycle deadline. Returns (newTimeoutSeconds, deadlineUnix, err).
func (m *Manager) ExtendTaskTimeout(id string, addSeconds int) (int, int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, 0, err
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t == nil {
		return 0, 0, pgdb.ErrTaskNotFound
	}
	snap := t.lifecycleSnapshot()
	if isTerminalStatus(snap.Status) {
		return 0, 0, pgdb.ErrTaskTerminal
	}
	if snap.TimeoutSeconds <= 0 {
		return 0, 0, pgdb.ErrTaskTimeoutUnbounded
	}
	newTimeout, dl, err := m.pg.ExtendTaskTimeout(n, addSeconds)
	if err != nil {
		return 0, 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.TimeoutSeconds = newTimeout
			if dlUnix > 0 {
				state.DeadlineAt = dlUnix
			}
		})
	}
	m.mu.Unlock()
	return newTimeout, dlUnix, nil
}

// ClearTaskTimeout removes the task's timeout and absolute deadline for a
// non-terminal task and mirrors both on the live handle. It returns
// changed=true only when the task transitioned from bounded to unlimited.
func (m *Manager) ClearTaskTimeout(id string) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t == nil {
		return false, pgdb.ErrTaskNotFound
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return false, pgdb.ErrTaskTerminal
	}
	changed, err := m.pg.ClearTaskTimeout(n)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.TimeoutSeconds = 0
			state.DeadlineAt = 0
		})
	}
	m.mu.Unlock()
	return changed, nil
}
