package server

import (
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

var (
	finishedSandboxQuietWait     = 10 * time.Minute
	finishedSandboxDeleteTimeout = 2 * time.Minute
	staleSandboxHealthAttempts   = 3
	staleSandboxHealthRetryDelay = 2 * time.Second
	staleSandboxReapInterval     = 15 * time.Minute
)

func (s *Server) isTaskChatBusy(taskID string) bool {
	s.chatMu.Lock()
	busy := s.chatBusy[taskID]
	s.chatMu.Unlock()
	return busy
}

// sandboxReapTarget validates the numeric taskID and the live-operation guards
// shared by terminal and paused sandbox reaping.
func (s *Server) sandboxReapTarget(taskID string) (id string, n int64, ok bool) {
	id = strings.TrimSpace(taskID)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		// Never reap non-numeric sandboxes (e.g. retest-<id>) from task lifecycle hooks.
		return "", 0, false
	}
	if s.engine != nil {
		if s.engine.IsDeleting(id) || s.engine.inflightCount(id) > 0 || s.engine.ActiveLLMCalls(id) > 0 {
			return "", 0, false
		}
	}
	if s.isTaskChatBusy(id) {
		return "", 0, false
	}
	return id, n, true
}

func taskPausedForReap(status string, paused, queued bool) bool {
	return (paused || status == "paused") && !queued && !isTerminalStatus(status)
}

// canReapTaskSandbox re-verifies right before calling runner Delete that taskID
// is a numeric task sandbox whose task is terminal or absent from PostgreSQL
// and has no active deletion, main-agent chat, or in-flight engine operation.
// Any DB lookup failure fails closed (returns false).
func (s *Server) canReapTaskSandbox(taskID string) bool {
	id, n, ok := s.sandboxReapTarget(taskID)
	if !ok {
		return false
	}
	if s.m != nil {
		if t, ok := s.m.Task(id); ok {
			return isTerminalStatus(t.lifecycleSnapshot().Status)
		}
		if s.m.pg != nil {
			row, err := s.m.pg.GetTask(n)
			if err != nil {
				log.Printf("[sandbox] skip reaping task %s: database lookup failed: %v", id, err)
				return false
			}
			if row == nil {
				return true // deleted orphan
			}
			return isTerminalStatus(row.Status)
		}
	}
	return false
}

// pausedSandboxState reports whether taskID is currently in a paused,
// non-terminal, non-queued state regardless of transient busy guards. known is
// false when the lookup failed so callers can preserve idle tracking instead of
// resetting it on a transient error.
func (s *Server) pausedSandboxState(taskID string) (paused, known bool) {
	id := strings.TrimSpace(taskID)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return false, true
	}
	if s.m == nil {
		return false, false
	}
	if t, ok := s.m.Task(id); ok {
		snap := t.lifecycleSnapshot()
		return taskPausedForReap(snap.Status, snap.Paused, snap.Queued), true
	}
	if s.m.pg != nil {
		row, err := s.m.pg.GetTask(n)
		if err != nil {
			log.Printf("[sandbox] skip reaping paused task %s: database lookup failed: %v", id, err)
			return false, false
		}
		if row == nil {
			return false, true
		}
		return taskPausedForReap(row.Status, row.Paused, row.Queued), true
	}
	return false, true
}

// canReapPausedTaskSandbox reports whether taskID's sandbox belongs to a paused
// (not queued/terminal/running) task with no active chat or engine work. The
// caller additionally applies the idle grace window before deleting.
func (s *Server) canReapPausedTaskSandbox(taskID string) bool {
	if _, _, ok := s.sandboxReapTarget(taskID); !ok {
		return false
	}
	paused, _ := s.pausedSandboxState(taskID)
	return paused
}

// The panel accepts a positive Go duration. A malformed value must never
// shorten the default grace period.
func pausedSandboxIdleWait() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ARTEX_PAUSED_SANDBOX_IDLE_WAIT"))
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	return 30 * time.Minute
}

func (s *Server) pausedSandboxIdleEnough(taskID string, now time.Time) bool {
	if v, loaded := s.pausedSandboxSeen.LoadOrStore(taskID, now); loaded {
		seen, ok := v.(time.Time)
		return ok && now.Sub(seen) >= pausedSandboxIdleWait()
	}
	return false
}

func (s *Server) clearPausedSandboxSeen(taskID string) {
	s.pausedSandboxSeen.Delete(taskID)
}

// lockTaskSandbox acquires the per-task sandbox lifecycle mutex shared with
// task resume/chat admission and engine activity admission. Keyed by task id in
// the Manager so DB-only/orphan sandboxes use the same lock as loaded tasks.
// Holding it through the final eligibility check and runner Delete prevents
// deleting a sandbox just admitted for use; admissions wait until an in-progress
// delete completes.
func (s *Server) lockTaskSandbox(taskID string) func() {
	if s == nil || s.m == nil {
		return func() {}
	}
	return s.m.lockTaskSandbox(taskID)
}

type taskSandboxLock struct {
	mu   sync.Mutex
	refs int
}

func (m *Manager) lockTaskSandbox(taskID string) func() {
	id := strings.TrimSpace(taskID)
	if m == nil || id == "" {
		return func() {}
	}
	m.sandboxLockMu.Lock()
	if m.sandboxLocks == nil {
		m.sandboxLocks = map[string]*taskSandboxLock{}
	}
	entry := m.sandboxLocks[id]
	if entry == nil {
		entry = &taskSandboxLock{}
		m.sandboxLocks[id] = entry
	}
	entry.refs++
	m.sandboxLockMu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		m.sandboxLockMu.Lock()
		entry.refs--
		if entry.refs == 0 && m.sandboxLocks[id] == entry {
			delete(m.sandboxLocks, id)
		}
		m.sandboxLockMu.Unlock()
	}
}

// releaseFinishedTaskSandbox asynchronously removes the worker, egress proxy,
// MCP containers, and per-task network once a terminal task becomes quiescent.
// Workspace files on disk are preserved; a later chat or revive recreates the
// worker on demand.
func (s *Server) releaseFinishedTaskSandbox(taskID string) {
	if s == nil || s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		s.releaseTaskSandboxWhenQuiet(baseCtx, taskID)
	}()
}

func (s *Server) releaseTaskSandboxWhenQuiet(ctx context.Context, taskID string) {
	waitCtx, cancelWait := context.WithTimeout(ctx, finishedSandboxQuietWait)
	err := s.waitTaskQuiescent(waitCtx, taskID)
	cancelWait()
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[sandbox] task %s stayed busy for %v after finishing; keeping worker", taskID, finishedSandboxQuietWait)
		}
		return
	}
	s.reapSandboxIfEligible(ctx, taskID, s.canReapTaskSandbox)
}

// reapSandboxIfEligible acquires the task's sandbox lifecycle lock, re-runs the
// eligibility check, and deletes the runner sandbox while still holding the lock.
// It returns true when the eligibility check passed and Delete was attempted.
func (s *Server) reapSandboxIfEligible(ctx context.Context, taskID string, eligible func(string) bool) bool {
	unlock := s.lockTaskSandbox(taskID)
	defer unlock()
	if !eligible(taskID) {
		return false
	}
	s.deleteReapableSandbox(ctx, taskID)
	return true
}

func (s *Server) reapPausedSandboxIfIdle(ctx context.Context, taskID string) {
	unlock := s.lockTaskSandbox(taskID)
	defer unlock()
	if !s.canReapPausedTaskSandbox(taskID) {
		// Same rule as the outer loop: only clear tracking when the task is no
		// longer paused/reapable, not when a pending admission or engine op is
		// transiently blocking the reap.
		if paused, known := s.pausedSandboxState(taskID); known && !paused {
			s.clearPausedSandboxSeen(taskID)
		}
		return
	}
	if !s.pausedSandboxIdleEnough(taskID, time.Now()) {
		return
	}
	if err := s.deleteReapableSandbox(ctx, taskID); err == nil {
		s.clearPausedSandboxSeen(taskID)
	} else if errors.Is(err, context.DeadlineExceeded) {
		// Docker cleanup can outlive the panel's request deadline.
		s.timedOutReaps.Store(taskID, true)
	}
}

var errSandboxCleanupPending = errors.New("sandbox cleanup not yet confirmed, try again shortly")

// After a timed-out paused reap, require a fresh snapshot before accepting
// a resume or chat. Call outside shared locks with the task protected by
// its sandbox lock or an in-flight operation.
func (s *Server) checkSandboxCleanup(taskID string) error {
	if _, pending := s.timedOutReaps.Load(taskID); !pending {
		return nil
	}
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithTimeout(base, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(ctx)
	if err != nil || !h.OK || !h.Docker || !hasSandboxInventory(h) || slices.Contains(h.TaskIDs, taskID) {
		return errSandboxCleanupPending
	}
	s.timedOutReaps.Delete(taskID)
	return nil
}

// A positive count without IDs is an old runner, not evidence of removal.
func hasSandboxInventory(h sandbox.HealthResponse) bool {
	return h.Workers == 0 || len(h.TaskIDs) > 0
}

func (s *Server) deleteReapableSandbox(ctx context.Context, taskID string) error {
	delCtx, cancelDel := context.WithTimeout(ctx, finishedSandboxDeleteTimeout)
	defer cancelDel()
	if _, err := s.sandboxClient.Delete(delCtx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		log.Printf("[sandbox] reap task %s failed: %v", taskID, err)
		return err
	}
	s.timedOutReaps.Delete(taskID)
	return nil
}

// startStaleSandboxReap reconciles runner-tracked sandboxes against PostgreSQL
// so containers and networks left by terminal, deleted, or long-paused tasks
// are cleaned up without issuing an unbounded burst against the runner API.
// The first sweep runs at startup; later sweeps run periodically so paused tasks
// created after startup are also handled.
func (s *Server) startStaleSandboxReap() {
	if s == nil || s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		s.reapStaleSandboxes(baseCtx)
		if baseCtx.Done() == nil {
			return // A periodic loop without cancellation would block shutdown.
		}
		interval := staleSandboxReapInterval
		if interval <= 0 {
			interval = 15 * time.Minute
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-baseCtx.Done():
				return
			case <-ticker.C:
				s.reapStaleSandboxes(baseCtx)
			}
		}
	}()
}

func (s *Server) reapStaleSandboxes(ctx context.Context) {
	var health sandbox.HealthResponse
	var herr error
	attempts := staleSandboxHealthAttempts
	if attempts < 1 {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return
		}
		hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		health, herr = s.sandboxClient.Health(hctx)
		cancel()
		if herr == nil && health.OK && health.Docker {
			break
		}
		if i+1 < attempts {
			select {
			case <-ctx.Done():
				return
			case <-time.After(staleSandboxHealthRetryDelay):
			}
		}
	}
	if herr != nil || !health.OK || !health.Docker {
		log.Printf("[sandbox] stale sandbox reap skipped: runner health unavailable (err=%v ok=%v docker=%v)", herr, health.OK, health.Docker)
		return
	}

	candidates := health.TaskIDs
	// Older runners only report a worker count. Preserve the one-time
	// terminal sweep without probing every historical task on each tick.
	if !hasSandboxInventory(health) && s.m != nil {
		s.legacySandboxSweep.Do(func() {
			for _, t := range s.m.List() {
				if isTerminalStatus(t.lifecycleSnapshot().Status) {
					candidates = append(candidates, t.ID)
				}
			}
		})
	}
	for _, tid := range candidates {
		if ctx.Err() != nil {
			return
		}
		// Re-check live task state right before each Delete so a task revived
		// while earlier candidates were deleting keeps its sandbox. The final
		// check and Delete run under the task's sandbox lifecycle lock.
		if s.canReapTaskSandbox(tid) {
			s.clearPausedSandboxSeen(tid)
			s.reapSandboxIfEligible(ctx, tid, s.canReapTaskSandbox)
			continue
		}
		if s.canReapPausedTaskSandbox(tid) {
			s.reapPausedSandboxIfIdle(ctx, tid)
			continue
		}
		// Preserve the idle clock while a paused task is transiently busy
		// (pending admission/engine op, chat, or delete); only reset it when
		// the task is no longer in a reapable paused state.
		if paused, known := s.pausedSandboxState(tid); known && !paused {
			s.clearPausedSandboxSeen(tid)
		}
	}
	// Drop tracking for sandboxes that no longer appear in the runner health
	// snapshot (deleted externally or already released).
	if ctx.Err() != nil {
		return
	}
	active := make(map[string]bool, len(candidates))
	for _, tid := range candidates {
		active[tid] = true
	}
	if hasSandboxInventory(health) {
		s.timedOutReaps.Range(func(key, _ any) bool {
			if !active[key.(string)] {
				s.timedOutReaps.Delete(key)
			}
			return true
		})
	}
	s.pausedSandboxSeen.Range(func(key, _ any) bool {
		if id, ok := key.(string); !ok || !active[id] {
			s.pausedSandboxSeen.Delete(key)
		}
		return true
	})
}
