package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Cross-worker trap sharing (#767 Slice 2). A trap is a different axis from the
// run-budget circuit breaker in engine_budget.go: it is not about spend, it is
// "this task has an artifact one worker already identified as malicious, and an
// operator has not cleared that verdict yet". It is checked at the same single
// admission chokepoint (admitTaskWhen in server/goals.go) that budgetBlocksPlan
// is checked at, so every revival path is covered without repeating the check
// at each call site — the lesson of #705 (a revival path that forgets to check
// a stop condition stays a loop).

// trapBlocksRevive reports whether taskID has an uncleared trap and therefore
// must not be revived from a terminal state. A malformed id or a database error
// fails closed (blocks revival) rather than silently allowing a possibly-unsafe
// resume; the error is logged so an operator can see why the task stayed put.
func (e *Engine) trapBlocksRevive(taskID string) bool {
	if e == nil || e.m == nil || e.m.pg == nil {
		return false
	}
	n, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || n <= 0 {
		log.Printf("[trap] task %q: invalid task id, blocking revival", taskID)
		return true
	}
	pending, err := e.m.pg.TaskTrapPending(n)
	if err != nil {
		log.Printf("[trap] task %s: cannot read pending traps, blocking revival: %v", taskID, err)
		return true
	}
	return pending
}

func (e *Engine) holdTaskTrap(taskID string) {
	if e != nil && taskID != "" {
		e.trapHold.Store(taskID, true)
	}
}

func (e *Engine) releaseTaskTrapHold(taskID string) {
	if e != nil {
		e.trapHold.Delete(taskID)
	}
}

func (e *Engine) isTaskTrapHeld(taskID string) bool {
	if e == nil {
		return false
	}
	_, held := e.trapHold.Load(taskID)
	return held
}

func (e *Engine) lockTrapContainment(taskID string) func() {
	if e == nil {
		return func() {}
	}
	value, _ := e.trapContainMu.LoadOrStore(taskID, &sync.Mutex{})
	mu := value.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (e *Engine) trapContainWaiterCounter(taskID string) *atomic.Int64 {
	value, _ := e.trapContainWaiters.LoadOrStore(taskID, &atomic.Int64{})
	return value.(*atomic.Int64)
}

// lockTrapContainmentReport tracks a report waiting for another report's
// containment section. Those calls are already inflight worker operations, but
// they cannot finish while the first report owns the barrier; excluding them
// from the first report's drain avoids waiting for a lock the first report holds.
func (e *Engine) lockTrapContainmentReport(taskID string) func() {
	waiters := e.trapContainWaiterCounter(taskID)
	waiters.Add(1)
	unlock := e.lockTrapContainment(taskID)
	waiters.Add(-1)
	return unlock
}

func (e *Engine) trapDrainCount(taskID string, selfAdmitted bool) int64 {
	n := e.inflightCount(taskID)
	if selfAdmitted && n > 0 {
		n--
	}
	n -= e.trapContainWaiterCounter(taskID).Load()
	if n < 0 {
		return 0
	}
	return n
}

// confirmTrapStop rechecks a report-owned stop before the last pending
// report is cleared. The caller holds the containment lock and registers one
// inflight control operation. Any other operation or uncertain cleanup keeps
// the report pending, so its execution barrier cannot be released prematurely.
func (e *Engine) confirmTrapStop(taskID string) error {
	e.cancelExec(taskID, agent.AbortTrapped)
	if e.cancelTaskChat != nil {
		e.cancelTaskChat(taskID, agent.AbortArtifactTrap)
	}
	var err error
	if e.sandboxMode == sandbox.ModeRequired {
		err = e.killSandboxTask(taskID)
	} else {
		err = e.killLocalTask(taskID)
	}
	if err != nil {
		return err
	}
	if remaining := e.inflightCount(taskID) - 1; remaining > 0 {
		return fmt.Errorf("%d execution operation(s) are still in flight", remaining)
	}
	return nil
}

// trapTask persists one worker's report_trap call (agent.TrapReport) and stops
// the WHOLE task immediately: every worker/planner running under it is
// cancelled (agent.AbortTrapped) exactly like a user pause, and the task is
// driven to a terminal state with end_reason=trap so trapBlocksRevive refuses
// every revival path until an operator clears it. This runs synchronously on
// the reporting worker's tool call: the stop must be in effect before that
// call returns, so a sibling worker cannot win a race to load the same
// artifact in the gap between the report and the task actually pausing.
func (e *Engine) trapTask(t *Task, r agent.TrapReport, reportedBy string, selfAdmitted bool) error {
	if e == nil || t == nil {
		return fmt.Errorf("trapTask: task unavailable")
	}
	if e.m == nil || e.m.pg == nil {
		return fmt.Errorf("trapTask: no database")
	}
	var factNodeID *int64
	// The hash and the terminal status commit together. A crash after this
	// returns cannot leave the trap recorded on a task that restart would run.
	stopped := false
	unlockContainment := e.lockTrapContainmentReport(t.ID)
	defer unlockContainment()
	defer func() {
		if stopped {
			e.m.PostprocessTaskTrapTerminal(t.ID)
		}
	}()
	e.holdTaskTrap(t.ID)
	startedTrapStop := e.beginTrapStop(t.ID)
	var err error
	stopped, err = e.m.RecordTaskTrapAndStop(t.ID, r.ArtifactHash, r.ArtifactPath, r.Reason, reportedBy, factNodeID)
	if err != nil {
		if startedTrapStop {
			pending, pendingErr := e.m.pg.TaskTrapPending(parseTaskIDForTrap(t.ID))
			if pendingErr == nil && !pending {
				e.endTrapStop(t.ID)
				e.releaseTaskTrapHold(t.ID)
			}
		}
		return fmt.Errorf("trapTask: record trap: %w", err)
	}
	log.Printf("[trap] task %s: worker %q flagged artifact hash=%s as malicious (%s); stopping the task", t.ID, reportedBy, r.ArtifactHash, r.Reason)
	// Install the execution barrier before cancelling. A claim that reaches
	// execContextFor after this point sees the barrier and cannot start work.
	e.cancelExec(t.ID, agent.AbortTrapped)
	if e.cancelTaskChat != nil {
		e.cancelTaskChat(t.ID, agent.AbortArtifactTrap)
	}
	var cleanupErr error
	if e.sandboxMode == sandbox.ModeRequired {
		cleanupErr = e.killSandboxTask(t.ID)
	} else {
		cleanupErr = e.killLocalTask(t.ID)
	}
	settleOwner, marked := e.markSettling(t.ID)
	if !marked {
		// Already settling (e.g. a concurrent timeout/budget settle). The trap
		// and, when this call won the status, the terminal row are committed.
		if cleanupErr != nil {
			return fmt.Errorf("trapTask: stop execution: %w", cleanupErr)
		}
		return nil
	}
	defer func() {
		if e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
			e.clearSettling(t.ID, settleOwner)
		}
	}()
	hardStop := time.Now().Add(settleDrainGrace)
	otherInflight := func() int64 { return e.trapDrainCount(t.ID, selfAdmitted) }
	for otherInflight() > 0 {
		if time.Now().After(hardStop) {
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			time.Sleep(3 * time.Second)
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if remaining := otherInflight(); remaining > 0 {
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("%d execution operation(s) are still in flight after the drain deadline", remaining))
	}
	if stopped {
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: fmt.Sprintf("Task stopped: artifact hash=%s flagged malicious by %s (%s). Pending operator review; the task cannot resume until the trap is cleared.", r.ArtifactHash, reportedBy, r.Reason)})
	} else {
		log.Printf("[trap] task %s: was already terminal when the trap was recorded, keeping the original state", t.ID)
	}
	if cleanupErr != nil {
		return fmt.Errorf("trapTask: containment incomplete: %w", cleanupErr)
	}
	return nil
}

func parseTaskIDForTrap(taskID string) int64 {
	id, _ := strconv.ParseInt(taskID, 10, 64)
	return id
}

func (e *Engine) withArtifactTrapPause(ctx context.Context, t *Task) context.Context {
	if e == nil || t == nil {
		return ctx
	}
	if e.artifactTrapPause != nil {
		return e.artifactTrapPause(ctx, t)
	}
	return agent.WithTrapPause(ctx, func() {
		cleanupErr := e.pause(t.ID, agent.AbortArtifactTrap)
		if e.cancelTaskChat != nil {
			e.cancelTaskChat(t.ID, agent.AbortArtifactTrap)
		}
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			state.QueuedAt = 0
		})
		t.localPauseIncomplete = cleanupErr != nil
	})
}

// withArtifactTrapPause wires the pause that follows an explicit trap_sha256
// fact. The fact transaction already persisted paused=true; this callback
// installs the execution barrier and cancels the current planner/worker/main
// agent run without waiting for another tool call. Admission serializes on
// concMu, so cleanup must publish its result under the same lock.
func (s *Server) withArtifactTrapPause(ctx context.Context, t *Task) context.Context {
	if s == nil || s.engine == nil || t == nil {
		return ctx
	}
	return agent.WithTrapPause(ctx, func() {
		s.concMu.Lock()
		defer s.concMu.Unlock()
		cleanupErr := s.engine.pause(t.ID, agent.AbortArtifactTrap)
		s.cancelTaskChat(t.ID, agent.AbortArtifactTrap)
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			state.QueuedAt = 0
		})
		t.localPauseIncomplete = cleanupErr != nil
	})
}
