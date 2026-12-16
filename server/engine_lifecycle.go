// Engine task lifecycle (sandbox wiring, kill switches, pause/resume, delete
// bookkeeping, the task routine registry and the wait/stop primitives). Extracted
// verbatim from server/engine.go during the onda 9 god-file split. Byte-exact move.

package server

import (
	"context"
	"errors"
	"log"
	"path/filepath"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// SetSandbox configures the runner client and mode used by the engine.
func (e *Engine) SetSandbox(client SandboxClient, mode, dataDir string) {
	e.sandboxClient = client
	e.sandboxMode = mode
	e.sandboxDataDir = dataDir
}

func (e *Engine) killSandboxTask(taskID string) {
	if e.sandboxClient == nil || e.sandboxMode != sandbox.ModeRequired {
		return
	}
	kctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := e.sandboxClient.Kill(kctx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		log.Printf("[sandbox] kill task %s: %v", taskID, err)
	}
}

func (e *Engine) withTaskSandbox(ctx context.Context, taskID string) context.Context {
	if e.sandboxMode != sandbox.ModeRequired {
		return ctx
	}
	var pg *db.DB
	if e.m != nil {
		pg = e.m.pg
	}
	info := taskSandboxRunInfo(pg, e.sandboxDataDir, taskID)
	if pg != nil {
		info.ResolveScope = func() ([]string, []string) {
			fresh := taskSandboxRunInfo(pg, e.sandboxDataDir, taskID)
			return fresh.ScopeDomains, fresh.ScopeCIDRs
		}
	}
	return agent.WithSandboxRunInfo(ctx, info)
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
// SetKillSwitchConfig configures the data directory and executor privilege used
// by Pause/BeginDelete to terminate escaped local child trees (setsid/nohup/daemons).
func (e *Engine) SetKillSwitchConfig(dataDir string, priv ExecPrivilege) {
	e.killDataDir = dataDir
	e.killExecPriv = priv
}

func (e *Engine) killLocalTask(taskID string) error {
	taskDir := ""
	if e.killDataDir != "" && taskID != "" {
		taskDir = filepath.Join(e.killDataDir, "tasks", taskID)
	}
	cleanup := e.localCleanup
	if cleanup == nil {
		cleanup = KillLocalTaskProcesses
	}
	err := cleanup(taskDir, e.killExecPriv)
	if err != nil {
		log.Printf("[pause] task %s: local process cleanup incomplete: %v", taskID, err)
	}
	return err
}

func (e *Engine) Pause(taskID string, cause error) {
	_ = e.pause(taskID, cause)
}

func (e *Engine) pause(taskID string, cause error) error {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
	if e.sandboxMode == sandbox.ModeRequired {
		e.killSandboxTask(taskID)
		return nil
	}
	return e.killLocalTask(taskID)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	if e.sandboxMode == sandbox.ModeRequired {
		e.killSandboxTask(taskID)
	} else {
		e.killLocalTask(taskID)
	}
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if e.draining {
		return nil
	}
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancelCause(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// Wait blocks until the task goroutines registered at the moment of the call,
// and every admitted task operation, have finished, or until ctx ends. It
// refuses new registrations and new beginTaskOperation calls first. Goroutines
// that were already running are cancelled with AbortShutdown. That cancel does
// not write a terminal task status, and an in-flight intent claim stays running
// so the next start can reset it to open. Detached chat runs are not in a task
// WaitGroup; they are counted in inflight and Wait stays until they return.
func (e *Engine) Wait(ctx context.Context) error {
	if e == nil {
		return nil
	}
	e.runtimeMu.Lock()
	e.draining = true
	groups := make([]*sync.WaitGroup, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		if rt == nil {
			continue
		}
		if rt.cancel != nil {
			rt.cancel(agent.AbortShutdown)
		}
		groups = append(groups, &rt.wg)
	}
	e.runtimeMu.Unlock()
	for _, wg := range groups {
		if err := waitGroup(ctx, wg); err != nil {
			return err
		}
	}
	for e.inflightTotal() > 0 {
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func waitGroup(ctx context.Context, wg *sync.WaitGroup) error {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.killSandboxTask(taskID)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel(agent.AbortTaskDeleted)
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.budgets.Delete(taskID)
	e.timeoutMu.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context. It leaves the planner recovery state
// (planner_progress) alone: automatic resumes (a compensated pause or
// admission, a queue start) must not clear needs_attention. An operator resume
// calls ResumePlanning after it.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	t.Notify()
}

// ResumePlanning clears the planner recovery state (planner_progress) and
// nudges a fresh planning round, leaving the pause and admission state alone.
// Only operator actions call it, after Resume: the resume task control (whose
// admission resumes the task, or queues it) and resume_planning.
func (e *Engine) ResumePlanning(t *Task) {
	if t == nil || e.IsDeleting(t.ID) {
		return
	}
	if t.Store != nil {
		// A round still running can save its failure after this reset; it
		// sees the counter change and clears the state again (plannerLoop).
		t.planResets.Add(1)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := t.Store.ResetPlanningProgress(ctx); err != nil {
			log.Printf("[planner] task %s could not clear recovery state on resume: %v", t.ID, err)
		}
		cancel()
	}
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}
