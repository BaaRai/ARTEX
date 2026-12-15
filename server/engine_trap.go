package server

import (
	"fmt"
	"log"
	"strconv"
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
	if err != nil {
		return false
	}
	pending, err := e.m.pg.TaskTrapPending(n)
	if err != nil {
		log.Printf("[trap] task %s: cannot read pending traps, blocking revival: %v", taskID, err)
		return true
	}
	return pending
}

// trapTask persists one worker's report_trap call (agent.TrapReport) and stops
// the WHOLE task immediately: every worker/planner running under it is
// cancelled (agent.AbortTrapped) exactly like a user pause, and the task is
// driven to a terminal state with end_reason=trap so trapBlocksRevive refuses
// every revival path until an operator clears it. This runs synchronously on
// the reporting worker's tool call: the stop must be in effect before that
// call returns, so a sibling worker cannot win a race to load the same
// artifact in the gap between the report and the task actually pausing.
func (e *Engine) trapTask(t *Task, r agent.TrapReport, reportedBy string) error {
	if e == nil || t == nil {
		return fmt.Errorf("trapTask: task unavailable")
	}
	if e.m == nil || e.m.pg == nil {
		return fmt.Errorf("trapTask: no database")
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return fmt.Errorf("trapTask: bad task id %q: %w", t.ID, err)
	}
	var factNodeID *int64
	// The hash and the terminal status commit together. A crash after this
	// returns cannot leave the trap recorded on a task that restart would run.
	_, stopped, err := e.m.pg.RecordTaskTrapAndStop(taskID, r.ArtifactHash, r.ArtifactPath, r.Reason, reportedBy, factNodeID)
	if err != nil {
		return fmt.Errorf("trapTask: record trap: %w", err)
	}
	log.Printf("[trap] task %s: worker %q flagged artifact hash=%s as malicious (%s); stopping the task", t.ID, reportedBy, r.ArtifactHash, r.Reason)
	// Stop every running planner/worker under this task right away, same
	// mechanism as a user pause — but do not mark it "paused" (that would make
	// it eligible for the ordinary resume path). The terminal status committed
	// above, plus trapBlocksRevive, is what keeps it stopped.
	e.cancelExec(t.ID, agent.AbortTrapped)
	if e.sandboxMode == sandbox.ModeRequired {
		e.killSandboxTask(t.ID)
	} else {
		e.killLocalTask(t.ID)
	}
	if stopped {
		e.m.NoteTrapTerminal(t.ID)
	}
	if !e.markSettling(t.ID) {
		// Already settling (e.g. a concurrent timeout/budget settle). The trap
		// and, when this call won the status, the terminal row are committed.
		return nil
	}
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			time.Sleep(3 * time.Second)
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if stopped {
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: fmt.Sprintf("Task stopped: artifact hash=%s flagged malicious by %s (%s). Pending operator review; the task cannot resume until the trap is cleared.", r.ArtifactHash, reportedBy, r.Reason)})
	} else {
		log.Printf("[trap] task %s: was already terminal when the trap was recorded, keeping the original state", t.ID)
	}
	return nil
}
