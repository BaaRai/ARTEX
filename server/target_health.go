package server

import (
	"context"
	"log"
	"sync/atomic"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
)

// targetOutcome classifies one request/response against a target for the
// target-health backpressure monitor (spec P0.2).
type targetOutcome int

const (
	outcomeOK targetOutcome = iota
	outcomeRateLimited // 429
	outcomeChallenged  // 403 / 503 (protective challenge or unavailable)
	outcomeServerError // 5xx
	outcomeTransportError
)

// defaultHealthThreshold is how many consecutive bad outcomes against a target
// auto-suspend the task. Conservative so transient blips recover, but a
// sustained rate-limit / WAF-challenge / error streak backs off.
const defaultHealthThreshold = 5

// classifyOutcome maps an HTTP status (or a transport failure) to an outcome.
// A status of 0 with transportErr is a connection failure.
func classifyOutcome(status int, transportErr bool) targetOutcome {
	switch {
	case transportErr:
		return outcomeTransportError
	case status == 429:
		return outcomeRateLimited
	case status == 403, status == 503:
		return outcomeChallenged
	case status >= 500:
		return outcomeServerError
	default:
		return outcomeOK
	}
}

// recordHealth updates a consecutive-bad counter and reports whether the task
// should auto-suspend. An OK outcome resets the streak; any bad outcome
// increments it. When the streak reaches threshold it returns true once and
// resets the counter, so a task is suspended at most once per streak.
func recordHealth(counter *int64, o targetOutcome, threshold int) bool {
	if o == outcomeOK {
		atomic.StoreInt64(counter, 0)
		return false
	}
	if int(atomic.AddInt64(counter, 1)) >= threshold {
		atomic.StoreInt64(counter, 0)
		return true
	}
	return false
}

func (e *Engine) healthThreshold() int {
	if e.healthThresh > 0 {
		return e.healthThresh
	}
	return defaultHealthThreshold
}

// ReportTargetOutcome feeds one target request outcome into the health monitor.
// When a task's bad-outcome streak crosses the threshold, the task is
// auto-suspended (cancel + sandbox teardown + persisted pause) with the
// AbortTargetUnhealthy cause. It is a no-op without a task context.
func (e *Engine) ReportTargetOutcome(ctx context.Context, status int, transportErr bool) {
	if e == nil {
		return
	}
	taskID := intercept.TaskIDFromContext(ctx)
	if taskID == "" {
		return
	}
	o := classifyOutcome(status, transportErr)
	v, _ := e.healthStreak.LoadOrStore(taskID, new(int64))
	if recordHealth(v.(*int64), o, e.healthThreshold()) {
		if err := e.emergencyStopTask(taskID, agent.AbortTargetUnhealthy); err != nil {
			// The task is stopped in memory; a persistence failure would let it
			// resume on restart. Log it — the streak counter has reset, so the
			// next sustained bad streak will suspend (and attempt to persist) again.
			log.Printf("[target-health] task %s auto-suspended but pause did not persist: %v", taskID, err)
		}
	}
}
