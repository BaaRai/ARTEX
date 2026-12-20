package agent

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// SetWorkerCapacity wires the per-task worker count shown to the planner each
// round, so it sizes its add_intent batch to the idle worker slots. nil (the
// default) shows nothing and keeps the fixed default cap of the template.
func (p *Planner) SetWorkerCapacity(fn func(taskID int64) (workers int)) {
	p.capacity = fn
}

// minDispatchCap is the per-round intent cap when few or no worker slots are
// idle: the planner may still queue this many directions ahead of the workers.
const minDispatchCap = 4

// dispatchBudget returns the idle worker slots and the most independent
// intents the planner may submit this round: idle = workers-ready-running
// (never negative), cap = max(4, idle).
func dispatchBudget(workers, ready, running int) (idle, cap int) {
	idle = max(0, workers-ready-running)
	return idle, max(minDispatchCap, idle)
}

const workerCapacityFormat = "Worker capacity: %d workers, %d running, %d ready, %d idle slots. Submit at most %d independent non-duplicate intents this round; serial-chain and duplicate rules still apply."

// workerCapacityLine renders the capacity line of the round input.
func workerCapacityLine(workers, ready, running int) string {
	idle, cap := dispatchBudget(workers, ready, running)
	return fmt.Sprintf(workerCapacityFormat, workers, running, ready, idle, cap)
}

// workerCapacityFinalLine is the capacity line on a terminal round (the
// task-timeout final round or the budget wrap-up round): the task must wrap up,
// so the cap is 0 — the planner adds no new intents and only lands work in hand.
// It replaces the idle-slot line, which otherwise invited a fresh add_intent
// batch as the last text of the user message exactly when the task is ending.
const workerCapacityFinalLine = "Worker capacity: the task is wrapping up — submit at most 0 new intents this round; only finish and record work already in hand (the wrap-up instruction above governs)."

// roundContract returns the text appended after the round input: the planning
// round contract, then the worker capacity line when capacity is wired. On a
// terminal round (final) the capacity line says 0 new intents instead of sizing
// to idle slots. With capacity nil it is exactly "\n\n" + planningRoundContract.
func (p *Planner) roundContract(taskID int64, snap db.PlanningSnapshot, final bool) string {
	out := "\n\n" + planningRoundContract
	if p == nil || p.capacity == nil {
		return out
	}
	if final {
		return out + "\n\n" + workerCapacityFinalLine
	}
	return out + "\n\n" + workerCapacityLine(p.capacity(taskID), snap.Ready, snap.Running)
}

// plannerSubmitCapWorkerCapacity and plannerSubmitCapFixedFour are the planner
// Submit bullet's cap phrase after and before the worker-capacity change. The
// one-time server reseed reconstructs the pre-capacity default by reversing this
// single substitution, so it can tell an unmodified default from an operator edit.
const (
	plannerSubmitCapWorkerCapacity = "at most the number given in the Worker capacity line (4 if absent)"
	plannerSubmitCapFixedFour      = "at most 4 highest-value ones"
)

// PlannerPromptPreWorkerCapacity returns the built-in planner default as it read
// before the worker-capacity change. The change edited exactly one template line
// (the Submit bullet's cap phrase), so reversing that substitution reproduces the
// previous default byte-for-byte — the key the reseed compares the live row against.
func PlannerPromptPreWorkerCapacity() string {
	return strings.Replace(plannerDefaultTmpl, plannerSubmitCapWorkerCapacity, plannerSubmitCapFixedFour, 1)
}
