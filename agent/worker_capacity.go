package agent

import (
	"fmt"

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

// roundContract returns the text appended after the round input: the planning
// round contract, then the worker capacity line when capacity is wired. With
// capacity nil it is exactly "\n\n" + planningRoundContract.
func (p *Planner) roundContract(taskID int64, snap db.PlanningSnapshot) string {
	out := "\n\n" + planningRoundContract
	if p == nil || p.capacity == nil {
		return out
	}
	return out + "\n\n" + workerCapacityLine(p.capacity(taskID), snap.Ready, snap.Running)
}
