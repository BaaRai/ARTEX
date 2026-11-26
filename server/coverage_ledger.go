package server

import (
	"fmt"
	"strconv"

	"github.com/mkilijanek/artex/db"
)

// budgetCrossingSource is the narrow read side of the observe-only budget ledger that the
// coverage ledger needs. *Engine implements it.
type budgetCrossingSource interface {
	BudgetSnapshot(taskID string) (BudgetSnapshot, bool)
}

// budgetWouldStop reports whether the budget ledger of the task shows a 100 % crossing (the
// reserve line does not count). It is an observation: nil source, nil engine, a task without a
// ledger and mode off all read as false.
func budgetWouldStop(src budgetCrossingSource, taskID string) bool {
	if src == nil {
		return false
	}
	if e, ok := src.(*Engine); ok && e == nil {
		return false
	}
	snap, ok := src.BudgetSnapshot(taskID)
	if !ok || snap.Mode != budgetModeObserve {
		return false
	}
	for _, c := range snap.Ledger.Crossings {
		if !c.Reserve {
			return true
		}
	}
	return false
}

// taskCoverageLedger loads the layer A coverage ledger of a task: read-only, nothing is stored.
func (s *Server) taskCoverageLedger(t *Task) (*db.CoverageLedger, error) {
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("coverage ledger: task id %q: %w", t.ID, err)
	}
	in, err := s.m.PG().LoadCoverageInputs(taskID)
	if err != nil {
		return nil, err
	}
	var src budgetCrossingSource
	if s.engine != nil {
		src = s.engine
	}
	in.BudgetWouldStop = budgetWouldStop(src, t.ID)
	l := db.BuildCoverageLedger(in)
	return &l, nil
}

// coverageAnswer is the coverage endpoint answer: the asset coverage fields as before plus the
// additive ledger. A ledger that could not be built is reported in ledger_error, never dropped silently.
type coverageAnswer struct {
	*db.Coverage
	Ledger      *db.CoverageLedger `json:"ledger,omitempty"`
	LedgerError string             `json:"ledger_error,omitempty"`
}
