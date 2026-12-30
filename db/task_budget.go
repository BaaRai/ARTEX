package db

import (
	"errors"
	"fmt"
	"math"
)

// ErrTaskBudgetInvalid marks a per-task budget the task cannot carry.
var ErrTaskBudgetInvalid = errors.New("invalid task budget")

// MaxTaskBudget is the largest explicit per-task token or turn cap.
// math.MaxInt64 is agent.Unlimited, the ledger's "no cap" sentinel, so a task
// that stored it would silently turn an explicit cap into no cap at all.
const MaxTaskBudget int64 = math.MaxInt64 - 1

// ValidateTaskBudget checks a per-task budget before it is stored. 0 inherits
// the server cap; any value from 1 through MaxTaskBudget is an explicit cap.
// Negative values and the unlimited sentinel are rejected, never coerced.
func ValidateTaskBudget(tokens, turns int64) error {
	if err := validateTaskBudgetField("budget_tokens", tokens); err != nil {
		return err
	}
	return validateTaskBudgetField("budget_turns", turns)
}

func validateTaskBudgetField(name string, v int64) error {
	if v < 0 || v > MaxTaskBudget {
		return fmt.Errorf("%w: %s must be 0 (server default) or an integer from 1 to %d, got %d", ErrTaskBudgetInvalid, name, MaxTaskBudget, v)
	}
	return nil
}
