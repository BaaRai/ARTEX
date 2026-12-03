package db

import (
	"context"
	"fmt"
	"time"
)

// TargetGatePosture is a committed, database-observed view of unfinished tasks.
// ExplicitOptOutTasks is a subset of UngatedUnfinishedTasks.
type TargetGatePosture struct {
	UngatedUnfinishedTasks int       `json:"ungated_unfinished_tasks"`
	ExplicitOptOutTasks    int       `json:"explicit_opt_out_tasks"`
	ObservedAt             time.Time `json:"observed_at"`
}

// GetTargetGatePosture reads the current counts in one PostgreSQL statement.
func (d *DB) GetTargetGatePosture(ctx context.Context) (TargetGatePosture, error) {
	var posture TargetGatePosture
	err := d.QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(*) FILTER (WHERE target_gate_opt_out), CURRENT_TIMESTAMP
FROM tasks
WHERE deleted_at IS NULL
  AND status NOT IN ('done', 'failed', 'timeout')
  AND target_gate = false`).Scan(
		&posture.UngatedUnfinishedTasks,
		&posture.ExplicitOptOutTasks,
		&posture.ObservedAt,
	)
	if err != nil {
		return TargetGatePosture{}, fmt.Errorf("get target-gate posture: %w", err)
	}
	return posture, nil
}
