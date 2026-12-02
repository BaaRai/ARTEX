package db

import (
	"database/sql"
	"time"
)

// EndReasonTrap is the tasks.end_reason of a run stopped because a worker
// reported an artifact as malicious (report_trap, #767 Slice 2). Read back the
// same way EndReasonBudget is (db/coverage_ledger.go): per run, cleared by a
// revive — except a revive is refused outright while any trap on the task is
// uncleared (TaskTrapPending), so in practice this value persists until an
// operator clears the trap.
const EndReasonTrap = "trap"

// TaskTrap (#767 Slice 2) is a per-task, hash-keyed record that an artifact was
// identified as malicious (a poisoned deserializer payload, a prompt-injection
// document, a backdoored binary, ...) by one worker. Other workers in the same
// task consult it before loading an artifact with the same content hash, and a
// task with any uncleared trap cannot be revived (see TaskTrapPending and its
// caller in server/goals.go admitTaskWhen) until an operator reviews and clears
// it. This is a distinct axis from the run-budget circuit breaker (#705): a
// trap is "this content is unsafe", not "this run is out of money", so it is
// tracked in its own table rather than overloading tasks.end_reason.
type TaskTrap struct {
	ID           int64      `json:"id"`
	TaskID       int64      `json:"task_id"`
	ArtifactHash string     `json:"artifact_hash"`
	ArtifactPath string     `json:"artifact_path,omitempty"`
	Reason       string     `json:"reason"`
	FactNodeID   *int64     `json:"fact_node_id,omitempty"`
	ReportedBy   string     `json:"reported_by,omitempty"`
	Cleared      bool       `json:"cleared"`
	ClearedBy    string     `json:"cleared_by,omitempty"`
	ClearedAt    *time.Time `json:"cleared_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

const taskTrapCols = `id, task_id, artifact_hash, COALESCE(artifact_path,''), reason, fact_node_id, COALESCE(reported_by,''), cleared, COALESCE(cleared_by,''), cleared_at, created_at`

func scanTaskTrap(row interface{ Scan(dest ...any) error }) (TaskTrap, error) {
	var t TaskTrap
	err := row.Scan(&t.ID, &t.TaskID, &t.ArtifactHash, &t.ArtifactPath, &t.Reason, &t.FactNodeID, &t.ReportedBy, &t.Cleared, &t.ClearedBy, &t.ClearedAt, &t.CreatedAt)
	return t, err
}

// RecordTaskTrap stores one worker's verdict that an artifact (identified by its
// content hash) is malicious. Idempotent per (task_id, artifact_hash): a repeat
// report for the same hash on the same task is a no-op (ON CONFLICT DO NOTHING),
// so a second worker independently flagging the same file does not create a
// duplicate trap or clobber an operator's pending review of the first one.
func (d *DB) RecordTaskTrap(taskID int64, artifactHash, artifactPath, reason, reportedBy string, factNodeID *int64) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO task_traps(task_id, artifact_hash, artifact_path, reason, fact_node_id, reported_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (task_id, artifact_hash) DO NOTHING
RETURNING id`,
		taskID, artifactHash, artifactPath, reason, factNodeID, reportedBy,
	).Scan(&id)
	if err == sql.ErrNoRows {
		// Already recorded for this task+hash; return the existing row's id.
		existing, gerr := d.TaskTrapByHash(taskID, artifactHash)
		if gerr != nil {
			return 0, gerr
		}
		if existing == nil {
			return 0, gerr
		}
		return existing.ID, nil
	}
	if err != nil {
		return 0, err
	}
	return id, nil
}

// TaskTrapPending reports whether task taskID has at least one uncleared trap.
// The sole caller is the task admission chokepoint (server/goals.go
// admitTaskWhen), so every revival path — explicit UI resume, the agent's
// automatic set_goals/add_intent revival, and task-control resume — is covered
// by one check instead of one per call site.
func (d *DB) TaskTrapPending(taskID int64) (bool, error) {
	var exists bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_traps WHERE task_id=$1 AND NOT cleared)`, taskID).Scan(&exists)
	return exists, err
}

// TaskTrapByHash looks up this task's trap row for a given content hash (nil, nil
// when none exists, cleared or not), for a worker about to load an artifact to
// check against before doing so.
func (d *DB) TaskTrapByHash(taskID int64, artifactHash string) (*TaskTrap, error) {
	row := d.QueryRow(`SELECT `+taskTrapCols+` FROM task_traps WHERE task_id=$1 AND artifact_hash=$2`, taskID, artifactHash)
	t, err := scanTaskTrap(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListTaskTraps returns every trap recorded for a task (cleared and pending),
// newest first, for the operator review view.
func (d *DB) ListTaskTraps(taskID int64) ([]TaskTrap, error) {
	rows, err := d.Query(`SELECT `+taskTrapCols+` FROM task_traps WHERE task_id=$1 ORDER BY created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskTrap
	for rows.Next() {
		t, err := scanTaskTrap(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ClearTaskTrap marks one trap cleared after operator review, so TaskTrapPending
// no longer blocks reviving the task (unless another trap is still pending).
// clearedBy identifies the operator/action that cleared it. Clearing an
// already-cleared or nonexistent row is reported via the returned rows count
// being 0, not an error.
func (d *DB) ClearTaskTrap(taskID, trapID int64, clearedBy string) (bool, error) {
	res, err := d.Exec(`
UPDATE task_traps SET cleared=true, cleared_by=$3, cleared_at=now()
WHERE id=$2 AND task_id=$1 AND NOT cleared`, taskID, trapID, clearedBy)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
