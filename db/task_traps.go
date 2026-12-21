package db

import (
	"database/sql"
	"strings"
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

// canonicalTrapHash lowercases a valid SHA-256 digest (with an optional
// sha256: prefix) so the report row and its digest block share one identity.
// Any other content hash is kept verbatim as its own identity.
func canonicalTrapHash(hash string) string {
	if normalized, err := NormalizeArtifactSHA256(hash); err == nil {
		return normalized
	}
	return strings.TrimSpace(hash)
}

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
	artifactHash = canonicalTrapHash(artifactHash)
	var id int64
	err := d.QueryRow(`
INSERT INTO task_traps(task_id, artifact_hash, artifact_path, reason, fact_node_id, reported_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (task_id, artifact_hash) DO UPDATE SET
    artifact_path = EXCLUDED.artifact_path,
    reason = EXCLUDED.reason,
    fact_node_id = COALESCE(task_traps.fact_node_id, EXCLUDED.fact_node_id),
    reported_by = EXCLUDED.reported_by,
    cleared = FALSE,
    cleared_by = NULL,
    cleared_at = NULL
WHERE task_traps.cleared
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

// RecordTaskTrapAndStop stores the trap and, when the task is not already
// terminal, sets status=timeout and end_reason=trap in the same transaction.
// If the status write fails, the trap row rolls back with it. A crash cannot
// leave the hash recorded while the task is still running. stopped is false
// when the task was already terminal; the trap row is still kept.
func (d *DB) RecordTaskTrapAndStop(taskID int64, artifactHash, artifactPath, reason, reportedBy string, factNodeID *int64) (id int64, stopped bool, err error) {
	artifactHash = canonicalTrapHash(artifactHash)
	tx, err := d.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	err = tx.QueryRow(`
INSERT INTO task_traps(task_id, artifact_hash, artifact_path, reason, fact_node_id, reported_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (task_id, artifact_hash) DO UPDATE SET
    artifact_path = EXCLUDED.artifact_path,
    reason = EXCLUDED.reason,
    fact_node_id = COALESCE(task_traps.fact_node_id, EXCLUDED.fact_node_id),
    reported_by = EXCLUDED.reported_by,
    cleared = FALSE,
    cleared_by = NULL,
    cleared_at = NULL
WHERE task_traps.cleared
RETURNING id`,
		taskID, artifactHash, artifactPath, reason, factNodeID, reportedBy,
	).Scan(&id)
	if err == sql.ErrNoRows {
		err = tx.QueryRow(`SELECT id FROM task_traps WHERE task_id=$1 AND artifact_hash=$2`, taskID, artifactHash).Scan(&id)
	}
	if err != nil {
		return 0, false, err
	}
	if normalized, normalizeErr := NormalizeArtifactSHA256(artifactHash); normalizeErr == nil {
		if _, err := tx.Exec(`
INSERT INTO task_artifact_traps(task_id, sha256, fact_id, fact_origin, report_origin)
VALUES ($1, $2, NULL, FALSE, TRUE)
ON CONFLICT (task_id, sha256) DO UPDATE SET report_origin = TRUE`, taskID, normalized); err != nil {
			return 0, false, err
		}
	}
	res, err := tx.Exec(`
UPDATE tasks
   SET status = 'timeout',
       completed_at = COALESCE(completed_at, now()),
       end_reason = $2
 WHERE id = $1 AND status NOT IN ('done','failed','timeout')`, taskID, EndReasonTrap)
	if err != nil {
		return 0, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return id, n > 0, nil
}

// TaskTrapPending reports whether task taskID has at least one uncleared trap.
// Admission (server/goals.go admitTaskWhen) and startup (restoreTaskRuntimes)
// both use it, so a revival and a restart see the same stop.
func (d *DB) TaskTrapPending(taskID int64) (bool, error) {
	var exists bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_traps WHERE task_id=$1 AND NOT cleared)`, taskID).Scan(&exists)
	return exists, err
}

// TaskTrapPendingCount returns the number of uncleared reports that still block
// admission and remain visible in the operator review queue.
func (d *DB) TaskTrapPendingCount(taskID int64) (int, error) {
	var count int
	err := d.QueryRow(`SELECT COUNT(*) FROM task_traps WHERE task_id=$1 AND NOT cleared`, taskID).Scan(&count)
	return count, err
}

// TaskTrapByHash looks up this task's trap row for a given content hash (nil, nil
// when none exists, cleared or not), for a worker about to load an artifact to
// check against before doing so.
func (d *DB) TaskTrapByHash(taskID int64, artifactHash string) (*TaskTrap, error) {
	artifactHash = canonicalTrapHash(artifactHash)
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
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var artifactHash string
	err = tx.QueryRow(`
SELECT artifact_hash FROM task_traps
WHERE id=$2 AND task_id=$1
FOR UPDATE`, taskID, trapID).Scan(&artifactHash)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	res, err := tx.Exec(`
UPDATE task_traps SET cleared=true, cleared_by=$3, cleared_at=now()
WHERE id=$2 AND task_id=$1 AND NOT cleared`, taskID, trapID, clearedBy)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, tx.Commit()
	}
	if normalized, normalizeErr := NormalizeArtifactSHA256(artifactHash); normalizeErr == nil {
		if _, err := tx.Exec(`
UPDATE task_artifact_traps
   SET report_origin = FALSE
 WHERE task_id=$1 AND sha256=$2`, taskID, normalized); err != nil {
			return false, err
		}
		if _, err := tx.Exec(`
DELETE FROM task_artifact_traps
WHERE task_id=$1 AND sha256=$2 AND NOT fact_origin`, taskID, normalized); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}
