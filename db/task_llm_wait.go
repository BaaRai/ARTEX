package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// TaskLLMWait is a task parked until its Claude subscription window resets
// (claude-oauth quota). The task's planner and workers stay idle while it
// exists; the server deletes it and reopens the task's quota-blocked intents
// once Until has passed, or when the operator resumes the task.
type TaskLLMWait struct {
	TaskID     int64
	Until      time.Time
	Reason     string
	Credential string
}

// SetTaskLLMWait parks a task until the given time, replacing an earlier wait.
// credential identifies the held login without the token (see the column). It
// reports whether the task was not waiting before, so the caller announces a
// wait once instead of on every refused call.
func (d *DB) SetTaskLLMWait(taskID int64, until time.Time, reason, credential string) (bool, error) {
	var inserted bool
	err := d.QueryRow(`INSERT INTO task_llm_waits(task_id, wait_until, reason, credential) VALUES ($1,$2,$3,$4)
ON CONFLICT (task_id) DO UPDATE SET wait_until=EXCLUDED.wait_until, reason=EXCLUDED.reason, credential=EXCLUDED.credential, updated_at=now()
RETURNING (xmax = 0)`, taskID, until, truncateUTF8(strings.TrimSpace(reason), 1000), truncateUTF8(credential, 200)).Scan(&inserted)
	return inserted, err
}

// ClearTaskLLMWait ends a task's wait and reports whether there was one, and
// the credential it waited on. The time it waited is credited back onto the
// task's deadline, as a user pause is (a timeout budget counts running time
// only); deadline is the new value, nil when the task has none.
func (d *DB) ClearTaskLLMWait(taskID int64) (cleared bool, credential string, deadline *time.Time, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, "", nil, err
	}
	defer tx.Rollback()
	var since time.Time
	if err := tx.QueryRow(`DELETE FROM task_llm_waits WHERE task_id=$1 RETURNING created_at, credential`, taskID).Scan(&since, &credential); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, "", nil, nil
		}
		return false, "", nil, err
	}
	var dl sql.NullTime
	err = tx.QueryRow(`UPDATE tasks SET deadline_at = deadline_at + (now() - $2::timestamptz)
WHERE id=$1 AND deadline_at IS NOT NULL RETURNING deadline_at`, taskID, since).Scan(&dl)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, "", nil, err
	}
	if err := tx.Commit(); err != nil {
		return false, "", nil, err
	}
	if dl.Valid {
		deadline = &dl.Time
	}
	return true, credential, deadline, nil
}

// TaskLLMWaits lists the waits of tasks that are not deleted, for restoring
// them after a restart.
func (d *DB) TaskLLMWaits() ([]TaskLLMWait, error) {
	rows, err := d.Query(`SELECT w.task_id, w.wait_until, w.reason, w.credential FROM task_llm_waits w
JOIN tasks t ON t.id=w.task_id AND t.deleted_at IS NULL ORDER BY w.task_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskLLMWait
	for rows.Next() {
		var w TaskLLMWait
		if err := rows.Scan(&w.TaskID, &w.Until, &w.Reason, &w.Credential); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}
