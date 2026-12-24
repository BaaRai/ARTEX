package db

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// DriverExternal is the tasks.driver value of a task whose tool calls an
// outside agent makes one at a time through POST /api/tasks/{id}/driver/call.
// Such a task starts no planner and no worker model; turbo stays off and the
// target gate stays on for its whole life.
const DriverExternal = "external"

var (
	// ErrTaskDriverInvalid reports a driver value other than "" and "external".
	ErrTaskDriverInvalid = errors.New(`invalid driver: must be omitted or "external"`)
	// ErrTaskDriverLocked reports a patch that would switch Turbo on or the
	// target gate off for an external-driver task.
	ErrTaskDriverLocked = errors.New("an external-driver task keeps turbo off and the target gate on")
	// ErrTaskDriverTokenMissing reports an external-driver task created without
	// the hash of its driver token, or a driver token hash on any other task.
	ErrTaskDriverTokenMissing = errors.New("an external-driver task, and only one, carries a driver token hash")
)

// DriverTokenHash is the stored form of a task's driver token: its SHA-256,
// hex encoded. The token is random (server.newDriverToken), so a plain hash is
// enough; the token itself is never stored.
func DriverTokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func validDriverTokenHash(h string) bool {
	b, err := hex.DecodeString(h)
	return err == nil && len(b) == sha256.Size
}

// CheckTaskDriverToken reports whether token is the driver token of the
// external-driver task taskID. It is false for any other task (a token for
// task A never admits a call on task B), for a deleted task, and for an empty
// token. The comparison is constant-time.
func (d *DB) CheckTaskDriverToken(taskID int64, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	var stored string
	err := d.QueryRow(`SELECT driver_token_hash FROM tasks WHERE id=$1 AND driver=$2 AND deleted_at IS NULL`,
		taskID, DriverExternal).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !validDriverTokenHash(stored) {
		return false, nil
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(DriverTokenHash(token))) == 1, nil
}

// ConsumeDriverApproval spends an operator's "allow" on an approval request
// that an external-driver call opened, for one run of the same call: the row
// must belong to taskID, name toolName, carry inputDigest (the digest of the
// tool input the operator saw, which must also be the digest of the input
// that runs) and be allowed by a person. A row a rule, the model or the system
// decided does not qualify, nor does a request for a target alone: that
// approval pins the target and answers no ask, unless it carried one
// (merged_ask). It records the run's tool use id, so the run's
// result is written to the row (CompleteDriverApproval). It reports false when
// the row does not qualify or was already spent or invalidated; it is spent at
// most once.
func (d *DB) ConsumeDriverApproval(ctx context.Context, id int64, taskID, toolName, inputDigest, toolUseID string) (bool, error) {
	patch, err := json.Marshal(map[string]any{
		"driver_consumed_at": time.Now().UTC().Format(time.RFC3339Nano),
		"driver_outcome":     "run",
		"driver_tool_use_id": toolUseID,
		"execution_status":   "awaiting_result",
	})
	if err != nil {
		return false, err
	}
	res, err := d.ExecContext(ctx, `UPDATE intercept_pending SET audit = COALESCE(audit, '{}'::jsonb) || $6::jsonb
		WHERE id=$1 AND task_id=$2 AND tool_name=$3 AND status='allowed' AND decided_by='human'
		AND (decision_source IS DISTINCT FROM 'target' OR audit->>'merged_ask'='true')
		AND audit->>'input_digest'=$4 AND NOT (audit ? 'driver_consumed_at') AND $5 <> ''`,
		id, taskID, toolName, inputDigest, toolUseID, patch)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// InvalidateDriverApproval spends an allowed external-driver approval without
// a run, because the input that would run is not the input the operator
// approved (a hook or permission rewrite after the approval). reason is
// recorded on the row; the approval can never be used again.
func (d *DB) InvalidateDriverApproval(id int64, taskID, reason string) error {
	patch, err := json.Marshal(map[string]any{
		"driver_consumed_at": time.Now().UTC().Format(time.RFC3339Nano),
		"driver_outcome":     "invalidated: " + reason,
		"execution_status":   "not_executed",
	})
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE intercept_pending SET audit = COALESCE(audit, '{}'::jsonb) || $3::jsonb
		WHERE id=$1 AND task_id=$2 AND NOT (COALESCE(audit, '{}'::jsonb) ? 'driver_consumed_at')`, id, taskID, patch)
	return err
}

// CompleteDriverApproval writes the result of the run that spent an
// external-driver approval to its row, as CompleteIntercept does for a call
// of ARTEX's own worker: only on the row spent by that run (toolUseID).
func (d *DB) CompleteDriverApproval(id int64, toolUseID, status, output string, truncated bool) error {
	patch, err := json.Marshal(map[string]any{
		"execution_status": status, "output": output, "output_truncated": truncated,
		"execution_ended_at": time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE intercept_pending SET audit=audit || $3::jsonb
		WHERE id=$1 AND audit->>'driver_tool_use_id'=$2 AND audit->>'execution_status'='awaiting_result'`,
		id, toolUseID, jsonbClean(patch))
	return err
}
