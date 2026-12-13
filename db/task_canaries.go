package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/canary"
)

// CanaryHookName is the traffic_tamper_hooks row that plants one task's canary
// token into its HTML responses.
func CanaryHookName(taskID int64) string { return fmt.Sprintf("canary-task-%d", taskID) }

// ErrNoTaskCanary is returned when rotating a task that has no canary planted yet.
var ErrNoTaskCanary = errors.New("no canary planted yet")

// canaryHookMatchers limits the hook to HTML responses; the program itself
// re-checks the Content-Type and stays out everywhere else (fail-open).
var canaryHookMatchers = json.RawMessage(`{"resp_headers":[{"name":"content-type","value_regex":"text/html"}]}`)

// TaskCanaryToken returns the task's canary token. ok=false when the task has
// none planted yet.
func (d *DB) TaskCanaryToken(ctx context.Context, taskID int64) (token string, ok bool, err error) {
	err = d.QueryRowContext(ctx, `SELECT token FROM task_canaries WHERE task_id=$1`, taskID).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return token, err == nil, err
}

// EnsureTaskCanary returns the task's canary token, creating it (and its
// enabled response-phase tampering hook) on first use. Idempotent: repeated
// calls return the same token with created=false. A failure after the token
// row exists removes the partial state so the next call retries cleanly.
func (d *DB) EnsureTaskCanary(ctx context.Context, taskID int64) (token string, created bool, err error) {
	if tok, ok, e := d.TaskCanaryToken(ctx, taskID); e != nil {
		return "", false, e
	} else if ok {
		if e := d.ensureCanaryHook(ctx, taskID, tok); e != nil {
			return tok, false, e
		}
		return tok, false, nil
	}

	token = canary.Generate()
	res, e := d.ExecContext(ctx, `INSERT INTO task_canaries(task_id, token) VALUES($1,$2) ON CONFLICT(task_id) DO NOTHING RETURNING token`, taskID, token)
	if e != nil {
		return "", false, e
	}
	n, e := res.RowsAffected()
	if e != nil {
		return "", false, e
	}
	if n == 0 {
		// A concurrent call won the insert: read back its token.
		tok, _, e := d.TaskCanaryToken(ctx, taskID)
		return tok, false, e
	}
	if e := d.ensureCanaryHook(ctx, taskID, token); e != nil {
		_, _ = d.ExecContext(ctx, `DELETE FROM task_canaries WHERE task_id=$1 AND token=$2`, taskID, token)
		return "", false, e
	}
	return token, true, nil
}

// ensureCanaryHook creates (or repairs) the tampering hook that plants the
// token and leaves it enabled with the current hook id recorded.
func (d *DB) ensureCanaryHook(ctx context.Context, taskID int64, token string) error {
	name := CanaryHookName(taskID)
	source := canary.HookSource(token)

	var id int64
	err := d.QueryRow(`SELECT id FROM traffic_tamper_hooks WHERE name=$1`, name).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		hook, e := d.CreateTrafficTamperHook(TrafficTamperHook{
			Name:     name,
			Phase:    "response",
			Priority: 500,
			Matchers: canaryHookMatchers,
			Source:   source,
			Note:     "plants the task canary token into HTML responses",
		})
		if e != nil {
			return e
		}
		id = hook.ID
	case err != nil:
		return err
	default:
		h, e := d.GetTrafficTamperHook(id)
		if e != nil {
			return e
		}
		if !strings.Contains(h.Source, token) {
			// Token rotated elsewhere: refresh the sealed source (version bump).
			if _, e := d.UpdateTrafficTamperHook(id, func(stored TrafficTamperHook) (TrafficTamperHook, error) {
				stored.Source = source
				return stored, nil
			}); e != nil {
				return e
			}
		}
	}
	if e := d.ToggleTrafficTamperHook(id, true); e != nil {
		return e
	}
	_, e := d.ExecContext(ctx, `UPDATE task_canaries SET hook_id=$2 WHERE task_id=$1`, taskID, id)
	return e
}

// RotateTaskCanary issues a fresh token for a task that already has a canary
// planted, re-sealing the SAME tampering hook in a new version (still enabled).
// From the rotation on, only the new token is planted in responses and only it
// counts for finding marks — evidence quoting the old token stops matching.
// Fails with ErrNoTaskCanary when nothing was planted, or when the hook row
// was lost from traffic_tamper_hooks.
func (d *DB) RotateTaskCanary(ctx context.Context, taskID int64) (token string, err error) {
	var old string
	var hid int64
	err = d.QueryRowContext(ctx, `SELECT token, COALESCE(hook_id, 0) FROM task_canaries WHERE task_id=$1`, taskID).Scan(&old, &hid)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", fmt.Errorf("task %d: %w", taskID, ErrNoTaskCanary)
	case err != nil:
		return "", err
	}
	if hid == 0 {
		return "", fmt.Errorf("task %d: canary has no tampering hook recorded", taskID)
	}
	token = canary.Generate()
	source := canary.HookSource(token)
	if _, e := d.UpdateTrafficTamperHook(hid, func(stored TrafficTamperHook) (TrafficTamperHook, error) {
		stored.Source = source
		return stored, nil
	}); e != nil {
		return "", e
	}
	if _, e := d.ExecContext(ctx, `UPDATE task_canaries SET token=$2 WHERE task_id=$1`, taskID, token); e != nil {
		return "", e
	}
	return token, nil
}
