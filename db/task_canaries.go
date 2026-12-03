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
