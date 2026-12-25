package db

import "context"

// RSILiftRow is one dispositioned finding tagged with the experiment arm its
// task was in. Arm is "inject" or "holdout" (derived from the task's lesson
// usage mode); Status is the finding's raw triage status, left unclassified
// here so the caller scores it through the production classifier. This type is
// db-local on purpose: it keeps the corpus query from importing rsi/lift (which
// imports rsi/eval, which imports db), so there is no import cycle.
type RSILiftRow struct {
	Arm    string
	Status string
}

// RSILiftCorpus returns the dispositioned findings of every task that saw
// lessons, tagged by arm. A task is in the "inject" arm if any of its lesson
// usage rows is mode=inject, else "holdout" (a task that was only ever shadow
// mode, which includes a lift-held-out task). Only findings with a non-empty
// status are returned; the caller classifies them. Read-only.
func (d *DB) RSILiftCorpus(ctx context.Context) ([]RSILiftRow, error) {
	rows, err := d.QueryContext(ctx, `
		WITH task_arm AS (
			SELECT task_id,
			       CASE WHEN bool_or(mode = 'inject') THEN 'inject' ELSE 'holdout' END AS arm
			FROM rsi_lesson_usage
			GROUP BY task_id
		)
		SELECT ta.arm, f.status
		FROM task_arm ta
		JOIN findings f ON f.task_id = ta.task_id
		WHERE f.status IS NOT NULL AND f.status <> ''
		ORDER BY ta.arm, f.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RSILiftRow
	for rows.Next() {
		var r RSILiftRow
		if err := rows.Scan(&r.Arm, &r.Status); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
