package traffic

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// decoyWindowAfter is how many later exchanges are read along with an exchange
// that is older than the usual scan window.
const decoyWindowAfter = signalScanLimit / 2

// SuspectedDecoys returns, for the exchanges of the task that sit on a suspected
// decoy route or on a suspected honeypot host, why. An exchange that is not in
// the result is not suspected. Exchanges of another task are left out.
func (t *Traffic) SuspectedDecoys(ctx context.Context, taskID int64, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if t == nil || t.db == nil {
		return nil, errors.New("traffic store is not initialized")
	}
	for _, id := range ids {
		var rec deceptionRecord
		var rowID int64
		cond, args := taskFilterSQL("task_id", []int64{taskID})
		err := t.db.QueryRowContext(ctx, `SELECT rowid, host, url FROM exchanges WHERE id = ?`+cond, append([]any{id}, args...)...).Scan(&rowID, &rec.Host, &rec.URL)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		opts := SignalOptions{Host: deceptionRecordAuthority(rec), Limit: 1}
		marks, err := t.exchangeMarks(ctx, opts, taskID)
		if err != nil {
			return nil, err
		}
		reason, scanned := marks[id]
		if !scanned {
			opts.maxRowID = rowID + decoyWindowAfter
			if marks, err = t.exchangeMarks(ctx, opts, taskID); err != nil {
				return nil, err
			}
			reason = marks[id]
		}
		if reason != "" {
			out[id] = reason
		}
	}
	return out, nil
}

// exchangeMarks holds every exchange that the scan read, with "" for the ones
// that nothing speaks against.
func (t *Traffic) exchangeMarks(ctx context.Context, opts SignalOptions, taskID int64) (map[string]string, error) {
	_, marks, err := t.scanSignals(ctx, opts, []int64{taskID}, false)
	if err == nil && marks == nil {
		err = ctx.Err()
		if err == nil {
			err = errors.New("the traffic scan did not finish")
		}
	}
	return marks, err
}

// markExchanges says for each exchange of a group why it is suspected.
func markExchanges(marks map[string]string, records []deceptionRecord, paths []string, decoys map[string][]string, honeypot *PassiveSignal) {
	for i, rec := range records {
		reason := ""
		if _, ok := decoys[paths[i]]; ok {
			reason = guessedDecoyReason
		} else if honeypot != nil {
			families, _, _ := strings.Cut(strings.TrimPrefix(honeypot.Detail, "corroborated="), " ")
			reason = "suspected_llm_honeypot: the host shows " + families
		}
		marks[rec.ID] = reason
	}
}
