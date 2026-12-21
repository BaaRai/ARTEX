package db

import (
	"fmt"
	"strings"
)

// ToolUsage is one catalog tool invocation. It stores attribution dimensions only:
// tool arguments and results are deliberately excluded from the ledger.
type ToolUsage struct {
	ToolKey       string `json:"tool_key"`
	AgentKey      string `json:"agent_key"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	IntentID      int64  `json:"intent_id"`
	SessionID     string `json:"session_id"`
	// IsError and DurationMs are the call's outcome, recorded after it returns.
	IsError    bool   `json:"is_error"`
	DurationMs int    `json:"duration_ms"`
	ErrorClass string `json:"error_class,omitempty"`
}

// InsertToolUsage appends one ledger row. Runtime callers treat metering as
// best-effort so a statistics failure never interrupts the tool itself.
func (d *DB) InsertToolUsage(u *ToolUsage) error {
	_, err := d.Exec(`
INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id, intent_id, session_id, is_error, duration_ms, error_class)
VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''), $7, $8, NULLIF($9,''))`,
		u.ToolKey, u.AgentKey, nullIfZero(u.TaskID), nullIfZero(u.ExplorationID),
		nullIfZero(u.IntentID), u.SessionID, u.IsError, u.DurationMs, u.ErrorClass)
	return err
}

// ToolLatencyStat is one tool's latency and outcome aggregate from the usage
// ledger (tool_usage), where every call records is_error and duration_ms.
type ToolLatencyStat struct {
	ToolKey  string `json:"tool_key"`
	Calls    int    `json:"calls"`
	Errors   int    `json:"errors"`
	Measured int    `json:"measured"`
	P50Ms    int    `json:"p50_ms"`
	P95Ms    int    `json:"p95_ms"`
	MaxMs    int    `json:"max_ms"`
}

// ToolLatencyStats returns p50/p95/max latency plus call/error counts per tool
// key, optionally scoped to one task (exploration id) and a tool-name keyword.
// Call and error counts include every recorded invocation, including rows
// written before latency was recorded; the latency percentiles are computed
// from the durations that were recorded (null durations are skipped by the
// aggregates, not counted as zero).
func (d *DB) ToolLatencyStats(expID *int64, q string) ([]ToolLatencyStat, error) {
	var conds []string
	args := []any{}
	argN := 1
	if expID != nil {
		conds = append(conds, fmt.Sprintf(`exploration_id = $%d`, argN))
		args = append(args, *expID)
		argN++
	}
	if q != "" {
		conds = append(conds, fmt.Sprintf(`tool_key ILIKE $%d`, argN))
		args = append(args, "%"+q+"%")
		argN++
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	rows, err := d.Query(`SELECT tool_key, COUNT(*), COUNT(*) FILTER (WHERE is_error), COUNT(duration_ms),
       COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms), 0)::int,
       COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms), 0)::int,
       COALESCE(MAX(duration_ms), 0)
FROM tool_usage `+where+`
GROUP BY tool_key
ORDER BY COUNT(*) DESC, tool_key`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ToolLatencyStat{}
	for rows.Next() {
		var s ToolLatencyStat
		if err := rows.Scan(&s.ToolKey, &s.Calls, &s.Errors, &s.Measured, &s.P50Ms, &s.P95Ms, &s.MaxMs); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ToolUsageCounts returns invocation totals keyed by catalog tool key. Entries
// without calls are absent; API callers merge the result into the tools catalog.
func (d *DB) ToolUsageCounts() (map[string]int, error) {
	rows, err := d.Query(`
SELECT tool_key, COUNT(*)
FROM tool_usage
GROUP BY tool_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key string
		var calls int
		if err := rows.Scan(&key, &calls); err != nil {
			return nil, err
		}
		out[key] = calls
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	for _, aggregate := range archived {
		for key, calls := range aggregate.Tools {
			out[key] += calls
		}
	}
	return out, nil
}
