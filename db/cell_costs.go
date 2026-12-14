package db

import (
	"context"
	"regexp"
	"sort"
	"strconv"
)

// CellRow is one line of the per-cell cost report (onda 2.3). A cell is the
// logical unit of work a task spends tokens on: one explorer INTENT
// ("intent N"), a fixed lane (planning/main/goals/compaction), or the raw
// worker-column lane for sessions that match no known shape (judge, ...).
// IntentID is >0 only for intent cells. Findings counts findings the intent
// yielded (intent --yields--> finding node); est_cost_usd uses the Task 5 pricing rule
// (per-profile price columns, unpriced contributions stay 0 — never NaN).
type CellRow struct {
	Cell         string  `json:"cell"`
	IntentID     int64   `json:"intent_id"`
	Calls        int     `json:"calls"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CacheRead    int64   `json:"cache_read"`
	CacheWrite   int64   `json:"cache_write"`
	EstCostUSD   float64 `json:"est_cost_usd"`
	Findings     int     `json:"findings"`
}

// Session shapes are fixed by the agent runtime (agent/worker.go, planner.go,
// mainagent.go, goals.go, compaction.go). Attribution is exact — there is no
// temporal window: the session_id alone decides the cell. Side-question
// captures (sidequestion/capture.go) use a different shape (task-N-exp-M-...)
// and fall through to their worker lane, documented on purpose.
var (
	cellReWorkerIntent = regexp.MustCompile(`^exp\d+-worker-i(\d+)$`)
	cellRePlanner      = regexp.MustCompile(`^exp\d+-planner$`)
	cellReMain         = regexp.MustCompile(`^exp\d+-main(-s\d+)?$`)
	cellReGoals        = regexp.MustCompile(`^exp\d+-goals$`)
	cellReCompactor    = regexp.MustCompile(`^exp\d+-compactor$`)
	cellReOracle       = regexp.MustCompile(`^exp\d+-oracle$`)
)

// classifySessionCell maps one llm_records session onto its cell. Unknown
// session shapes keep the worker-column lane value (e.g. "judge"); only a
// double-empty record lands in "unattributed", so sum(Calls) always equals
// count(*) of the task's llm_records.
func classifySessionCell(session, worker string) (cell string, intentID int64) {
	if m := cellReWorkerIntent.FindStringSubmatch(session); m != nil {
		id, _ := strconv.ParseInt(m[1], 10, 64)
		return "intent " + m[1], id
	}
	switch {
	case cellRePlanner.MatchString(session):
		return "planning", 0
	case cellReMain.MatchString(session):
		return "main", 0
	case cellReGoals.MatchString(session):
		return "goals", 0
	case cellReCompactor.MatchString(session):
		return "compaction", 0
	case cellReOracle.MatchString(session):
		return "oracle", 0
	default:
		if worker != "" {
			return worker, 0
		}
		return "unattributed", 0
	}
}

type cellGroup struct {
	cell     string
	intentID int64
	calls    int
	in, out  int64
	cr, cw   int64
	cost     float64
	findings int
}

// CellCosts groups a task's llm_records into cells and attaches findings to
// the intent that yielded them. Pricing follows costPriceJoin (the calling profile, or the served
// model's profile when the served model differs); an unpriced group
// contributes 0. Findings whose intent never produced records keep
// their row as an orphan cell with zero calls (deleted intents stay visible).
// Rows come back sorted by cell name for a stable report.
func (d *DB) CellCosts(ctx context.Context, taskID string) ([]CellRow, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT COALESCE(lr.session_id,''),
		       COALESCE(lr.worker,''),
		       count(*)::int,
		       coalesce(sum(lr.input_tokens),0)::bigint,
		       coalesce(sum(lr.output_tokens),0)::bigint,
		       coalesce(sum(lr.cache_read),0)::bigint,
		       coalesce(sum(lr.cache_write),0)::bigint,
		       pr.pin, pr.pout, pr.pread, pr.pwr
		FROM llm_records lr`+costPriceJoin+`
		WHERE lr.task_id = $1
		GROUP BY 1, 2, 8, 9, 10, 11
		ORDER BY 1, 2`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cells := map[string]*cellGroup{}
	for rows.Next() {
		var (
			session, worker string
			calls           int
			in, out, cr, cw int64
			pin, pout       *float64
			pread, pwr      *float64
		)
		if err := rows.Scan(&session, &worker, &calls, &in, &out, &cr, &cw, &pin, &pout, &pread, &pwr); err != nil {
			return nil, err
		}
		cell, intentID := classifySessionCell(session, worker)
		g := cells[cell]
		if g == nil {
			g = &cellGroup{cell: cell}
			cells[cell] = g
		}
		g.intentID = intentID
		g.calls += calls
		g.in += in
		g.out += out
		g.cr += cr
		g.cw += cw
		if pin != nil && pout != nil && pread != nil && pwr != nil {
			fresh := max(in-cr-cw, 0) // input already includes the cached subsets (see CostLedger)
			g.cost += float64(fresh)/1e6*(*pin) + float64(out)/1e6*(*pout) +
				float64(cr)/1e6*(*pread) + float64(cw)/1e6*(*pwr)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Findings merge: findings.node_id is the finding's own node; its intent N
	// is the src of the intent --yields--> finding edge (RecordFindingTx), so
	// it lands in cell "intent N". Findings with no producing intent have no
	// cell. An intent with no (or deleted) llm_records materializes as a
	// zero-call orphan row.
	frows, err := d.QueryContext(ctx,
		`SELECT e.src_id::text, count(*)::int FROM findings f
		 JOIN exploration_edges e ON e.dst_id = f.node_id AND e.rel = $2
		 WHERE f.task_id=$1::bigint GROUP BY 1`, taskID, RelYields)
	if err != nil {
		return nil, err
	}
	defer frows.Close()
	for frows.Next() {
		var (
			nodeID string
			n      int
		)
		if err := frows.Scan(&nodeID, &n); err != nil {
			return nil, err
		}
		cell := "intent " + nodeID
		g := cells[cell]
		if g == nil {
			g = &cellGroup{cell: cell}
			if id, err := strconv.ParseInt(nodeID, 10, 64); err == nil {
				g.intentID = id
			}
			cells[cell] = g
		}
		g.findings += n
	}
	if err := frows.Err(); err != nil {
		return nil, err
	}

	out := make([]CellRow, 0, len(cells))
	for _, g := range cells {
		out = append(out, CellRow{
			Cell: g.cell, IntentID: g.intentID, Calls: g.calls,
			InputTokens: g.in, OutputTokens: g.out, CacheRead: g.cr, CacheWrite: g.cw,
			EstCostUSD: g.cost, Findings: g.findings,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cell < out[j].Cell })
	return out, nil
}
