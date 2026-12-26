package db

import "context"

// RSIKindStatus is one (kind, status) bucket of the lesson library with its row
// count, e.g. {positive, candidate, 7}. Buckets are read straight from
// rsi_lessons with GROUP BY, so the values are whatever the schema's CHECK
// constraints allow; this reporter does not hardcode them.
type RSIKindStatus struct {
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Count  int    `json:"count"`
}

// RSIModeCount is the number of DISTINCT tasks that saw lessons in one usage
// mode (shadow or inject). With the lift holdout feature on, a held-out task is
// logged as shadow, so these counts double as the experiment arm sizes.
type RSIModeCount struct {
	Mode  string `json:"mode"`
	Tasks int    `json:"tasks"`
}

// RSIVerdictCount is the number of finding retests that reached one verdict
// (reproduced / fixed / inconclusive).
type RSIVerdictCount struct {
	Verdict string `json:"verdict"`
	Count   int    `json:"count"`
}

// RSIMetrics is a read-only snapshot of the RSI subsystem: the lesson library by
// kind and status, how much evidence is live vs withdrawn, how many tasks saw
// lessons in each mode, and the distribution of retest verdicts. It exists so
// the subsystem's behavior can be observed instead of inferred.
type RSIMetrics struct {
	Lessons           []RSIKindStatus   `json:"lessons"`
	EvidenceLive      int               `json:"evidence_live"`
	EvidenceWithdrawn int               `json:"evidence_withdrawn"`
	UsageByMode       []RSIModeCount    `json:"usage_by_mode"`
	RetestVerdicts    []RSIVerdictCount `json:"retest_verdicts"`
}

// RSIMetricsSnapshot reads the current RSI telemetry. It is pure aggregation
// over existing tables (rsi_lessons, rsi_lesson_evidence, rsi_lesson_usage,
// finding_retests): no table is written and no new table is required.
func (d *DB) RSIMetricsSnapshot(ctx context.Context) (RSIMetrics, error) {
	var m RSIMetrics

	rows, err := d.QueryContext(ctx, `
		SELECT kind, status, count(*)
		FROM rsi_lessons
		GROUP BY kind, status
		ORDER BY kind, status`)
	if err != nil {
		return RSIMetrics{}, err
	}
	for rows.Next() {
		var ks RSIKindStatus
		if err := rows.Scan(&ks.Kind, &ks.Status, &ks.Count); err != nil {
			rows.Close()
			return RSIMetrics{}, err
		}
		m.Lessons = append(m.Lessons, ks)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return RSIMetrics{}, err
	}
	rows.Close()

	if err := d.QueryRowContext(ctx, `
		SELECT
			count(*) FILTER (WHERE withdrawn_at IS NULL),
			count(*) FILTER (WHERE withdrawn_at IS NOT NULL)
		FROM rsi_lesson_evidence`).Scan(&m.EvidenceLive, &m.EvidenceWithdrawn); err != nil {
		return RSIMetrics{}, err
	}

	urows, err := d.QueryContext(ctx, `
		SELECT mode, count(DISTINCT task_id)
		FROM rsi_lesson_usage
		GROUP BY mode
		ORDER BY mode`)
	if err != nil {
		return RSIMetrics{}, err
	}
	for urows.Next() {
		var mc RSIModeCount
		if err := urows.Scan(&mc.Mode, &mc.Tasks); err != nil {
			urows.Close()
			return RSIMetrics{}, err
		}
		m.UsageByMode = append(m.UsageByMode, mc)
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return RSIMetrics{}, err
	}
	urows.Close()

	vrows, err := d.QueryContext(ctx, `
		SELECT verdict, count(*)
		FROM finding_retests
		WHERE verdict IS NOT NULL AND verdict <> ''
		GROUP BY verdict
		ORDER BY verdict`)
	if err != nil {
		return RSIMetrics{}, err
	}
	for vrows.Next() {
		var vc RSIVerdictCount
		if err := vrows.Scan(&vc.Verdict, &vc.Count); err != nil {
			vrows.Close()
			return RSIMetrics{}, err
		}
		m.RetestVerdicts = append(m.RetestVerdicts, vc)
	}
	if err := vrows.Err(); err != nil {
		vrows.Close()
		return RSIMetrics{}, err
	}
	vrows.Close()

	return m, nil
}
