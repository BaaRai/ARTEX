package db

import (
	"context"
	"time"
)

// Read side of the detections UI (issue #91). Nothing here is selected by findingSelectCols or stored in
// DBFinding: the finding queries that agent tools, chat mentions and the retest snapshot use know nothing of the
// detection tables (issue #87 rule 5). The summary is attached to FindingDTO by the HTTP handlers only.

// DetectionSummary is the state of the latest run of a finding, as the findings lists show it. The latest run
// supersedes earlier ones; a deleted run (tombstone) does not count. Rule counts are those of the latest run.
type DetectionSummary struct {
	Status       string    `json:"status"`
	Outcome      string    `json:"outcome"`
	RulesTotal   int       `json:"rules_total"` // Sigma rules; native variants (issue 96) hang under them and are never counted or validated
	Validated    int       `json:"validated"`
	TelemetryGap int       `json:"telemetry_gap"`
	LastRunAt    time.Time `json:"last_run_at"`
}

// DetectionSummariesForFindings returns the summary of every given finding that has a run, in one query (no
// per-row requests). A finding without a run is absent from the map.
func (d *DB) DetectionSummariesForFindings(ctx context.Context, ids []int64) (map[int64]DetectionSummary, error) {
	out := map[int64]DetectionSummary{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `
		SELECT ids.fid, l.status, l.outcome, l.last_run_at,
		       COALESCE(r.total, 0), COALESCE(r.validated, 0), COALESCE(r.gap, 0)
		FROM unnest($1::bigint[]) AS ids(fid)
		JOIN LATERAL (
			SELECT id, status, outcome, COALESCE(finished_at, started_at, created_at) AS last_run_at
			FROM finding_detections
			WHERE finding_id = ids.fid AND deleted_at IS NULL
			ORDER BY id DESC LIMIT 1
		) l ON true
		LEFT JOIN LATERAL (
			SELECT count(*) AS total,
			       count(*) FILTER (WHERE validation = 'validated') AS validated,
			       count(*) FILTER (WHERE validation = 'telemetry_gap') AS gap
			FROM detection_rules WHERE detection_id = l.id AND parent_id IS NULL
		) r ON true`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var s DetectionSummary
		if err := rows.Scan(&id, &s.Status, &s.Outcome, &s.LastRunAt, &s.RulesTotal, &s.Validated, &s.TelemetryGap); err != nil {
			return nil, err
		}
		out[id] = s
	}
	return out, rows.Err()
}

// DetectionCoverage is the coverage line of a task's Detections tab. It counts the task's own findings (not the
// ones it inherits) and is computed from DetectionSummariesForFindings, so it cannot disagree with the badges.
type DetectionCoverage struct {
	FindingsTotal     int `json:"findings_total"`
	WithDetection     int `json:"with_detection"`      // findings with a run
	WithValidated     int `json:"with_validated"`      // findings whose latest run has at least one validated rule
	TelemetryGaps     int `json:"telemetry_gaps"`      // findings whose latest run has at least one telemetry_gap rule
	Running           int `json:"running"`             // findings whose latest run is pending or running
	RulesTotal        int `json:"rules_total"`         // rules of the latest runs
	ValidatedRules    int `json:"validated_rules"`     // validated rules of the latest runs
	TelemetryGapRules int `json:"telemetry_gap_rules"` // telemetry_gap rules of the latest runs
}

// TaskDetectionCoverage computes the coverage of one task.
func (d *DB) TaskDetectionCoverage(ctx context.Context, taskID int64) (DetectionCoverage, error) {
	var c DetectionCoverage
	rows, err := d.QueryContext(ctx, `SELECT id FROM findings WHERE task_id = $1`, taskID)
	if err != nil {
		return c, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return c, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return c, err
	}
	c.FindingsTotal = len(ids)
	sums, err := d.DetectionSummariesForFindings(ctx, ids)
	if err != nil {
		return c, err
	}
	for _, s := range sums {
		c.WithDetection++
		if s.Validated > 0 {
			c.WithValidated++
		}
		if s.TelemetryGap > 0 {
			c.TelemetryGaps++
		}
		if s.Status == "pending" || s.Status == "running" {
			c.Running++
		}
		c.RulesTotal += s.RulesTotal
		c.ValidatedRules += s.Validated
		c.TelemetryGapRules += s.TelemetryGap
	}
	return c, nil
}

// ActiveFindingDetection is one pending or running run, for the one lightweight poll of the findings page.
type ActiveFindingDetection struct {
	ID             int64      `json:"id"`
	FindingID      int64      `json:"finding_id"`
	Status         string     `json:"status"`
	Phase          string     `json:"phase"`
	Path           string     `json:"path"`
	ConversationID *int64     `json:"conversation_id"`
	CreatedAt      time.Time  `json:"created_at"`
	StartedAt      *time.Time `json:"started_at"`
}

// ListActiveFindingDetections returns the pending and running runs of all findings (at most one per finding).
func (d *DB) ListActiveFindingDetections(ctx context.Context) ([]ActiveFindingDetection, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, status, phase, path, conversation_id, created_at, started_at
		FROM finding_detections WHERE status IN ('pending','running') AND deleted_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ActiveFindingDetection{}
	for rows.Next() {
		var a ActiveFindingDetection
		if err := rows.Scan(&a.ID, &a.FindingID, &a.Status, &a.Phase, &a.Path, &a.ConversationID, &a.CreatedAt, &a.StartedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Detection filter values of FindingFilter.Detection. The state is that of the finding's latest run.
const (
	DetectionFilterNone      = "none"      // no run
	DetectionFilterRunning   = "running"   // latest run pending or running
	DetectionFilterFailed    = "failed"    // latest run failed or stopped
	DetectionFilterGap       = "gap"       // latest run has a telemetry_gap rule
	DetectionFilterValidated = "validated" // latest run has a validated rule
)

// detectionCondition returns the WHERE condition of a detection filter value, or "" for an unknown value (which
// filters nothing). It has no arguments: the value picks one of fixed texts.
func detectionCondition(v string) string {
	const latest = `(SELECT dd.id FROM finding_detections dd WHERE dd.finding_id = f.id AND dd.deleted_at IS NULL ORDER BY dd.id DESC LIMIT 1)`
	switch v {
	case DetectionFilterNone:
		return `NOT EXISTS (SELECT 1 FROM finding_detections dd WHERE dd.finding_id = f.id AND dd.deleted_at IS NULL)`
	case DetectionFilterRunning:
		return `EXISTS (SELECT 1 FROM finding_detections dd WHERE dd.id = ` + latest + ` AND dd.status IN ('pending','running'))`
	case DetectionFilterFailed:
		return `EXISTS (SELECT 1 FROM finding_detections dd WHERE dd.id = ` + latest + ` AND dd.status IN ('failed','stopped'))`
	case DetectionFilterGap:
		return `EXISTS (SELECT 1 FROM detection_rules dr WHERE dr.detection_id = ` + latest + ` AND dr.validation = 'telemetry_gap')`
	case DetectionFilterValidated:
		return `EXISTS (SELECT 1 FROM detection_rules dr WHERE dr.detection_id = ` + latest + ` AND dr.validation = 'validated')`
	}
	return ""
}
