package db

import (
	"time"

	"github.com/Autumn-27/artex/anchorgui"
)

type AnchorGUIStats struct {
	Anchors    int64 `json:"anchors"`
	Strategies int64 `json:"strategies"`
	Reports    int64 `json:"reports"`
}

func (d *DB) UpsertAnchorGUIAnchors(anchors []anchorgui.Anchor, runID string) (int64, error) {
	if runID == "" {
		runID = "anchorgui-report"
	}
	var upserted int64
	for _, item := range anchors {
		if item.ID == "" {
			continue
		}
		_, err := d.Exec(`
INSERT INTO anchorgui_anchors(run_id,anchor_id,step_id,signal,mismatch_score,summary,evidence_ref,note,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT(anchor_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, step_id=EXCLUDED.step_id, signal=EXCLUDED.signal,
 mismatch_score=EXCLUDED.mismatch_score, summary=EXCLUDED.summary,
 evidence_ref=EXCLUDED.evidence_ref, note=EXCLUDED.note`,
			runID, item.ID, item.StepID, item.Signal, item.MismatchScore,
			item.Summary, item.EvidenceRef, item.Note, time.Now().UTC())
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListAnchorGUIAnchors(limit int) ([]anchorgui.Anchor, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := d.Query(`
SELECT id,anchor_id,step_id,signal,mismatch_score,summary,evidence_ref,note,created_at
FROM anchorgui_anchors ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]anchorgui.Anchor, 0)
	for rows.Next() {
		var item anchorgui.Anchor
		var dbID int64
		var createdAt time.Time
		if err := rows.Scan(&dbID, &item.ID, &item.StepID, &item.Signal, &item.MismatchScore,
			&item.Summary, &item.EvidenceRef, &item.Note, &createdAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) UpsertAnchorGUIStrategies(strategies []anchorgui.Strategy, runID string) (int64, error) {
	if runID == "" {
		runID = "anchorgui-report"
	}
	var upserted int64
	for _, item := range strategies {
		if item.ID == "" {
			continue
		}
		evidence, err := jsonOrEmpty(item.EvidenceStepIDs)
		if err != nil {
			return upserted, err
		}
		_, err = d.Exec(`
INSERT INTO anchorgui_strategies(run_id,strategy_id,task_pattern,rule,evidence_step_ids,confidence,use_count,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(strategy_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, task_pattern=EXCLUDED.task_pattern, rule=EXCLUDED.rule,
 evidence_step_ids=EXCLUDED.evidence_step_ids, confidence=EXCLUDED.confidence,
 use_count=EXCLUDED.use_count`,
			runID, item.ID, item.TaskPattern, item.Rule, string(evidence),
			item.Confidence, item.UseCount, time.Now().UTC())
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListAnchorGUIStrategies(limit int) ([]anchorgui.Strategy, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := d.Query(`
SELECT id,strategy_id,task_pattern,rule,evidence_step_ids,confidence,use_count,created_at
FROM anchorgui_strategies ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]anchorgui.Strategy, 0)
	for rows.Next() {
		var item anchorgui.Strategy
		var dbID int64
		var evidence string
		var createdAt time.Time
		if err := rows.Scan(&dbID, &item.ID, &item.TaskPattern, &item.Rule, &evidence,
			&item.Confidence, &item.UseCount, &createdAt); err != nil {
			return nil, err
		}
		if err := scanJSON(evidence, &item.EvidenceStepIDs); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) InsertAnchorGUIReport(report *anchorgui.Report) (int64, error) {
	if report.RunID == "" {
		report.RunID = "anchorgui-report"
	}
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	intraTrial, err := jsonOrEmpty(report.IntraTrial)
	if err != nil {
		return 0, err
	}
	crossTrial, err := jsonOrEmpty(report.CrossTrial)
	if err != nil {
		return 0, err
	}
	focusedSteps, err := jsonOrEmpty(report.FocusedSteps)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = anchorgui.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = anchorgui.VerdictNoMismatch
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO anchorgui_reports(run_id,task,config,status,verdict,context,intra_trial,cross_trial,
 focused_steps,evidence_count,compressed_count,signals,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
		report.RunID, report.Task, string(config), report.Status, report.Verdict, report.Context,
		string(intraTrial), string(crossTrial), string(focusedSteps), report.EvidenceCount,
		report.CompressedCount, string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListAnchorGUIReports(limit int) ([]anchorgui.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id,run_id,task,config,status,verdict,context,intra_trial,cross_trial,focused_steps,
 evidence_count,compressed_count,signals,created_at
FROM anchorgui_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]anchorgui.Report, 0)
	for rows.Next() {
		var report anchorgui.Report
		var config, intraTrial, crossTrial, focusedSteps, signals string
		if err := rows.Scan(&report.ID, &report.RunID, &report.Task, &config, &report.Status,
			&report.Verdict, &report.Context, &intraTrial, &crossTrial, &focusedSteps,
			&report.EvidenceCount, &report.CompressedCount, &signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(intraTrial, &report.IntraTrial); err != nil {
			return nil, err
		}
		if err := scanJSON(crossTrial, &report.CrossTrial); err != nil {
			return nil, err
		}
		if err := scanJSON(focusedSteps, &report.FocusedSteps); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) AnchorGUIStats() (AnchorGUIStats, error) {
	var s AnchorGUIStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM anchorgui_anchors),
 (SELECT COUNT(*) FROM anchorgui_strategies),
 (SELECT COUNT(*) FROM anchorgui_reports)`).Scan(&s.Anchors, &s.Strategies, &s.Reports)
	return s, err
}
