package db

import (
	"time"

	"github.com/Autumn-27/artex/ace"
)

type AceStats struct {
	Bullets  int64 `json:"bullets"`
	Feedback int64 `json:"feedback"`
	Reports  int64 `json:"reports"`
}

func (d *DB) UpsertAceBullets(bullets []ace.Bullet, runID string) (int64, error) {
	if runID == "" {
		runID = "ace-report"
	}
	var upserted int64
	for _, item := range bullets {
		if item.ID == "" {
			continue
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO ace_bullets(run_id,bullet_id,section,text,source,confidence,helpful,harmful,use_count,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT(bullet_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, section=EXCLUDED.section, text=EXCLUDED.text, source=EXCLUDED.source,
 confidence=EXCLUDED.confidence, helpful=EXCLUDED.helpful, harmful=EXCLUDED.harmful,
 use_count=EXCLUDED.use_count`,
			runID, item.ID, item.Section, item.Text, item.Source, item.Confidence,
			item.Helpful, item.Harmful, item.UseCount, item.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListAceBullets(limit int) ([]ace.Bullet, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := d.Query(`
SELECT id,bullet_id,section,text,source,confidence,helpful,harmful,use_count,created_at
FROM ace_bullets ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ace.Bullet, 0)
	for rows.Next() {
		var item ace.Bullet
		var dbID int64
		if err := rows.Scan(&dbID, &item.ID, &item.Section, &item.Text, &item.Source,
			&item.Confidence, &item.Helpful, &item.Harmful, &item.UseCount, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) UpsertAceFeedback(feedback []ace.Feedback, runID string) (int64, error) {
	if runID == "" {
		runID = "ace-report"
	}
	var upserted int64
	for _, item := range feedback {
		if item.ID == "" {
			continue
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO ace_feedback(run_id,feedback_id,bullet_id,section,signal,detail,score,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(feedback_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, bullet_id=EXCLUDED.bullet_id, section=EXCLUDED.section,
 signal=EXCLUDED.signal, detail=EXCLUDED.detail, score=EXCLUDED.score`,
			runID, item.ID, item.BulletID, item.Section, item.Signal, item.Detail,
			item.Score, item.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListAceFeedback(limit int) ([]ace.Feedback, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := d.Query(`
SELECT id,feedback_id,bullet_id,section,signal,detail,score,created_at
FROM ace_feedback ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ace.Feedback, 0)
	for rows.Next() {
		var item ace.Feedback
		var dbID int64
		if err := rows.Scan(&dbID, &item.ID, &item.BulletID, &item.Section, &item.Signal,
			&item.Detail, &item.Score, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) InsertAceReport(report *ace.Report) (int64, error) {
	if report.RunID == "" {
		report.RunID = "ace-report"
	}
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	deltas, err := jsonOrEmpty(report.Deltas)
	if err != nil {
		return 0, err
	}
	bullets, err := jsonOrEmpty(report.Bullets)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = ace.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = ace.VerdictNoFeedback
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO ace_reports(run_id,task,config,status,verdict,compiled_playbook,preserved_count,
 added_count,updated_count,deltas,bullets,signals,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
		report.RunID, report.Task, string(config), report.Status, report.Verdict,
		report.CompiledPlaybook, report.PreservedCount, report.AddedCount, report.UpdatedCount,
		string(deltas), string(bullets), string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListAceReports(limit int) ([]ace.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id,run_id,task,config,status,verdict,compiled_playbook,preserved_count,added_count,
 updated_count,deltas,bullets,signals,created_at
FROM ace_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ace.Report, 0)
	for rows.Next() {
		var report ace.Report
		var config, deltas, bullets, signals string
		if err := rows.Scan(&report.ID, &report.RunID, &report.Task, &config, &report.Status,
			&report.Verdict, &report.CompiledPlaybook, &report.PreservedCount, &report.AddedCount,
			&report.UpdatedCount, &deltas, &bullets, &signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(deltas, &report.Deltas); err != nil {
			return nil, err
		}
		if err := scanJSON(bullets, &report.Bullets); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) AceStats() (AceStats, error) {
	var s AceStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM ace_bullets),
 (SELECT COUNT(*) FROM ace_feedback),
 (SELECT COUNT(*) FROM ace_reports)`).Scan(&s.Bullets, &s.Feedback, &s.Reports)
	return s, err
}
