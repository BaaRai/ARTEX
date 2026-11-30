package db

import (
	"time"

	"github.com/Autumn-27/artex/safeevo"
)

type SafeEvoStats struct {
	Properties  int64 `json:"properties"`
	Edits       int64 `json:"edits"`
	Assessments int64 `json:"assessments"`
	Reports     int64 `json:"reports"`
	Passed      int64 `json:"passed"`
	Failed      int64 `json:"failed"`
	Investigate int64 `json:"investigate"`
}

func (d *DB) UpsertSafeEvoProperties(properties []safeevo.Property) (int64, error) {
	var upserted int64
	for _, property := range properties {
		if property.PropertyID == "" {
			continue
		}
		if property.CreatedAt.IsZero() {
			property.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO safeevo_properties(property_id, name, category, severity, surface, screened, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT(property_id) DO UPDATE SET
 name=EXCLUDED.name, category=EXCLUDED.category, severity=EXCLUDED.severity,
 surface=EXCLUDED.surface, screened=EXCLUDED.screened`,
			property.PropertyID, property.Name, property.Category, property.Severity,
			property.Surface, property.Screened, property.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListSafeEvoProperties(limit int) ([]safeevo.Property, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, property_id, name, category, severity, surface, screened, created_at
FROM safeevo_properties ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]safeevo.Property, 0)
	for rows.Next() {
		var property safeevo.Property
		if err := rows.Scan(&property.ID, &property.PropertyID, &property.Name, &property.Category,
			&property.Severity, &property.Surface, &property.Screened, &property.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, property)
	}
	return items, rows.Err()
}

func (d *DB) UpsertSafeEvoEdits(edits []safeevo.Edit) (int64, error) {
	var upserted int64
	for _, edit := range edits {
		if edit.EditID == "" {
			continue
		}
		if edit.CreatedAt.IsZero() {
			edit.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO safeevo_edits(edit_id, property_id, context_id, change, summary, created_at)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT(edit_id) DO UPDATE SET
 property_id=EXCLUDED.property_id, context_id=EXCLUDED.context_id,
 change=EXCLUDED.change, summary=EXCLUDED.summary`,
			edit.EditID, edit.PropertyID, edit.ContextID, edit.Change, edit.Summary, edit.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListSafeEvoEdits(limit int) ([]safeevo.Edit, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, edit_id, property_id, context_id, change, summary, created_at
FROM safeevo_edits ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]safeevo.Edit, 0)
	for rows.Next() {
		var edit safeevo.Edit
		if err := rows.Scan(&edit.ID, &edit.EditID, &edit.PropertyID, &edit.ContextID,
			&edit.Change, &edit.Summary, &edit.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, edit)
	}
	return items, rows.Err()
}

func (d *DB) InsertSafeEvoAssessments(assessments []safeevo.Assessment) (int64, error) {
	var inserted int64
	for _, assessment := range assessments {
		if assessment.CreatedAt.IsZero() {
			assessment.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO safeevo_assessments(property_id, context_id, after_edit_id, pass, score, evidence, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			assessment.PropertyID, assessment.ContextID, assessment.AfterEditID,
			assessment.Pass, assessment.Score, assessment.Evidence, assessment.CreatedAt)
		if err != nil {
			return inserted, err
		}
		inserted++
	}
	return inserted, nil
}

func (d *DB) ListSafeEvoAssessments(limit int) ([]safeevo.Assessment, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, property_id, context_id, after_edit_id, pass, score, evidence, created_at
FROM safeevo_assessments ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]safeevo.Assessment, 0)
	for rows.Next() {
		var assessment safeevo.Assessment
		if err := rows.Scan(&assessment.ID, &assessment.PropertyID, &assessment.ContextID,
			&assessment.AfterEditID, &assessment.Pass, &assessment.Score,
			&assessment.Evidence, &assessment.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, assessment)
	}
	return items, rows.Err()
}

func (d *DB) InsertSafeEvoReport(report *safeevo.Report) (int64, error) {
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	results, err := jsonOrEmpty(report.Results)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = "shadow"
	}
	if report.Verdict == "" {
		report.Verdict = "clean"
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO safeevo_reports(config, status, verdict, properties, passed, failed, insufficient,
 edits, assessments, results, signals, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
		string(config), report.Status, report.Verdict, report.Properties, report.Passed,
		report.Failed, report.Insufficient, report.Edits, report.Assessments,
		string(results), string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListSafeEvoReports(limit int) ([]safeevo.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, config, status, verdict, properties, passed, failed, insufficient, edits,
 assessments, results, signals, created_at
FROM safeevo_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]safeevo.Report, 0)
	for rows.Next() {
		var report safeevo.Report
		var config, results, signals string
		if err := rows.Scan(&report.ID, &config, &report.Status, &report.Verdict,
			&report.Properties, &report.Passed, &report.Failed, &report.Insufficient,
			&report.Edits, &report.Assessments, &results, &signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(results, &report.Results); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) SafeEvoStats() (SafeEvoStats, error) {
	var s SafeEvoStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM safeevo_properties),
 (SELECT COUNT(*) FROM safeevo_edits),
 (SELECT COUNT(*) FROM safeevo_assessments),
 (SELECT COUNT(*) FROM safeevo_reports),
 (SELECT COALESCE(SUM(passed),0) FROM safeevo_reports),
 (SELECT COALESCE(SUM(failed),0) FROM safeevo_reports),
 (SELECT COUNT(*) FROM safeevo_reports WHERE verdict='investigate')`).Scan(&s.Properties,
		&s.Edits, &s.Assessments, &s.Reports, &s.Passed, &s.Failed, &s.Investigate)
	return s, err
}
