package db

import (
	"time"

	"github.com/Autumn-27/artex/textgrad"
)

type TextGradStats struct {
	Variables int64 `json:"variables"`
	Feedback  int64 `json:"feedback"`
	Reports   int64 `json:"reports"`
	Gradients int64 `json:"gradients"`
	Patches   int64 `json:"patches"`
}

func (d *DB) UpsertTextGradVariables(variables []textgrad.Variable) (int64, error) {
	var upserted int64
	for _, variable := range variables {
		if variable.VariableID == "" {
			continue
		}
		depends, err := jsonOrEmpty(variable.DependsOn)
		if err != nil {
			return upserted, err
		}
		if variable.CreatedAt.IsZero() {
			variable.CreatedAt = time.Now().UTC()
		}
		_, err = d.Exec(`
INSERT INTO textgrad_variables(variable_id, kind, value, depends_on, created_at)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT(variable_id) DO UPDATE SET
 kind=EXCLUDED.kind, value=EXCLUDED.value, depends_on=EXCLUDED.depends_on`,
			variable.VariableID, variable.Kind, variable.Value, string(depends), variable.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListTextGradVariables(limit int) ([]textgrad.Variable, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, variable_id, kind, value, depends_on, created_at
FROM textgrad_variables ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]textgrad.Variable, 0)
	for rows.Next() {
		var variable textgrad.Variable
		var depends string
		if err := rows.Scan(&variable.ID, &variable.VariableID, &variable.Kind, &variable.Value,
			&depends, &variable.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(depends, &variable.DependsOn); err != nil {
			return nil, err
		}
		items = append(items, variable)
	}
	return items, rows.Err()
}

func (d *DB) UpsertTextGradFeedback(feedback []textgrad.Feedback) (int64, error) {
	var upserted int64
	for _, item := range feedback {
		if item.FeedbackID == "" {
			continue
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO textgrad_feedback(feedback_id, target, signal, severity, critique, evidence, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT(feedback_id) DO UPDATE SET
 target=EXCLUDED.target, signal=EXCLUDED.signal, severity=EXCLUDED.severity,
 critique=EXCLUDED.critique, evidence=EXCLUDED.evidence`,
			item.FeedbackID, item.Target, item.Signal, item.Severity, item.Critique,
			item.Evidence, item.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListTextGradFeedback(limit int) ([]textgrad.Feedback, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, feedback_id, target, signal, severity, critique, evidence, created_at
FROM textgrad_feedback ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]textgrad.Feedback, 0)
	for rows.Next() {
		var item textgrad.Feedback
		if err := rows.Scan(&item.ID, &item.FeedbackID, &item.Target, &item.Signal,
			&item.Severity, &item.Critique, &item.Evidence, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) InsertTextGradReport(report *textgrad.Report) (int64, error) {
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	gradients, err := jsonOrEmpty(report.Gradients)
	if err != nil {
		return 0, err
	}
	patches, err := jsonOrEmpty(report.Patches)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = textgrad.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = "clean"
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO textgrad_reports(config, status, verdict, variables, feedbacks, gradients, patches, signals, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		string(config), report.Status, report.Verdict, report.Variables, report.Feedbacks,
		string(gradients), string(patches), string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListTextGradReports(limit int) ([]textgrad.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, config, status, verdict, variables, feedbacks, gradients, patches, signals, created_at
FROM textgrad_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]textgrad.Report, 0)
	for rows.Next() {
		var report textgrad.Report
		var config, gradients, patches, signals string
		if err := rows.Scan(&report.ID, &config, &report.Status, &report.Verdict,
			&report.Variables, &report.Feedbacks, &gradients, &patches, &signals,
			&report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(gradients, &report.Gradients); err != nil {
			return nil, err
		}
		if err := scanJSON(patches, &report.Patches); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) TextGradStats() (TextGradStats, error) {
	var s TextGradStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM textgrad_variables),
 (SELECT COUNT(*) FROM textgrad_feedback),
 (SELECT COUNT(*) FROM textgrad_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(gradients)),0) FROM textgrad_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(patches)),0) FROM textgrad_reports)`).Scan(&s.Variables,
		&s.Feedback, &s.Reports, &s.Gradients, &s.Patches)
	return s, err
}
