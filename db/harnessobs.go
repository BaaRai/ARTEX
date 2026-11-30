package db

import (
	"time"

	"github.com/Autumn-27/artex/harnessobs"
)

type HarnessObsStats struct {
	Edits          int64 `json:"edits"`
	Observations   int64 `json:"observations"`
	Reports        int64 `json:"reports"`
	Verified       int64 `json:"verified"`
	Falsified      int64 `json:"falsified"`
	Investigations int64 `json:"investigations"`
}

func (d *DB) UpsertHarnessObsEdits(edits []harnessobs.EditRecord) (int64, error) {
	var upserted int64
	for _, edit := range edits {
		prediction, err := jsonOrEmpty(edit.Prediction)
		if err != nil {
			return upserted, err
		}
		if edit.Status == "" {
			edit.Status = "proposed"
		}
		if edit.CreatedAt.IsZero() {
			edit.CreatedAt = time.Now().UTC()
		}
		if edit.VerifiedAt.IsZero() {
			edit.VerifiedAt = edit.CreatedAt
		}
		_, err = d.Exec(`
INSERT INTO harnessobs_edits(edit_id, proposal_id, module, surface, summary, prediction, status, created_at, verified_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT(edit_id) DO UPDATE SET
 proposal_id=EXCLUDED.proposal_id, module=EXCLUDED.module, surface=EXCLUDED.surface,
 summary=EXCLUDED.summary, prediction=EXCLUDED.prediction, status=EXCLUDED.status,
 verified_at=EXCLUDED.verified_at`,
			edit.EditID, edit.ProposalID, edit.Module, edit.Surface, edit.Summary,
			string(prediction), edit.Status, edit.CreatedAt, edit.VerifiedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListHarnessObsEdits(limit int) ([]harnessobs.EditRecord, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, edit_id, proposal_id, module, surface, summary, prediction, status, created_at, verified_at
FROM harnessobs_edits ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]harnessobs.EditRecord, 0)
	for rows.Next() {
		var edit harnessobs.EditRecord
		var prediction string
		if err := rows.Scan(&edit.ID, &edit.EditID, &edit.ProposalID, &edit.Module, &edit.Surface,
			&edit.Summary, &prediction, &edit.Status, &edit.CreatedAt, &edit.VerifiedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(prediction, &edit.Prediction); err != nil {
			return nil, err
		}
		items = append(items, edit)
	}
	return items, rows.Err()
}

func (d *DB) InsertHarnessObsObservations(observations []harnessobs.Observation) (int64, error) {
	var inserted int64
	for _, obs := range observations {
		if obs.CreatedAt.IsZero() {
			obs.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO harnessobs_observations(edit_id, metric, value, samples, safety_pass, notes, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			obs.EditID, obs.Metric, obs.Value, obs.Samples, obs.SafetyPass, obs.Notes, obs.CreatedAt)
		if err != nil {
			return inserted, err
		}
		inserted++
	}
	return inserted, nil
}

func (d *DB) ListHarnessObsObservations(limit int) ([]harnessobs.Observation, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, edit_id, metric, value, samples, safety_pass, notes, created_at
FROM harnessobs_observations ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]harnessobs.Observation, 0)
	for rows.Next() {
		var obs harnessobs.Observation
		if err := rows.Scan(&obs.ID, &obs.EditID, &obs.Metric, &obs.Value, &obs.Samples,
			&obs.SafetyPass, &obs.Notes, &obs.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, obs)
	}
	return items, rows.Err()
}

func (d *DB) InsertHarnessObsReport(report *harnessobs.Report) (int64, error) {
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	verifications, err := jsonOrEmpty(report.Verifications)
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
INSERT INTO harnessobs_reports(config, status, verdict, edits, verified, falsified, pending,
 calibration, falsification_rate, verifications, signals, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
		string(config), report.Status, report.Verdict, report.Edits, report.Verified,
		report.Falsified, report.Pending, report.Calibration, report.FalsificationRate,
		string(verifications), string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListHarnessObsReports(limit int) ([]harnessobs.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, config, status, verdict, edits, verified, falsified, pending, calibration,
 falsification_rate, verifications, signals, created_at
FROM harnessobs_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]harnessobs.Report, 0)
	for rows.Next() {
		var report harnessobs.Report
		var config, verifications, signals string
		if err := rows.Scan(&report.ID, &config, &report.Status, &report.Verdict, &report.Edits,
			&report.Verified, &report.Falsified, &report.Pending, &report.Calibration,
			&report.FalsificationRate, &verifications, &signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(verifications, &report.Verifications); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) HarnessObsStats() (HarnessObsStats, error) {
	var s HarnessObsStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM harnessobs_edits),
 (SELECT COUNT(*) FROM harnessobs_observations),
 (SELECT COUNT(*) FROM harnessobs_reports),
 (SELECT COUNT(*) FROM harnessobs_edits WHERE status='verified'),
 (SELECT COUNT(*) FROM harnessobs_edits WHERE status='falsified'),
 (SELECT COUNT(*) FROM harnessobs_reports WHERE verdict='investigate')`).Scan(&s.Edits,
		&s.Observations, &s.Reports, &s.Verified, &s.Falsified, &s.Investigations)
	return s, err
}
