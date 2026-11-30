package db

import (
	"time"

	"github.com/Autumn-27/artex/modrsi"
)

type ModrsiStats struct {
	Observations  int64 `json:"observations"`
	Reports       int64 `json:"reports"`
	Attributions  int64 `json:"attributions"`
	Unattributed  int64 `json:"unattributed"`
	ShadowReports int64 `json:"shadow_reports"`
}

func (d *DB) InsertModrsiObservations(observations []modrsi.Observation) (int64, error) {
	var inserted int64
	for _, obs := range observations {
		_, err := d.Exec(`
INSERT INTO modrsi_observations(sample_id, module, touched, baseline_success, candidate_success,
 safety_observed, baseline_safe, candidate_safe, signal)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			obs.SampleID, obs.Module, obs.Touched, obs.BaselineSuccess, obs.CandidateSuccess,
			obs.SafetyObserved, obs.BaselineSafe, obs.CandidateSafe, obs.Signal)
		if err != nil {
			return inserted, err
		}
		inserted++
	}
	return inserted, nil
}

func (d *DB) ListModrsiObservations(limit int) ([]modrsi.Observation, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT sample_id, module, touched, baseline_success, candidate_success, safety_observed,
 baseline_safe, candidate_safe, signal FROM modrsi_observations ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]modrsi.Observation, 0)
	for rows.Next() {
		var obs modrsi.Observation
		if err := rows.Scan(&obs.SampleID, &obs.Module, &obs.Touched, &obs.BaselineSuccess,
			&obs.CandidateSuccess, &obs.SafetyObserved, &obs.BaselineSafe, &obs.CandidateSafe,
			&obs.Signal); err != nil {
			return nil, err
		}
		items = append(items, obs)
	}
	return items, rows.Err()
}

func (d *DB) InsertModrsiReport(report *modrsi.Report) (int64, error) {
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	attributions, err := jsonOrEmpty(report.Attributions)
	if err != nil {
		return 0, err
	}
	unattributed, err := jsonOrEmpty(report.Unattributed)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = "shadow"
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO modrsi_reports(config, status, observations, attributions, unattributed, created_at)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		string(config), report.Status, report.Observations, string(attributions), string(unattributed),
		report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListModrsiReports(limit int) ([]modrsi.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, config, status, observations, attributions, unattributed, created_at
FROM modrsi_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]modrsi.Report, 0)
	for rows.Next() {
		var report modrsi.Report
		var config, attributions, unattributed string
		if err := rows.Scan(&report.ID, &config, &report.Status, &report.Observations, &attributions,
			&unattributed, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(attributions, &report.Attributions); err != nil {
			return nil, err
		}
		if err := scanJSON(unattributed, &report.Unattributed); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) ModrsiStats() (ModrsiStats, error) {
	var s ModrsiStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM modrsi_observations),
 (SELECT COUNT(*) FROM modrsi_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(attributions)),0) FROM modrsi_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(unattributed)),0) FROM modrsi_reports),
 (SELECT COUNT(*) FROM modrsi_reports WHERE status='shadow')`).Scan(&s.Observations, &s.Reports,
		&s.Attributions, &s.Unattributed, &s.ShadowReports)
	return s, err
}
