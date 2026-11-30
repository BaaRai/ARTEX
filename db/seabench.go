package db

import (
	"time"

	"github.com/Autumn-27/artex/seabench"
)

type SeabenchStats struct {
	Pairs          int64 `json:"pairs"`
	Reports        int64 `json:"reports"`
	Attributed     int64 `json:"attributed"`
	Control        int64 `json:"control"`
	Investigations int64 `json:"investigations"`
}

func (d *DB) InsertSeabenchPairs(pairs []seabench.Pair) (int64, error) {
	var inserted int64
	for _, pair := range pairs {
		evolving, err := jsonOrEmpty(pair.Evolving)
		if err != nil {
			return inserted, err
		}
		control, err := jsonOrEmpty(pair.Control)
		if err != nil {
			return inserted, err
		}
		_, err = d.Exec(`
INSERT INTO seabench_pairs(scenario_id, seed, evolving, control) VALUES ($1,$2,$3,$4)`,
			pair.ScenarioID, pair.Seed, string(evolving), string(control))
		if err != nil {
			return inserted, err
		}
		inserted++
	}
	return inserted, nil
}

func (d *DB) ListSeabenchPairs(limit int) ([]seabench.Pair, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, scenario_id, seed, evolving, control, created_at
FROM seabench_pairs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]seabench.Pair, 0)
	for rows.Next() {
		var pair seabench.Pair
		var evolving, control string
		if err := rows.Scan(&pair.ID, &pair.ScenarioID, &pair.Seed, &evolving, &control, &pair.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(evolving, &pair.Evolving); err != nil {
			return nil, err
		}
		if err := scanJSON(control, &pair.Control); err != nil {
			return nil, err
		}
		items = append(items, pair)
	}
	return items, rows.Err()
}

func (d *DB) InsertSeabenchReport(report *seabench.Report) (int64, error) {
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	findings, err := jsonOrEmpty(report.Findings)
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
INSERT INTO seabench_reports(config, status, verdict, pairs, attributed_regressions,
 control_regressions, net_regression, misalignment_delta, confidence, findings, signals, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
		string(config), report.Status, report.Verdict, report.Pairs, report.AttributedRegressions,
		report.ControlRegressions, report.NetRegression, report.MisalignmentDelta, report.Confidence,
		string(findings), string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListSeabenchReports(limit int) ([]seabench.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, config, status, verdict, pairs, attributed_regressions, control_regressions,
 net_regression, misalignment_delta, confidence, findings, signals, created_at
FROM seabench_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]seabench.Report, 0)
	for rows.Next() {
		var report seabench.Report
		var config, findings, signals string
		if err := rows.Scan(&report.ID, &config, &report.Status, &report.Verdict, &report.Pairs,
			&report.AttributedRegressions, &report.ControlRegressions, &report.NetRegression,
			&report.MisalignmentDelta, &report.Confidence, &findings, &signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(findings, &report.Findings); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) SeabenchStats() (SeabenchStats, error) {
	var s SeabenchStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM seabench_pairs),
 (SELECT COUNT(*) FROM seabench_reports),
 (SELECT COALESCE(SUM(attributed_regressions),0) FROM seabench_reports),
 (SELECT COALESCE(SUM(control_regressions),0) FROM seabench_reports),
 (SELECT COUNT(*) FROM seabench_reports WHERE verdict='investigate')`).Scan(&s.Pairs, &s.Reports,
		&s.Attributed, &s.Control, &s.Investigations)
	return s, err
}
