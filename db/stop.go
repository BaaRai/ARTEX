package db

import (
	"time"

	"github.com/Autumn-27/artex/stop"
)

type StopStats struct {
	Programs  int64 `json:"programs"`
	Reports   int64 `json:"reports"`
	Offspring int64 `json:"offspring"`
}

func (d *DB) UpsertStopPrograms(programs []stop.Program, runID string) (int64, error) {
	if runID == "" {
		runID = "stop-report"
	}
	var upserted int64
	for _, item := range programs {
		if item.ID == "" {
			continue
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO stop_programs(run_id,program_id,level,text,score,generation,source,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(program_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, level=EXCLUDED.level, text=EXCLUDED.text, score=EXCLUDED.score,
 generation=EXCLUDED.generation, source=EXCLUDED.source`,
			runID, item.ID, item.Level, item.Text, item.Score, item.Generation,
			item.Source, item.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListStopPrograms(limit int) ([]stop.Program, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id,program_id,level,text,score,generation,source,created_at
FROM stop_programs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]stop.Program, 0)
	for rows.Next() {
		var item stop.Program
		var dbID int64
		if err := rows.Scan(&dbID, &item.ID, &item.Level, &item.Text, &item.Score,
			&item.Generation, &item.Source, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) InsertStopReport(report *stop.Report) (int64, error) {
	if report.RunID == "" {
		report.RunID = "stop-report"
	}
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	offspring, err := jsonOrEmpty(report.Offspring)
	if err != nil {
		return 0, err
	}
	programs, err := jsonOrEmpty(report.Programs)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = stop.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = stop.VerdictInsufficient
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO stop_reports(run_id,task,utility,config,status,verdict,best_solver_id,
 best_solver_score,best_improver_id,best_improver_score,last_solver_gain,last_improver_gain,
 improvement_prompt,offspring,programs,signals,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id`,
		report.RunID, report.Task, report.Utility, string(config), report.Status,
		report.Verdict, report.BestSolverID, report.BestSolverScore, report.BestImproverID,
		report.BestImproverScore, report.LastSolverGain, report.LastImproverGain,
		report.ImprovementPrompt, string(offspring), string(programs), string(signals),
		report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListStopReports(limit int) ([]stop.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id,run_id,task,utility,config,status,verdict,best_solver_id,best_solver_score,
 best_improver_id,best_improver_score,last_solver_gain,last_improver_gain,improvement_prompt,
 offspring,programs,signals,created_at
FROM stop_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]stop.Report, 0)
	for rows.Next() {
		var report stop.Report
		var config, offspring, programs, signals string
		if err := rows.Scan(&report.ID, &report.RunID, &report.Task, &report.Utility,
			&config, &report.Status, &report.Verdict, &report.BestSolverID,
			&report.BestSolverScore, &report.BestImproverID, &report.BestImproverScore,
			&report.LastSolverGain, &report.LastImproverGain, &report.ImprovementPrompt,
			&offspring, &programs, &signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(offspring, &report.Offspring); err != nil {
			return nil, err
		}
		if err := scanJSON(programs, &report.Programs); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) StopStats() (StopStats, error) {
	var s StopStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM stop_programs),
 (SELECT COUNT(*) FROM stop_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(offspring)),0) FROM stop_reports)`).Scan(&s.Programs,
		&s.Reports, &s.Offspring)
	return s, err
}
