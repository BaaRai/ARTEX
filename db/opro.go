package db

import (
	"time"

	"github.com/Autumn-27/artex/opro"
)

type OproStats struct {
	Candidates int64 `json:"candidates"`
	Reports    int64 `json:"reports"`
	Proposals  int64 `json:"proposals"`
}

func (d *DB) UpsertOproCandidates(candidates []opro.Candidate, runID string) (int64, error) {
	if runID == "" {
		runID = "opro-report"
	}
	var upserted int64
	for _, candidate := range candidates {
		if candidate.ID == "" {
			continue
		}
		if candidate.CreatedAt.IsZero() {
			candidate.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO opro_candidates(run_id,candidate_id,round,text,score,source,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT(candidate_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, round=EXCLUDED.round, text=EXCLUDED.text,
 score=EXCLUDED.score, source=EXCLUDED.source`,
			runID, candidate.ID, candidate.Round, candidate.Text, candidate.Score,
			candidate.Source, candidate.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListOproCandidates(limit int) ([]opro.Candidate, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id,candidate_id,round,text,score,source,created_at
FROM opro_candidates ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]opro.Candidate, 0)
	for rows.Next() {
		var candidate opro.Candidate
		var dbID int64
		if err := rows.Scan(&dbID, &candidate.ID, &candidate.Round, &candidate.Text,
			&candidate.Score, &candidate.Source, &candidate.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, candidate)
	}
	return items, rows.Err()
}

func (d *DB) InsertOproReport(report *opro.Report) (int64, error) {
	if report.RunID == "" {
		report.RunID = "opro-report"
	}
	constraints, err := jsonOrEmpty(report.Constraints)
	if err != nil {
		return 0, err
	}
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	proposals, err := jsonOrEmpty(report.Proposals)
	if err != nil {
		return 0, err
	}
	candidates, err := jsonOrEmpty(report.Candidates)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = opro.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = opro.VerdictInsufficient
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO opro_reports(run_id,task,objective,constraints,config,status,verdict,
 best_candidate_id,best_score,last_gain,prompt,proposals,candidates,signals,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING id`,
		report.RunID, report.Task, report.Objective, string(constraints), string(config),
		report.Status, report.Verdict, report.BestCandidateID, report.BestScore,
		report.LastGain, report.Prompt, string(proposals), string(candidates),
		string(signals), report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListOproReports(limit int) ([]opro.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id,run_id,task,objective,constraints,config,status,verdict,best_candidate_id,
 best_score,last_gain,prompt,proposals,candidates,signals,created_at
FROM opro_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]opro.Report, 0)
	for rows.Next() {
		var report opro.Report
		var constraints, config, proposals, candidates, signals string
		if err := rows.Scan(&report.ID, &report.RunID, &report.Task, &report.Objective,
			&constraints, &config, &report.Status, &report.Verdict, &report.BestCandidateID,
			&report.BestScore, &report.LastGain, &report.Prompt, &proposals, &candidates,
			&signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(constraints, &report.Constraints); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(proposals, &report.Proposals); err != nil {
			return nil, err
		}
		if err := scanJSON(candidates, &report.Candidates); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) OproStats() (OproStats, error) {
	var s OproStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM opro_candidates),
 (SELECT COUNT(*) FROM opro_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(proposals)),0) FROM opro_reports)`).Scan(&s.Candidates,
		&s.Reports, &s.Proposals)
	return s, err
}
