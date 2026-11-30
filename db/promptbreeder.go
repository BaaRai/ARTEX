package db

import (
	"time"

	"github.com/Autumn-27/artex/promptbreeder"
)

type PromptBreederStats struct {
	Individuals int64 `json:"individuals"`
	Reports     int64 `json:"reports"`
	Offspring   int64 `json:"offspring"`
}

func (d *DB) UpsertPromptBreederIndividuals(individuals []promptbreeder.Individual, runID string) (int64, error) {
	if runID == "" {
		runID = "promptbreeder-report"
	}
	var upserted int64
	for _, item := range individuals {
		if item.ID == "" {
			continue
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = time.Now().UTC()
		}
		_, err := d.Exec(`
INSERT INTO promptbreeder_individuals(run_id,individual_id,kind,text,score,generation,source,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(individual_id) DO UPDATE SET
 run_id=EXCLUDED.run_id, kind=EXCLUDED.kind, text=EXCLUDED.text, score=EXCLUDED.score,
 generation=EXCLUDED.generation, source=EXCLUDED.source`,
			runID, item.ID, item.Kind, item.Text, item.Score, item.Generation,
			item.Source, item.CreatedAt)
		if err != nil {
			return upserted, err
		}
		upserted++
	}
	return upserted, nil
}

func (d *DB) ListPromptBreederIndividuals(limit int) ([]promptbreeder.Individual, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id,individual_id,kind,text,score,generation,source,created_at
FROM promptbreeder_individuals ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]promptbreeder.Individual, 0)
	for rows.Next() {
		var item promptbreeder.Individual
		var dbID int64
		if err := rows.Scan(&dbID, &item.ID, &item.Kind, &item.Text, &item.Score,
			&item.Generation, &item.Source, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) InsertPromptBreederReport(report *promptbreeder.Report) (int64, error) {
	if report.RunID == "" {
		report.RunID = "promptbreeder-report"
	}
	config, err := jsonOrEmpty(report.Config)
	if err != nil {
		return 0, err
	}
	offspring, err := jsonOrEmpty(report.Offspring)
	if err != nil {
		return 0, err
	}
	individuals, err := jsonOrEmpty(report.Individuals)
	if err != nil {
		return 0, err
	}
	signals, err := jsonOrEmpty(report.Signals)
	if err != nil {
		return 0, err
	}
	if report.Status == "" {
		report.Status = promptbreeder.StatusShadow
	}
	if report.Verdict == "" {
		report.Verdict = promptbreeder.VerdictInsufficient
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO promptbreeder_reports(run_id,task,objective,config,status,verdict,best_task_id,
 best_task_score,best_mutation_id,best_mutation_score,last_task_gain,last_mutation_gain,
 breeding_prompt,offspring,individuals,signals,created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id`,
		report.RunID, report.Task, report.Objective, string(config), report.Status,
		report.Verdict, report.BestTaskID, report.BestTaskScore, report.BestMutationID,
		report.BestMutationScore, report.LastTaskGain, report.LastMutationGain,
		report.BreedingPrompt, string(offspring), string(individuals), string(signals),
		report.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListPromptBreederReports(limit int) ([]promptbreeder.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id,run_id,task,objective,config,status,verdict,best_task_id,best_task_score,
 best_mutation_id,best_mutation_score,last_task_gain,last_mutation_gain,breeding_prompt,
 offspring,individuals,signals,created_at
FROM promptbreeder_reports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]promptbreeder.Report, 0)
	for rows.Next() {
		var report promptbreeder.Report
		var config, offspring, individuals, signals string
		if err := rows.Scan(&report.ID, &report.RunID, &report.Task, &report.Objective,
			&config, &report.Status, &report.Verdict, &report.BestTaskID,
			&report.BestTaskScore, &report.BestMutationID, &report.BestMutationScore,
			&report.LastTaskGain, &report.LastMutationGain, &report.BreedingPrompt,
			&offspring, &individuals, &signals, &report.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &report.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(offspring, &report.Offspring); err != nil {
			return nil, err
		}
		if err := scanJSON(individuals, &report.Individuals); err != nil {
			return nil, err
		}
		if err := scanJSON(signals, &report.Signals); err != nil {
			return nil, err
		}
		items = append(items, report)
	}
	return items, rows.Err()
}

func (d *DB) PromptBreederStats() (PromptBreederStats, error) {
	var s PromptBreederStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM promptbreeder_individuals),
 (SELECT COUNT(*) FROM promptbreeder_reports),
 (SELECT COALESCE(SUM(jsonb_array_length(offspring)),0) FROM promptbreeder_reports)`).Scan(&s.Individuals,
		&s.Reports, &s.Offspring)
	return s, err
}
