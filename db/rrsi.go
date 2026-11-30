package db

import (
	"time"

	"github.com/Autumn-27/artex/rrsi"
)

type RRSIBudgetRun struct {
	ID            int64     `json:"id"`
	Rounds        int       `json:"rounds"`
	Schedule      []int     `json:"schedule"`
	TotalSelected int       `json:"total_selected"`
	TotalRejected int       `json:"total_rejected"`
	CreatedAt     time.Time `json:"created_at"`
}

type RRSIStats struct {
	Rounds     int64 `json:"rounds"`
	BudgetRuns int64 `json:"budget_runs"`
	Selected   int64 `json:"selected"`
	Rejected   int64 `json:"rejected"`
	Shadow     int64 `json:"shadow"`
}

func (d *DB) InsertRRSIRound(r *rrsi.RoundResult) (int64, error) {
	config, err := jsonOrEmpty(r.Config)
	if err != nil {
		return 0, err
	}
	selected, err := jsonOrEmpty(r.Selected)
	if err != nil {
		return 0, err
	}
	rejected, err := jsonOrEmpty(r.Rejected)
	if err != nil {
		return 0, err
	}
	critiques, err := jsonOrEmpty(r.Critiques)
	if err != nil {
		return 0, err
	}
	regularization, err := jsonOrEmpty(r.Regularization)
	if err != nil {
		return 0, err
	}
	if r.Status == "" {
		r.Status = "shadow"
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO rrsi_rounds(round, config, budget, budget_used, selected, rejected, critiques,
 regularization, status, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
		r.Round, string(config), r.Budget, r.BudgetUsed, string(selected), string(rejected),
		string(critiques), string(regularization), r.Status, r.CreatedAt).Scan(&id)
	return id, err
}

func (d *DB) ListRRSIRounds(limit int) ([]rrsi.RoundResult, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, round, config, budget, budget_used, selected, rejected, critiques, regularization,
 status, created_at FROM rrsi_rounds ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]rrsi.RoundResult, 0)
	for rows.Next() {
		var r rrsi.RoundResult
		var config, selected, rejected, critiques, regularization string
		if err := rows.Scan(&r.ID, &r.Round, &config, &r.Budget, &r.BudgetUsed, &selected, &rejected,
			&critiques, &regularization, &r.Status, &r.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(config, &r.Config); err != nil {
			return nil, err
		}
		if err := scanJSON(selected, &r.Selected); err != nil {
			return nil, err
		}
		if err := scanJSON(rejected, &r.Rejected); err != nil {
			return nil, err
		}
		if err := scanJSON(critiques, &r.Critiques); err != nil {
			return nil, err
		}
		if err := scanJSON(regularization, &r.Regularization); err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	return items, rows.Err()
}

func (d *DB) InsertRRSIBudgetRun(rounds int, schedule []int, totalSelected, totalRejected int) (int64, error) {
	encoded, err := jsonOrEmpty(schedule)
	if err != nil {
		return 0, err
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO rrsi_budget_runs(rounds, schedule, total_selected, total_rejected)
VALUES ($1,$2,$3,$4) RETURNING id`, rounds, string(encoded), totalSelected, totalRejected).Scan(&id)
	return id, err
}

func (d *DB) ListRRSIBudgetRuns(limit int) ([]RRSIBudgetRun, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, rounds, schedule, total_selected, total_rejected, created_at
FROM rrsi_budget_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]RRSIBudgetRun, 0)
	for rows.Next() {
		var r RRSIBudgetRun
		var schedule string
		if err := rows.Scan(&r.ID, &r.Rounds, &schedule, &r.TotalSelected, &r.TotalRejected, &r.CreatedAt); err != nil {
			return nil, err
		}
		if err := scanJSON(schedule, &r.Schedule); err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	return items, rows.Err()
}

func (d *DB) RRSIStats() (RRSIStats, error) {
	var s RRSIStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM rrsi_rounds),
 (SELECT COUNT(*) FROM rrsi_budget_runs),
 (SELECT COALESCE(SUM(budget_used),0) FROM rrsi_rounds),
 (SELECT COALESCE(SUM(jsonb_array_length(rejected)),0) FROM rrsi_rounds),
 (SELECT COUNT(*) FROM rrsi_rounds WHERE status='shadow')`).Scan(&s.Rounds, &s.BudgetRuns, &s.Selected, &s.Rejected, &s.Shadow)
	return s, err
}
