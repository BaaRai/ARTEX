package db

import (
	"database/sql"
	"fmt"
	"time"
)

// VirtualPatchRun tracks one closed-loop virtual-patching workflow for a finding.
type VirtualPatchRun struct {
	ID                  int64                   `json:"id"`
	TaskID              int64                   `json:"task_id"`
	FindingID           int64                   `json:"finding_id"`
	Status              string                  `json:"status"`
	Round               int                     `json:"round"`
	MaxRounds           int                     `json:"max_rounds"`
	CorpusOperatorCount int                     `json:"corpus_operator_count"`
	CorpusCapturedCount int                     `json:"corpus_captured_count"`
	CorpusWarning       string                  `json:"corpus_warning,omitempty"`
	FinalRulesConf      string                  `json:"final_rules_conf,omitempty"`
	ErrorMessage        string                  `json:"error_message,omitempty"`
	TriggeredBy         string                  `json:"triggered_by,omitempty"`
	CreatedAt           time.Time               `json:"created_at"`
	CompletedAt         *time.Time              `json:"completed_at,omitempty"`
	Iterations          []VirtualPatchIteration `json:"iterations,omitempty"`
}

// VirtualPatchIteration records one synthesis -> shadow -> retest round.
type VirtualPatchIteration struct {
	ID                   int64     `json:"id"`
	RunID                int64     `json:"run_id"`
	Round                int       `json:"round"`
	RulesConf            string    `json:"rules_conf"`
	ShadowTested         int       `json:"shadow_tested"`
	ShadowFalsePositives int       `json:"shadow_false_positives"`
	ProofTested          int       `json:"proof_tested"`
	ProofBlocked         int       `json:"proof_blocked"`
	RetestVerdict        string    `json:"retest_verdict,omitempty"`
	BypassCount          int       `json:"bypass_count"`
	Notes                string    `json:"notes,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
}

// CreateVirtualPatchRun inserts a new running virtual-patch workflow.
func (d *DB) CreateVirtualPatchRun(r VirtualPatchRun) (*VirtualPatchRun, error) {
	if r.TaskID <= 0 || r.FindingID <= 0 {
		return nil, fmt.Errorf("task_id and finding_id are required")
	}
	if r.MaxRounds <= 0 {
		r.MaxRounds = 5
	}
	if r.Status == "" {
		r.Status = "running"
	}
	err := d.QueryRow(`INSERT INTO virtual_patch_runs(task_id, finding_id, status, round, max_rounds, corpus_operator_count, corpus_captured_count, corpus_warning, triggered_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING id, created_at`,
		r.TaskID, r.FindingID, r.Status, r.Round, r.MaxRounds, r.CorpusOperatorCount, r.CorpusCapturedCount, r.CorpusWarning, r.TriggeredBy).
		Scan(&r.ID, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// RecordVirtualPatchIteration persists one round's metrics and updates the run round counter.
func (d *DB) RecordVirtualPatchIteration(it VirtualPatchIteration) (*VirtualPatchIteration, error) {
	err := d.QueryRow(`INSERT INTO virtual_patch_iterations(run_id, round, rules_conf, shadow_tested, shadow_false_positives, proof_tested, proof_blocked, retest_verdict, bypass_count, notes)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (run_id, round) DO UPDATE SET
  rules_conf=EXCLUDED.rules_conf,
  shadow_tested=EXCLUDED.shadow_tested,
  shadow_false_positives=EXCLUDED.shadow_false_positives,
  proof_tested=EXCLUDED.proof_tested,
  proof_blocked=EXCLUDED.proof_blocked,
  retest_verdict=EXCLUDED.retest_verdict,
  bypass_count=EXCLUDED.bypass_count,
  notes=EXCLUDED.notes
RETURNING id, created_at`,
		it.RunID, it.Round, it.RulesConf, it.ShadowTested, it.ShadowFalsePositives, it.ProofTested, it.ProofBlocked, it.RetestVerdict, it.BypassCount, it.Notes).
		Scan(&it.ID, &it.CreatedAt)
	if err != nil {
		return nil, err
	}
	_, _ = d.Exec(`UPDATE virtual_patch_runs SET round=GREATEST(round,$2) WHERE id=$1`, it.RunID, it.Round)
	return &it, nil
}

// CompleteVirtualPatchRun marks a run terminal (verified, exhausted, failed, or cancelled).
func (d *DB) CompleteVirtualPatchRun(runID int64, status, finalRules, errMsg string) error {
	_, err := d.Exec(`UPDATE virtual_patch_runs
SET status=$2, final_rules_conf=$3, error_message=$4, completed_at=now()
WHERE id=$1`, runID, status, finalRules, errMsg)
	return err
}

// GetVirtualPatchRun loads a single run and all its iterations.
func (d *DB) GetVirtualPatchRun(runID int64) (*VirtualPatchRun, error) {
	var r VirtualPatchRun
	err := d.QueryRow(`SELECT id, task_id, finding_id, status, round, max_rounds,
  corpus_operator_count, corpus_captured_count, corpus_warning, final_rules_conf,
  error_message, triggered_by, created_at, completed_at
FROM virtual_patch_runs WHERE id=$1`, runID).Scan(
		&r.ID, &r.TaskID, &r.FindingID, &r.Status, &r.Round, &r.MaxRounds,
		&r.CorpusOperatorCount, &r.CorpusCapturedCount, &r.CorpusWarning, &r.FinalRulesConf,
		&r.ErrorMessage, &r.TriggeredBy, &r.CreatedAt, &r.CompletedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	iters, err := d.listVirtualPatchIterations(r.ID)
	if err != nil {
		return nil, err
	}
	r.Iterations = iters
	return &r, nil
}

// ListVirtualPatchRunsForFinding returns runs for a finding, newest first.
func (d *DB) ListVirtualPatchRunsForFinding(findingID int64, limit int) ([]VirtualPatchRun, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	rows, err := d.Query(`SELECT id, task_id, finding_id, status, round, max_rounds,
  corpus_operator_count, corpus_captured_count, corpus_warning, final_rules_conf,
  error_message, triggered_by, created_at, completed_at
FROM virtual_patch_runs WHERE finding_id=$1 ORDER BY id DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VirtualPatchRun, 0)
	for rows.Next() {
		var r VirtualPatchRun
		if err := rows.Scan(
			&r.ID, &r.TaskID, &r.FindingID, &r.Status, &r.Round, &r.MaxRounds,
			&r.CorpusOperatorCount, &r.CorpusCapturedCount, &r.CorpusWarning, &r.FinalRulesConf,
			&r.ErrorMessage, &r.TriggeredBy, &r.CreatedAt, &r.CompletedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		iters, err := d.listVirtualPatchIterations(out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Iterations = iters
	}
	return out, nil
}

func (d *DB) listVirtualPatchIterations(runID int64) ([]VirtualPatchIteration, error) {
	rows, err := d.Query(`SELECT id, run_id, round, rules_conf, shadow_tested, shadow_false_positives,
  proof_tested, proof_blocked, retest_verdict, bypass_count, notes, created_at
FROM virtual_patch_iterations WHERE run_id=$1 ORDER BY round ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VirtualPatchIteration, 0)
	for rows.Next() {
		var it VirtualPatchIteration
		if err := rows.Scan(
			&it.ID, &it.RunID, &it.Round, &it.RulesConf, &it.ShadowTested, &it.ShadowFalsePositives,
			&it.ProofTested, &it.ProofBlocked, &it.RetestVerdict, &it.BypassCount, &it.Notes, &it.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}
