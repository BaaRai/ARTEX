package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type BountyTask struct {
	TaskID         int64           `json:"task_id"`
	Provider       string          `json:"provider"`
	ProgramID      string          `json:"program_id"`
	ProgramName    string          `json:"program_name"`
	ProgramURL     string          `json:"program_url"`
	ApprovedHost   string          `json:"approved_host"`
	RewardCurrency string          `json:"reward_currency"`
	RewardMinCents int64           `json:"reward_min_cents"`
	RewardMaxCents int64           `json:"reward_max_cents"`
	ScopeHash      string          `json:"scope_hash"`
	ScopeSnapshot  json.RawMessage `json:"scope_snapshot"`
	PolicySnapshot string          `json:"policy_snapshot"`
	ApprovedAt     time.Time       `json:"approved_at"`
}

var ErrBountyTargetGateRequired = errors.New("the target gate is mandatory for bounty tasks")

func (d *DB) SaveBountyTask(ctx context.Context, row BountyTask) error {
	row.Provider = strings.TrimSpace(strings.ToLower(row.Provider))
	row.ProgramID = strings.TrimSpace(row.ProgramID)
	row.ProgramName = strings.TrimSpace(row.ProgramName)
	row.ProgramURL = strings.TrimSpace(row.ProgramURL)
	row.ApprovedHost = strings.TrimSpace(strings.ToLower(row.ApprovedHost))
	row.ScopeHash = strings.TrimSpace(row.ScopeHash)
	if row.TaskID <= 0 || (row.Provider != "hackerone" && row.Provider != "bugcrowd") || row.ProgramID == "" || row.ProgramName == "" || row.ScopeHash == "" || row.ApprovedHost == "" || len(row.PolicySnapshot) > 64<<10 || row.RewardMinCents < 0 || row.RewardMaxCents < 0 {
		return errors.New("invalid bounty task record")
	}
	if len(row.ScopeSnapshot) == 0 || !json.Valid(row.ScopeSnapshot) || len(row.ScopeSnapshot) > 256<<10 {
		return errors.New("invalid bounty scope snapshot")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var targetGate bool
	if err := tx.QueryRowContext(ctx, `SELECT target_gate FROM tasks WHERE id=$1 FOR UPDATE`, row.TaskID).Scan(&targetGate); err != nil {
		return err
	}
	if !targetGate {
		return ErrBountyTargetGateRequired
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO bounty_research_tasks(task_id,provider,program_id,program_name,program_url,reward_currency,reward_min_cents,reward_max_cents,scope_hash,scope_snapshot,policy_snapshot,approved_host)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, row.TaskID, row.Provider, row.ProgramID, row.ProgramName, row.ProgramURL, row.RewardCurrency, row.RewardMinCents, row.RewardMaxCents, row.ScopeHash, string(row.ScopeSnapshot), row.PolicySnapshot, row.ApprovedHost); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) BountyTask(ctx context.Context, taskID int64) (*BountyTask, error) {
	var row BountyTask
	err := d.QueryRowContext(ctx, `SELECT task_id,provider,program_id,program_name,program_url,reward_currency,reward_min_cents,reward_max_cents,scope_hash,scope_snapshot,policy_snapshot,approved_at,approved_host
FROM bounty_research_tasks WHERE task_id=$1`, taskID).Scan(&row.TaskID, &row.Provider, &row.ProgramID, &row.ProgramName, &row.ProgramURL, &row.RewardCurrency, &row.RewardMinCents, &row.RewardMaxCents, &row.ScopeHash, &row.ScopeSnapshot, &row.PolicySnapshot, &row.ApprovedAt, &row.ApprovedHost)
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// ApprovedBountyHost reads only the network-gate metadata, avoiding loading
// policy and scope snapshots on every intercepted target.
func (d *DB) ApprovedBountyHost(ctx context.Context, taskID int64) (string, bool, error) {
	var host string
	err := d.QueryRowContext(ctx, `SELECT approved_host FROM bounty_research_tasks WHERE task_id=$1`, taskID).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return host, true, nil
}

func (d *DB) IsBountyTask(ctx context.Context, taskID int64) (bool, error) {
	var found bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bounty_research_tasks WHERE task_id=$1)`, taskID).Scan(&found)
	return found, err
}

func (d *DB) ActiveBountyTaskCount(ctx context.Context, excludeTaskID int64) (int, error) {
	var count int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM bounty_research_tasks b JOIN tasks t ON t.id=b.task_id
WHERE t.deleted_at IS NULL AND t.status IN ('created','running') AND NOT t.paused AND NOT t.queued AND t.id<>$1`, excludeTaskID).Scan(&count)
	return count, err
}

func (d *DB) BountyTaskCount(ctx context.Context) (int, error) {
	var count int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM bounty_research_tasks b JOIN tasks t ON t.id=b.task_id
WHERE t.deleted_at IS NULL AND t.status='running' AND NOT t.paused`).Scan(&count)
	return count, err
}
