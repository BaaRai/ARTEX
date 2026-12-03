package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const bountyAutomationAdmissionLock int64 = 7337741033

// WithBountyAutomationAdmissionLock serializes reservations across server
// processes. Callers must complete all provider I/O before entering fn.
func (d *DB) WithBountyAutomationAdmissionLock(ctx context.Context, fn func() error) (err error) {
	conn, err := d.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, bountyAutomationAdmissionLock); err != nil {
		return err
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, bountyAutomationAdmissionLock); unlockErr != nil && err == nil {
			err = unlockErr
		}
	}()
	return fn()
}

type BountyTask struct {
	TaskID              int64           `json:"task_id"`
	Provider            string          `json:"provider"`
	ProgramID           string          `json:"program_id"`
	ProgramName         string          `json:"program_name"`
	ProgramURL          string          `json:"program_url"`
	ApprovedHost        string          `json:"approved_host"`
	RewardCurrency      string          `json:"reward_currency"`
	RewardMinCents      int64           `json:"reward_min_cents"`
	RewardMaxCents      int64           `json:"reward_max_cents"`
	ScopeHash           string          `json:"scope_hash"`
	ScopeSnapshot       json.RawMessage `json:"scope_snapshot"`
	PolicySnapshot      string          `json:"policy_snapshot"`
	ApprovedAt          time.Time       `json:"approved_at"`
	AuthorizationSource string          `json:"authorization_source"`
}

// BountyAutomationCandidate is the redacted, durable state for a discovered
// program. Details contains only the provider's scope/policy snapshot used for
// revalidation; credentials are never stored in this table.
type BountyAutomationCandidate struct {
	Provider  string          `json:"provider"`
	ProgramID string          `json:"program_id"`
	Name      string          `json:"name"`
	URL       string          `json:"url"`
	Status    string          `json:"status"`
	Reason    string          `json:"reason"`
	ScopeHash string          `json:"scope_hash"`
	Target    string          `json:"target,omitempty"`
	Details   json.RawMessage `json:"-"`
	TaskID    *int64          `json:"task_id,omitempty"`
	UpdatedAt time.Time       `json:"updated_at"`
}

func (d *DB) UpsertBountyAutomationCandidates(ctx context.Context, rows []BountyAutomationCandidate) error {
	for _, row := range rows {
		row.Provider = strings.ToLower(strings.TrimSpace(row.Provider))
		row.ProgramID = strings.TrimSpace(row.ProgramID)
		row.Name = strings.TrimSpace(row.Name)
		row.URL = strings.TrimSpace(row.URL)
		if (row.Provider != "hackerone" && row.Provider != "bugcrowd") || row.ProgramID == "" || len(row.ProgramID) > 256 || len(row.Name) > 1024 || len(row.URL) > 2048 {
			continue
		}
		_, err := d.ExecContext(ctx, `INSERT INTO bounty_automation_queue(provider,program_id,program_name,program_url,status)
VALUES($1,$2,$3,$4,'pending') ON CONFLICT(provider,program_id) DO UPDATE SET
program_name=EXCLUDED.program_name, program_url=EXCLUDED.program_url,
status=CASE WHEN bounty_automation_queue.status IN ('completed','running','starting','needs_review','skipped') THEN bounty_automation_queue.status ELSE 'pending' END,
updated_at=now()`, row.Provider, row.ProgramID, row.Name, row.URL)
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) ListBountyAutomationCandidates(ctx context.Context, limit int) ([]BountyAutomationCandidate, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `SELECT provider,program_id,program_name,program_url,status,reason,scope_hash,target,task_id,updated_at
FROM bounty_automation_queue ORDER BY discovered_at ASC, provider ASC, program_id ASC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BountyAutomationCandidate, 0)
	for rows.Next() {
		var row BountyAutomationCandidate
		if err := rows.Scan(&row.Provider, &row.ProgramID, &row.Name, &row.URL, &row.Status, &row.Reason, &row.ScopeHash, &row.Target, &row.TaskID, &row.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (d *DB) PendingBountyAutomationCandidates(ctx context.Context, limit int) ([]BountyAutomationCandidate, error) {
	rows, err := d.QueryContext(ctx, `SELECT provider,program_id,program_name,program_url,status,reason,scope_hash,target,details,task_id,updated_at
FROM bounty_automation_queue WHERE status IN ('pending','ready') ORDER BY discovered_at,provider,program_id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BountyAutomationCandidate, 0)
	for rows.Next() {
		var row BountyAutomationCandidate
		if err := rows.Scan(&row.Provider, &row.ProgramID, &row.Name, &row.URL, &row.Status, &row.Reason, &row.ScopeHash, &row.Target, &row.Details, &row.TaskID, &row.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (d *DB) UpdateBountyAutomationCandidate(ctx context.Context, row BountyAutomationCandidate) error {
	if len(row.Details) == 0 {
		row.Details = json.RawMessage(`{}`)
	}
	if !json.Valid(row.Details) || len(row.Details) > 256<<10 || len(row.Reason) > 2048 || len(row.ScopeHash) > 128 || len(row.Target) > 2048 {
		return errors.New("invalid bounty automation candidate")
	}
	_, err := d.ExecContext(ctx, `UPDATE bounty_automation_queue SET status=$3,reason=$4,scope_hash=$5,target=$6,details=$7,task_id=NULL,
checked_at=now(),updated_at=now(),lease_until=NULL WHERE provider=$1 AND program_id=$2 AND status NOT IN ('starting','running')`, row.Provider, row.ProgramID, row.Status, row.Reason, row.ScopeHash, row.Target, string(row.Details))
	return err
}

func (d *DB) ClaimBountyAutomationCandidate(ctx context.Context, provider, programID string) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE bounty_automation_queue SET status='starting',attempts=attempts+1,lease_until=now()+interval '2 minutes',updated_at=now()
WHERE provider=$1 AND program_id=$2 AND status='ready'`, provider, programID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (d *DB) SetBountyAutomationTask(ctx context.Context, provider, programID, status, reason string, taskID *int64) error {
	if len(reason) > 2048 {
		reason = reason[:2048]
	}
	_, err := d.ExecContext(ctx, `UPDATE bounty_automation_queue SET status=$3,reason=$4,task_id=$5,lease_until=NULL,updated_at=now()
WHERE provider=$1 AND program_id=$2`, provider, programID, status, reason, taskID)
	return err
}

func (d *DB) RecoverBountyAutomationQueue(ctx context.Context) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE bounty_automation_queue q SET
status=CASE WHEN t.status='done' THEN 'completed' WHEN t.status IN ('created','running') THEN 'running' ELSE 'failed' END,
task_id=b.task_id,reason='recovered task reservation; program rules will be refreshed before another start',lease_until=NULL,updated_at=now()
FROM bounty_research_tasks b JOIN tasks t ON t.id=b.task_id
WHERE q.provider=b.provider AND q.program_id=b.program_id AND q.status='starting' AND q.lease_until < now()`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE bounty_automation_queue SET status='ready',reason='recovered after restart; scope and policy will be refreshed',lease_until=NULL,updated_at=now()
WHERE status IN ('starting','checking') AND lease_until < now()`); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) CompleteTerminalBountyAutomationTasks(ctx context.Context) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE bounty_automation_queue q SET status=CASE WHEN t.status='done' THEN 'completed' ELSE 'failed' END,
reason=CASE WHEN t.status='done' THEN 'research task completed' ELSE 'research task ended: ' || t.status END,lease_until=NULL,updated_at=now()
FROM tasks t WHERE q.task_id=t.id AND q.status='running' AND t.status IN ('done','failed','timeout','stopped','blocked','exhausted')`)
	if err != nil {
		return false, err
	}
	count, err := res.RowsAffected()
	return count > 0, err
}

var ErrBountyTargetGateRequired = errors.New("the target gate is mandatory for bounty tasks")

func (d *DB) SaveBountyTask(ctx context.Context, row BountyTask) error {
	row.Provider = strings.TrimSpace(strings.ToLower(row.Provider))
	row.ProgramID = strings.TrimSpace(row.ProgramID)
	row.ProgramName = strings.TrimSpace(row.ProgramName)
	row.ProgramURL = strings.TrimSpace(row.ProgramURL)
	row.ApprovedHost = strings.TrimSpace(strings.ToLower(row.ApprovedHost))
	row.ScopeHash = strings.TrimSpace(row.ScopeHash)
	row.AuthorizationSource = strings.TrimSpace(row.AuthorizationSource)
	if row.AuthorizationSource == "" {
		row.AuthorizationSource = "operator"
	}
	if row.TaskID <= 0 || (row.Provider != "hackerone" && row.Provider != "bugcrowd") || row.ProgramID == "" || row.ProgramName == "" || row.ScopeHash == "" || row.ApprovedHost == "" || (row.AuthorizationSource != "operator" && row.AuthorizationSource != "explicit_program_policy") || len(row.PolicySnapshot) > 64<<10 || row.RewardMinCents < 0 || row.RewardMaxCents < 0 {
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO bounty_research_tasks(task_id,provider,program_id,program_name,program_url,reward_currency,reward_min_cents,reward_max_cents,scope_hash,scope_snapshot,policy_snapshot,approved_host,authorization_source)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, row.TaskID, row.Provider, row.ProgramID, row.ProgramName, row.ProgramURL, row.RewardCurrency, row.RewardMinCents, row.RewardMaxCents, row.ScopeHash, string(row.ScopeSnapshot), row.PolicySnapshot, row.ApprovedHost, row.AuthorizationSource); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) BountyTask(ctx context.Context, taskID int64) (*BountyTask, error) {
	var row BountyTask
	err := d.QueryRowContext(ctx, `SELECT task_id,provider,program_id,program_name,program_url,reward_currency,reward_min_cents,reward_max_cents,scope_hash,scope_snapshot,policy_snapshot,approved_at,approved_host,authorization_source
FROM bounty_research_tasks WHERE task_id=$1`, taskID).Scan(&row.TaskID, &row.Provider, &row.ProgramID, &row.ProgramName, &row.ProgramURL, &row.RewardCurrency, &row.RewardMinCents, &row.RewardMaxCents, &row.ScopeHash, &row.ScopeSnapshot, &row.PolicySnapshot, &row.ApprovedAt, &row.ApprovedHost, &row.AuthorizationSource)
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

// BountyTaskSlotCount counts all non-terminal bounty tasks, including queue
// reservations, so automatic discovery cannot create an unbounded backlog when
// general execution capacity or an LLM provider is unavailable.
func (d *DB) BountyTaskSlotCount(ctx context.Context) (int, error) {
	var count int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM bounty_research_tasks b JOIN tasks t ON t.id=b.task_id
WHERE t.deleted_at IS NULL AND t.status IN ('created','running')`).Scan(&count)
	return count, err
}
