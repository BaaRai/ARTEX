package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Campaign is one multi-target campaign record (#2087). It bundles posture
// and orchestration only; authorization (scope) lives per target in
// CampaignTarget and, once admitted, in the task's own scope rows.
type Campaign struct {
	ID                    int64                    `json:"id"`
	Name                  string                   `json:"name"`
	Description           string                   `json:"description"`
	Goal                  string                   `json:"goal"`
	TemplateID            *int64                   `json:"template_id,omitempty"`
	CategoryID            *int64                   `json:"category_id,omitempty"`
	LLMProfileIDs         []int64                  `json:"llm_profile_ids,omitempty"`
	InterceptRules        []TaskInterceptRuleInput `json:"intercept_rules,omitempty"`
	TimeoutSeconds        int                      `json:"timeout_seconds"`
	TargetGate            bool                     `json:"target_gate"`
	Turbo                 bool                     `json:"turbo"`
	StaggerSeconds        int                      `json:"stagger_seconds"`
	MaxConcurrent         int                      `json:"max_concurrent"`
	PerTargetBudgetMicros int64                    `json:"per_target_budget_micros"`
	CampaignBudgetMicros  int64                    `json:"campaign_budget_micros"`
	Status                string                   `json:"status"`
	PauseReason           string                   `json:"pause_reason,omitempty"`
	LastAdmittedAt        *time.Time               `json:"last_admitted_at,omitempty"`
	CreatedAt             time.Time                `json:"created_at"`
	UpdatedAt             time.Time                `json:"updated_at"`
}

// CampaignTarget is one target of a campaign and, once admitted, the task
// created for it. TaskID is nil before admission and after the task is
// deleted; the campaign record survives both. AccountingTaskID keeps the
// admitted task's id without a foreign key, so deleting the task does not
// erase its llm_usage spend from the campaign's budgets and rollup (the
// ledger itself is retained on task deletion). AdmissionPending marks a
// task created paused whose scope seeding/launch has not finished;
// AdmissionLaunched is recorded after scope seeding, before launch, so
// recovery can tell a launched task awaiting marker cleanup (an operator
// pause on it must be preserved) from one never launched. PausePending
// marks a campaign pause that failed and must be retried, and
// PausePendingState is the target label that stop must record once it
// finally succeeds (e.g. budget_exceeded), so a retried pause does not
// lose its outcome.
type CampaignTarget struct {
	ID                int64      `json:"id"`
	CampaignID        int64      `json:"campaign_id"`
	Position          int        `json:"position"`
	Target            string     `json:"target"`
	ScopeKind         string     `json:"scope_kind,omitempty"`
	ScopeValue        string     `json:"scope_value,omitempty"`
	State             string     `json:"state"`
	TaskID            *int64     `json:"task_id,omitempty"`
	AccountingTaskID  *int64     `json:"accounting_task_id,omitempty"`
	AdmissionPending  bool       `json:"admission_pending,omitempty"`
	AdmissionLaunched bool       `json:"admission_launched,omitempty"`
	PausePending      bool       `json:"pause_pending,omitempty"`
	PausePendingState string     `json:"pause_pending_state,omitempty"`
	Error             string     `json:"error,omitempty"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// SpendTaskID is the task id whose llm_usage counts toward this target:
// the live task, or the retained accounting id after the task is deleted.
func (t CampaignTarget) SpendTaskID() (int64, bool) {
	if t.TaskID != nil {
		return *t.TaskID, true
	}
	if t.AccountingTaskID != nil {
		return *t.AccountingTaskID, true
	}
	return 0, false
}

var ErrCampaignNotFound = errors.New("campaign not found")

const campaignCols = `id, name, description, goal, template_id, category_id,
llm_profile_ids, intercept_rules, timeout_seconds, target_gate, turbo, stagger_seconds,
max_concurrent, per_target_budget_micros, campaign_budget_micros, status,
pause_reason, last_admitted_at, created_at, updated_at`

func scanCampaign(row interface{ Scan(...any) error }) (Campaign, error) {
	var c Campaign
	var profilesRaw, rulesRaw []byte
	err := row.Scan(&c.ID, &c.Name, &c.Description, &c.Goal, &c.TemplateID,
		&c.CategoryID, &profilesRaw, &rulesRaw, &c.TimeoutSeconds, &c.TargetGate, &c.Turbo,
		&c.StaggerSeconds, &c.MaxConcurrent, &c.PerTargetBudgetMicros,
		&c.CampaignBudgetMicros, &c.Status, &c.PauseReason, &c.LastAdmittedAt,
		&c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	if len(profilesRaw) > 0 {
		_ = json.Unmarshal(profilesRaw, &c.LLMProfileIDs)
	}
	if len(rulesRaw) > 0 {
		_ = json.Unmarshal(rulesRaw, &c.InterceptRules)
	}
	return c, nil
}

const campaignTargetCols = `id, campaign_id, position, target, scope_kind,
scope_value, state, task_id, accounting_task_id, admission_pending, admission_launched,
pause_pending, pause_pending_state, error, started_at, created_at, updated_at`

func scanCampaignTarget(row interface{ Scan(...any) error }) (CampaignTarget, error) {
	var t CampaignTarget
	err := row.Scan(&t.ID, &t.CampaignID, &t.Position, &t.Target, &t.ScopeKind,
		&t.ScopeValue, &t.State, &t.TaskID, &t.AccountingTaskID,
		&t.AdmissionPending, &t.AdmissionLaunched, &t.PausePending,
		&t.PausePendingState, &t.Error, &t.StartedAt,
		&t.CreatedAt, &t.UpdatedAt)
	return t, err
}

// CreateCampaign inserts a draft campaign and all its targets in one
// transaction. Nothing is started; admission happens only after an explicit
// start (see docs/campaigns.md).
func (d *DB) CreateCampaign(c Campaign, targets []CampaignTarget) (*Campaign, []CampaignTarget, error) {
	profilesJSON, err := json.Marshal(c.LLMProfileIDs)
	if err != nil {
		return nil, nil, err
	}
	if len(c.LLMProfileIDs) == 0 {
		profilesJSON = []byte("[]")
	}
	rulesJSON, err := json.Marshal(c.InterceptRules)
	if err != nil {
		return nil, nil, err
	}
	if len(c.InterceptRules) == 0 {
		rulesJSON = []byte("[]")
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	created, err := scanCampaign(tx.QueryRow(`
INSERT INTO campaigns(name, description, goal, template_id, category_id,
    llm_profile_ids, intercept_rules, timeout_seconds, target_gate, turbo, stagger_seconds,
    max_concurrent, per_target_budget_micros, campaign_budget_micros, status)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'draft')
RETURNING `+campaignCols,
		c.Name, c.Description, c.Goal, c.TemplateID, c.CategoryID, profilesJSON, rulesJSON,
		c.TimeoutSeconds, c.TargetGate, c.Turbo, c.StaggerSeconds,
		c.MaxConcurrent, c.PerTargetBudgetMicros, c.CampaignBudgetMicros))
	if err != nil {
		return nil, nil, err
	}
	out := make([]CampaignTarget, 0, len(targets))
	for i, t := range targets {
		row, err := scanCampaignTarget(tx.QueryRow(`
INSERT INTO campaign_targets(campaign_id, position, target, scope_kind, scope_value, state, error)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING `+campaignTargetCols,
			created.ID, i, t.Target, t.ScopeKind, t.ScopeValue, t.State, t.Error))
		if err != nil {
			return nil, nil, err
		}
		out = append(out, row)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return &created, out, nil
}

// GetCampaign returns nil, ErrCampaignNotFound when id does not exist.
func (d *DB) GetCampaign(id int64) (*Campaign, error) {
	c, err := scanCampaign(d.QueryRow(`SELECT `+campaignCols+` FROM campaigns WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, ErrCampaignNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListCampaigns returns campaigns newest first.
func (d *DB) ListCampaigns(limit int) ([]Campaign, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+campaignCols+` FROM campaigns ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Campaign{}
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCampaignsByStatus returns campaigns in one status, oldest first (the
// scheduler's work list).
func (d *DB) ListCampaignsByStatus(status string) ([]Campaign, error) {
	rows, err := d.Query(`SELECT `+campaignCols+` FROM campaigns WHERE status=$1 ORDER BY id`, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Campaign{}
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCampaignTargets returns a campaign's targets in operator order.
func (d *DB) ListCampaignTargets(campaignID int64) ([]CampaignTarget, error) {
	rows, err := d.Query(`SELECT `+campaignTargetCols+`
FROM campaign_targets WHERE campaign_id=$1 ORDER BY position, id`, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CampaignTarget{}
	for rows.Next() {
		t, err := scanCampaignTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SetCampaignStatus transitions a campaign only from one of fromStatuses;
// it reports whether the transition happened, so concurrent control calls
// cannot both win.
func (d *DB) SetCampaignStatus(id int64, status, pauseReason string, fromStatuses ...string) (bool, error) {
	if len(fromStatuses) == 0 {
		return false, fmt.Errorf("no source status given")
	}
	placeholders := make([]string, len(fromStatuses))
	args := []any{id, status, pauseReason}
	for i, from := range fromStatuses {
		placeholders[i] = fmt.Sprintf("$%d", i+4)
		args = append(args, from)
	}
	res, err := d.Exec(`UPDATE campaigns SET status=$2, pause_reason=$3
WHERE id=$1 AND status IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// MarkCampaignAdmitted stamps the stagger clock at an admission.
func (d *DB) MarkCampaignAdmitted(id int64, at time.Time) error {
	_, err := d.Exec(`UPDATE campaigns SET last_admitted_at=$2 WHERE id=$1`, id, at)
	return err
}

// SetCampaignTargetState updates one target's state and error text.
func (d *DB) SetCampaignTargetState(targetID int64, state, errText string) error {
	_, err := d.Exec(`UPDATE campaign_targets SET state=$2, error=$3 WHERE id=$1`,
		targetID, state, errText)
	return err
}

// AttachCampaignTargetTask records the task created for a target and marks
// it running. It only applies while the target is still pending/paused, so
// a cancel racing admission cannot resurrect a cancelled target. The
// accounting id and the admission-pending marker are recorded with it: the
// task is created paused and stays non-runnable until scope seeding and
// launch finish and the marker is cleared.
func (d *DB) AttachCampaignTargetTask(targetID, taskID int64) (bool, error) {
	res, err := d.Exec(`UPDATE campaign_targets
SET task_id=$2, accounting_task_id=$2, admission_pending=true,
    admission_launched=false, pause_pending=false, pause_pending_state='',
    state='running', error='', started_at=COALESCE(started_at, now())
WHERE id=$1 AND state IN ('pending','paused')`, targetID, taskID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ErrCampaignTargetNotAdmissible reports that a campaign target was no
// longer pending/paused when its task creation tried to attach to it; the
// creation transaction is rolled back, so no orphan task remains.
var ErrCampaignTargetNotAdmissible = errors.New("campaign target is no longer admissible")

// SetCampaignTargetAdmissionPending clears (or sets) the admission marker
// once scope seeding and launch have finished, or the target is parked.
// Clearing also resets AdmissionLaunched: the launch record only matters
// while the marker is set.
func (d *DB) SetCampaignTargetAdmissionPending(targetID int64, pending bool) error {
	_, err := d.Exec(`UPDATE campaign_targets
SET admission_pending=$2, admission_launched=CASE WHEN $2 THEN admission_launched ELSE false END
WHERE id=$1`, targetID, pending)
	return err
}

// SetCampaignTargetAdmissionLaunched records, after scope seeding and
// before launch, that this target's task is being launched. If clearing
// admission_pending then fails, recovery knows the (possibly
// operator-paused) task was already launched and must not launch it again.
func (d *DB) SetCampaignTargetAdmissionLaunched(targetID int64) error {
	_, err := d.Exec(`UPDATE campaign_targets SET admission_launched=true WHERE id=$1`, targetID)
	return err
}

// SetCampaignTargetPausePending records (or clears) an unfinished campaign
// pause so the scheduler retries it even after the campaign itself has
// left the running state. Setting it preserves any recorded end state;
// clearing drops it.
func (d *DB) SetCampaignTargetPausePending(targetID int64, pending bool) error {
	_, err := d.Exec(`UPDATE campaign_targets
SET pause_pending=$2, pause_pending_state=CASE WHEN $2 THEN pause_pending_state ELSE '' END
WHERE id=$1`, targetID, pending)
	return err
}

// SetCampaignTargetPausePendingState records an unfinished campaign pause
// together with the target label the stop must record once it succeeds
// (paused, cancelled or budget_exceeded; empty for a cleanup-only retry),
// in one update so the retry never loses the outcome.
func (d *DB) SetCampaignTargetPausePendingState(targetID int64, endState string) error {
	_, err := d.Exec(`UPDATE campaign_targets
SET pause_pending=true, pause_pending_state=$2 WHERE id=$1`, targetID, endState)
	return err
}

// CampaignTaskGate is the admission-relevant campaign state of one task:
// unfinished admission, an unfinished deferred campaign stop, and whether
// the campaign is parked at its budget ceiling.
type CampaignTaskGate struct {
	TargetID            int64
	TargetState         string
	AdmissionPending    bool
	AdmissionLaunched   bool
	PausePending        bool
	PausePendingState   string
	CampaignStatus      string
	CampaignPauseReason string
}

// CampaignTargetGateForTask returns the gate state for taskID, or nil when
// the task is not a campaign target.
func (d *DB) CampaignTargetGateForTask(taskID int64) (*CampaignTaskGate, error) {
	var g CampaignTaskGate
	err := d.QueryRow(`SELECT t.id, t.state, t.admission_pending, t.admission_launched,
       t.pause_pending, t.pause_pending_state, c.status, c.pause_reason
FROM campaign_targets t JOIN campaigns c ON c.id=t.campaign_id
WHERE t.task_id=$1`, taskID).Scan(&g.TargetID, &g.TargetState, &g.AdmissionPending,
		&g.AdmissionLaunched, &g.PausePending, &g.PausePendingState,
		&g.CampaignStatus, &g.CampaignPauseReason)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// CampaignTargetAdmissionPending reports whether taskID is a campaign task
// whose admission (scope seeding + launch) has not finished. Such a task
// was created paused and must not be resumed individually before its exact
// scope is seeded.
func (d *DB) CampaignTargetAdmissionPending(taskID int64) (bool, error) {
	var pending bool
	err := d.QueryRow(`SELECT EXISTS(
SELECT 1 FROM campaign_targets WHERE task_id=$1 AND admission_pending)`, taskID).Scan(&pending)
	return pending, err
}

// ListCampaignsWithPendingPauses returns campaigns (any status) that still
// have a target whose campaign pause failed and must be retried.
func (d *DB) ListCampaignsWithPendingPauses() ([]Campaign, error) {
	rows, err := d.Query(`SELECT ` + campaignCols + ` FROM campaigns c
WHERE EXISTS (SELECT 1 FROM campaign_targets t
              WHERE t.campaign_id=c.id AND t.pause_pending)
ORDER BY c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Campaign{}
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCampaignsWithRetiredAdmissionMarkers returns campaigns (any status)
// that still carry an admission_pending marker on a target whose admission
// will never be finished by the scheduler: the campaign was cancelled, or
// the target already reached a parked/terminal label (blocked, failed,
// cancelled, done). The marker itself is the durable retry record — if
// clearing it failed once, the scheduler finds it here on a later tick
// instead of leaving individual resume fenced forever. A running/paused
// target in a live campaign is not retired: its admission is still the
// scheduler's to finish.
func (d *DB) ListCampaignsWithRetiredAdmissionMarkers() ([]Campaign, error) {
	rows, err := d.Query(`SELECT ` + campaignCols + ` FROM campaigns c
WHERE EXISTS (SELECT 1 FROM campaign_targets t
              WHERE t.campaign_id=c.id AND t.admission_pending
                AND (c.status='cancelled'
                     OR t.state IN ('blocked','failed','cancelled','done')))
ORDER BY c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Campaign{}
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CampaignFindingsByTask counts findings per task id for the aggregate view.
func (d *DB) CampaignFindingsByTask(taskIDs []int64) (map[int64]int64, error) {
	out := map[int64]int64{}
	if len(taskIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(taskIDs))
	args := make([]any, len(taskIDs))
	for i, id := range taskIDs {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	rows, err := d.Query(`SELECT task_id, COUNT(*) FROM findings
WHERE task_id IN (`+strings.Join(placeholders, ",")+`) GROUP BY task_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var taskID, n int64
		if err := rows.Scan(&taskID, &n); err != nil {
			return nil, err
		}
		out[taskID] = n
	}
	return out, rows.Err()
}
