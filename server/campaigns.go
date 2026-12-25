package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/campaign"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// Multi-target campaigns (#2087, Phase 1 backend). Design: docs/campaigns.md.
// The pure decision logic lives in the campaign package; this file is the
// HTTP surface plus the scheduler goroutine that executes those decisions
// through the existing task engine (createTaskWithContext + launchTask +
// applyTaskControl). No second engine, no scope inheritance between targets.

const (
	defaultCampaignStaggerSeconds = 120
	defaultCampaignMaxConcurrent  = 2
	campaignTickInterval          = 3 * time.Second
)

type campaignReq struct {
	Name                  string   `json:"name"`
	Description           string   `json:"description"`
	Goal                  string   `json:"goal"`
	TemplateID            *int64   `json:"template_id"`
	CategoryID            *int64   `json:"category_id"`
	Targets               []string `json:"targets"`
	LLMProfileIDs         []int64  `json:"llm_profile_ids"`
	TimeoutSeconds        int      `json:"timeout_seconds"`
	TargetGate            *bool    `json:"target_gate"`
	Turbo                 *bool    `json:"turbo"`
	StaggerSeconds        *int     `json:"stagger_seconds"`
	MaxConcurrent         *int     `json:"max_concurrent"`
	PerTargetBudgetMicros int64    `json:"per_target_budget_micros"`
	CampaignBudgetMicros  int64    `json:"campaign_budget_micros"`
}

// campaignDraft is a validated create/preview request: the confirmation
// summary plus everything needed to persist the campaign unchanged.
type campaignDraft struct {
	campaign db.Campaign
	targets  []db.CampaignTarget
	plan     campaign.Plan
	warnings []string
}

// buildCampaignDraft validates a request and builds the confirmation
// summary. It creates nothing. Each target is validated independently; an
// invalid target is marked blocked in its own line and never affects a
// sibling.
func (s *Server) buildCampaignDraft(req campaignReq) (*campaignDraft, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("campaigns require the database")
	}
	c := db.Campaign{
		Name:           strings.TrimSpace(req.Name),
		Description:    strings.TrimSpace(req.Description),
		Goal:           strings.TrimSpace(req.Goal),
		TemplateID:     req.TemplateID,
		CategoryID:     req.CategoryID,
		LLMProfileIDs:  req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds,
		TargetGate:     req.TargetGate == nil || *req.TargetGate,
		// Unlike single-task creation, Turbo defaults OFF for a campaign:
		// auto-approving across N targets at once is exactly the error
		// amplification the confirmation summary exists to prevent.
		Turbo:                 req.Turbo != nil && *req.Turbo,
		StaggerSeconds:        defaultCampaignStaggerSeconds,
		MaxConcurrent:         defaultCampaignMaxConcurrent,
		PerTargetBudgetMicros: req.PerTargetBudgetMicros,
		CampaignBudgetMicros:  req.CampaignBudgetMicros,
	}
	if req.StaggerSeconds != nil {
		c.StaggerSeconds = *req.StaggerSeconds
	}
	if req.MaxConcurrent != nil {
		c.MaxConcurrent = *req.MaxConcurrent
	}
	if c.TimeoutSeconds < 0 {
		return nil, fmt.Errorf("timeout_seconds must be >= 0")
	}
	if req.TemplateID != nil {
		tpl, err := s.m.pg.GetTaskTemplate(*req.TemplateID)
		if err != nil {
			return nil, err
		}
		if tpl == nil {
			return nil, fmt.Errorf("task template #%d not found", *req.TemplateID)
		}
		// Snapshot the template now: later template edits must not change
		// what the operator confirmed.
		if c.Description == "" {
			c.Description = tpl.Description
		}
		if c.Goal == "" {
			c.Goal = tpl.Goal
		}
		if c.CategoryID == nil {
			c.CategoryID = tpl.CategoryID
		}
		c.InterceptRules = tpl.InterceptRules
	}
	if c.Description == "" {
		c.Description = "Campaign task"
	}
	if c.Goal == "" {
		return nil, fmt.Errorf("goal is required (directly or via template_id)")
	}
	if err := s.validateTaskProfileIDs(c.LLMProfileIDs); err != nil {
		return nil, err
	}
	plan, err := campaign.BuildPlan(req.Targets, campaign.Settings{
		StaggerSeconds:        c.StaggerSeconds,
		MaxConcurrent:         c.MaxConcurrent,
		PerTargetBudgetMicros: c.PerTargetBudgetMicros,
		CampaignBudgetMicros:  c.CampaignBudgetMicros,
	})
	if err != nil && plan.ValidCount == 0 && len(plan.Targets) == 0 {
		return nil, err
	}
	// The goal gate runs on each target's composed goal (objective + the
	// target line admission appends), not on the bare objective: naming the
	// target is the campaign's job, once per task. Composed length varies
	// per target, so every valid target is checked; a failing target is
	// blocked in isolation, like an invalid one.
	applyCampaignGoalGate(&plan, c.Goal)
	if plan.ValidCount == 0 && err == nil {
		err = fmt.Errorf("no valid target in the campaign")
	}
	draft := &campaignDraft{campaign: c, plan: plan}
	for _, line := range plan.Targets {
		t := db.CampaignTarget{Target: line.Target, State: campaign.TargetPending}
		if line.Scope != nil {
			t.ScopeKind, t.ScopeValue = line.Scope.Kind, line.Scope.Value
		}
		if !line.Valid {
			t.State = campaign.TargetBlocked
			t.Error = line.Error
		}
		draft.targets = append(draft.targets, t)
	}
	if c.Turbo {
		draft.warnings = append(draft.warnings,
			"turbo is on: approval requests of every campaign task will be accepted automatically")
	}
	if plan.BlockedCount > 0 {
		draft.warnings = append(draft.warnings,
			fmt.Sprintf("%d target(s) are blocked and will not start; the rest are unaffected", plan.BlockedCount))
	}
	if c.PerTargetBudgetMicros == 0 && c.CampaignBudgetMicros == 0 {
		draft.warnings = append(draft.warnings,
			"no cost budget set: neither per-target nor campaign ceiling caps spend")
	}
	// Cost budgets meter through profile prices; an unpriced profile counts
	// 0, so a budget would never trip. Say so before anything starts.
	if c.PerTargetBudgetMicros > 0 || c.CampaignBudgetMicros > 0 {
		for _, id := range c.LLMProfileIDs {
			if prof, err := s.m.pg.ProfileByID(id); err == nil && prof != nil && !profileHasPrices(prof) {
				draft.warnings = append(draft.warnings,
					fmt.Sprintf("LLM profile #%d has no prices configured; its spend counts as 0 toward budgets", id))
			}
		}
		// With no explicit profiles each task uses the global active one;
		// an unpriced global profile disables the budgets just the same.
		if len(c.LLMProfileIDs) == 0 {
			if prof, err := s.m.pg.ActiveProfile(); err == nil && prof != nil && !profileHasPrices(prof) {
				draft.warnings = append(draft.warnings,
					fmt.Sprintf("global active LLM profile #%d has no prices configured; its spend counts as 0 toward budgets", prof.ID))
			}
		}
	}
	return draft, err // err != nil only when every target is blocked
}

// applyCampaignGoalGate blocks, in isolation, every valid target whose
// composed goal fails the ambiguity gate, keeping the plan counts truthful
// for the confirmation summary.
func applyCampaignGoalGate(plan *campaign.Plan, goal string) {
	for i := range plan.Targets {
		line := &plan.Targets[i]
		if !line.Valid {
			continue
		}
		if err := goalGateCheck(composeCampaignGoal(goal, line.Target)); err != nil {
			line.Valid = false
			line.Error = err.Error()
			plan.ValidCount--
			plan.BlockedCount++
		}
	}
	// BuildPlan priced and staggered the pre-gate valid set; the summary
	// must describe only the targets that remain.
	plan.RecalculateEstimates()
}

func profileHasPrices(p *db.LLMProfile) bool {
	return p != nil && (p.PriceInputPerM > 0 || p.PriceOutputPerM > 0 ||
		p.PriceCacheReadPerM > 0 || p.PriceCacheWritePerM > 0)
}

// summary is the confirmation payload: every target with scope and budget,
// the shared settings, and warnings. Noise is a global setting today, so
// the current global profile is reported instead of a per-campaign value.
func (d *campaignDraft) summary() map[string]any {
	c := d.campaign
	return map[string]any{
		"name": c.Name, "description": c.Description, "goal": c.Goal,
		"template_id": c.TemplateID, "category_id": c.CategoryID,
		"llm_profile_ids": c.LLMProfileIDs, "timeout_seconds": c.TimeoutSeconds,
		"target_gate": c.TargetGate, "turbo": c.Turbo,
		"intercept_rule_count": len(c.InterceptRules),
		"noise_profile":        egress.CurrentProfile().Name,
		"noise_profile_scope":  "global",
		"plan":                 d.plan,
		"warnings":             d.warnings,
	}
}

func decodeCampaignReq(w http.ResponseWriter, r *http.Request) (campaignReq, bool) {
	var req campaignReq
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return req, false
	}
	return req, true
}

// POST /api/campaigns/preview — confirmation summary, creates nothing.
func (s *Server) previewCampaign(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeCampaignReq(w, r)
	if !ok {
		return
	}
	draft, err := s.buildCampaignDraft(req)
	if draft == nil {
		writeErr(w, 400, err.Error())
		return
	}
	out := draft.summary()
	if err != nil {
		out["error"] = err.Error()
	}
	writeJSON(w, 200, out)
}

// POST /api/campaigns — create in draft; starts nothing.
func (s *Server) createCampaign(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeCampaignReq(w, r)
	if !ok {
		return
	}
	draft, err := s.buildCampaignDraft(req)
	if draft == nil || err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	created, targets, err := s.m.pg.CreateCampaign(draft.campaign, draft.targets)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := draft.summary()
	out["campaign"] = created
	out["targets"] = targets
	writeJSON(w, 201, out)
}

type campaignTargetView struct {
	db.CampaignTarget
	TaskStatus  string `json:"task_status,omitempty"`
	SpendMicros int64  `json:"spend_micros"`
	Findings    int64  `json:"findings"`
}

// campaignView is the aggregate rollup: per-target state/status/spend/
// findings plus campaign totals, without opening each task.
func (s *Server) campaignView(c *db.Campaign) (map[string]any, error) {
	targets, err := s.m.pg.ListCampaignTargets(c.ID)
	if err != nil {
		return nil, err
	}
	var taskIDs []int64
	for _, t := range targets {
		if id, ok := t.SpendTaskID(); ok {
			taskIDs = append(taskIDs, id)
		}
	}
	findings, err := s.m.pg.CampaignFindingsByTask(taskIDs)
	if err != nil {
		return nil, err
	}
	views := make([]campaignTargetView, 0, len(targets))
	counts := map[string]int{}
	var totalSpend, totalFindings int64
	for _, t := range targets {
		v := campaignTargetView{CampaignTarget: t}
		counts[t.State]++
		if id, ok := t.SpendTaskID(); ok {
			v.Findings = findings[id]
			totalFindings += v.Findings
			// Unknown spend is not zero spend: fail the rollup instead of
			// reporting understated totals. The accounting id keeps a
			// deleted task's retained ledger in the totals.
			_, _, micros, err := s.m.pg.TaskLLMSpendWithCost(strconv.FormatInt(id, 10))
			if err != nil {
				return nil, fmt.Errorf("spend for campaign target %d (task %d): %w", t.ID, id, err)
			}
			v.SpendMicros = micros
			totalSpend += micros
		}
		if t.TaskID != nil {
			if task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10)); ok {
				v.TaskStatus = s.resolvedTaskStatus(task)
			} else {
				v.TaskStatus = "deleted"
			}
		} else if t.AccountingTaskID != nil {
			v.TaskStatus = "deleted"
		}
		views = append(views, v)
	}
	return map[string]any{
		"campaign": c, "targets": views, "counts_by_state": counts,
		"total_spend_micros": totalSpend, "total_findings": totalFindings,
	}, nil
}

// GET /api/campaigns
func (s *Server) listCampaigns(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "campaigns require the database")
		return
	}
	campaigns, err := s.m.pg.ListCampaigns(100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"campaigns": campaigns})
}

// GET /api/campaigns/{id}
func (s *Server) getCampaign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.campaignFromPath(w, r)
	if !ok {
		return
	}
	view, err := s.campaignView(c)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, view)
}

func (s *Server) campaignFromPath(w http.ResponseWriter, r *http.Request) (*db.Campaign, bool) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "campaigns require the database")
		return nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad campaign id")
		return nil, false
	}
	c, err := s.m.pg.GetCampaign(id)
	if errors.Is(err, db.ErrCampaignNotFound) {
		writeErr(w, 404, "campaign not found")
		return nil, false
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, false
	}
	return c, true
}

// POST /api/campaigns/{id}/start — the explicit confirmation. Admission
// itself is the scheduler's job (stagger + cap from the first tick).
func (s *Server) startCampaign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.campaignFromPath(w, r)
	if !ok {
		return
	}
	if err := s.checkSandboxReady(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	s.campaignMu.Lock()
	defer s.campaignMu.Unlock()
	won, err := s.m.pg.SetCampaignStatus(c.ID, campaign.StatusRunning, "", campaign.StatusDraft)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !won {
		writeErr(w, 409, "campaign is not in draft state")
		return
	}
	s.writeCampaignView(w, c.ID)
}

// POST /api/campaigns/{id}/pause — stop admission, pause running targets.
// A target the operator already paused individually is left alone and not
// marked campaign-paused, so resume will not undo the operator's pause.
func (s *Server) pauseCampaign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.campaignFromPath(w, r)
	if !ok {
		return
	}
	s.campaignMu.Lock()
	defer s.campaignMu.Unlock()
	won, err := s.m.pg.SetCampaignStatus(c.ID, campaign.StatusPaused,
		campaign.PauseReasonOperator, campaign.StatusRunning)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !won {
		writeErr(w, 409, "campaign is not running")
		return
	}
	if err := s.pauseCampaignTargets(c.ID, campaign.TargetPaused); err != nil {
		// The campaign is paused and admission stopped, but at least one
		// task could not be paused yet; it is marked pause_pending and
		// the scheduler keeps retrying. Say so instead of reporting a
		// clean pause that did not happen.
		writeErr(w, 500, "campaign paused, but some target tasks could not be paused yet (retrying): "+err.Error())
		return
	}
	s.writeCampaignView(w, c.ID)
}

// POST /api/campaigns/{id}/resume — campaign-paused targets re-enter
// admission under the same stagger and cap; budget-exceeded targets are
// not resumed automatically.
func (s *Server) resumeCampaign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.campaignFromPath(w, r)
	if !ok {
		return
	}
	if err := s.checkSandboxReady(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	s.campaignMu.Lock()
	defer s.campaignMu.Unlock()
	won, err := s.m.pg.SetCampaignStatus(c.ID, campaign.StatusRunning, "", campaign.StatusPaused)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !won {
		writeErr(w, 409, "campaign is not paused")
		return
	}
	s.writeCampaignView(w, c.ID)
}

// POST /api/campaigns/{id}/cancel — pending targets are cancelled, running
// tasks are paused (never deleted: findings and spend stay inspectable).
func (s *Server) cancelCampaign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.campaignFromPath(w, r)
	if !ok {
		return
	}
	s.campaignMu.Lock()
	defer s.campaignMu.Unlock()
	won, err := s.m.pg.SetCampaignStatus(c.ID, campaign.StatusCancelled, "",
		campaign.StatusDraft, campaign.StatusRunning, campaign.StatusPaused)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !won {
		writeErr(w, 409, "campaign is already finished")
		return
	}
	// Never-admitted pending targets are simply cancelled. Attached
	// targets go through pauseCampaignTargets, which selects by live
	// lifecycle (an individually resumed task is paused whatever its
	// label) and only records cancelled once the task is actually
	// paused, already paused, or terminal.
	targets, err := s.m.pg.ListCampaignTargets(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, t := range targets {
		if t.State == campaign.TargetPending && t.TaskID == nil && t.AccountingTaskID == nil {
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetCancelled, "")
		}
	}
	if err := s.pauseCampaignTargets(c.ID, campaign.TargetCancelled); err != nil {
		writeErr(w, 500, "campaign cancelled, but some target tasks could not be paused yet (retrying): "+err.Error())
		return
	}
	s.writeCampaignView(w, c.ID)
}

func (s *Server) writeCampaignView(w http.ResponseWriter, id int64) {
	c, err := s.m.pg.GetCampaign(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	view, err := s.campaignView(c)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, view)
}

// pauseCampaignTargets pauses every attached target task that is actually
// active, whatever its campaign label (running, campaign-paused but resumed
// individually, budget_exceeded, blocked), and moves it to endState —
// except blocked/budget_exceeded labels, which are preserved so a later
// campaign resume can never readmit a refused or exhausted target. A task
// the operator already paused is left exactly as they left it (for cancel
// its record still moves to endState; for pause a running label is kept so
// resume does not undo the operator's pause). A target is only recorded
// stopped once its task is paused, already paused, or terminal: on failure
// the label is kept, pause_pending is set for scheduler retry, and the
// joined error is returned so the operator sees the partial failure.
func (s *Server) pauseCampaignTargets(campaignID int64, endState string) error {
	targets, err := s.m.pg.ListCampaignTargets(campaignID)
	if err != nil {
		return err
	}
	var errs []error
	for i := range targets {
		if err := s.pauseCampaignTarget(&targets[i], endState, false); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// campaignAdmissionRetired reports whether a target's unfinished admission
// will never be finished by the scheduler, so its admission_pending marker
// no longer needs to fence individual resume once the task is stopped: the
// campaign was cancelled, or the target already reached a parked/terminal
// label (blocked, failed, cancelled, done). A running/paused target in a
// live campaign is not retired — its admission is still the scheduler's to
// finish, and clearing the marker early could let an unscoped task resume.
func campaignAdmissionRetired(campaignStatus string, t *db.CampaignTarget) bool {
	if campaignStatus == campaign.StatusCancelled {
		return true
	}
	switch t.State {
	case campaign.TargetBlocked, campaign.TargetFailed,
		campaign.TargetCancelled, campaign.TargetDone:
		return true
	}
	return false
}

// recordCampaignPausePending durably records an unfinished campaign stop
// and the label it must record once it succeeds (empty = cleanup only).
func (s *Server) recordCampaignPausePending(t *db.CampaignTarget, endState string) {
	_ = s.m.pg.SetCampaignTargetPausePendingState(t.ID, endState)
	t.PausePending = true
	t.PausePendingState = endState
}

// errCampaignPauseConsumed reports that a deferred campaign stop was
// consumed by a later admission (operator Resume / goal revival) before
// the scheduler retry could apply it to that new execution.
var errCampaignPauseConsumed = errors.New("deferred campaign pause already consumed by a later admission")

// campaignPauseStillPending re-reads the durable marker: a retry working
// from a stale snapshot must not apply its stop (or its label) after an
// admission consumed it.
func (s *Server) campaignPauseStillPending(t *db.CampaignTarget) (bool, error) {
	if t.TaskID == nil {
		return t.PausePending, nil
	}
	gate, err := s.m.pg.CampaignTargetGateForTask(*t.TaskID)
	if err != nil {
		return false, err
	}
	return gate != nil && gate.PausePending, nil
}

// consumeCampaignPausePending acknowledges a deferred campaign stop that
// a successful admission has superseded: the marker is cleared and the
// stop's outcome label recorded (a budget-exceeded target stays
// budget_exceeded while its task runs as an individual override; a
// campaign-paused label becomes running). Called under concMu from
// admitTaskWhen, so a pause retry revalidating under the same lock
// cannot interleave.
func (s *Server) consumeCampaignPausePending(gate *db.CampaignTaskGate) {
	if err := s.m.pg.SetCampaignTargetPausePending(gate.TargetID, false); err != nil {
		log.Printf("[campaign] consume deferred pause of target %d: %v", gate.TargetID, err)
		return
	}
	switch gate.PausePendingState {
	case campaign.TargetBudgetExceeded:
		_ = s.m.pg.SetCampaignTargetState(gate.TargetID, campaign.TargetBudgetExceeded, "per-target budget reached")
	case campaign.TargetCancelled:
		_ = s.m.pg.SetCampaignTargetState(gate.TargetID, campaign.TargetCancelled, "")
	default:
		if gate.TargetState == campaign.TargetPaused {
			_ = s.m.pg.SetCampaignTargetState(gate.TargetID, campaign.TargetRunning, "")
		}
	}
}

// clearCampaignTargetMarkers clears the retry markers of a target whose
// task is stopped. The admission marker is cleared first and only when the
// admission is retired; if that clear fails, pause_pending is (re)set and
// the error returned, so the scheduler retry loop — which also finds the
// still-set admission marker itself — keeps trying instead of leaving
// individual resume fenced forever. pause_pending is cleared only after
// the admission clear succeeded.
func (s *Server) clearCampaignTargetMarkers(t *db.CampaignTarget, admissionRetired bool) error {
	if admissionRetired && t.AdmissionPending {
		if err := s.m.pg.SetCampaignTargetAdmissionPending(t.ID, false); err != nil {
			s.recordCampaignPausePending(t, t.PausePendingState)
			return fmt.Errorf("clear admission marker of target %d: %w", t.ID, err)
		}
		t.AdmissionPending = false
		t.AdmissionLaunched = false
	}
	if t.PausePending {
		if err := s.m.pg.SetCampaignTargetPausePending(t.ID, false); err != nil {
			return fmt.Errorf("clear pause marker of target %d: %w", t.ID, err)
		}
		t.PausePending = false
		t.PausePendingState = ""
	}
	return nil
}

// retireCampaignAdmissionMarker clears the admission marker of a target
// that was just parked (blocked/failed/done). The caller records the
// parked state first: if the clear fails, the still-set marker on a
// retired target is exactly what the scheduler retry loop looks for, and
// pause_pending is set as a second durable record.
func (s *Server) retireCampaignAdmissionMarker(t *db.CampaignTarget) {
	if !t.AdmissionPending {
		return
	}
	if err := s.m.pg.SetCampaignTargetAdmissionPending(t.ID, false); err != nil {
		s.recordCampaignPausePending(t, t.PausePendingState)
		log.Printf("[campaign] clear admission marker of retired target %d: %v (retrying)", t.ID, err)
		return
	}
	t.AdmissionPending = false
	t.AdmissionLaunched = false
}

// pauseCampaignTarget pauses one target's task if it is active. It is the
// single-target core of pauseCampaignTargets and of the pause_pending
// retry, so both paths record state identically. On a retry (retry=true)
// the durable end state recorded with the failed stop wins over the
// caller's endState — a retried per-target budget pause must still record
// budget_exceeded — and the marker is revalidated before the stop is
// applied, so a stop consumed by a later operator admission never pauses
// that new execution.
func (s *Server) pauseCampaignTarget(t *db.CampaignTarget, endState string, retry bool) error {
	if retry && t.PausePending && t.PausePendingState != "" {
		endState = t.PausePendingState
	}
	// Parked/terminal labels are preserved: pausing (or cancelling) the
	// campaign must not relabel a refused, exhausted or finished target
	// in a way a later campaign resume could readmit.
	preserve := t.State == campaign.TargetBlocked ||
		t.State == campaign.TargetBudgetExceeded ||
		t.State == campaign.TargetFailed ||
		t.State == campaign.TargetDone ||
		t.State == campaign.TargetCancelled
	admissionRetired := func() bool {
		return endState == campaign.TargetCancelled ||
			campaignAdmissionRetired("", t)
	}
	// consumed reports whether this retry's deferred stop was already
	// acknowledged by a later admission; then neither the pause nor its
	// label may be applied to the new execution.
	consumed := func() (bool, error) {
		if !retry || !t.PausePending {
			return false, nil
		}
		still, err := s.campaignPauseStillPending(t)
		return !still, err
	}
	if t.TaskID == nil {
		if t.AccountingTaskID != nil && (t.State == campaign.TargetRunning || t.State == campaign.TargetPaused) {
			// Admitted once, task since deleted (FK set task_id NULL).
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task deleted")
			t.State = campaign.TargetFailed
		}
		return s.clearCampaignTargetMarkers(t, admissionRetired())
	}
	task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10))
	if !ok {
		if t.State == campaign.TargetRunning || t.State == campaign.TargetPaused {
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task deleted")
			t.State = campaign.TargetFailed
		}
		return s.clearCampaignTargetMarkers(t, admissionRetired())
	}
	lifecycle := task.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) || lifecycle.Paused {
		// Already stopped — but a pause that persisted without finishing
		// its local process cleanup is not finished work: retry the
		// cleanup before clearing pause_pending, or no automatic path
		// ever completes it and Resume stays refused.
		if err := s.finishLocalPauseCleanup(task); err != nil {
			s.recordCampaignPausePending(t, endState)
			return fmt.Errorf("target %d (task %s): %w", t.ID, task.ID, err)
		}
		if done, err := consumed(); err != nil {
			return fmt.Errorf("target %d (task %s): %w", t.ID, task.ID, err)
		} else if done {
			return nil
		}
		if isTerminalStatus(lifecycle.Status) {
			if !preserve {
				_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetDone, "")
				t.State = campaign.TargetDone
			}
		} else if endState == campaign.TargetCancelled && !preserve {
			// For cancel the record is cancelled too (the task stays as
			// the operator left it); for pause a running label stays
			// running, so campaign resume cannot undo an operator pause.
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetCancelled, "")
			t.State = campaign.TargetCancelled
		} else if endState == campaign.TargetBudgetExceeded && !preserve {
			// The retried budget pause finally succeeded: record its
			// outcome, or the target stays running with a paused task
			// and the campaign never completes.
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetBudgetExceeded, "per-target budget reached")
			t.State = campaign.TargetBudgetExceeded
		}
		// Keep the outcome with the marker if clearing it fails below.
		t.PausePendingState = endState
		return s.clearCampaignTargetMarkers(t, admissionRetired())
	}
	var err error
	if retry && t.PausePending {
		// Revalidate the marker under concMu, the same lock admission
		// consumes it under: if an operator admission already consumed
		// this stop, the running task is a later execution.
		_, err = s.applyTaskControlWithCauseCheck(task, "pause", agent.AbortPausedByUser, func() error {
			still, cerr := s.campaignPauseStillPending(t)
			if cerr != nil {
				return cerr
			}
			if !still {
				return errCampaignPauseConsumed
			}
			return nil
		})
		if errors.Is(err, errCampaignPauseConsumed) {
			return nil
		}
	} else {
		_, err = s.applyTaskControl(task, "pause")
	}
	if err != nil {
		s.recordCampaignPausePending(t, endState)
		return fmt.Errorf("target %d (task %s): %w", t.ID, task.ID, err)
	}
	if done, err := consumed(); err != nil {
		return fmt.Errorf("target %d (task %s): %w", t.ID, task.ID, err)
	} else if done {
		return nil
	}
	if !preserve {
		reason := ""
		if endState == campaign.TargetBudgetExceeded {
			reason = "per-target budget reached"
		}
		_ = s.m.pg.SetCampaignTargetState(t.ID, endState, reason)
		t.State = endState
	}
	t.PausePendingState = endState
	return s.clearCampaignTargetMarkers(t, admissionRetired())
}

// retryPendingCampaignPauses re-attempts every recorded unfinished campaign
// pause, whatever the campaign's status: a paused or cancelled campaign
// never reaches the admission tick, but its tasks must still stop. It also
// retries clearing admission markers of retired targets, so a failed clear
// (cancel, terminal reconciliation, launch failure, scope refusal) cannot
// fence individual resume forever.
func (s *Server) retryPendingCampaignPauses() {
	campaigns, err := s.m.pg.ListCampaignsWithPendingPauses()
	if err != nil {
		log.Printf("[campaign] list pending pauses: %v", err)
		return
	}
	retired, err := s.m.pg.ListCampaignsWithRetiredAdmissionMarkers()
	if err != nil {
		log.Printf("[campaign] list retired admission markers: %v", err)
	} else {
		seen := map[int64]bool{}
		for _, c := range campaigns {
			seen[c.ID] = true
		}
		for _, c := range retired {
			if !seen[c.ID] {
				campaigns = append(campaigns, c)
			}
		}
	}
	for i := range campaigns {
		c := &campaigns[i]
		endState := campaign.TargetPaused
		if c.Status == campaign.StatusCancelled {
			endState = campaign.TargetCancelled
		}
		targets, err := s.m.pg.ListCampaignTargets(c.ID)
		if err != nil {
			log.Printf("[campaign] %d: list targets for pause retry: %v", c.ID, err)
			continue
		}
		for j := range targets {
			t := &targets[j]
			if !t.PausePending &&
				!(t.AdmissionPending && campaignAdmissionRetired(c.Status, t)) {
				continue
			}
			// An active task here is not an operator resume being fought:
			// individual resume is refused while admission_pending is
			// set, so an active retired target is unfinished parking
			// (its pause or marker clear failed) and must still stop.
			if err := s.pauseCampaignTarget(t, endState, true); err != nil {
				log.Printf("[campaign] %d: pause retry: %v", c.ID, err)
			}
		}
	}
}

// --- scheduler ---

func (s *Server) startCampaignScheduler() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	// Tracked in campaignWG so Server.Wait cannot return — and main cannot
	// close the database — while a tick is mid-admission.
	s.campaignWG.Add(1)
	go func() {
		defer s.campaignWG.Done()
		ticker := time.NewTicker(campaignTickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case now := <-ticker.C:
				s.campaignTick(now)
			}
		}
	}()
}

func (s *Server) campaignTick(now time.Time) {
	s.campaignMu.Lock()
	defer s.campaignMu.Unlock()
	// Unfinished pauses are retried first and independently of admission:
	// they belong to paused/cancelled campaigns the tick below never sees.
	s.retryPendingCampaignPauses()
	running, err := s.m.pg.ListCampaignsByStatus(campaign.StatusRunning)
	if err != nil {
		log.Printf("[campaign] list running: %v", err)
		return
	}
	for i := range running {
		if s.ctx.Err() != nil {
			return // shutting down: finish no new campaign; Wait covers this tick
		}
		s.tickCampaign(&running[i], now)
	}
}

func (s *Server) tickCampaign(c *db.Campaign, now time.Time) {
	targets, err := s.m.pg.ListCampaignTargets(c.ID)
	if err != nil {
		log.Printf("[campaign] %d: list targets: %v", c.ID, err)
		return
	}
	snap := campaign.Snapshot{
		Status: c.Status,
		Settings: campaign.Settings{
			StaggerSeconds:        c.StaggerSeconds,
			MaxConcurrent:         c.MaxConcurrent,
			PerTargetBudgetMicros: c.PerTargetBudgetMicros,
			CampaignBudgetMicros:  c.CampaignBudgetMicros,
		},
	}
	if c.LastAdmittedAt != nil {
		snap.LastAdmittedAt = *c.LastAdmittedAt
	}
	budgeted := c.PerTargetBudgetMicros > 0 || c.CampaignBudgetMicros > 0
	byID := map[int64]*db.CampaignTarget{}
	for i := range targets {
		t := &targets[i]
		byID[t.ID] = t
		ts := campaign.TargetSnapshot{ID: t.ID, State: t.State, PausePending: t.PausePending}
		// Spend is read through the accounting id, so a deleted task's
		// retained llm_usage still counts toward both budgets.
		if spendID, ok := t.SpendTaskID(); ok {
			_, _, micros, err := s.m.pg.TaskLLMSpendWithCost(strconv.FormatInt(spendID, 10))
			if err != nil {
				log.Printf("[campaign] %d: spend for task %d: %v", c.ID, spendID, err)
				if budgeted {
					// Unknown spend is not zero spend: make no budget
					// or admission decision from an incomplete
					// snapshot. The next tick retries.
					return
				}
			} else {
				ts.SpendMicros = micros
			}
		}
		if t.TaskID != nil {
			ts.TaskID = *t.TaskID
			if task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10)); ok {
				lifecycle := task.lifecycleSnapshot()
				ts.TaskStatus = lifecycle.Status
				// Unfinished local cleanup retains the slot even
				// without a campaign marker (individual pause).
				ts.PausePending = ts.PausePending || s.localPauseCleanupIncomplete(task)
				// A globally queued task is not running yet but already
				// admitted; it keeps its campaign slot.
				ts.TaskPaused = lifecycle.Paused && !lifecycle.Queued
				s.reconcileCampaignTarget(t, &ts, task, lifecycle)
				if t.AdmissionPending && !t.PausePending && !isTerminalStatus(lifecycle.Status) &&
					!s.campaignCeilingReached(c) {
					// Admission was interrupted (crash/restart) after
					// the paused task was created and attached. Finish
					// it — seed scope, then launch — or park it
					// blocked; never leave it to be resumed unscoped,
					// and never create a second task for the target.
					if admittedAt, launched := s.finishCampaignAdmission(c, t, task); launched &&
						admittedAt.After(snap.LastAdmittedAt) {
						// The recovery launch is an admission: Decide
						// must stagger a pending sibling from it, not
						// from the stale tick-start value.
						snap.LastAdmittedAt = admittedAt
					}
					// Refresh the snapshot entry from the outcome.
					if fresh, err := s.m.pg.ListCampaignTargets(c.ID); err == nil {
						for j := range fresh {
							if fresh[j].ID == t.ID {
								*t = fresh[j]
							}
						}
					}
					ts.State = t.State
					ts.PausePending = t.PausePending
					if t.TaskID != nil {
						if task2, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10)); ok {
							lc := task2.lifecycleSnapshot()
							ts.TaskStatus = lc.Status
							ts.TaskPaused = lc.Paused && !lc.Queued
						}
					}
				}
			} else if t.State == campaign.TargetRunning || t.State == campaign.TargetPaused {
				// The operator deleted the task: the target is over, the
				// campaign record and siblings are unaffected.
				_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task deleted")
				t.State = campaign.TargetFailed
				if err := s.clearCampaignTargetMarkers(t, true); err != nil {
					log.Printf("[campaign] %d: %v (retrying)", c.ID, err)
				}
				ts.State = campaign.TargetFailed
			}
		} else if (t.AccountingTaskID != nil || t.StartedAt != nil) &&
			(t.State == campaign.TargetRunning || t.State == campaign.TargetPaused ||
				t.State == campaign.TargetPending) {
			// Admitted once, then the task was deleted: the FK set
			// task_id NULL, which must not stall siblings behind a
			// phantom running target or earn the target a replacement
			// task. Never-admitted pending targets have neither marker
			// and stay eligible for creation.
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task deleted")
			t.State = campaign.TargetFailed
			if err := s.clearCampaignTargetMarkers(t, true); err != nil {
				log.Printf("[campaign] %d: %v (retrying)", c.ID, err)
			}
			ts.State = campaign.TargetFailed
		}
		snap.Targets = append(snap.Targets, ts)
	}
	// A budget pause that fails has not freed its concurrency slot, so no
	// sibling is admitted this tick; the next tick retries the pause and
	// only then admits.
	admissionsBlocked := false
	for _, action := range campaign.Decide(snap, now) {
		switch action.Kind {
		case campaign.ActionAdmit:
			if admissionsBlocked {
				log.Printf("[campaign] %d: admission of target %d deferred: a budget pause failed this tick", c.ID, action.TargetID)
				continue
			}
			if t := byID[action.TargetID]; t != nil {
				s.admitCampaignTarget(c, t, now)
			}
		case campaign.ActionPauseBudget:
			if t := byID[action.TargetID]; t != nil &&
				!s.pauseCampaignTargetForBudget(c, t, campaign.TargetBudgetExceeded,
					"per-target budget reached") {
				admissionsBlocked = true
			}
		case campaign.ActionPauseCampaignCap:
			if t := byID[action.TargetID]; t != nil {
				// On failure the target is marked pause_pending and the
				// retry loop keeps trying after the campaign parks.
				s.pauseCampaignTargetForBudget(c, t, campaign.TargetPaused,
					"campaign budget ceiling reached")
			}
		case campaign.ActionComplete:
			if won, err := s.m.pg.SetCampaignStatus(c.ID, campaign.StatusCompleted, "",
				campaign.StatusRunning); err == nil && won {
				log.Printf("[campaign] %d completed", c.ID)
			}
		}
	}
	// Campaign ceiling: Decide stops admission and pauses the active set;
	// the campaign itself parks in paused so an operator decides next. A
	// target whose ceiling pause failed stays labelled as it was with
	// pause_pending set, and the retry loop above keeps pausing it.
	if c.CampaignBudgetMicros > 0 {
		var total int64
		for _, ts := range snap.Targets {
			total += ts.SpendMicros
		}
		if total >= c.CampaignBudgetMicros {
			if won, err := s.m.pg.SetCampaignStatus(c.ID, campaign.StatusPaused,
				campaign.PauseReasonCampaignBudget, campaign.StatusRunning); err == nil && won {
				log.Printf("[campaign] %d paused: campaign budget ceiling reached (%d >= %d micros)",
					c.ID, total, c.CampaignBudgetMicros)
			}
		}
	}
}

// campaignCeilingReached reports whether aggregate recorded spend already
// reached the campaign ceiling (fail-closed on a ledger read error), so
// admission recovery never launches a task into an exhausted campaign.
func (s *Server) campaignCeilingReached(c *db.Campaign) bool {
	if c.CampaignBudgetMicros <= 0 {
		return false
	}
	targets, err := s.m.pg.ListCampaignTargets(c.ID)
	if err != nil {
		return true
	}
	var total int64
	for _, t := range targets {
		if id, ok := t.SpendTaskID(); ok {
			_, _, micros, err := s.m.pg.TaskLLMSpendWithCost(strconv.FormatInt(id, 10))
			if err != nil {
				return true
			}
			total += micros
		}
	}
	return total >= c.CampaignBudgetMicros
}

// reconcileCampaignTarget folds live task state back into the stored target
// state (terminal task, operator resume of a campaign-paused task).
func (s *Server) reconcileCampaignTarget(t *db.CampaignTarget, ts *campaign.TargetSnapshot, task *Task, lifecycle taskLifecycleState) {
	switch {
	case isTerminalStatus(lifecycle.Status) &&
		(t.State == campaign.TargetRunning || t.State == campaign.TargetPaused ||
			t.State == campaign.TargetBudgetExceeded):
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetDone, "")
		t.State = campaign.TargetDone
		ts.State = campaign.TargetDone
		// Retired admission: a failed marker clear stays findable by the
		// scheduler retry loop (done target + admission_pending). An
		// unfinished local cleanup likewise keeps pause_pending so the
		// retry loop finishes it before anyone clears the markers.
		if s.localPauseCleanupIncomplete(task) {
			s.recordCampaignPausePending(t, "")
		}
		s.retireCampaignAdmissionMarker(t)
	case t.State == campaign.TargetPaused && !lifecycle.Paused && !lifecycle.Queued:
		// Resumed individually by the operator.
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetRunning, "")
		ts.State = campaign.TargetRunning
	}
}

// pauseCampaignTargetForBudget pauses one target for a budget reason and
// reports whether the task is actually stopped (paused, already paused, or
// terminal). On failure the label is kept and pause_pending is set, so the
// caller does not admit a sibling into a slot that was never freed and the
// retry loop keeps trying even if the campaign parks.
func (s *Server) pauseCampaignTargetForBudget(c *db.Campaign, t *db.CampaignTarget, endState, reason string) bool {
	if t.TaskID == nil {
		return true
	}
	task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10))
	if !ok {
		return true
	}
	lifecycle := task.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) || lifecycle.Paused {
		// Already stopped — unless a previous pause persisted without
		// finishing its local process cleanup. Retry that cleanup
		// before clearing pause_pending or reporting the slot freed.
		if err := s.finishLocalPauseCleanup(task); err != nil {
			s.recordCampaignPausePending(t, endState)
			log.Printf("[campaign] %d: budget pause target %d (task %s): %v", c.ID, t.ID, task.ID, err)
			return false
		}
		if isTerminalStatus(lifecycle.Status) {
			if t.State != campaign.TargetBlocked && t.State != campaign.TargetBudgetExceeded &&
				t.State != campaign.TargetFailed && t.State != campaign.TargetDone &&
				t.State != campaign.TargetCancelled {
				_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetDone, "")
				t.State = campaign.TargetDone
			}
			if err := s.clearCampaignTargetMarkers(t, campaignAdmissionRetired(c.Status, t)); err != nil {
				log.Printf("[campaign] %d: %v (retrying)", c.ID, err)
				return false
			}
			return true
		}
	} else if _, err := s.applyTaskControl(task, "pause"); err != nil {
		s.recordCampaignPausePending(t, endState)
		log.Printf("[campaign] %d: budget pause target %d (task %s): %v", c.ID, t.ID, task.ID, err)
		return false
	}
	// Preserve blocked/budget_exceeded labels at the campaign ceiling: a
	// later campaign resume must not readmit a refused or exhausted
	// target just because the ceiling parked it.
	preserve := endState == campaign.TargetPaused &&
		(t.State == campaign.TargetBlocked || t.State == campaign.TargetBudgetExceeded)
	if !preserve {
		_ = s.m.pg.SetCampaignTargetState(t.ID, endState, reason)
		t.State = endState
	}
	t.PausePendingState = endState
	if err := s.clearCampaignTargetMarkers(t, campaignAdmissionRetired(c.Status, t)); err != nil {
		log.Printf("[campaign] %d: %v (retrying)", c.ID, err)
		return false
	}
	log.Printf("[campaign] %d: target %d paused: %s", c.ID, t.ID, reason)
	return true
}

// admitCampaignTarget starts one target: resume its existing task, or
// create + scope + launch a new one. Every failure is isolated to this
// target.
func (s *Server) admitCampaignTarget(c *db.Campaign, t *db.CampaignTarget, now time.Time) {
	if t.TaskID != nil {
		// Resume path (campaign-paused target with an existing task).
		task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10))
		if !ok {
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task deleted")
			return
		}
		if isTerminalStatus(task.lifecycleSnapshot().Status) {
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetDone, "")
			return
		}
		if _, err := s.applyTaskControl(task, "resume"); err != nil {
			log.Printf("[campaign] %d: resume target %d (task %s): %v", c.ID, t.ID, task.ID, err)
			return
		}
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetRunning, "")
		// The stagger clock starts when admission actually happens, not
		// at tick start: resume/creation work counts toward the gap.
		_ = s.m.pg.MarkCampaignAdmitted(c.ID, time.Now())
		return
	}
	if err := s.checkSandboxReady(s.ctx); err != nil {
		// Leave the target pending; the next tick retries once the runner
		// is back instead of failing the whole campaign.
		log.Printf("[campaign] %d: admission deferred: %v", c.ID, err)
		return
	}
	description := c.Description + "\n\nCampaign target: " + t.Target
	goal := composeCampaignGoal(c.Goal, t.Target)
	targetGate := c.TargetGate
	// The task is created durably paused and attached to the target in the
	// same transaction (admission_pending set): a crash anywhere before
	// launch leaves a non-runnable task the tick can finish admitting,
	// never an unattached, unscoped task that restart would run, and
	// never a second task for the same target.
	task, err := s.m.createTaskWithContext(context.Background(), description, goal, db.TaskCreateOptions{
		Name:             campaignTaskName(c, t),
		CategoryID:       c.CategoryID,
		LLMProfileIDs:    c.LLMProfileIDs,
		TimeoutSeconds:   c.TimeoutSeconds,
		InterceptRules:   c.InterceptRules,
		TargetGate:       &targetGate,
		Turbo:            c.Turbo,
		StartPaused:      true,
		CampaignTargetID: t.ID,
	}, nil)
	if err != nil {
		if errors.Is(err, db.ErrCampaignTargetNotAdmissible) {
			// The target changed state concurrently; creation rolled
			// back, so there is no orphan task. Leave the target as-is.
			log.Printf("[campaign] %d: target %d no longer admissible: %v", c.ID, t.ID, err)
			return
		}
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task creation failed: "+err.Error())
		log.Printf("[campaign] %d: target %d task creation failed: %v", c.ID, t.ID, err)
		return
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.TaskID = &taskID
	t.AccountingTaskID = &taskID
	t.AdmissionPending = true
	t.AdmissionLaunched = false
	t.PausePending = false
	t.PausePendingState = ""
	t.State = campaign.TargetRunning
	s.finishCampaignAdmission(c, t, task)
}

// finishCampaignAdmission seeds the target's exact-host scope and launches
// its paused task, clearing admission_pending only once the task is
// launched (or parked blocked/failed). It is also the recovery path for an
// admission interrupted by a crash: the task is still paused, still
// attached, and seeding is checked idempotently before any launch. It
// reports the admission instant when this call launched the task, so the
// caller can stagger siblings from the recovery launch instead of from a
// stale snapshot.
func (s *Server) finishCampaignAdmission(c *db.Campaign, t *db.CampaignTarget, task *Task) (time.Time, bool) {
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	lifecycle := task.lifecycleSnapshot()
	if lifecycle.Queued || (!lifecycle.Paused && s.campaignScopeSeeded(taskID, t)) ||
		(lifecycle.Paused && t.AdmissionLaunched) {
		// Launch already happened (or was durably recorded just before
		// it) and only the marker clear is outstanding. A paused task
		// here is an operator pause after launch — or a crash between
		// recording the launch and launching — and recovery must not
		// launch it again either way: just clear the marker and leave
		// the pause to the operator. A failed clear is retried by the
		// next tick's recovery pass while the campaign runs, and by the
		// retired-marker retry if the campaign is cancelled meanwhile.
		if err := s.m.pg.SetCampaignTargetAdmissionPending(t.ID, false); err != nil {
			log.Printf("[campaign] %d: clear admission marker of launched target %d: %v (retrying)", c.ID, t.ID, err)
		} else {
			t.AdmissionPending = false
			t.AdmissionLaunched = false
		}
		return time.Time{}, false
	}
	// Seed exactly this target's exact-host operator scope through the same
	// guardrailed path as operator task creation. The campaign grants no
	// authorization beyond the one host the operator confirmed.
	if gw := db.DomainKey(s.llmHost()); gw != "" && db.DomainKey(t.ScopeValue) == gw {
		s.blockCampaignTarget(c, t, task, "target is the configured LLM gateway host")
		return time.Time{}, false
	}
	if !s.campaignScopeSeeded(taskID, t) {
		seeded, err := s.m.Assets().SeedInitialGoalOperatorScope(taskID, t.ScopeKind, t.ScopeValue,
			t.Target, fmt.Sprintf("campaign #%d target", c.ID))
		if err != nil || !seeded {
			reason := "scope seeding refused (block rule or hard-deny prefix)"
			if err != nil {
				reason = "scope seeding failed: " + err.Error()
			}
			s.blockCampaignTarget(c, t, task, reason)
			return time.Time{}, false
		}
	}
	// Record the launch durably before launching (scope is seeded by
	// now): if clearing admission_pending afterwards fails, recovery
	// can tell this task was launched and preserve an operator pause
	// instead of launching it again. Fail closed if the record cannot
	// be written — the next tick retries admission.
	if err := s.m.pg.SetCampaignTargetAdmissionLaunched(t.ID); err != nil {
		log.Printf("[campaign] %d: record launch of target %d: %v (retrying)", c.ID, t.ID, err)
		return time.Time{}, false
	}
	t.AdmissionLaunched = true
	description := c.Description + "\n\nCampaign target: " + t.Target
	goal := composeCampaignGoal(c.Goal, t.Target)
	if err := s.launchTask(task, description+" "+goal, false); err != nil {
		// A failed launch must not leave an unstarted task labelled
		// running and holding a slot forever: park it failed (siblings
		// proceed), keep it paused, and record why. The failed state is
		// recorded before the marker clear so a failed clear stays
		// findable by the retired-marker retry.
		log.Printf("[campaign] %d: target %d launch failed: %v", c.ID, t.ID, err)
		if !task.lifecycleSnapshot().Paused {
			if perr := s.m.ApplyTaskPause(task.ID); perr != nil {
				s.recordCampaignPausePending(t, "")
				log.Printf("[campaign] %d: pause launch-failed target %d task %s: %v", c.ID, t.ID, task.ID, perr)
			}
		} else if s.localPauseCleanupIncomplete(task) {
			s.recordCampaignPausePending(t, "")
		}
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task launch failed: "+err.Error())
		t.State = campaign.TargetFailed
		s.retireCampaignAdmissionMarker(t)
		return time.Time{}, false
	}
	if err := s.m.pg.SetCampaignTargetAdmissionPending(t.ID, false); err != nil {
		// The task is launched; the next tick's recovery pass clears the
		// marker (launch already happened), so this is not lost work.
		log.Printf("[campaign] %d: clear admission marker of admitted target %d: %v (retrying)", c.ID, t.ID, err)
	} else {
		t.AdmissionPending = false
		t.AdmissionLaunched = false
	}
	// Stagger from the moment of admission, including sandbox check, task
	// creation and seeding — not from tick start.
	admittedAt := time.Now()
	_ = s.m.pg.MarkCampaignAdmitted(c.ID, admittedAt)
	log.Printf("[campaign] %d: target %d (%s) admitted as task %s", c.ID, t.ID, t.Target, task.ID)
	return admittedAt, true
}

// campaignScopeSeeded reports whether the task already carries this
// target's exact operator-approved scope row, so admission recovery does
// not mistake an earlier successful seed for a refusal (the seeding path
// refuses a second manual scope).
func (s *Server) campaignScopeSeeded(taskID int64, t *db.CampaignTarget) bool {
	rows, err := s.m.Assets().ListTaskScope(taskID)
	if err != nil {
		return false
	}
	for _, row := range rows {
		if row.Kind != t.ScopeKind || !row.ApprovedByOperator || row.Expanded {
			continue
		}
		if row.Domain == t.ScopeValue || row.Value == t.ScopeValue ||
			row.Net == t.ScopeValue+"/32" || row.Net == t.ScopeValue+"/128" {
			return true
		}
	}
	return false
}

// blockCampaignTarget parks a task whose target scope could not be seeded.
// The task was created durably paused, so it stays non-runnable across
// restarts; if it is somehow active and the pause fails, pause_pending
// records the unfinished parking for the retry loop (which runs whatever
// the campaign's status) instead of recording a stop that did not happen.
func (s *Server) blockCampaignTarget(c *db.Campaign, t *db.CampaignTarget, task *Task, reason string) {
	if !task.lifecycleSnapshot().Paused {
		if err := s.m.ApplyTaskPause(task.ID); err != nil {
			s.recordCampaignPausePending(t, "")
			log.Printf("[campaign] %d: pause blocked target %d task %s: %v (retrying)", c.ID, t.ID, task.ID, err)
		}
	} else if s.localPauseCleanupIncomplete(task) {
		// Paused, but the local cleanup never finished: keep durable
		// retry work so the scheduler completes it instead of leaving
		// Resume refused until an operator retries Pause by hand.
		s.recordCampaignPausePending(t, "")
	}
	// Blocked state first: if the marker clear fails, the still-set
	// admission marker on a blocked target is what the retry loop finds.
	_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetBlocked, reason)
	t.State = campaign.TargetBlocked
	s.retireCampaignAdmissionMarker(t)
	log.Printf("[campaign] %d: target %d blocked: %s", c.ID, t.ID, reason)
}

// composeCampaignGoal is the exact goal text a campaign task is created
// with: the shared objective plus its one target.
func composeCampaignGoal(objective, target string) string {
	return objective + "\n\nTarget: " + target
}

func campaignTaskName(c *db.Campaign, t *db.CampaignTarget) string {
	name := c.Name
	if name == "" {
		name = fmt.Sprintf("campaign #%d", c.ID)
	}
	return name + " · " + t.ScopeValue
}
