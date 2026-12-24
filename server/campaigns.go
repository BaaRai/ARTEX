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
	// The goal gate runs on the per-target composed goal (objective + the
	// target line admission appends), not on the bare objective: naming the
	// target is the campaign's job, once per task.
	if plan.ValidCount > 0 {
		for _, line := range plan.Targets {
			if line.Valid {
				if err := goalGateCheck(composeCampaignGoal(c.Goal, line.Target)); err != nil {
					return nil, err
				}
				break
			}
		}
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
	}
	return draft, err // err != nil only when every target is blocked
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
		if t.TaskID != nil {
			taskIDs = append(taskIDs, *t.TaskID)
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
		if t.TaskID != nil {
			v.Findings = findings[*t.TaskID]
			totalFindings += v.Findings
			if _, _, micros, err := s.m.pg.TaskLLMSpendWithCost(strconv.FormatInt(*t.TaskID, 10)); err == nil {
				v.SpendMicros = micros
				totalSpend += micros
			}
			if task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10)); ok {
				v.TaskStatus = s.resolvedTaskStatus(task)
			} else {
				v.TaskStatus = "deleted"
			}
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
	s.pauseCampaignTargets(c.ID, campaign.TargetPaused)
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
	targets, err := s.m.pg.ListCampaignTargets(c.ID)
	if err == nil {
		for _, t := range targets {
			if t.State == campaign.TargetPending || t.State == campaign.TargetPaused {
				_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetCancelled, "")
			}
		}
	}
	s.pauseCampaignTargets(c.ID, campaign.TargetCancelled)
	// Anything still marked running was operator-paused (left alone above);
	// in a cancelled campaign its target record is cancelled too, while the
	// task itself stays exactly as the operator left it.
	if targets, err := s.m.pg.ListCampaignTargets(c.ID); err == nil {
		for _, t := range targets {
			if t.State == campaign.TargetRunning {
				_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetCancelled, "")
			}
		}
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

// pauseCampaignTargets pauses every running target task and moves it to
// endState. Per-target errors are isolated: one task refusing to pause
// never stops the others, and its state is left for the next reconcile.
func (s *Server) pauseCampaignTargets(campaignID int64, endState string) {
	targets, err := s.m.pg.ListCampaignTargets(campaignID)
	if err != nil {
		log.Printf("[campaign] %d: list targets: %v", campaignID, err)
		return
	}
	for _, t := range targets {
		if t.State != campaign.TargetRunning || t.TaskID == nil {
			continue
		}
		task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10))
		if !ok {
			continue
		}
		lifecycle := task.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetDone, "")
			continue
		}
		if lifecycle.Paused {
			continue // operator's own pause; not the campaign's to undo
		}
		if _, err := s.applyTaskControl(task, "pause"); err != nil {
			log.Printf("[campaign] %d: pause target %d (task %s): %v", campaignID, t.ID, task.ID, err)
			continue
		}
		_ = s.m.pg.SetCampaignTargetState(t.ID, endState, "")
	}
}

// --- scheduler ---

func (s *Server) startCampaignScheduler() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	go func() {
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
	running, err := s.m.pg.ListCampaignsByStatus(campaign.StatusRunning)
	if err != nil {
		log.Printf("[campaign] list running: %v", err)
		return
	}
	for i := range running {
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
	byID := map[int64]*db.CampaignTarget{}
	for i := range targets {
		t := &targets[i]
		byID[t.ID] = t
		ts := campaign.TargetSnapshot{ID: t.ID, State: t.State}
		if t.TaskID != nil {
			ts.TaskID = *t.TaskID
			if _, _, micros, err := s.m.pg.TaskLLMSpendWithCost(strconv.FormatInt(*t.TaskID, 10)); err == nil {
				ts.SpendMicros = micros
			} else {
				log.Printf("[campaign] %d: spend for task %d: %v", c.ID, *t.TaskID, err)
			}
			if task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10)); ok {
				lifecycle := task.lifecycleSnapshot()
				ts.TaskStatus = lifecycle.Status
				// A globally queued task is not running yet but already
				// admitted; it keeps its campaign slot.
				ts.TaskPaused = lifecycle.Paused && !lifecycle.Queued
				s.reconcileCampaignTarget(t, &ts, lifecycle)
			} else if t.State == campaign.TargetRunning || t.State == campaign.TargetPaused {
				// The operator deleted the task: the target is over, the
				// campaign record and siblings are unaffected.
				_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task deleted")
				ts.State = campaign.TargetFailed
			}
		}
		snap.Targets = append(snap.Targets, ts)
	}
	for _, action := range campaign.Decide(snap, now) {
		switch action.Kind {
		case campaign.ActionAdmit:
			if t := byID[action.TargetID]; t != nil {
				s.admitCampaignTarget(c, t, now)
			}
		case campaign.ActionPauseBudget:
			if t := byID[action.TargetID]; t != nil {
				s.pauseCampaignTargetForBudget(c, t, campaign.TargetBudgetExceeded,
					"per-target budget reached")
			}
		case campaign.ActionPauseCampaignCap:
			if t := byID[action.TargetID]; t != nil {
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
	// Campaign ceiling: Decide stops admission and pauses the running set;
	// the campaign itself parks in paused so an operator decides next.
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

// reconcileCampaignTarget folds live task state back into the stored target
// state (terminal task, operator resume of a campaign-paused task).
func (s *Server) reconcileCampaignTarget(t *db.CampaignTarget, ts *campaign.TargetSnapshot, lifecycle taskLifecycleState) {
	switch {
	case isTerminalStatus(lifecycle.Status) &&
		(t.State == campaign.TargetRunning || t.State == campaign.TargetPaused ||
			t.State == campaign.TargetBudgetExceeded):
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetDone, "")
		ts.State = campaign.TargetDone
	case t.State == campaign.TargetPaused && !lifecycle.Paused && !lifecycle.Queued:
		// Resumed individually by the operator.
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetRunning, "")
		ts.State = campaign.TargetRunning
	}
}

func (s *Server) pauseCampaignTargetForBudget(c *db.Campaign, t *db.CampaignTarget, endState, reason string) {
	if t.TaskID == nil {
		return
	}
	task, ok := s.m.Task(strconv.FormatInt(*t.TaskID, 10))
	if !ok {
		return
	}
	if isTerminalStatus(task.lifecycleSnapshot().Status) {
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetDone, "")
		return
	}
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		// Leave the state running: the next tick retries the pause rather
		// than recording a budget stop that did not happen.
		log.Printf("[campaign] %d: budget pause target %d (task %s): %v", c.ID, t.ID, task.ID, err)
		return
	}
	_ = s.m.pg.SetCampaignTargetState(t.ID, endState, reason)
	log.Printf("[campaign] %d: target %d paused: %s", c.ID, t.ID, reason)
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
		_ = s.m.pg.MarkCampaignAdmitted(c.ID, now)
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
	task, err := s.m.createTaskWithContext(context.Background(), description, goal, db.TaskCreateOptions{
		Name:           campaignTaskName(c, t),
		CategoryID:     c.CategoryID,
		LLMProfileIDs:  c.LLMProfileIDs,
		TimeoutSeconds: c.TimeoutSeconds,
		InterceptRules: c.InterceptRules,
		TargetGate:     &targetGate,
		Turbo:          c.Turbo,
	}, nil)
	if err != nil {
		_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetFailed, "task creation failed: "+err.Error())
		log.Printf("[campaign] %d: target %d task creation failed: %v", c.ID, t.ID, err)
		return
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	attached, err := s.m.pg.AttachCampaignTargetTask(t.ID, taskID)
	if err != nil || !attached {
		_ = s.m.ApplyTaskPause(task.ID)
		log.Printf("[campaign] %d: target %d attach failed (attached=%v): %v", c.ID, t.ID, attached, err)
		return
	}
	// Seed exactly this target's exact-host operator scope through the same
	// guardrailed path as operator task creation. The campaign grants no
	// authorization beyond the one host the operator confirmed.
	if gw := db.DomainKey(s.llmHost()); gw != "" && db.DomainKey(t.ScopeValue) == gw {
		s.blockCampaignTarget(c, t, task, "target is the configured LLM gateway host")
		return
	}
	seeded, err := s.m.Assets().SeedInitialGoalOperatorScope(taskID, t.ScopeKind, t.ScopeValue,
		t.Target, fmt.Sprintf("campaign #%d target", c.ID))
	if err != nil || !seeded {
		reason := "scope seeding refused (block rule or hard-deny prefix)"
		if err != nil {
			reason = "scope seeding failed: " + err.Error()
		}
		s.blockCampaignTarget(c, t, task, reason)
		return
	}
	_ = s.m.pg.MarkCampaignAdmitted(c.ID, now)
	s.launchTask(task, description+" "+goal, false)
	log.Printf("[campaign] %d: target %d (%s) admitted as task %s", c.ID, t.ID, t.Target, task.ID)
}

// blockCampaignTarget parks a just-created task whose target scope could
// not be seeded: paused before launch, target blocked, siblings unaffected.
func (s *Server) blockCampaignTarget(c *db.Campaign, t *db.CampaignTarget, task *Task, reason string) {
	if err := s.m.ApplyTaskPause(task.ID); err != nil {
		log.Printf("[campaign] %d: pause blocked target %d task %s: %v", c.ID, t.ID, task.ID, err)
	}
	_ = s.m.pg.SetCampaignTargetState(t.ID, campaign.TargetBlocked, reason)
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
