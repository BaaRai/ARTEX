package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/campaign"
	"github.com/Autumn-27/artex/db"
)

// Campaign HTTP surface: preview creates nothing, create lands in draft with
// the invalid target blocked in isolation, and lifecycle guards hold.
// Admission itself is covered by the pure scheduler tests in the campaign
// package (no LLM/network here).
func TestCampaignHTTPPreviewCreateCancel(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	name := fmt.Sprintf("campaign-%d", time.Now().UnixNano())
	payload := map[string]any{
		"name": name, "description": "desc", "goal": "assess the target for authentication and access-control weaknesses and report confirmed findings with evidence",
		"targets":                  []string{"a.example.com", "*.example.com", "https://b.example.com/login"},
		"stagger_seconds":          120,
		"max_concurrent":           2,
		"per_target_budget_micros": 5_000_000,
		"campaign_budget_micros":   9_000_000,
	}
	code, preview := do(http.MethodPost, "/api/campaigns/preview", payload)
	if code != http.StatusOK {
		t.Fatalf("preview status=%d body=%v", code, preview)
	}
	plan, _ := preview["plan"].(map[string]any)
	if plan["valid_count"] != float64(2) || plan["blocked_count"] != float64(1) {
		t.Fatalf("preview plan = %v, want 2 valid / 1 blocked", plan)
	}
	if preview["turbo"] != false {
		t.Fatalf("turbo must default off for campaigns, preview=%v", preview["turbo"])
	}

	code, created := do(http.MethodPost, "/api/campaigns", payload)
	if code != http.StatusCreated {
		t.Fatalf("create status=%d body=%v", code, created)
	}
	campaignObj, _ := created["campaign"].(map[string]any)
	id := int64(campaignObj["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM campaigns WHERE id=$1`, id) })
	if campaignObj["campaign_budget_micros"] != float64(9_000_000) {
		t.Fatalf("created campaign_budget_micros=%v, want 9000000", campaignObj["campaign_budget_micros"])
	}
	if campaignObj["status"] != "draft" {
		t.Fatalf("created campaign status=%v, want draft (nothing starts on create)", campaignObj["status"])
	}

	code, view := do(http.MethodGet, fmt.Sprintf("/api/campaigns/%d", id), nil)
	if code != http.StatusOK {
		t.Fatalf("get status=%d body=%v", code, view)
	}
	counts, _ := view["counts_by_state"].(map[string]any)
	if counts["pending"] != float64(2) || counts["blocked"] != float64(1) {
		t.Fatalf("counts=%v, want 2 pending / 1 blocked", counts)
	}

	// Lifecycle guards: pause/resume need running/paused; cancel from draft
	// works and is terminal.
	if code, _ := do(http.MethodPost, fmt.Sprintf("/api/campaigns/%d/pause", id), nil); code != http.StatusConflict {
		t.Fatalf("pause draft status=%d, want 409", code)
	}
	if code, _ := do(http.MethodPost, fmt.Sprintf("/api/campaigns/%d/resume", id), nil); code != http.StatusConflict {
		t.Fatalf("resume draft status=%d, want 409", code)
	}
	code, cancelled := do(http.MethodPost, fmt.Sprintf("/api/campaigns/%d/cancel", id), nil)
	if code != http.StatusOK {
		t.Fatalf("cancel status=%d body=%v", code, cancelled)
	}
	counts, _ = cancelled["counts_by_state"].(map[string]any)
	if counts["cancelled"] != float64(2) || counts["blocked"] != float64(1) {
		t.Fatalf("after cancel counts=%v, want 2 cancelled / 1 blocked", counts)
	}
	if code, _ := do(http.MethodPost, fmt.Sprintf("/api/campaigns/%d/start", id), nil); code != http.StatusConflict {
		t.Fatalf("start cancelled status=%d, want 409", code)
	}
	if code, _ := do(http.MethodGet, "/api/campaigns/999999999", nil); code != http.StatusNotFound {
		t.Fatalf("get missing status=%d, want 404", code)
	}
}

// The goal gate runs per target: a short composed goal blocks only its own
// target, even when an earlier, longer target passes.
func TestCampaignGoalGateBlocksOnlyFailingTarget(t *testing.T) {
	plan, err := campaign.BuildPlan(
		[]string{"https://longhost.example.com/", "ab.io"},
		campaign.Settings{MaxConcurrent: 2},
	)
	if err != nil {
		t.Fatal(err)
	}
	applyCampaignGoalGate(&plan, "assess https://example.com for auth weaknesses and report")
	if plan.ValidCount != 1 || plan.BlockedCount != 1 {
		t.Fatalf("valid=%d blocked=%d, want 1/1", plan.ValidCount, plan.BlockedCount)
	}
	if !plan.Targets[0].Valid || plan.Targets[1].Valid || plan.Targets[1].Error == "" {
		t.Fatalf("targets=%+v, want first valid, second blocked with error", plan.Targets)
	}
}

// Blocking a target at the goal gate must recalculate the plan estimates:
// the preview may not price or stagger a target that will not run.
func TestCampaignGoalGateRecalculatesPlanEstimates(t *testing.T) {
	plan, err := campaign.BuildPlan(
		[]string{"https://longhost.example.com/", "ab.io"},
		campaign.Settings{StaggerSeconds: 120, MaxConcurrent: 2, PerTargetBudgetMicros: 5_000_000},
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.MaxSpendMicros != 10_000_000 || plan.EstimatedDurationSec != 120 {
		t.Fatalf("pre-gate estimates = %d micros / %ds, want 10000000 / 120",
			plan.MaxSpendMicros, plan.EstimatedDurationSec)
	}
	applyCampaignGoalGate(&plan, "assess https://example.com for auth weaknesses and report")
	if plan.ValidCount != 1 {
		t.Fatalf("valid=%d, want 1", plan.ValidCount)
	}
	if plan.MaxSpendMicros != 5_000_000 || plan.EstimatedDurationSec != 0 {
		t.Fatalf("post-gate estimates = %d micros / %ds, want 5000000 / 0 for the one remaining target",
			plan.MaxSpendMicros, plan.EstimatedDurationSec)
	}
}

// makeCampaignFixture persists a campaign with the given targets and
// returns it with its target rows. The campaign is removed at test end.
func makeCampaignFixture(t *testing.T, g *gateServer, status string, stagger, maxConcurrent int, targets []db.CampaignTarget) (*db.Campaign, []db.CampaignTarget) {
	t.Helper()
	created, rows, err := g.m.pg.CreateCampaign(db.Campaign{
		Name:           fmt.Sprintf("campaign-fixture-%d", time.Now().UnixNano()),
		Description:    "desc",
		Goal:           "assess the target for authentication and access-control weaknesses and report confirmed findings with evidence",
		TargetGate:     true,
		StaggerSeconds: stagger,
		MaxConcurrent:  maxConcurrent,
	}, targets)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM campaigns WHERE id=$1`, created.ID) })
	if status != campaign.StatusDraft {
		won, err := g.m.pg.SetCampaignStatus(created.ID, status, "", campaign.StatusDraft)
		if err != nil || !won {
			t.Fatalf("set campaign status %s: won=%v err=%v", status, won, err)
		}
		created.Status = status
	}
	return created, rows
}

func campaignTargetRow(t *testing.T, g *gateServer, campaignID, targetID int64) db.CampaignTarget {
	t.Helper()
	rows, err := g.m.pg.ListCampaignTargets(campaignID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID == targetID {
			return row
		}
	}
	t.Fatalf("target %d not found in campaign %d", targetID, campaignID)
	return db.CampaignTarget{}
}

// A cancelled campaign whose interrupted admission is already paused keeps
// a retired admission marker. The scheduler retry must finish an
// outstanding local pause cleanup before clearing any marker, and must
// clear both markers once cleanup succeeds — otherwise individual Resume
// stays fenced forever. Needs PostgreSQL (ARTEX_PG_DSN).
func TestCampaignRetryFinishesCleanupAndClearsRetiredAdmissionMarker(t *testing.T) {
	g := newGateServer(t)
	created, rows := makeCampaignFixture(t, g, campaign.StatusCancelled, 0, 1, []db.CampaignTarget{
		{Target: "a.example.com", ScopeKind: "subdomain", ScopeValue: "a.example.com", State: campaign.TargetPending},
	})
	task := g.newTask(t, db.TaskCreateOptions{StartPaused: true})
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if attached, err := g.m.pg.AttachCampaignTargetTask(rows[0].ID, taskID); err != nil || !attached {
		t.Fatalf("attach: attached=%v err=%v", attached, err)
	}
	// Interrupted admission, already paused, cleanup unfinished, and no
	// pause_pending: the retired admission marker alone must be found.
	task.localPauseIncomplete = true
	survived := errors.New("fixture: local cleanup incomplete")
	g.s.engine.localCleanup = func(string, ExecPrivilege) error { return survived }

	g.s.retryPendingCampaignPauses()
	row := campaignTargetRow(t, g, created.ID, rows[0].ID)
	if !row.AdmissionPending || !row.PausePending {
		t.Fatalf("after failed cleanup markers admission=%v pause=%v, want both kept for retry",
			row.AdmissionPending, row.PausePending)
	}
	if !task.localPauseIncomplete {
		t.Fatal("cleanup flag cleared although cleanup still fails")
	}

	g.s.engine.localCleanup = func(string, ExecPrivilege) error { return nil }
	g.s.retryPendingCampaignPauses()
	row = campaignTargetRow(t, g, created.ID, rows[0].ID)
	if row.AdmissionPending || row.PausePending {
		t.Fatalf("after successful cleanup markers admission=%v pause=%v, want both cleared",
			row.AdmissionPending, row.PausePending)
	}
	if task.localPauseIncomplete {
		t.Fatal("cleanup flag still set after successful cleanup retry")
	}
	if row.State != campaign.TargetCancelled {
		t.Fatalf("target state=%q, want cancelled", row.State)
	}
}

// The budget-pause path has the same cleanup obligation: an already-paused
// task with unfinished local cleanup must not be reported stopped (slot
// freed, pause_pending cleared) until the cleanup retry succeeds. Needs
// PostgreSQL (ARTEX_PG_DSN).
func TestCampaignBudgetPauseRetriesLocalCleanup(t *testing.T) {
	g := newGateServer(t)
	created, rows := makeCampaignFixture(t, g, campaign.StatusRunning, 0, 1, []db.CampaignTarget{
		{Target: "a.example.com", ScopeKind: "subdomain", ScopeValue: "a.example.com", State: campaign.TargetPending},
	})
	task := g.newTask(t, db.TaskCreateOptions{StartPaused: true})
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if attached, err := g.m.pg.AttachCampaignTargetTask(rows[0].ID, taskID); err != nil || !attached {
		t.Fatalf("attach: attached=%v err=%v", attached, err)
	}
	if err := g.m.pg.SetCampaignTargetAdmissionPending(rows[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if err := g.m.pg.SetCampaignTargetPausePending(rows[0].ID, true); err != nil {
		t.Fatal(err)
	}
	target := campaignTargetRow(t, g, created.ID, rows[0].ID)
	task.localPauseIncomplete = true
	g.s.engine.localCleanup = func(string, ExecPrivilege) error {
		return errors.New("fixture: local cleanup incomplete")
	}
	if g.s.pauseCampaignTargetForBudget(created, &target, campaign.TargetBudgetExceeded, "per-target budget reached") {
		t.Fatal("budget pause reported stopped while local cleanup is unfinished")
	}
	if row := campaignTargetRow(t, g, created.ID, rows[0].ID); !row.PausePending {
		t.Fatal("pause_pending cleared while local cleanup is unfinished")
	}

	g.s.engine.localCleanup = func(string, ExecPrivilege) error { return nil }
	if !g.s.pauseCampaignTargetForBudget(created, &target, campaign.TargetBudgetExceeded, "per-target budget reached") {
		t.Fatal("budget pause still failing after cleanup succeeded")
	}
	row := campaignTargetRow(t, g, created.ID, rows[0].ID)
	if row.PausePending || row.State != campaign.TargetBudgetExceeded {
		t.Fatalf("after cleanup row=%+v, want pause_pending cleared and budget_exceeded", row)
	}
	if task.localPauseIncomplete {
		t.Fatal("cleanup flag still set after successful cleanup retry")
	}
}

// Recovery launching an interrupted admission counts as an admission for
// the stagger: a pending sibling must not start in the same tick just
// because last_admitted_at was stale at tick start. Needs PostgreSQL
// (ARTEX_PG_DSN).
func TestCampaignRecoveryLaunchStaggersPendingSibling(t *testing.T) {
	g := newGateServer(t)
	created, rows := makeCampaignFixture(t, g, campaign.StatusRunning, 3600, 2, []db.CampaignTarget{
		{Target: "a.example.com", ScopeKind: "subdomain", ScopeValue: "a.example.com", State: campaign.TargetPending},
		{Target: "b.example.com", ScopeKind: "subdomain", ScopeValue: "b.example.com", State: campaign.TargetPending},
	})
	task := g.newTask(t, db.TaskCreateOptions{StartPaused: true})
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if attached, err := g.m.pg.AttachCampaignTargetTask(rows[0].ID, taskID); err != nil || !attached {
		t.Fatalf("attach: attached=%v err=%v", attached, err)
	}
	// The stagger clock is long stale: without the snapshot update the
	// pending sibling would be admitted in the recovery tick itself.
	if err := g.m.pg.MarkCampaignAdmitted(created.ID, time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	fresh, err := g.m.pg.GetCampaign(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	g.s.tickCampaign(fresh, time.Now())

	recovered := campaignTargetRow(t, g, created.ID, rows[0].ID)
	if recovered.AdmissionPending {
		t.Fatalf("recovered target still admission_pending: %+v", recovered)
	}
	sibling := campaignTargetRow(t, g, created.ID, rows[1].ID)
	if sibling.TaskID != nil || sibling.State != campaign.TargetPending {
		t.Fatalf("sibling admitted inside the recovery stagger window: %+v", sibling)
	}
	after, err := g.m.pg.GetCampaign(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.LastAdmittedAt == nil || time.Since(*after.LastAdmittedAt) > time.Minute {
		t.Fatalf("last_admitted_at=%v, want stamped at the recovery launch", after.LastAdmittedAt)
	}
}
