package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
