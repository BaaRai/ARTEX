package server

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The cost ledger: profile prices (EUR per 1M tokens) turn token buckets into
// EUR on the usage aggregation; unpriced profiles stay nil.
func TestCostLedgerEurOnUsage(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "cost-test", Format: "openai", Model: "m", APIKey: "k",
		PriceInputPerM: 1.5, PriceOutputPerM: 4.0, PriceCacheReadPerM: 0.15,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pid) })

	stored, err := m.pg.ProfileByID(pid)
	if err != nil || stored == nil {
		t.Fatalf("ProfileByID: %v %v", stored, err)
	}
	if stored.PriceInputPerM != 1.5 || stored.PriceOutputPerM != 4.0 || stored.PriceCacheReadPerM != 0.15 || stored.PriceCacheWritePerM != 0 {
		t.Fatalf("prices did not round-trip: %+v", *stored)
	}

	if _, err := m.pg.Exec(`INSERT INTO llm_usage(task_id, profile_name, model, input_tokens, output_tokens, cache_read, cache_write, ts)
		VALUES ('', 'cost-test', 'm', 2000000, 500000, 1000000, 0, now())`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE profile_name='cost-test'`) })

	profiles, err := m.pg.UsageByProfile()
	if err != nil {
		t.Fatal(err)
	}
	var got *float64
	for _, p := range profiles {
		if p.ProfileName == "cost-test" {
			got = p.CostEur
		}
	}
	if got == nil {
		t.Fatal("priced profile has no cost_eur")
	}
	want := 1.0*1.5 + 0.5*4.0 + 1.0*0.15 // fresh input 1M (2M incl. 1M cached) + 0.5M out + 1M cache-read = 3.65
	if d := *got - want; d > 0.001 || d < -0.001 {
		t.Fatalf("cost_eur = %v, want %v", *got, want)
	}
}

// Prices saved through the profile API come back in the profile list, so the
// settings dialog can show them and send them back unchanged on the next save.
// A negative price is stored as unset.
func TestProfilePricesThroughAPI(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx := t.Context()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	body, _ := json.Marshal(map[string]any{
		"name": "price-api-test", "format": "openai", "model": "m", "api_key": "k",
		"price_input_per_m": 2.5, "price_output_per_m": 10, "price_cache_read_per_m": -1,
	})
	rec := httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("save: HTTP %d %s", rec.Code, rec.Body.String())
	}
	var saved struct{ ID int64 }
	_ = json.Unmarshal(rec.Body.Bytes(), &saved)
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", saved.ID) })

	listed := func() LLMProfileDTO {
		t.Helper()
		rec := httptest.NewRecorder()
		s.pgListProfiles(rec, httptest.NewRequest(http.MethodGet, "/api/llm/profiles", nil))
		var list struct{ Profiles []LLMProfileDTO }
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		for _, p := range list.Profiles {
			if p.ID == strconv.FormatInt(saved.ID, 10) {
				return p
			}
		}
		t.Fatal("saved profile missing from the list")
		return LLMProfileDTO{}
	}
	check := func(when string) {
		t.Helper()
		p := listed()
		if p.PriceInputPerM != 2.5 || p.PriceOutputPerM != 10 || p.PriceCacheReadPerM != 0 || p.PriceCacheWritePerM != 0 {
			t.Fatalf("%s: listed prices = %v %v %v %v; want 2.5 10 0 0", when, p.PriceInputPerM, p.PriceOutputPerM, p.PriceCacheReadPerM, p.PriceCacheWritePerM)
		}
	}
	check("after create")

	// An API save that leaves the prices out keeps them.
	body, _ = json.Marshal(map[string]any{"id": saved.ID, "name": "price-api-test", "format": "openai", "model": "m2"})
	rec = httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("update: HTTP %d %s", rec.Code, rec.Body.String())
	}
	check("after an update without prices")
}

func TestCostLedgerEndpoint(t *testing.T) {
	pg, task, s := testCanaryServer(t)
	// Production llm_records.task_id carries the numeric task registry id as
	// TEXT (llmrec.WithTaskID), so the seeded rows must use the real task id to
	// be visible through /api/tasks/{id}/cost-ledger.
	idStr := strconv.FormatInt(task.ID, 10)

	const profile = "cl-costsrv-priced"
	taskID := idStr
	if _, err := pg.Exec(`INSERT INTO llm_profiles(name, format, model) VALUES ($1, 'anthropic', 'claude-x')`, profile); err != nil {
		t.Fatalf("seed profile: %v", err)
	}
	// All four price columns must be non-NULL for a row to count as priced
	// (the spec is "unpriced, never a wrong number"); cache prices stay out of
	// the expected cost because the seed carries zero cache tokens.
	if _, err := pg.Exec(`UPDATE llm_profiles SET price_input_per_m=0.30, price_output_per_m=1.20, price_cache_read_per_m=0.03, price_cache_write_per_m=0.375 WHERE name=$1`, profile); err != nil {
		t.Fatalf("price profile: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	seed := func(worker, model, prof string, in, out int, ts time.Time) {
		_, err := pg.ExecContext(context.Background(),
			`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, input_tokens, output_tokens, status)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,'ok')`,
			ts, worker, model, prof, taskID, in, out)
		if err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}
	seed("worker", "claude-x", profile, 1_000_000, 500_000, now) // priced: 0.30 + 0.60 = 0.90
	seed("planner", "gpt-y", "cl-costsrv-ghost", 100, 50, now)   // ghost profile: unpriced
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE name IN ($1, $2)`, profile, "cl-costsrv-ghost")
	})

	var out struct {
		Rows []struct {
			Lane         string  `json:"lane"`
			Model        string  `json:"model"`
			Calls        int     `json:"calls"`
			InputTokens  int64   `json:"input_tokens"`
			OutputTokens int64   `json:"output_tokens"`
			Priced       bool    `json:"priced"`
			EstCostUSD   float64 `json:"est_cost_usd"`
		} `json:"rows"`
		Advice []struct {
			Category string `json:"category"`
			Tier     string `json:"tier"`
		} `json:"advice"`
	}

	do := func(url string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, url, nil)
		rec := httptest.NewRecorder()
		s.costLedger(rec, req.WithContext(context.Background()))
		return rec
	}

	// Baseline: both lanes, exact cost on the priced one, advice pinned to the
	// claude-pool tier split.
	rec := do("/api/tasks/" + idStr + "/cost-ledger")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response json: %v (%s)", err, rec.Body.String())
	}
	if len(out.Rows) != 2 {
		t.Fatalf("rows = %+v, want 2", out.Rows)
	}
	var pricedRow, unpricedRow *struct {
		Lane         string  `json:"lane"`
		Model        string  `json:"model"`
		Calls        int     `json:"calls"`
		InputTokens  int64   `json:"input_tokens"`
		OutputTokens int64   `json:"output_tokens"`
		Priced       bool    `json:"priced"`
		EstCostUSD   float64 `json:"est_cost_usd"`
	}
	for i := range out.Rows {
		switch out.Rows[i].Lane {
		case "worker":
			pricedRow = &out.Rows[i]
		default:
			unpricedRow = &out.Rows[i]
		}
	}
	if pricedRow == nil || unpricedRow == nil || pricedRow.Priced != true ||
		pricedRow.InputTokens != 1_000_000 || pricedRow.OutputTokens != 500_000 || math.Abs(pricedRow.EstCostUSD-0.90) > 1e-9 {
		t.Errorf("rows = %+v, want priced worker row with est_cost_usd=0.90", out.Rows)
	}
	if unpricedRow.Priced || unpricedRow.EstCostUSD != 0 {
		t.Errorf("ghost row = %+v, want unpriced at zero cost", unpricedRow)
	}
	wantAdvice := [][2]string{{"offensive", "frontier"}, {"defensive", "workhorse"}, {"routine", "volume"}}
	if len(out.Advice) != len(wantAdvice) {
		t.Fatalf("advice = %+v, want %v", out.Advice, wantAdvice)
	}
	for i, want := range wantAdvice {
		if out.Advice[i].Category != want[0] || out.Advice[i].Tier != want[1] {
			t.Errorf("advice[%d] = {%s %s}, want {%s %s}", i, out.Advice[i].Category, out.Advice[i].Tier, want[0], want[1])
		}
	}

	// Since window in the future: same shape, zero rows.
	out = struct {
		Rows []struct {
			Lane         string  `json:"lane"`
			Model        string  `json:"model"`
			Calls        int     `json:"calls"`
			InputTokens  int64   `json:"input_tokens"`
			OutputTokens int64   `json:"output_tokens"`
			Priced       bool    `json:"priced"`
			EstCostUSD   float64 `json:"est_cost_usd"`
		} `json:"rows"`
		Advice []struct {
			Category string `json:"category"`
			Tier     string `json:"tier"`
		} `json:"advice"`
	}{}
	rec = do("/api/tasks/" + idStr + "/cost-ledger?since=" + now.Add(time.Hour).UTC().Format(time.RFC3339))
	if rec.Code != http.StatusOK {
		t.Fatalf("since status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("since json: %v (%s)", err, rec.Body.String())
	}
	if len(out.Rows) != 0 {
		t.Fatalf("since rows = %+v, want none", out.Rows)
	}

	// Malformed since is a client error, not a 500.
	rec = do("/api/tasks/" + idStr + "/cost-ledger?since=tomorrow")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad since status = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}
}
