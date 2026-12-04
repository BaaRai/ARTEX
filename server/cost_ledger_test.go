package server

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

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
	seed("planner", "gpt-y", "cl-costsrv-ghost", 100, 50, now)  // ghost profile: unpriced
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE name IN ($1, $2)`, profile, "cl-costsrv-ghost")
	})

	var out struct {
		Rows   []struct {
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
		Rows   []struct {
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
