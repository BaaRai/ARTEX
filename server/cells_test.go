package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestCellsEndpoint pins the onda 2.3 report endpoint:
// GET /api/tasks/{id}/cells?format=json|md. json returns the db.CellCosts rows
// under {"cells":[...]}; md renders one table sorted by est_cost_usd DESC so
// the most expensive cell is what an operator sees first. A malformed format
// is a client error.
func TestCellsEndpoint(t *testing.T) {
	pg, task, s := testCanaryServer(t)
	idStr := strconv.FormatInt(task.ID, 10)

	const (
		profile = "cc-cell-priced"
		ghost   = "cc-cell-ghost"
	)
	taskID := idStr
	// The intent cell needs a real intent node: the finding below hangs off it
	// through the yields edge, as RecordFindingTx writes it in production.
	nodeID, err := pg.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "cells endpoint intent"}, 0, nil, "worker-1")
	if err != nil {
		t.Fatalf("seed node: %v", err)
	}
	sess := fmt.Sprintf("exp4-worker-i%d", nodeID)
	wantCell := fmt.Sprintf("intent %d", nodeID)
	now := time.Now().UTC().Truncate(time.Microsecond)
	seed := func(session, worker, prof string, in, out int) {
		_, err := pg.ExecContext(context.Background(),
			`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, status)
			 VALUES ($1,$2,'m',$3,$4,$5,$6,$7,'ok')`,
			now, worker, prof, taskID, session, in, out)
		if err != nil {
			t.Fatalf("seed record (%s): %v", session, err)
		}
	}
	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1::bigint`, taskID)
		_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE name IN ($1, $2)`, profile, ghost)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := pg.Exec(`INSERT INTO llm_profiles(name, format, model) VALUES ($1, 'anthropic', 'claude-x')`, profile); err != nil {
		t.Fatalf("seed profile: %v", err)
	}
	if _, err := pg.Exec(`UPDATE llm_profiles SET price_input_per_m=0.30, price_output_per_m=1.20, price_cache_read_per_m=0.03, price_cache_write_per_m=0.375 WHERE name=$1`, profile); err != nil {
		t.Fatalf("price profile: %v", err)
	}
	// intent cell: two priced calls (2M in / 1M out -> 0.60 + 1.20 = 1.80 USD);
	// planner: one ghost-profile call (unpriced, zero cost).
	seed(sess, "worker", profile, 1_000_000, 500_000)
	seed(sess, "worker", profile, 1_000_000, 500_000)
	seed("exp4-planner", "planner", ghost, 100_000, 10_000)
	if _, err := pg.Exploration(task.ExplorationID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: task.ID, IntentID: nodeID, VulnClass: "xss", Name: "cells finding",
		Severity: "low", Summary: "s", Evidence: "e", Worker: "worker-1",
	}); err != nil {
		t.Fatalf("seed finding: %v", err)
	}

	do := func(url string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, url, nil)
		rec := httptest.NewRecorder()
		s.cells(rec, req.WithContext(context.Background()))
		return rec
	}

	type cellOut struct {
		Cell         string  `json:"cell"`
		IntentID     int64   `json:"intent_id"`
		Calls        int     `json:"calls"`
		InputTokens  int64   `json:"input_tokens"`
		OutputTokens int64   `json:"output_tokens"`
		EstCostUSD   float64 `json:"est_cost_usd"`
		Findings     int     `json:"findings"`
	}

	// Default format = json.
	rec := do("/api/tasks/" + idStr + "/cells")
	if rec.Code != http.StatusOK {
		t.Fatalf("json status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Cells []cellOut `json:"cells"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("json body: %v (%s)", err, rec.Body.String())
	}
	var intent *cellOut
	for i := range out.Cells {
		if out.Cells[i].Cell == wantCell {
			intent = &out.Cells[i]
		}
	}
	if intent == nil || intent.IntentID != nodeID || intent.Calls != 2 ||
		intent.InputTokens != 2_000_000 || intent.OutputTokens != 1_000_000 ||
		math.Abs(intent.EstCostUSD-1.80) > 1e-9 || intent.Findings != 1 {
		t.Errorf("json cells = %+v, want %s row (calls=2, in=2000000, out=1000000, cost=1.80, findings=1)", out.Cells, wantCell)
	}

	// md: table sorted by cost desc — the priced intent row comes first.
	rec = do("/api/tasks/" + idStr + "/cells?format=md")
	if rec.Code != http.StatusOK {
		t.Fatalf("md status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "| cell |") {
		t.Errorf("md body missing table header:\n%s", body)
	}
	if !strings.Contains(body, wantCell) {
		t.Errorf("md body missing %s row:\n%s", wantCell, body)
	}
	iIntent := strings.Index(body, wantCell)
	iPlanner := strings.Index(body, "planning")
	if iIntent < 0 || iPlanner < 0 || iIntent > iPlanner {
		t.Errorf("md ordering wrong (intent=%d planner=%d), want cost-desc:\n%s", iIntent, iPlanner, body)
	}

	// Malformed format is a client error.
	rec = do("/api/tasks/" + idStr + "/cells?format=yaml")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad format status = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}
}
