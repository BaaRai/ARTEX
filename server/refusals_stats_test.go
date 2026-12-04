package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Onda 3.2 operator visibility: GET /api/refusals/stats summarizes the
// refusal corpus per category with the terminal split — "bio/frontier_llm/
// reasoning_extraction charging full rate" is a PROMPT BUG signal, so the
// numbers have to be one glance away (spec AC 2).

func TestRefusalsStatsEndpoint(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	s := &Server{m: &Manager{pg: pg, tasks: map[string]*Task{}}, engine: NewEngine(nil), ctx: context.Background()}

	taskID := "stats-" + t.Name()
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID); _ = pg.Close() })

	seed := func(status, cat string) {
		body := `{"stop_reason":"refusal","stop_details":{"category":"` + cat + `"}}`
		if _, err := pg.ExecContext(context.Background(),
			`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, cache_write, status, response_body, raw_response)
			 VALUES ($1,'planner','claude-x','p-stats',$2,'exp3-planner',1000,0,500,$3,$4,'')`,
			time.Now().UTC().Truncate(time.Microsecond), taskID, status, body); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	seed("ok", "cyber")
	seed("refusal_terminal", "bio")
	seed("refusal_terminal", "bio")

	req := httptest.NewRequest(http.MethodGet, "/api/refusals/stats?since=24h", nil)
	rec := httptest.NewRecorder()
	s.refusalStats(rec, req.WithContext(context.Background()))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Categories []struct {
			Category     string `json:"category"`
			Total        int    `json:"total"`
			Terminal     int    `json:"terminal"`
			BurnedTokens int64  `json:"burned_tokens"`
		} `json:"categories"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("parse %q: %v", rec.Body.String(), err)
	}
	byCat := map[string]struct{ Total, Terminal int }{}
	for _, c := range out.Categories {
		byCat[c.Category] = struct{ Total, Terminal int }{c.Total, c.Terminal}
	}
	if got := byCat["bio"]; got.Total != 2 || got.Terminal != 2 {
		t.Fatalf("bio = %+v, want 2/2 terminal", got)
	}
	if got := byCat["cyber"]; got.Total != 1 || got.Terminal != 0 {
		t.Fatalf("cyber = %+v, want 1/0", got)
	}
}
