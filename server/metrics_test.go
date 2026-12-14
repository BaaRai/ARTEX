package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Onda 17 (achado A6 da auditoria de 2026-12-07): GET /api/metrics expõe
// promtext escrito à mão a partir de queries que já existiam — zero dep nova.
// Fixa o contrato: content-type prometheus, build info, a família de refusals
// com a janela fixa de 24h, o tamanho das tabelas sob retenção (o laço de
// medição do A2) e as famílias escopadas à task ATIVA. E fixa a política de
// degradação: sem task ativa as famílias escopadas somem, o scrape continua 200.
func TestMetricsEndpoint(t *testing.T) {
	pg, task, s := testCanaryServer(t)
	idStr := strconv.FormatInt(task.ID, 10)
	if !s.m.SetActive(idStr) {
		t.Fatal("SetActive failed on the canary task")
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, idStr) })

	// Mesma semeadura do refusals_stats_test: 1 refusal_terminal + 1 ok.
	seed := func(status, cat string) {
		body := `{"stop_reason":"refusal","stop_details":{"category":"` + cat + `"}}`
		if _, err := pg.ExecContext(context.Background(),
			`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, cache_write, status, response_body, raw_response)
			 VALUES ($1,'planner','claude"x','p-metrics',$2,'exp3-planner',1000,0,500,$3,$4,'')`,
			time.Now().UTC().Truncate(time.Microsecond), idStr, status, body); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	seed("refusal_terminal", "bio")
	seed("ok", "cyber")

	scrape := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.metrics(rec, httptest.NewRequest(http.MethodGet, "/api/metrics", nil).WithContext(context.Background()))
		return rec
	}

	rec := scrape()
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("content-type = %q, want text/plain prometheus", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"# TYPE artex_build_info gauge",
		`artex_build_info{version=`,
		`artex_refusals_24h{category="bio"} 1`,
		`artex_refusals_24h_terminal{category="bio"} 1`,
		`artex_db_table_bytes{table="llm_records"}`,
		`artex_db_table_bytes{table="side_question_sessions"}`,
		// Label values are escaped once, the prometheus way (\" not \\\").
		`artex_llm_calls{task="` + idStr + `",lane="planner",model="claude\"x"} 2`,
		`artex_llm_input_tokens{task="` + idStr + `",lane="planner",model="claude\"x"} 2000`,
		`artex_engine_active_llm_calls{task="` + idStr + `"}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing series %q\nbody:\n%s", want, body)
		}
	}
	// Every sample's metric name has exactly one TYPE line, and its samples
	// form one contiguous group (the prometheus text format rules).
	typed, closed, cur := map[string]bool{}, map[string]bool{}, ""
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if rest, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name := strings.Fields(rest)[0]
			if typed[name] {
				t.Errorf("duplicate TYPE line for %s", name)
			}
			typed[name] = true
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		name := line[:strings.IndexAny(line, "{ ")]
		if !typed[name] {
			t.Errorf("sample %q has no TYPE line for %s", line, name)
		}
		if name != cur {
			if closed[name] {
				t.Errorf("samples of %s are not one contiguous group", name)
			}
			closed[name], cur = true, name
		}
	}

	// Degradação: sem task ativa as famílias escopadas somem — o scrape global
	// continua de pé (gauge sem sujeito é ruído, não zero).
	s.m.active = ""
	rec2 := scrape()
	if rec2.Code != http.StatusOK {
		t.Fatalf("no-active-task code = %d, want 200", rec2.Code)
	}
	if strings.Contains(rec2.Body.String(), "artex_intercept_pending_total") ||
		strings.Contains(rec2.Body.String(), "artex_llm_calls{") {
		t.Error("task-scoped family emitted with no active task")
	}
	if !strings.Contains(rec2.Body.String(), "artex_build_info{") {
		t.Error("global family missing with no active task")
	}
}
