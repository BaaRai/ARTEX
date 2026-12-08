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
			 VALUES ($1,'planner','claude-x','p-metrics',$2,'exp3-planner',1000,0,500,$3,$4,'')`,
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
		`artex_llm_calls{task="` + idStr + `",lane="planner",model="claude-x"} 2`,
		`artex_llm_input_tokens{task="` + idStr + `",lane="planner",model="claude-x"} 2000`,
		`artex_engine_active_llm_calls{task="` + idStr + `"}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing series %q\nbody:\n%s", want, body)
		}
	}
	// Um TYPE por NOME de métrica emitido (auditoria 08/12 B1): as famílias
	// antigas passavam com um único TYPE genérico enquanto as amostras usavam
	// outros nomes — promtool estrito leria tudo como untyped. Famílias cuja
	// fonte não existe no harness (goals/intents exigem task.Store; o canário
	// sobe Server sem store) não têm nem amostra nem TYPE — a asserção vira
	// condicional: emitiu amostra, exige o TYPE do nome.
	guaranteed := []string{
		"artex_build_info", "artex_db_table_bytes",
		"artex_refusals_24h", "artex_refusals_24h_terminal", "artex_refusals_24h_burned_tokens",
		"artex_llm_calls", "artex_llm_input_tokens", "artex_llm_output_tokens",
		"artex_llm_est_cost_usd", "artex_llm_priced",
		"artex_intercept_pending_total",
		"artex_engine_active_llm_calls", "artex_engine_paused",
	}
	conditional := []string{"artex_task_intents_running", "artex_task_goals_met", "artex_task_goals_total"}
	typeOnly := []string{"artex_intercept_pending"} // família vazia é promtext válido: sem pendências, o TYPE declara e nada amostra
	for _, name := range typeOnly {
		if !strings.Contains(body, "# TYPE "+name+" ") {
			t.Errorf("metric %q emitted without its own TYPE line\nbody:\n%s", name, body)
		}
	}
	for _, name := range guaranteed {
		if !strings.Contains(body, name+"{") && !strings.Contains(body, name+" ") {
			t.Errorf("metric %q emitted without any sample\nbody:\n%s", name, body)
		}
		if !strings.Contains(body, "# TYPE "+name+" ") {
			t.Errorf("metric %q emitted without its own TYPE line\nbody:\n%s", name, body)
		}
	}
	for _, name := range conditional {
		hasSample := strings.Contains(body, name+"{")
		hasType := strings.Contains(body, "# TYPE "+name+" ")
		if hasSample != hasType {
			t.Errorf("metric %q: sample=%v TYPE=%v must agree\nbody:\n%s", name, hasSample, hasType, body)
		}
	}
	// Merge (auditoria 08/12 M2): mesmo lane×model semeado duas vezes dá UMA
	// série por label set — contagem exata de ocorrências, não Contains.
	if n := strings.Count(body, `artex_llm_calls{task="`+idStr+`"`); n != 1 {
		t.Errorf("artex_llm_calls lines for the task = %d, want exactly 1 (merged)\nbody:\n%s", n, body)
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

// Auditoria 08/12 (M1/M2): a série de custo honra o contrato do cost-ledger —
// grupo com perfil removido/não-preçado lê "unpriced" (priced=0, custo é piso
// inferior), nunca zero falso de "grátis"; e dois perfis de preço para o MESMO
// lane×model colapsam numa única série (labels somados).
func TestMetricsLLMPricedAndMerged(t *testing.T) {
	pg, task, s := testCanaryServer(t)
	idStr := strconv.FormatInt(task.ID, 10)
	if !s.m.SetActive(idStr) {
		t.Fatal("SetActive failed on the canary task")
	}
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, idStr)
		_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE name='p-metrics-a'`)
	})

	// Perfil precificado: 1000 USD por 1M de input tokens, o resto zero —
	// os quatro preços preenchidos é o que mantém o grupo "priced".
	if _, err := pg.ExecContext(ctx,
		`INSERT INTO llm_profiles(name, format, model, price_input_per_m, price_output_per_m, price_cache_read_per_m, price_cache_write_per_m)
		 VALUES ('p-metrics-a','openai','claude-x',1000,0,0,0)`); err != nil {
		t.Fatalf("profile seed: %v", err)
	}
	seedRec := func(profile string) {
		if _, err := pg.ExecContext(ctx,
			`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, cache_write, status, response_body, raw_response)
			 VALUES ($1,'planner','claude-x',$2,$3,'exp3-planner',1000,0,0,'ok','','')`,
			time.Now().UTC().Truncate(time.Microsecond), profile, idStr); err != nil {
			t.Fatalf("seed %s: %v", profile, err)
		}
	}
	seedRec("p-metrics-a") // priced   → 1000/1e6*1000 = 1 USD
	seedRec("p-metrics-a") // priced   → mais 1 USD
	seedRec("p-metrics")   // PERFIL REMOVIDO → unpriced (LEFT JOIN sem match)

	scrape := func() string {
		rec := httptest.NewRecorder()
		s.metrics(rec, httptest.NewRequest(http.MethodGet, "/api/metrics", nil).WithContext(ctx))
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d", rec.Code)
		}
		return rec.Body.String()
	}
	labels := `task="` + idStr + `",lane="planner",model="claude-x"`

	body := scrape()
	// Merge: 3 chamadas / 3000 tokens INPUT num ÚNICO label set.
	if !strings.Contains(body, "artex_llm_calls{"+labels+"} 3") {
		t.Errorf("merged calls wrong\nbody:\n%s", body)
	}
	if !strings.Contains(body, "artex_llm_input_tokens{"+labels+"} 3000") {
		t.Errorf("merged input tokens wrong\nbody:\n%s", body)
	}
	if n := strings.Count(body, "artex_llm_calls{"+labels); n != 1 {
		t.Errorf("calls series count = %d, want 1\nbody:\n%s", n, body)
	}
	// Custo = só a parcela precificada (2 USD) + priced=0 dizendo que é piso.
	if !strings.Contains(body, "artex_llm_est_cost_usd{"+labels+"} 2\n") {
		t.Errorf("partial cost wrong (want 2)\nbody:\n%s", body)
	}
	if !strings.Contains(body, "artex_llm_priced{"+labels+"} 0\n") {
		t.Errorf("priced flag should be 0 with an unpriced profile\nbody:\n%s", body)
	}

	// Fase 2: some a linha não-preçada → tudo vira precificado, priced=1.
	if _, err := pg.ExecContext(ctx, `DELETE FROM llm_records WHERE task_id=$1 AND profile_name='p-metrics'`, idStr); err != nil {
		t.Fatalf("phase-2 delete: %v", err)
	}
	body = scrape()
	if !strings.Contains(body, "artex_llm_calls{"+labels+"} 2") {
		t.Errorf("phase-2 calls wrong\nbody:\n%s", body)
	}
	if !strings.Contains(body, "artex_llm_est_cost_usd{"+labels+"} 2\n") {
		t.Errorf("phase-2 cost wrong\nbody:\n%s", body)
	}
	if !strings.Contains(body, "artex_llm_priced{"+labels+"} 1\n") {
		t.Errorf("phase-2 priced flag should be 1\nbody:\n%s", body)
	}
}
