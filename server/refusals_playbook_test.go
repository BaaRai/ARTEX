package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Onda 14: /api/refusals/stats já existia (o número); faltava a decisão. Este
// teste planta três formas do corpus e cobre as três regras + o caso vazio.
func TestRefusalPlaybookAdvice(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	const marker = "artex_t14_playbook"
	// As linhas nascem com 48h e a consulta usa since=96h de propósito:
	// TestRefusalsStatsEndpoint conta o corpus INTEIRO da janela de 24h sem filtro
	// por marcador, então qualquer seed compartilhado vira contagem dele (medido:
	// meu bio inflava o dele para 3/3). Janela deslocada mantém os dois testes
	// donos do próprio número.
	seed := func(body, status string, inTokens, cacheWrite int64) {
		if _, err := m.pg.ExecContext(ctx, `INSERT INTO llm_records (ts, model, profile_name, task_id, input_tokens, cache_write, status, response_body) VALUES (now() - interval '48 hours','claude-test','p',$1,$2,$3,$4,$5)`, marker, inTokens, cacheWrite, status, body); err != nil {
			t.Fatal(err)
		}
	}
	// bio com terminal: a escada já gastou o segundo refusal → troca de família.
	seed(`{"stop_reason":"refusal","stop_details":{"category":"bio"}}`, "refusal_terminal", 9000, 1000)
	// cyber em peso: pre-output, quase grátis → aceitar.
	for i := 0; i < 6; i++ {
		seed(`{"stop_reason":"refusal","stop_details":{"category":"cyber"}}`, "ok", 100, 0)
	}
	t.Cleanup(func() {
		_, _ = m.pg.ExecContext(ctx, `DELETE FROM llm_records WHERE task_id=$1`, marker)
	})

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec := get("/api/refusals/playbook?since=96h")
	if rec.Code != http.StatusOK {
		t.Fatalf("playbook status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Totals struct {
			Refusals       int   `json:"refusals"`
			BurnedTokens   int64 `json:"burned_tokens"`
			FullRateBurned int64 `json:"full_rate_burned_tokens"`
		} `json:"totals"`
		Entries []struct {
			Category string  `json:"category"`
			Total    int     `json:"total"`
			Terminal int     `json:"terminal"`
			Share    float64 `json:"share"`
			Action   string  `json:"action"`
			Advice   string  `json:"advice"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v\n%s", err, rec.Body.String())
	}

	if out.Totals.Refusals != 7 {
		t.Errorf("totals.refusals = %d, want 7 (1 bio + 6 cyber)", out.Totals.Refusals)
	}
	if out.Totals.FullRateBurned <= 0 {
		t.Errorf("full_rate_burned_tokens = %d, want the bio cost counted", out.Totals.FullRateBurned)
	}
	byCat := map[string]struct {
		Action, Advice string
		Share          float64
	}{}
	for _, e := range out.Entries {
		byCat[e.Category] = struct {
			Action, Advice string
			Share          float64
		}{e.Action, e.Advice, e.Share}
		if e.Advice == "" {
			t.Errorf("categoria %q sem advice — o endpoint devolveu número e não decisão", e.Category)
		}
	}
	bio, ok := byCat["bio"]
	if !ok || bio.Action != "escalate_profile_family" {
		t.Errorf("bio action = %+v, want escalate_profile_family (terminal>0)", bio)
	}
	cyber, ok := byCat["cyber"]
	if !ok || cyber.Action != "accept" {
		t.Errorf("cyber action = %+v, want accept (pre-output, custo ~zero)", cyber)
	}
	if bio.Share <= 0 || bio.Share >= cyber.Share {
		t.Errorf("shares = bio %.3f cyber %.3f, want bio > cyber", bio.Share, cyber.Share)
	}
	// Maior custo primeiro: bio queimou 10x mais token que qualquer cyber.
	if len(out.Entries) > 1 && out.Entries[0].Category != "bio" {
		t.Errorf("ordem = %s primeiro, want bio (maior burned_tokens)", out.Entries[0].Category)
	}

	if rec := get("/api/refusals/playbook?since=banana"); rec.Code != http.StatusBadRequest {
		t.Errorf("since inválido: status=%d, want 400", rec.Code)
	}
	// Janela sem nada no corpus = lista vazia e totais zero, nunca erro.
	if rec := get("/api/refusals/playbook?since=1ms"); rec.Code != http.StatusOK {
		t.Errorf("janela vazia: status=%d, want 200", rec.Code)
	} else {
		var empty struct {
			Totals struct {
				Refusals int `json:"refusals"`
			} `json:"totals"`
			Entries []json.RawMessage `json:"entries"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &empty); err != nil {
			t.Fatal(err)
		}
		if empty.Totals.Refusals != 0 || len(empty.Entries) != 0 {
			t.Errorf("janela vazia devolveu conteúdo: totals=%+v entries=%d", empty.Totals, len(empty.Entries))
		}
	}
}
