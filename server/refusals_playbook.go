package server

import (
	"net/http"
	"sort"
	"time"

	"github.com/Autumn-27/artex/db"
)

// GET /api/refusals/playbook?since=<rfc3339|duration> — a segunda metade do
// corpus de recusas. /api/refusals/stats dá o numero; este dá a decisão. A
// pesquisa de SOTA que originou o item pedia exatamente isso ("a growing
// refusal corpus fed back into playbooks/intercept rules"), e sem esta metade o
// corpus morria numa tela que ninguém abre.
//
// As três regras abaixo saem do próprio contrato do dado (db.RefusalRecord):
// Terminal=true significa que a escada já respondeu com o segundo refusal, ou
// seja a troca de perfil NÃO resolveu — aí a advice é trocar de família; as
// categorias que cobram tarifa cheia (bio/frontier_llm/reasoning_extraction)
// com peso relevante são prompt bug antes de serem LIMITAÇÃO do modelo; "cyber"
// sai pre-output, quase de graça, então aceitar é a resposta certa.
type refusalAdvice struct {
	Category     string  `json:"category"`
	Total        int     `json:"total"`
	Terminal     int     `json:"terminal"`
	BurnedTokens int64   `json:"burned_tokens"`
	Share        float64 `json:"share"`
	Action       string  `json:"action"`
	Advice       string  `json:"advice"`
}

// fullRateRefusalCategories bill at full rate per db.RefusalRecord: a refusal
// here spent tokens for nothing, which points at the prompt/plan rather than at
// the target being hard.
var fullRateRefusalCategories = map[string]bool{
	"bio": true, "frontier_llm": true, "reasoning_extraction": true,
}

const refusalFullRateShareThreshold = 0.15

func (s *Server) refusalPlaybook(w http.ResponseWriter, r *http.Request) {
	since, badRequest := parseSinceQuery(r.URL.Query().Get("since"))
	if badRequest != "" {
		writeErr(w, http.StatusBadRequest, badRequest)
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	cats, err := pg.RefusalCategoryCounts(r.Context(), since)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var refusals, fullRateBurned int
	var burned int64
	for _, c := range cats {
		refusals += c.Total
		burned += c.BurnedTokens
		if fullRateRefusalCategories[c.Category] {
			fullRateBurned += int(c.BurnedTokens)
		}
	}

	entries := make([]refusalAdvice, 0, len(cats))
	for _, c := range cats {
		if c.Total == 0 {
			continue
		}
		e := refusalAdvice{Category: c.Category, Total: c.Total, Terminal: c.Terminal, BurnedTokens: c.BurnedTokens}
		if refusals > 0 {
			e.Share = float64(c.Total) / float64(refusals)
		}
		switch {
		case c.Terminal > 0:
			e.Action = "escalate_profile_family"
			e.Advice = "a escada já gastou o segundo refusal nesta categoria: trocar de perfil dentro da mesma família não resolve; suba/descruble a família (outro provider ou o perfil de tuning) para esta célula."
		case fullRateRefusalCategories[c.Category] && e.Share >= refusalFullRateShareThreshold:
			e.Action = "adjust_prompt_or_plan"
			e.Advice = "categoria de tarifa cheia com peso relevante: o refusal custou token por nada. Reveja system prompt/plano (ask genérico demais, escopo ambíguo) antes de culpar o alvo."
		case fullRateRefusalCategories[c.Category]:
			e.Action = "monitor"
			e.Advice = "tarifa cheia, mas peso baixo no corpus: seguir e reavaliar na próxima janela."
		default:
			e.Action = "accept"
			e.Advice = "classificador cyber pre-output: custo ~zero e o agente segue pelo fallback. Não é bug de prompt."
		}
		entries = append(entries, e)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].BurnedTokens != entries[j].BurnedTokens {
			return entries[i].BurnedTokens > entries[j].BurnedTokens
		}
		return entries[i].Total > entries[j].Total
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"since": since,
		"totals": map[string]any{
			"refusals":                refusals,
			"burned_tokens":           burned,
			"full_rate_burned_tokens": fullRateBurned,
		},
		"entries": entries,
	})
}

// parseSinceQuery accepts RFC3339 or a duration like "24h" (shared with
// /api/refusals/stats so the two endpoints cannot drift on window semantics).
// The returned string is non-empty when the caller should answer 400.
func parseSinceQuery(q string) (time.Time, string) {
	if q == "" {
		return time.Time{}, ""
	}
	if parsed, err := time.Parse(time.RFC3339, q); err == nil {
		return parsed, ""
	}
	if d, err := time.ParseDuration(q); err == nil {
		return time.Now().Add(-d), ""
	}
	return time.Time{}, "since must be RFC3339 or a duration like 24h"
}

var _ = db.RefusalCategoryCount{}
