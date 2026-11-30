package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/harness2"
	"github.com/Autumn-27/artex/rrsi"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerRRSI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/rrsi/stats", s.handleRRSIStats)
	mux.HandleFunc("GET /api/rrsi/rounds", s.handleRRSIRoundsGet)
	mux.HandleFunc("POST /api/rrsi/rounds", s.handleRRSIRoundsPost)
	mux.HandleFunc("GET /api/rrsi/budget-runs", s.handleRRSIBudgetRunsGet)
	mux.HandleFunc("POST /api/rrsi/budget", s.handleRRSIBudget)
}

func (s *Server) handleRRSIStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.RRSIStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleRRSIRoundsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rounds, err := pg.ListRRSIRounds(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rounds": rounds})
}

func (s *Server) handleRRSIRoundsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config          rrsi.Config                    `json:"config"`
		Round           int                            `json:"round"`
		Proposals       []harness2.Proposal            `json:"proposals"`
		Results         map[int64]harness2.ProbeResult `json:"results"`
		BaselinePatches []string                       `json:"baseline_patches"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	cfg := req.Config
	if cfg.Rounds == 0 && cfg.InitialBudget == 0 {
		cfg = rrsi.DefaultConfig()
	}
	result, err := rrsi.RunRound(cfg, req.Round, req.Proposals, req.Results, req.BaselinePatches)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := pg.InsertRRSIRound(&result)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	result.ID = id
	writeJSON(w, http.StatusCreated, result)
}

func (s *Server) handleRRSIBudgetRunsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	runs, err := pg.ListRRSIBudgetRuns(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleRRSIBudget(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config rrsi.Config `json:"config"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	cfg := req.Config
	if cfg.Rounds == 0 && cfg.InitialBudget == 0 {
		cfg = rrsi.DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	schedule := rrsi.BudgetSchedule(cfg)
	id, err := pg.InsertRRSIBudgetRun(cfg.Rounds, schedule, 0, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "rounds": cfg.Rounds, "schedule": schedule})
}

func (s *Server) rrsiTools() []actool.CoreTool {
	budgetSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"rounds":             map[string]any{"type": "integer"},
			"initial_budget":     map[string]any{"type": "integer"},
			"min_budget":         map[string]any{"type": "integer"},
			"transfer_threshold": map[string]any{"type": "number"},
			"churn_penalty":      map[string]any{"type": "number"},
			"max_penalty":        map[string]any{"type": "number"},
		},
	}
	roundSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"config":           budgetSchema,
			"round":            map[string]any{"type": "integer"},
			"proposals":        map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"results":          map[string]any{"type": "object"},
			"baseline_patches": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
		"required": []string{"round", "proposals", "results"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		roTool("rrsi_budget_schedule", "Compute the annealed RRSI edit-budget schedule.", budgetSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			cfg := rrsi.DefaultConfig()
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &cfg); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if err := cfg.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"schedule": rrsi.BudgetSchedule(cfg), "config": cfg})
		}),
		wrTool("rrsi_run_round", "Run one shadow RRSI critic/pruner round and persist it.", roundSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Config          rrsi.Config                    `json:"config"`
				Round           int                            `json:"round"`
				Proposals       []harness2.Proposal            `json:"proposals"`
				Results         map[int64]harness2.ProbeResult `json:"results"`
				BaselinePatches []string                       `json:"baseline_patches"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cfg := req.Config
			if cfg.Rounds == 0 && cfg.InitialBudget == 0 {
				cfg = rrsi.DefaultConfig()
			}
			result, err := rrsi.RunRound(cfg, req.Round, req.Proposals, req.Results, req.BaselinePatches)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id, err := pg.InsertRRSIRound(&result)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result.ID = id
			return jsonResult(result)
		}),
		roTool("rrsi_rounds", "Read persisted RRSI rounds.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			rounds, err := pg.ListRRSIRounds(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"rounds": rounds})
		}),
	}
}
