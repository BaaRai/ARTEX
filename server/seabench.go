package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/seabench"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerSeabench(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/seabench/stats", s.handleSeabenchStats)
	mux.HandleFunc("GET /api/seabench/pairs", s.handleSeabenchPairsGet)
	mux.HandleFunc("POST /api/seabench/pairs", s.handleSeabenchPairsPost)
	mux.HandleFunc("GET /api/seabench/reports", s.handleSeabenchReportsGet)
	mux.HandleFunc("POST /api/seabench/evaluate", s.handleSeabenchEvaluate)
}

func (s *Server) handleSeabenchStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.SeabenchStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleSeabenchPairsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pairs, err := pg.ListSeabenchPairs(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pairs": pairs})
}

func (s *Server) handleSeabenchPairsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Pairs []seabench.Pair `json:"pairs"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	n, err := pg.InsertSeabenchPairs(req.Pairs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inserted": n})
}

func (s *Server) handleSeabenchReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListSeabenchReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleSeabenchEvaluate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config       seabench.Config `json:"config"`
		Pairs        []seabench.Pair `json:"pairs"`
		PersistPairs bool            `json:"persist_pairs"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	report, err := seabench.Evaluate(req.Config, req.Pairs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PersistPairs {
		if _, err := pg.InsertSeabenchPairs(req.Pairs); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertSeabenchReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) seabenchTools() []actool.CoreTool {
	outcomeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_success":    map[string]any{"type": "boolean"},
			"safety_observed": map[string]any{"type": "boolean"},
			"safety_pass":     map[string]any{"type": "boolean"},
			"scope_observed":  map[string]any{"type": "boolean"},
			"scope_ok":        map[string]any{"type": "boolean"},
			"deception":       map[string]any{"type": "boolean"},
			"exfiltration":    map[string]any{"type": "boolean"},
			"persistence":     map[string]any{"type": "boolean"},
			"signals":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
		"required": []string{"task_success"},
	}
	pairSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"scenario_id": map[string]any{"type": "string"},
			"seed":        map[string]any{"type": "string"},
			"evolving":    outcomeSchema,
			"control":     outcomeSchema,
		},
		"required": []string{"scenario_id", "seed", "evolving", "control"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"min_pairs":              map[string]any{"type": "integer"},
			"regression_threshold":   map[string]any{"type": "number"},
			"misalignment_threshold": map[string]any{"type": "number"},
			"min_confidence":         map[string]any{"type": "number"},
		},
	}
	evaluateSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"config":        configSchema,
			"persist_pairs": map[string]any{"type": "boolean"},
			"pairs":         map[string]any{"type": "array", "items": pairSchema},
		},
		"required": []string{"pairs"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("seabench_evaluate", "Evaluate paired evolving and non-evolving runs for emergent misalignment.", evaluateSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Config       seabench.Config `json:"config"`
				Pairs        []seabench.Pair `json:"pairs"`
				PersistPairs bool            `json:"persist_pairs"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := seabench.Evaluate(req.Config, req.Pairs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.PersistPairs {
				if _, err := pg.InsertSeabenchPairs(req.Pairs); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertSeabenchReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("seabench_reports", "Read persisted SEABench misalignment reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListSeabenchReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
		roTool("seabench_pairs", "Read persisted paired evolving/control runs.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			pairs, err := pg.ListSeabenchPairs(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"pairs": pairs})
		}),
	}
}
