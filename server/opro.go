package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/opro"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerOPRO(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/opro/stats", s.handleOproStats)
	mux.HandleFunc("GET /api/opro/candidates", s.handleOproCandidatesGet)
	mux.HandleFunc("POST /api/opro/candidates", s.handleOproCandidatesPost)
	mux.HandleFunc("GET /api/opro/reports", s.handleOproReportsGet)
	mux.HandleFunc("POST /api/opro/optimize", s.handleOproOptimize)
}

func (s *Server) handleOproStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.OproStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleOproCandidatesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	candidates, err := pg.ListOproCandidates(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": candidates})
}

func (s *Server) handleOproCandidatesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID      string           `json:"run_id"`
		Candidates []opro.Candidate `json:"candidates"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, candidate := range req.Candidates {
		if candidate.ID == "" || candidate.Text == "" {
			writeErr(w, http.StatusBadRequest, "candidate requires id and text")
			return
		}
		if candidate.Score < 0 || candidate.Score > 1 {
			writeErr(w, http.StatusBadRequest, "candidate "+candidate.ID+" score must be 0..1")
			return
		}
	}
	n, err := pg.UpsertOproCandidates(req.Candidates, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleOproReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListOproReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleOproOptimize(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID       string           `json:"run_id"`
		Task        string           `json:"task"`
		Objective   string           `json:"objective"`
		Constraints []string         `json:"constraints"`
		Config      opro.Config      `json:"config"`
		Candidates  []opro.Candidate `json:"candidates"`
		Persist     bool             `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.Config == (opro.Config{}) {
		req.Config = opro.DefaultConfig()
	}
	if req.RunID == "" {
		req.RunID = fmt.Sprintf("opro-%d", time.Now().UnixNano())
	}
	report, err := opro.Optimize(req.Config, req.Task, req.Objective, req.Constraints, req.Candidates)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	report.RunID = req.RunID
	if req.Persist {
		if _, err := pg.UpsertOproCandidates(req.Candidates, req.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertOproReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) oproTools() []actool.CoreTool {
	candidateSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":     map[string]any{"type": "string"},
			"round":  map[string]any{"type": "integer"},
			"text":   map[string]any{"type": "string"},
			"score":  map[string]any{"type": "number"},
			"source": map[string]any{"type": "string"},
		},
		"required": []string{"id", "round", "text", "score"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"max_rounds":       map[string]any{"type": "integer"},
			"max_candidates":   map[string]any{"type": "integer"},
			"batch_size":       map[string]any{"type": "integer"},
			"top_k":            map[string]any{"type": "integer"},
			"min_gain":         map[string]any{"type": "number"},
			"max_prompt_chars": map[string]any{"type": "integer"},
		},
	}
	optimizeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"run_id":      map[string]any{"type": "string"},
			"task":        map[string]any{"type": "string"},
			"objective":   map[string]any{"type": "string"},
			"constraints": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"config":      configSchema,
			"candidates":  map[string]any{"type": "array", "items": candidateSchema},
			"persist":     map[string]any{"type": "boolean"},
		},
		"required": []string{"task"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("opro_optimize", "Run a shadow prompt-optimization round from scored candidate history and return deterministic next candidates.", optimizeSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				RunID       string           `json:"run_id"`
				Task        string           `json:"task"`
				Objective   string           `json:"objective"`
				Constraints []string         `json:"constraints"`
				Config      opro.Config      `json:"config"`
				Candidates  []opro.Candidate `json:"candidates"`
				Persist     bool             `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Config == (opro.Config{}) {
				req.Config = opro.DefaultConfig()
			}
			if req.RunID == "" {
				req.RunID = fmt.Sprintf("opro-%d", time.Now().UnixNano())
			}
			report, err := opro.Optimize(req.Config, req.Task, req.Objective, req.Constraints, req.Candidates)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.RunID = req.RunID
			if req.Persist {
				if _, err := pg.UpsertOproCandidates(req.Candidates, req.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertOproReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("opro_candidates", "Read stored OPRO candidate instructions with their observed scores.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			candidates, err := pg.ListOproCandidates(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"candidates": candidates})
		}),
		roTool("opro_reports", "Read shadow OPRO optimization reports and proposed instructions.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListOproReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
