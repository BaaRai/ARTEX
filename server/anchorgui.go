package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/anchorgui"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerAnchorGUI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/anchorgui/stats", s.handleAnchorGUIStats)
	mux.HandleFunc("GET /api/anchorgui/anchors", s.handleAnchorGUIAnchorsGet)
	mux.HandleFunc("POST /api/anchorgui/anchors", s.handleAnchorGUIAnchorsPost)
	mux.HandleFunc("GET /api/anchorgui/strategies", s.handleAnchorGUIStrategiesGet)
	mux.HandleFunc("POST /api/anchorgui/strategies", s.handleAnchorGUIStrategiesPost)
	mux.HandleFunc("GET /api/anchorgui/reports", s.handleAnchorGUIReportsGet)
	mux.HandleFunc("POST /api/anchorgui/analyze", s.handleAnchorGUIAnalyze)
}

func (s *Server) handleAnchorGUIStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.AnchorGUIStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAnchorGUIAnchorsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListAnchorGUIAnchors(1000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"anchors": items})
}

func (s *Server) handleAnchorGUIAnchorsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID   string             `json:"run_id"`
		Anchors []anchorgui.Anchor `json:"anchors"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Anchors {
		if item.ID == "" || item.StepID == "" {
			writeErr(w, http.StatusBadRequest, "anchor requires id and step_id")
			return
		}
		if !anchorgui.ValidSignal(item.Signal) {
			writeErr(w, http.StatusBadRequest, "anchor "+item.ID+" has unsupported signal "+item.Signal)
			return
		}
		if item.MismatchScore < 0 || item.MismatchScore > 1 {
			writeErr(w, http.StatusBadRequest, "anchor "+item.ID+" mismatch_score must be 0..1")
			return
		}
	}
	n, err := pg.UpsertAnchorGUIAnchors(req.Anchors, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleAnchorGUIStrategiesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListAnchorGUIStrategies(1000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"strategies": items})
}

func (s *Server) handleAnchorGUIStrategiesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID      string               `json:"run_id"`
		Strategies []anchorgui.Strategy `json:"strategies"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Strategies {
		if item.ID == "" || item.Rule == "" {
			writeErr(w, http.StatusBadRequest, "strategy requires id and rule")
			return
		}
		if item.Confidence < 0 || item.Confidence > 1 {
			writeErr(w, http.StatusBadRequest, "strategy "+item.ID+" confidence must be 0..1")
			return
		}
	}
	n, err := pg.UpsertAnchorGUIStrategies(req.Strategies, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleAnchorGUIReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListAnchorGUIReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleAnchorGUIAnalyze(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID      string               `json:"run_id"`
		Config     anchorgui.Config     `json:"config"`
		Episode    anchorgui.Episode    `json:"episode"`
		Strategies []anchorgui.Strategy `json:"strategies"`
		Persist    bool                 `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.Config == (anchorgui.Config{}) {
		req.Config = anchorgui.DefaultConfig()
	}
	report, err := anchorgui.Analyze(req.Config, req.Episode, req.Strategies)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.RunID != "" {
		report.RunID = req.RunID
	}
	if req.Persist {
		if _, err := pg.UpsertAnchorGUIAnchors(report.IntraTrial, report.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, err := pg.UpsertAnchorGUIStrategies(report.CrossTrial, report.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertAnchorGUIReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) anchorguiTools() []actool.CoreTool {
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"window_size":        map[string]any{"type": "integer"},
			"max_summary_chars":  map[string]any{"type": "integer"},
			"min_mismatch_score": map[string]any{"type": "number"},
			"max_strategies":     map[string]any{"type": "integer"},
		},
	}
	stepSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":         map[string]any{"type": "string"},
			"expected":   map[string]any{"type": "string"},
			"observed":   map[string]any{"type": "string"},
			"screenshot": map[string]any{"type": "string"},
			"note":       map[string]any{"type": "string"},
		},
		"required": []string{"id", "expected", "observed"},
	}
	episodeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":    map[string]any{"type": "string"},
			"task":  map[string]any{"type": "string"},
			"steps": map[string]any{"type": "array", "items": stepSchema},
		},
		"required": []string{"id", "task", "steps"},
	}
	strategySchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":                map[string]any{"type": "string"},
			"task_pattern":      map[string]any{"type": "string"},
			"rule":              map[string]any{"type": "string"},
			"evidence_step_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"confidence":        map[string]any{"type": "number"},
			"use_count":         map[string]any{"type": "integer"},
		},
		"required": []string{"id", "rule"},
	}
	analyzeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"run_id":     map[string]any{"type": "string"},
			"config":     configSchema,
			"episode":    episodeSchema,
			"strategies": map[string]any{"type": "array", "items": strategySchema},
			"persist":    map[string]any{"type": "boolean"},
		},
		"required": []string{"episode"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("anchorgui_analyze", "Run a shadow cognitive-state-anchor analysis with asymmetric visual evidence and dual-scale learning.", analyzeSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				RunID      string               `json:"run_id"`
				Config     anchorgui.Config     `json:"config"`
				Episode    anchorgui.Episode    `json:"episode"`
				Strategies []anchorgui.Strategy `json:"strategies"`
				Persist    bool                 `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Config == (anchorgui.Config{}) {
				req.Config = anchorgui.DefaultConfig()
			}
			report, err := anchorgui.Analyze(req.Config, req.Episode, req.Strategies)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.RunID != "" {
				report.RunID = req.RunID
			}
			if req.Persist {
				if _, err := pg.UpsertAnchorGUIAnchors(report.IntraTrial, report.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := pg.UpsertAnchorGUIStrategies(report.CrossTrial, report.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertAnchorGUIReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("anchorgui_anchors", "Read stored AnchorGUI anchors and preserved visual evidence references.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListAnchorGUIAnchors(1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"anchors": items})
		}),
		roTool("anchorgui_strategies", "Read stored AnchorGUI cross-trial strategies and their focused evidence steps.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListAnchorGUIStrategies(1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"strategies": items})
		}),
		roTool("anchorgui_reports", "Read shadow AnchorGUI dual-scale reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListAnchorGUIReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
