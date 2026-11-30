package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/ace"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerAce(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/ace/stats", s.handleAceStats)
	mux.HandleFunc("GET /api/ace/bullets", s.handleAceBulletsGet)
	mux.HandleFunc("POST /api/ace/bullets", s.handleAceBulletsPost)
	mux.HandleFunc("GET /api/ace/feedback", s.handleAceFeedbackGet)
	mux.HandleFunc("POST /api/ace/feedback", s.handleAceFeedbackPost)
	mux.HandleFunc("GET /api/ace/reports", s.handleAceReportsGet)
	mux.HandleFunc("POST /api/ace/evolve", s.handleAceEvolve)
}

func (s *Server) handleAceStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.AceStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAceBulletsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListAceBullets(1000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bullets": items})
}

func (s *Server) handleAceBulletsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID   string       `json:"run_id"`
		Bullets []ace.Bullet `json:"bullets"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Bullets {
		if item.ID == "" || item.Text == "" {
			writeErr(w, http.StatusBadRequest, "bullet requires id and text")
			return
		}
		if !ace.ValidSection(item.Section) {
			writeErr(w, http.StatusBadRequest, "bullet "+item.ID+" has unsupported section "+item.Section)
			return
		}
		if item.Confidence < 0 || item.Confidence > 1 {
			writeErr(w, http.StatusBadRequest, "bullet "+item.ID+" confidence must be 0..1")
			return
		}
	}
	n, err := pg.UpsertAceBullets(req.Bullets, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleAceFeedbackGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListAceFeedback(1000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"feedback": items})
}

func (s *Server) handleAceFeedbackPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID    string         `json:"run_id"`
		Feedback []ace.Feedback `json:"feedback"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Feedback {
		if item.ID == "" || item.Detail == "" {
			writeErr(w, http.StatusBadRequest, "feedback requires id and detail")
			return
		}
		if !ace.ValidSignal(item.Signal) {
			writeErr(w, http.StatusBadRequest, "feedback "+item.ID+" has unsupported signal "+item.Signal)
			return
		}
		if item.Score < 0 || item.Score > 1 {
			writeErr(w, http.StatusBadRequest, "feedback "+item.ID+" score must be 0..1")
			return
		}
	}
	n, err := pg.UpsertAceFeedback(req.Feedback, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleAceReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListAceReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleAceEvolve(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID    string         `json:"run_id"`
		Task     string         `json:"task"`
		Config   ace.Config     `json:"config"`
		Bullets  []ace.Bullet   `json:"bullets"`
		Feedback []ace.Feedback `json:"feedback"`
		Persist  bool           `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.Config == (ace.Config{}) {
		req.Config = ace.DefaultConfig()
	}
	if req.RunID == "" {
		req.RunID = fmt.Sprintf("ace-%d", time.Now().UnixNano())
	}
	report, err := ace.Evolve(req.Config, req.Task, req.Bullets, req.Feedback)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	report.RunID = req.RunID
	if req.Persist {
		if _, err := pg.UpsertAceBullets(req.Bullets, req.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, err := pg.UpsertAceFeedback(req.Feedback, req.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertAceReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) aceTools() []actool.CoreTool {
	bulletSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":         map[string]any{"type": "string"},
			"section":    map[string]any{"type": "string", "enum": []string{ace.SectionStrategy, ace.SectionEvidence, ace.SectionPitfall}},
			"text":       map[string]any{"type": "string"},
			"source":     map[string]any{"type": "string"},
			"confidence": map[string]any{"type": "number"},
			"helpful":    map[string]any{"type": "integer"},
			"harmful":    map[string]any{"type": "integer"},
			"use_count":  map[string]any{"type": "integer"},
		},
		"required": []string{"id", "section", "text", "confidence"},
	}
	feedbackSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":        map[string]any{"type": "string"},
			"bullet_id": map[string]any{"type": "string"},
			"section":   map[string]any{"type": "string", "enum": []string{ace.SectionStrategy, ace.SectionEvidence, ace.SectionPitfall}},
			"signal":    map[string]any{"type": "string", "enum": []string{ace.SignalHelpful, ace.SignalHarmful, ace.SignalNeutral}},
			"detail":    map[string]any{"type": "string"},
			"score":     map[string]any{"type": "number"},
		},
		"required": []string{"id", "signal", "detail", "score"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"max_bullets_per_section": map[string]any{"type": "integer"},
			"max_generated":           map[string]any{"type": "integer"},
			"min_confidence":          map[string]any{"type": "number"},
			"max_prompt_chars":        map[string]any{"type": "integer"},
		},
	}
	evolveSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"run_id":   map[string]any{"type": "string"},
			"task":     map[string]any{"type": "string"},
			"config":   configSchema,
			"bullets":  map[string]any{"type": "array", "items": bulletSchema},
			"feedback": map[string]any{"type": "array", "items": feedbackSchema},
			"persist":  map[string]any{"type": "boolean"},
		},
		"required": []string{"task"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("ace_evolve", "Run a shadow ACE playbook evolution round with generation, reflection and non-destructive curation.", evolveSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				RunID    string         `json:"run_id"`
				Task     string         `json:"task"`
				Config   ace.Config     `json:"config"`
				Bullets  []ace.Bullet   `json:"bullets"`
				Feedback []ace.Feedback `json:"feedback"`
				Persist  bool           `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Config == (ace.Config{}) {
				req.Config = ace.DefaultConfig()
			}
			if req.RunID == "" {
				req.RunID = fmt.Sprintf("ace-%d", time.Now().UnixNano())
			}
			report, err := ace.Evolve(req.Config, req.Task, req.Bullets, req.Feedback)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.RunID = req.RunID
			if req.Persist {
				if _, err := pg.UpsertAceBullets(req.Bullets, req.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := pg.UpsertAceFeedback(req.Feedback, req.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertAceReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("ace_bullets", "Read stored ACE playbook bullets with confidence and feedback counters.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListAceBullets(1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"bullets": items})
		}),
		roTool("ace_feedback", "Read stored ACE execution feedback signals.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListAceFeedback(1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"feedback": items})
		}),
		roTool("ace_reports", "Read shadow ACE evolution reports and compiled playbooks.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListAceReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
