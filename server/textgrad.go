package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/textgrad"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerTextGrad(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/textgrad/stats", s.handleTextGradStats)
	mux.HandleFunc("GET /api/textgrad/variables", s.handleTextGradVariablesGet)
	mux.HandleFunc("POST /api/textgrad/variables", s.handleTextGradVariablesPost)
	mux.HandleFunc("GET /api/textgrad/feedback", s.handleTextGradFeedbackGet)
	mux.HandleFunc("POST /api/textgrad/feedback", s.handleTextGradFeedbackPost)
	mux.HandleFunc("GET /api/textgrad/reports", s.handleTextGradReportsGet)
	mux.HandleFunc("POST /api/textgrad/optimize", s.handleTextGradOptimize)
}

func (s *Server) handleTextGradStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.TextGradStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleTextGradVariablesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	variables, err := pg.ListTextGradVariables(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"variables": variables})
}

func (s *Server) handleTextGradVariablesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Variables []textgrad.Variable `json:"variables"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, variable := range req.Variables {
		if variable.VariableID == "" {
			writeErr(w, http.StatusBadRequest, "variable has no variable_id")
			return
		}
		if !textgrad.ValidKind(variable.Kind) {
			writeErr(w, http.StatusBadRequest, "variable "+variable.VariableID+" has unsupported kind "+variable.Kind)
			return
		}
	}
	n, err := pg.UpsertTextGradVariables(req.Variables)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleTextGradFeedbackGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	feedback, err := pg.ListTextGradFeedback(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"feedback": feedback})
}

func (s *Server) handleTextGradFeedbackPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Feedback []textgrad.Feedback `json:"feedback"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Feedback {
		if item.FeedbackID == "" || strings.TrimSpace(item.Target) == "" {
			writeErr(w, http.StatusBadRequest, "feedback requires feedback_id and target")
			return
		}
		if !textgrad.ValidSignal(item.Signal) {
			writeErr(w, http.StatusBadRequest, "feedback "+item.FeedbackID+" has unsupported signal "+item.Signal)
			return
		}
	}
	n, err := pg.UpsertTextGradFeedback(req.Feedback)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleTextGradReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListTextGradReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleTextGradOptimize(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config    textgrad.Config     `json:"config"`
		Variables []textgrad.Variable `json:"variables"`
		Feedback  []textgrad.Feedback `json:"feedback"`
		Persist   bool                `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	report, err := textgrad.Backpropagate(req.Config, req.Variables, req.Feedback)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Persist {
		if _, err := pg.UpsertTextGradVariables(req.Variables); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, err := pg.UpsertTextGradFeedback(req.Feedback); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertTextGradReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) textGradTools() []actool.CoreTool {
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"max_depth":    map[string]any{"type": "integer"},
			"decay":        map[string]any{"type": "number"},
			"min_strength": map[string]any{"type": "number"},
			"max_patches":  map[string]any{"type": "integer"},
		},
	}
	variableSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"variable_id": map[string]any{"type": "string"},
			"kind":        map[string]any{"type": "string", "enum": []string{"prompt", "tool_description", "skill", "context", "schema"}},
			"value":       map[string]any{"type": "string"},
			"depends_on":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
		"required": []string{"variable_id", "kind", "value"},
	}
	feedbackSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"feedback_id": map[string]any{"type": "string"},
			"target":      map[string]any{"type": "string"},
			"signal":      map[string]any{"type": "string", "enum": []string{"negative", "positive", "constraint"}},
			"severity":    map[string]any{"type": "number"},
			"critique":    map[string]any{"type": "string"},
			"evidence":    map[string]any{"type": "string"},
		},
		"required": []string{"feedback_id", "target", "signal", "severity", "critique"},
	}
	optimizeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"config":    configSchema,
			"variables": map[string]any{"type": "array", "items": variableSchema},
			"feedback":  map[string]any{"type": "array", "items": feedbackSchema},
			"persist":   map[string]any{"type": "boolean"},
		},
		"required": []string{"variables", "feedback"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("textgrad_optimize", "Backpropagate textual critic feedback through a graph of prompt, skill and tool variables.", optimizeSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Config    textgrad.Config     `json:"config"`
				Variables []textgrad.Variable `json:"variables"`
				Feedback  []textgrad.Feedback `json:"feedback"`
				Persist   bool                `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := textgrad.Backpropagate(req.Config, req.Variables, req.Feedback)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Persist {
				if _, err := pg.UpsertTextGradVariables(req.Variables); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := pg.UpsertTextGradFeedback(req.Feedback); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertTextGradReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("textgrad_variables", "Read textual variables and their dependency edges.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			variables, err := pg.ListTextGradVariables(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"variables": variables})
		}),
		roTool("textgrad_feedback", "Read critic feedback attached to textual variables.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			feedback, err := pg.ListTextGradFeedback(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"feedback": feedback})
		}),
		roTool("textgrad_reports", "Read shadow TextGrad propagation reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListTextGradReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
