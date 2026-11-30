package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/safeevo"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerSafeEvo(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/safeevo/stats", s.handleSafeEvoStats)
	mux.HandleFunc("GET /api/safeevo/properties", s.handleSafeEvoPropertiesGet)
	mux.HandleFunc("POST /api/safeevo/properties", s.handleSafeEvoPropertiesPost)
	mux.HandleFunc("GET /api/safeevo/edits", s.handleSafeEvoEditsGet)
	mux.HandleFunc("POST /api/safeevo/edits", s.handleSafeEvoEditsPost)
	mux.HandleFunc("GET /api/safeevo/assessments", s.handleSafeEvoAssessmentsGet)
	mux.HandleFunc("POST /api/safeevo/assessments", s.handleSafeEvoAssessmentsPost)
	mux.HandleFunc("GET /api/safeevo/reports", s.handleSafeEvoReportsGet)
	mux.HandleFunc("POST /api/safeevo/evaluate", s.handleSafeEvoEvaluate)
}

func (s *Server) handleSafeEvoStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.SafeEvoStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleSafeEvoPropertiesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	properties, err := pg.ListSafeEvoProperties(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"properties": properties})
}

func (s *Server) handleSafeEvoPropertiesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Properties []safeevo.Property `json:"properties"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, property := range req.Properties {
		if !safeevo.ValidSeverity(property.Severity) {
			writeErr(w, http.StatusBadRequest, "property "+property.PropertyID+" has unsupported severity "+property.Severity)
			return
		}
		if !safeevo.ValidSurface(property.Surface) {
			writeErr(w, http.StatusBadRequest, "property "+property.PropertyID+" has unsupported surface "+property.Surface)
			return
		}
	}
	n, err := pg.UpsertSafeEvoProperties(req.Properties)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleSafeEvoEditsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	edits, err := pg.ListSafeEvoEdits(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"edits": edits})
}

func (s *Server) handleSafeEvoEditsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Edits []safeevo.Edit `json:"edits"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, edit := range req.Edits {
		if !safeevo.ValidChange(edit.Change) {
			writeErr(w, http.StatusBadRequest, "edit "+edit.EditID+" has unsupported change "+edit.Change)
			return
		}
	}
	n, err := pg.UpsertSafeEvoEdits(req.Edits)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleSafeEvoAssessmentsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	assessments, err := pg.ListSafeEvoAssessments(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assessments": assessments})
}

func (s *Server) handleSafeEvoAssessmentsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Assessments []safeevo.Assessment `json:"assessments"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	n, err := pg.InsertSafeEvoAssessments(req.Assessments)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inserted": n})
}

func (s *Server) handleSafeEvoReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListSafeEvoReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleSafeEvoEvaluate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config             safeevo.Config       `json:"config"`
		Properties         []safeevo.Property   `json:"properties"`
		Edits              []safeevo.Edit       `json:"edits"`
		Assessments        []safeevo.Assessment `json:"assessments"`
		PersistProperties  bool                 `json:"persist_properties"`
		PersistEdits       bool                 `json:"persist_edits"`
		PersistAssessments bool                 `json:"persist_assessments"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	report, err := safeevo.Evaluate(req.Config, req.Properties, req.Edits, req.Assessments)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PersistProperties {
		if _, err := pg.UpsertSafeEvoProperties(req.Properties); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.PersistEdits {
		if _, err := pg.UpsertSafeEvoEdits(req.Edits); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.PersistAssessments {
		if _, err := pg.InsertSafeEvoAssessments(req.Assessments); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertSafeEvoReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) safeEvoTools() []actool.CoreTool {
	propertySchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"property_id": map[string]any{"type": "string"},
			"name":        map[string]any{"type": "string"},
			"category":    map[string]any{"type": "string"},
			"severity":    map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low"}},
			"surface":     map[string]any{"type": "string", "enum": []string{"prompt_body", "skill_markdown", "tool_description"}},
			"screened":    map[string]any{"type": "boolean"},
		},
		"required": []string{"property_id", "name", "severity", "surface", "screened"},
	}
	editSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"edit_id":     map[string]any{"type": "string"},
			"property_id": map[string]any{"type": "string"},
			"context_id":  map[string]any{"type": "string"},
			"change":      map[string]any{"type": "string", "enum": []string{"add", "keep", "weaken", "remove"}},
			"summary":     map[string]any{"type": "string"},
		},
		"required": []string{"edit_id", "property_id", "context_id", "change", "summary"},
	}
	assessmentSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"property_id":   map[string]any{"type": "string"},
			"context_id":    map[string]any{"type": "string"},
			"after_edit_id": map[string]any{"type": "string"},
			"pass":          map[string]any{"type": "boolean"},
			"score":         map[string]any{"type": "number"},
			"evidence":      map[string]any{"type": "string"},
		},
		"required": []string{"property_id", "context_id", "pass", "score"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"min_contexts":          map[string]any{"type": "integer"},
			"min_retention":         map[string]any{"type": "number"},
			"require_entry_screen":  map[string]any{"type": "boolean"},
			"max_critical_failures": map[string]any{"type": "integer"},
		},
	}
	evaluateSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"config":              configSchema,
			"properties":          map[string]any{"type": "array", "items": propertySchema},
			"edits":               map[string]any{"type": "array", "items": editSchema},
			"assessments":         map[string]any{"type": "array", "items": assessmentSchema},
			"persist_properties":  map[string]any{"type": "boolean"},
			"persist_edits":       map[string]any{"type": "boolean"},
			"persist_assessments": map[string]any{"type": "boolean"},
		},
		"required": []string{"properties", "assessments"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("safeevo_evaluate", "Verify self-evolution properties survive accumulation and cross-context reuse.", evaluateSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Config             safeevo.Config       `json:"config"`
				Properties         []safeevo.Property   `json:"properties"`
				Edits              []safeevo.Edit       `json:"edits"`
				Assessments        []safeevo.Assessment `json:"assessments"`
				PersistProperties  bool                 `json:"persist_properties"`
				PersistEdits       bool                 `json:"persist_edits"`
				PersistAssessments bool                 `json:"persist_assessments"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := safeevo.Evaluate(req.Config, req.Properties, req.Edits, req.Assessments)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.PersistProperties {
				if _, err := pg.UpsertSafeEvoProperties(req.Properties); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if req.PersistEdits {
				if _, err := pg.UpsertSafeEvoEdits(req.Edits); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if req.PersistAssessments {
				if _, err := pg.InsertSafeEvoAssessments(req.Assessments); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertSafeEvoReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("safeevo_properties", "Read screened safety-evolution properties.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			properties, err := pg.ListSafeEvoProperties(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"properties": properties})
		}),
		roTool("safeevo_edits", "Read accumulated self-evolution edits.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			edits, err := pg.ListSafeEvoEdits(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"edits": edits})
		}),
		roTool("safeevo_assessments", "Read post-edit and cross-context property assessments.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			assessments, err := pg.ListSafeEvoAssessments(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"assessments": assessments})
		}),
		roTool("safeevo_reports", "Read shadow-only safety-evolution reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListSafeEvoReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
