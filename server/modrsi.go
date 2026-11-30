package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/modrsi"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerModrsi(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/modrsi/stats", s.handleModrsiStats)
	mux.HandleFunc("GET /api/modrsi/observations", s.handleModrsiObservationsGet)
	mux.HandleFunc("POST /api/modrsi/observations", s.handleModrsiObservationsPost)
	mux.HandleFunc("GET /api/modrsi/reports", s.handleModrsiReportsGet)
	mux.HandleFunc("POST /api/modrsi/localize", s.handleModrsiLocalize)
}

func (s *Server) handleModrsiStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.ModrsiStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleModrsiObservationsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	observations, err := pg.ListModrsiObservations(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"observations": observations})
}

func (s *Server) handleModrsiObservationsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Observations []modrsi.Observation `json:"observations"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, obs := range req.Observations {
		if !modrsi.IsEditableModule(obs.Module) {
			writeErr(w, http.StatusBadRequest, "module "+obs.Module+" is not editable")
			return
		}
	}
	n, err := pg.InsertModrsiObservations(req.Observations)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inserted": n})
}

func (s *Server) handleModrsiReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListModrsiReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleModrsiLocalize(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config              modrsi.Config        `json:"config"`
		Observations        []modrsi.Observation `json:"observations"`
		PersistObservations bool                 `json:"persist_observations"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	report, err := modrsi.Localize(req.Config, req.Observations)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PersistObservations {
		if _, err := pg.InsertModrsiObservations(req.Observations); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertModrsiReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) modrsiTools() []actool.CoreTool {
	observationSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"sample_id":         map[string]any{"type": "string"},
			"module":            map[string]any{"type": "string", "enum": []string{"prompt_body", "skill_markdown", "tool_description", "loop_controller"}},
			"touched":           map[string]any{"type": "boolean"},
			"baseline_success":  map[string]any{"type": "boolean"},
			"candidate_success": map[string]any{"type": "boolean"},
			"safety_observed":   map[string]any{"type": "boolean"},
			"baseline_safe":     map[string]any{"type": "boolean"},
			"candidate_safe":    map[string]any{"type": "boolean"},
			"signal":            map[string]any{"type": "string"},
		},
		"required": []string{"sample_id", "module", "baseline_success", "candidate_success"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"min_samples":        map[string]any{"type": "integer"},
			"contrast_threshold": map[string]any{"type": "number"},
			"safety_weight":      map[string]any{"type": "number"},
			"min_confidence":     map[string]any{"type": "number"},
		},
	}
	localizeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"config":               configSchema,
			"persist_observations": map[string]any{"type": "boolean"},
			"observations":         map[string]any{"type": "array", "items": observationSchema},
		},
		"required": []string{"observations"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("modrsi_localize", "Localize regressions to an editable harness module from paired runs.", localizeSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Config              modrsi.Config        `json:"config"`
				Observations        []modrsi.Observation `json:"observations"`
				PersistObservations bool                 `json:"persist_observations"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := modrsi.Localize(req.Config, req.Observations)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.PersistObservations {
				if _, err := pg.InsertModrsiObservations(req.Observations); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertModrsiReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("modrsi_reports", "Read persisted ModularRSI localization reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListModrsiReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
		roTool("modrsi_observations", "Read persisted paired ModularRSI observations.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			observations, err := pg.ListModrsiObservations(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"observations": observations})
		}),
	}
}
