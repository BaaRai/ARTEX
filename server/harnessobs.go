package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/harnessobs"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerHarnessObs(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/harnessobs/stats", s.handleHarnessObsStats)
	mux.HandleFunc("GET /api/harnessobs/edits", s.handleHarnessObsEditsGet)
	mux.HandleFunc("POST /api/harnessobs/edits", s.handleHarnessObsEditsPost)
	mux.HandleFunc("GET /api/harnessobs/observations", s.handleHarnessObsObservationsGet)
	mux.HandleFunc("POST /api/harnessobs/observations", s.handleHarnessObsObservationsPost)
	mux.HandleFunc("GET /api/harnessobs/reports", s.handleHarnessObsReportsGet)
	mux.HandleFunc("POST /api/harnessobs/verify", s.handleHarnessObsVerify)
}

func (s *Server) handleHarnessObsStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.HarnessObsStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleHarnessObsEditsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	edits, err := pg.ListHarnessObsEdits(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"edits": edits})
}

func (s *Server) handleHarnessObsEditsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Edits []harnessobs.EditRecord `json:"edits"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, edit := range req.Edits {
		if !harnessobs.ValidSurface(edit.Surface) {
			writeErr(w, http.StatusBadRequest, "edit "+edit.EditID+" has unsupported surface "+edit.Surface)
			return
		}
	}
	n, err := pg.UpsertHarnessObsEdits(req.Edits)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleHarnessObsObservationsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	observations, err := pg.ListHarnessObsObservations(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"observations": observations})
}

func (s *Server) handleHarnessObsObservationsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Observations []harnessobs.Observation `json:"observations"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	n, err := pg.InsertHarnessObsObservations(req.Observations)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inserted": n})
}

func (s *Server) handleHarnessObsReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListHarnessObsReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleHarnessObsVerify(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config              harnessobs.Config        `json:"config"`
		Edits               []harnessobs.EditRecord  `json:"edits"`
		Observations        []harnessobs.Observation `json:"observations"`
		PersistEdits        bool                     `json:"persist_edits"`
		PersistObservations bool                     `json:"persist_observations"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	report, err := harnessobs.Verify(req.Config, req.Edits, req.Observations)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PersistEdits {
		if _, err := pg.UpsertHarnessObsEdits(req.Edits); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.PersistObservations {
		if _, err := pg.InsertHarnessObsObservations(req.Observations); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertHarnessObsReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) harnessObsTools() []actool.CoreTool {
	predictionSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"metric":     map[string]any{"type": "string"},
			"baseline":   map[string]any{"type": "number"},
			"expected":   map[string]any{"type": "number"},
			"direction":  map[string]any{"type": "string", "enum": []string{"increase", "decrease", "stable"}},
			"horizon":    map[string]any{"type": "integer"},
			"confidence": map[string]any{"type": "number"},
		},
		"required": []string{"metric", "baseline", "expected", "direction"},
	}
	editSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"edit_id":     map[string]any{"type": "string"},
			"proposal_id": map[string]any{"type": "integer"},
			"module":      map[string]any{"type": "string"},
			"surface":     map[string]any{"type": "string", "enum": []string{"prompt_body", "skill_markdown", "tool_description"}},
			"summary":     map[string]any{"type": "string"},
			"prediction":  predictionSchema,
			"status":      map[string]any{"type": "string"},
		},
		"required": []string{"edit_id", "surface", "summary", "prediction"},
	}
	observationSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"edit_id":     map[string]any{"type": "string"},
			"metric":      map[string]any{"type": "string"},
			"value":       map[string]any{"type": "number"},
			"samples":     map[string]any{"type": "integer"},
			"safety_pass": map[string]any{"type": "boolean"},
			"notes":       map[string]any{"type": "string"},
		},
		"required": []string{"edit_id", "metric", "value", "safety_pass"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"min_observations":       map[string]any{"type": "integer"},
			"tolerance":              map[string]any{"type": "number"},
			"min_score":              map[string]any{"type": "number"},
			"min_confidence":         map[string]any{"type": "number"},
			"max_falsification_rate": map[string]any{"type": "number"},
		},
	}
	verifySchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"config":               configSchema,
			"edits":                map[string]any{"type": "array", "items": editSchema},
			"observations":         map[string]any{"type": "array", "items": observationSchema},
			"persist_edits":        map[string]any{"type": "boolean"},
			"persist_observations": map[string]any{"type": "boolean"},
		},
		"required": []string{"edits", "observations"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("harnessobs_verify", "Verify observable edit predictions against later measurements.", verifySchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Config              harnessobs.Config        `json:"config"`
				Edits               []harnessobs.EditRecord  `json:"edits"`
				Observations        []harnessobs.Observation `json:"observations"`
				PersistEdits        bool                     `json:"persist_edits"`
				PersistObservations bool                     `json:"persist_observations"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := harnessobs.Verify(req.Config, req.Edits, req.Observations)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.PersistEdits {
				if _, err := pg.UpsertHarnessObsEdits(req.Edits); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if req.PersistObservations {
				if _, err := pg.InsertHarnessObsObservations(req.Observations); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertHarnessObsReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("harnessobs_edits", "Read observable harness edit records and prediction status.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			edits, err := pg.ListHarnessObsEdits(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"edits": edits})
		}),
		roTool("harnessobs_observations", "Read later observations used to verify edit predictions.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			observations, err := pg.ListHarnessObsObservations(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"observations": observations})
		}),
		roTool("harnessobs_reports", "Read observable edit verification reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListHarnessObsReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
