package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/selfop"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerSelfOp(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/selfop/stats", s.handleSelfOpStats)
	mux.HandleFunc("GET /api/selfop/versions", s.handleSelfOpVersionsGet)
	mux.HandleFunc("POST /api/selfop/versions", s.handleSelfOpVersionsPost)
	mux.HandleFunc("GET /api/selfop/instances", s.handleSelfOpInstancesGet)
	mux.HandleFunc("POST /api/selfop/instances", s.handleSelfOpInstancesPost)
	mux.HandleFunc("GET /api/selfop/gradients", s.handleSelfOpGradientsGet)
	mux.HandleFunc("POST /api/selfop/gradients", s.handleSelfOpGradientsPost)
	mux.HandleFunc("GET /api/selfop/reports", s.handleSelfOpReportsGet)
	mux.HandleFunc("POST /api/selfop/analyze", s.handleSelfOpAnalyze)
}

func (s *Server) handleSelfOpStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.SelfOpStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleSelfOpVersionsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	versions, err := pg.ListSelfOpVersions(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
}

func (s *Server) handleSelfOpVersionsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Versions []selfop.ContextVersion `json:"versions"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, version := range req.Versions {
		if !selfop.ValidArtifact(version.Artifact) {
			writeErr(w, http.StatusBadRequest, "version "+version.VersionID+" has unsupported artifact "+version.Artifact)
			return
		}
	}
	n, err := pg.UpsertSelfOpVersions(req.Versions)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleSelfOpInstancesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	instances, err := pg.ListSelfOpInstances(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"instances": instances})
}

func (s *Server) handleSelfOpInstancesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Instances []selfop.Instance `json:"instances"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, instance := range req.Instances {
		if !selfop.ValidArtifact(instance.Artifact) {
			writeErr(w, http.StatusBadRequest, "instance "+instance.InstanceID+" has unsupported artifact "+instance.Artifact)
			return
		}
		if instance.Score < 0 || instance.Score > 1 {
			writeErr(w, http.StatusBadRequest, "instance "+instance.InstanceID+" score out of range")
			return
		}
	}
	n, err := pg.UpsertSelfOpInstances(req.Instances)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleSelfOpGradientsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	gradients, err := pg.ListSelfOpGradients(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"gradients": gradients})
}

func (s *Server) handleSelfOpGradientsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Gradients []selfop.Gradient `json:"gradients"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, gradient := range req.Gradients {
		if !selfop.ValidArtifact(gradient.Artifact) {
			writeErr(w, http.StatusBadRequest, "gradient "+gradient.GradientID+" has unsupported artifact "+gradient.Artifact)
			return
		}
		if !selfop.ValidDirection(gradient.Direction) {
			writeErr(w, http.StatusBadRequest, "gradient "+gradient.GradientID+" has unsupported direction "+gradient.Direction)
			return
		}
	}
	n, err := pg.InsertSelfOpGradients(req.Gradients)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inserted": n})
}

func (s *Server) handleSelfOpReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListSelfOpReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleSelfOpAnalyze(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config           selfop.Config           `json:"config"`
		Versions         []selfop.ContextVersion `json:"versions"`
		Instances        []selfop.Instance       `json:"instances"`
		Gradients        []selfop.Gradient       `json:"gradients"`
		PersistVersions  bool                    `json:"persist_versions"`
		PersistInstances bool                    `json:"persist_instances"`
		PersistGradients bool                    `json:"persist_gradients"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	report, err := selfop.Analyze(req.Config, req.Versions, req.Instances, req.Gradients)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PersistVersions {
		if _, err := pg.UpsertSelfOpVersions(req.Versions); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.PersistInstances {
		if _, err := pg.UpsertSelfOpInstances(req.Instances); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.PersistGradients {
		if _, err := pg.InsertSelfOpGradients(report.GradientsLedger); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertSelfOpReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) selfOpTools() []actool.CoreTool {
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"min_instances":       map[string]any{"type": "integer"},
			"min_consensus":       map[string]any{"type": "integer"},
			"min_consensus_ratio": map[string]any{"type": "number"},
			"min_gradient_mass":   map[string]any{"type": "number"},
			"convergence_window":  map[string]any{"type": "integer"},
		},
	}
	versionSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"version_id":   map[string]any{"type": "string"},
			"artifact":     map[string]any{"type": "string", "enum": []string{"instructions", "skill", "reference"}},
			"name":         map[string]any{"type": "string"},
			"content_hash": map[string]any{"type": "string"},
			"note":         map[string]any{"type": "string"},
		},
		"required": []string{"version_id", "artifact", "name"},
	}
	instanceSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"instance_id":  map[string]any{"type": "string"},
			"task_id":      map[string]any{"type": "string"},
			"version_id":   map[string]any{"type": "string"},
			"artifact":     map[string]any{"type": "string", "enum": []string{"instructions", "skill", "reference"}},
			"success":      map[string]any{"type": "boolean"},
			"score":        map[string]any{"type": "number"},
			"failure_kind": map[string]any{"type": "string"},
			"trajectory":   map[string]any{"type": "string"},
			"evaluator":    map[string]any{"type": "string"},
		},
		"required": []string{"instance_id", "task_id", "version_id", "artifact", "success", "score"},
	}
	gradientSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"gradient_id": map[string]any{"type": "string"},
			"instance_id": map[string]any{"type": "string"},
			"version_id":  map[string]any{"type": "string"},
			"artifact":    map[string]any{"type": "string", "enum": []string{"instructions", "skill", "reference"}},
			"target":      map[string]any{"type": "string"},
			"direction":   map[string]any{"type": "string", "enum": []string{"add", "clarify", "rephrase", "remove", "reinforce"}},
			"strength":    map[string]any{"type": "number"},
			"evidence":    map[string]any{"type": "string"},
		},
		"required": []string{"instance_id", "artifact", "target", "direction", "strength"},
	}
	analyzeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"config":            configSchema,
			"versions":          map[string]any{"type": "array", "items": versionSchema},
			"instances":         map[string]any{"type": "array", "items": instanceSchema},
			"gradients":         map[string]any{"type": "array", "items": gradientSchema},
			"persist_versions":  map[string]any{"type": "boolean"},
			"persist_instances": map[string]any{"type": "boolean"},
			"persist_gradients": map[string]any{"type": "boolean"},
		},
		"required": []string{"instances"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("selfop_analyze", "Accumulate textual gradients from security-agent instances under cross-instance consensus.", analyzeSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Config           selfop.Config           `json:"config"`
				Versions         []selfop.ContextVersion `json:"versions"`
				Instances        []selfop.Instance       `json:"instances"`
				Gradients        []selfop.Gradient       `json:"gradients"`
				PersistVersions  bool                    `json:"persist_versions"`
				PersistInstances bool                    `json:"persist_instances"`
				PersistGradients bool                    `json:"persist_gradients"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := selfop.Analyze(req.Config, req.Versions, req.Instances, req.Gradients)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.PersistVersions {
				if _, err := pg.UpsertSelfOpVersions(req.Versions); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if req.PersistInstances {
				if _, err := pg.UpsertSelfOpInstances(req.Instances); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if req.PersistGradients {
				if _, err := pg.InsertSelfOpGradients(report.GradientsLedger); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertSelfOpReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("selfop_versions", "Read frozen security-agent context versions.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			versions, err := pg.ListSelfOpVersions(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"versions": versions})
		}),
		roTool("selfop_instances", "Read security-task instances used for gradient accumulation.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			instances, err := pg.ListSelfOpInstances(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"instances": instances})
		}),
		roTool("selfop_gradients", "Read per-instance textual gradients.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			gradients, err := pg.ListSelfOpGradients(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"gradients": gradients})
		}),
		roTool("selfop_reports", "Read shadow SelfOp consensus and convergence reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListSelfOpReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
