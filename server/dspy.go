package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/dspy"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerDspy(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/dspy/stats", s.handleDspyStats)
	mux.HandleFunc("GET /api/dspy/signatures", s.handleDspySignaturesGet)
	mux.HandleFunc("POST /api/dspy/signatures", s.handleDspySignaturesPost)
	mux.HandleFunc("GET /api/dspy/modules", s.handleDspyModulesGet)
	mux.HandleFunc("POST /api/dspy/modules", s.handleDspyModulesPost)
	mux.HandleFunc("GET /api/dspy/examples", s.handleDspyExamplesGet)
	mux.HandleFunc("POST /api/dspy/examples", s.handleDspyExamplesPost)
	mux.HandleFunc("GET /api/dspy/reports", s.handleDspyReportsGet)
	mux.HandleFunc("POST /api/dspy/compile", s.handleDspyCompile)
}

func (s *Server) handleDspyStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.DspyStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleDspySignaturesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListDspySignatures(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"signatures": items})
}

func (s *Server) handleDspySignaturesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID      string           `json:"run_id"`
		Signatures []dspy.Signature `json:"signatures"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Signatures {
		if item.ID == "" || len(item.Inputs) == 0 || len(item.Outputs) == 0 {
			writeErr(w, http.StatusBadRequest, "signature requires id, inputs and outputs")
			return
		}
	}
	n, err := pg.UpsertDspySignatures(req.Signatures, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleDspyModulesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListDspyModules(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"modules": items})
}

func (s *Server) handleDspyModulesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID   string        `json:"run_id"`
		Modules []dspy.Module `json:"modules"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Modules {
		if item.ID == "" || item.SignatureID == "" || item.Prompt == "" {
			writeErr(w, http.StatusBadRequest, "module requires id, signature_id and prompt")
			return
		}
		if item.Score < 0 || item.Score > 1 {
			writeErr(w, http.StatusBadRequest, "module "+item.ID+" score must be 0..1")
			return
		}
	}
	n, err := pg.UpsertDspyModules(req.Modules, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleDspyExamplesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListDspyExamples(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"examples": items})
}

func (s *Server) handleDspyExamplesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID    string         `json:"run_id"`
		Examples []dspy.Example `json:"examples"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Examples {
		if item.ID == "" || item.SignatureID == "" || item.Input == "" || item.Output == "" {
			writeErr(w, http.StatusBadRequest, "example requires id, signature_id, input and output")
			return
		}
		if item.Score < 0 || item.Score > 1 {
			writeErr(w, http.StatusBadRequest, "example "+item.ID+" score must be 0..1")
			return
		}
	}
	n, err := pg.UpsertDspyExamples(req.Examples, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleDspyReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListDspyReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleDspyCompile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID      string           `json:"run_id"`
		Task       string           `json:"task"`
		Metric     string           `json:"metric"`
		Config     dspy.Config      `json:"config"`
		Signatures []dspy.Signature `json:"signatures"`
		Modules    []dspy.Module    `json:"modules"`
		Examples   []dspy.Example   `json:"examples"`
		Persist    bool             `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.Config == (dspy.Config{}) {
		req.Config = dspy.DefaultConfig()
	}
	if req.RunID == "" {
		req.RunID = fmt.Sprintf("dspy-%d", time.Now().UnixNano())
	}
	report, err := dspy.Compile(req.Config, req.Task, req.Metric, req.Signatures, req.Modules, req.Examples)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	report.RunID = req.RunID
	if req.Persist {
		if _, err := pg.UpsertDspySignatures(req.Signatures, req.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, err := pg.UpsertDspyModules(req.Modules, req.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, err := pg.UpsertDspyExamples(req.Examples, req.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertDspyReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) dspyTools() []actool.CoreTool {
	signatureSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":          map[string]any{"type": "string"},
			"name":        map[string]any{"type": "string"},
			"inputs":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"outputs":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"instruction": map[string]any{"type": "string"},
		},
		"required": []string{"id", "inputs", "outputs"},
	}
	moduleSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":             map[string]any{"type": "string"},
			"signature_id":   map[string]any{"type": "string"},
			"kind":           map[string]any{"type": "string"},
			"prompt":         map[string]any{"type": "string"},
			"score":          map[string]any{"type": "number"},
			"demonstrations": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"source":         map[string]any{"type": "string"},
		},
		"required": []string{"id", "signature_id", "prompt", "score"},
	}
	exampleSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":           map[string]any{"type": "string"},
			"signature_id": map[string]any{"type": "string"},
			"input":        map[string]any{"type": "string"},
			"output":       map[string]any{"type": "string"},
			"score":        map[string]any{"type": "number"},
		},
		"required": []string{"id", "signature_id", "input", "output", "score"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"max_steps":          map[string]any{"type": "integer"},
			"max_demonstrations": map[string]any{"type": "integer"},
			"min_score":          map[string]any{"type": "number"},
			"max_prompt_chars":   map[string]any{"type": "integer"},
			"strategy":           map[string]any{"type": "string", "enum": []string{dspy.StrategyBootstrapFewShot, dspy.StrategyLabeledFewShot}},
		},
	}
	compileSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"run_id":     map[string]any{"type": "string"},
			"task":       map[string]any{"type": "string"},
			"metric":     map[string]any{"type": "string"},
			"config":     configSchema,
			"signatures": map[string]any{"type": "array", "items": signatureSchema},
			"modules":    map[string]any{"type": "array", "items": moduleSchema},
			"examples":   map[string]any{"type": "array", "items": exampleSchema},
			"persist":    map[string]any{"type": "boolean"},
		},
		"required": []string{"task"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("dspy_compile", "Compile a shadow DSPy-style typed pipeline from signatures, modules and scored demonstrations.", compileSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				RunID      string           `json:"run_id"`
				Task       string           `json:"task"`
				Metric     string           `json:"metric"`
				Config     dspy.Config      `json:"config"`
				Signatures []dspy.Signature `json:"signatures"`
				Modules    []dspy.Module    `json:"modules"`
				Examples   []dspy.Example   `json:"examples"`
				Persist    bool             `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Config == (dspy.Config{}) {
				req.Config = dspy.DefaultConfig()
			}
			if req.RunID == "" {
				req.RunID = fmt.Sprintf("dspy-%d", time.Now().UnixNano())
			}
			report, err := dspy.Compile(req.Config, req.Task, req.Metric, req.Signatures, req.Modules, req.Examples)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.RunID = req.RunID
			if req.Persist {
				if _, err := pg.UpsertDspySignatures(req.Signatures, req.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := pg.UpsertDspyModules(req.Modules, req.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := pg.UpsertDspyExamples(req.Examples, req.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertDspyReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("dspy_signatures", "Read stored DSPy-style typed signatures.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListDspySignatures(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"signatures": items})
		}),
		roTool("dspy_modules", "Read stored DSPy-style declarative modules and their scores.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListDspyModules(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"modules": items})
		}),
		roTool("dspy_examples", "Read stored DSPy-style scored demonstrations.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListDspyExamples(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"examples": items})
		}),
		roTool("dspy_reports", "Read shadow DSPy compilation reports and selected pipelines.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListDspyReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
