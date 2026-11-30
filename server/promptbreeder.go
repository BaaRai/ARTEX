package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/promptbreeder"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerPromptBreeder(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/promptbreeder/stats", s.handlePromptBreederStats)
	mux.HandleFunc("GET /api/promptbreeder/individuals", s.handlePromptBreederIndividualsGet)
	mux.HandleFunc("POST /api/promptbreeder/individuals", s.handlePromptBreederIndividualsPost)
	mux.HandleFunc("GET /api/promptbreeder/reports", s.handlePromptBreederReportsGet)
	mux.HandleFunc("POST /api/promptbreeder/breed", s.handlePromptBreederBreed)
}

func (s *Server) handlePromptBreederStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.PromptBreederStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handlePromptBreederIndividualsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListPromptBreederIndividuals(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"individuals": items})
}

func (s *Server) handlePromptBreederIndividualsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID       string                     `json:"run_id"`
		Individuals []promptbreeder.Individual `json:"individuals"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Individuals {
		if item.ID == "" || item.Text == "" {
			writeErr(w, http.StatusBadRequest, "individual requires id and text")
			return
		}
		if !promptbreeder.ValidKind(item.Kind) {
			writeErr(w, http.StatusBadRequest, "individual "+item.ID+" has unsupported kind "+item.Kind)
			return
		}
		if item.Score < 0 || item.Score > 1 {
			writeErr(w, http.StatusBadRequest, "individual "+item.ID+" score must be 0..1")
			return
		}
	}
	n, err := pg.UpsertPromptBreederIndividuals(req.Individuals, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handlePromptBreederReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListPromptBreederReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handlePromptBreederBreed(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID       string                     `json:"run_id"`
		Task        string                     `json:"task"`
		Objective   string                     `json:"objective"`
		Config      promptbreeder.Config       `json:"config"`
		Individuals []promptbreeder.Individual `json:"individuals"`
		Persist     bool                       `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.Config == (promptbreeder.Config{}) {
		req.Config = promptbreeder.DefaultConfig()
	}
	if req.RunID == "" {
		req.RunID = fmt.Sprintf("promptbreeder-%d", time.Now().UnixNano())
	}
	report, err := promptbreeder.Breed(req.Config, req.Task, req.Objective, req.Individuals)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	report.RunID = req.RunID
	if req.Persist {
		if _, err := pg.UpsertPromptBreederIndividuals(req.Individuals, req.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertPromptBreederReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) promptBreederTools() []actool.CoreTool {
	individualSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":         map[string]any{"type": "string"},
			"kind":       map[string]any{"type": "string", "enum": []string{"task", "mutation"}},
			"text":       map[string]any{"type": "string"},
			"score":      map[string]any{"type": "number"},
			"generation": map[string]any{"type": "integer"},
			"source":     map[string]any{"type": "string"},
		},
		"required": []string{"id", "kind", "text", "score", "generation"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"max_rounds":       map[string]any{"type": "integer"},
			"max_individuals":  map[string]any{"type": "integer"},
			"elites":           map[string]any{"type": "integer"},
			"offspring":        map[string]any{"type": "integer"},
			"min_gain":         map[string]any{"type": "number"},
			"max_prompt_chars": map[string]any{"type": "integer"},
		},
	}
	breedSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"run_id":      map[string]any{"type": "string"},
			"task":        map[string]any{"type": "string"},
			"objective":   map[string]any{"type": "string"},
			"config":      configSchema,
			"individuals": map[string]any{"type": "array", "items": individualSchema},
			"persist":     map[string]any{"type": "boolean"},
		},
		"required": []string{"task"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("promptbreeder_breed", "Run a shadow self-referential prompt-evolution round over task and mutation prompt populations.", breedSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				RunID       string                     `json:"run_id"`
				Task        string                     `json:"task"`
				Objective   string                     `json:"objective"`
				Config      promptbreeder.Config       `json:"config"`
				Individuals []promptbreeder.Individual `json:"individuals"`
				Persist     bool                       `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Config == (promptbreeder.Config{}) {
				req.Config = promptbreeder.DefaultConfig()
			}
			if req.RunID == "" {
				req.RunID = fmt.Sprintf("promptbreeder-%d", time.Now().UnixNano())
			}
			report, err := promptbreeder.Breed(req.Config, req.Task, req.Objective, req.Individuals)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.RunID = req.RunID
			if req.Persist {
				if _, err := pg.UpsertPromptBreederIndividuals(req.Individuals, req.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertPromptBreederReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("promptbreeder_individuals", "Read stored Promptbreeder task and mutation prompts with fitness scores.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListPromptBreederIndividuals(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"individuals": items})
		}),
		roTool("promptbreeder_reports", "Read shadow Promptbreeder breeding reports and offspring prompts.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListPromptBreederReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
