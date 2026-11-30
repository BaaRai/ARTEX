package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/stop"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerStop(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/stop/stats", s.handleStopStats)
	mux.HandleFunc("GET /api/stop/programs", s.handleStopProgramsGet)
	mux.HandleFunc("POST /api/stop/programs", s.handleStopProgramsPost)
	mux.HandleFunc("GET /api/stop/reports", s.handleStopReportsGet)
	mux.HandleFunc("POST /api/stop/improve", s.handleStopImprove)
}

func (s *Server) handleStopStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.StopStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleStopProgramsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListStopPrograms(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"programs": items})
}

func (s *Server) handleStopProgramsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID    string         `json:"run_id"`
		Programs []stop.Program `json:"programs"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Programs {
		if item.ID == "" || item.Text == "" {
			writeErr(w, http.StatusBadRequest, "program requires id and text")
			return
		}
		if !stop.ValidLevel(item.Level) {
			writeErr(w, http.StatusBadRequest, "program "+item.ID+" has unsupported level "+item.Level)
			return
		}
		if item.Score < 0 || item.Score > 1 {
			writeErr(w, http.StatusBadRequest, "program "+item.ID+" score must be 0..1")
			return
		}
	}
	n, err := pg.UpsertStopPrograms(req.Programs, req.RunID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleStopReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListStopReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleStopImprove(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RunID    string         `json:"run_id"`
		Task     string         `json:"task"`
		Utility  string         `json:"utility"`
		Config   stop.Config    `json:"config"`
		Programs []stop.Program `json:"programs"`
		Persist  bool           `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.Config == (stop.Config{}) {
		req.Config = stop.DefaultConfig()
	}
	if req.RunID == "" {
		req.RunID = fmt.Sprintf("stop-%d", time.Now().UnixNano())
	}
	report, err := stop.Improve(req.Config, req.Task, req.Utility, req.Programs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	report.RunID = req.RunID
	if req.Persist {
		if _, err := pg.UpsertStopPrograms(req.Programs, req.RunID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertStopReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) stopTools() []actool.CoreTool {
	programSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":         map[string]any{"type": "string"},
			"level":      map[string]any{"type": "string", "enum": []string{stop.LevelSolver, stop.LevelImprover}},
			"text":       map[string]any{"type": "string"},
			"score":      map[string]any{"type": "number"},
			"generation": map[string]any{"type": "integer"},
			"source":     map[string]any{"type": "string"},
		},
		"required": []string{"id", "level", "text", "score", "generation"},
	}
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"max_rounds":       map[string]any{"type": "integer"},
			"max_programs":     map[string]any{"type": "integer"},
			"elites":           map[string]any{"type": "integer"},
			"offspring":        map[string]any{"type": "integer"},
			"min_gain":         map[string]any{"type": "number"},
			"max_prompt_chars": map[string]any{"type": "integer"},
		},
	}
	improveSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"run_id":   map[string]any{"type": "string"},
			"task":     map[string]any{"type": "string"},
			"utility":  map[string]any{"type": "string"},
			"config":   configSchema,
			"programs": map[string]any{"type": "array", "items": programSchema},
			"persist":  map[string]any{"type": "boolean"},
		},
		"required": []string{"task"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("stop_improve", "Run a shadow self-taught optimizer round over solver and improver scaffolding programs.", improveSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				RunID    string         `json:"run_id"`
				Task     string         `json:"task"`
				Utility  string         `json:"utility"`
				Config   stop.Config    `json:"config"`
				Programs []stop.Program `json:"programs"`
				Persist  bool           `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Config == (stop.Config{}) {
				req.Config = stop.DefaultConfig()
			}
			if req.RunID == "" {
				req.RunID = fmt.Sprintf("stop-%d", time.Now().UnixNano())
			}
			report, err := stop.Improve(req.Config, req.Task, req.Utility, req.Programs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.RunID = req.RunID
			if req.Persist {
				if _, err := pg.UpsertStopPrograms(req.Programs, req.RunID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertStopReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("stop_programs", "Read stored STOP solver and improver programs with utility scores.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			items, err := pg.ListStopPrograms(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"programs": items})
		}),
		roTool("stop_reports", "Read shadow STOP improvement reports and generated offspring programs.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListStopReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
