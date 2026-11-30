package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/lats"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerLATS(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/lats/stats", s.handleLatsStats)
	mux.HandleFunc("GET /api/lats/nodes", s.handleLatsNodesGet)
	mux.HandleFunc("POST /api/lats/nodes", s.handleLatsNodesPost)
	mux.HandleFunc("GET /api/lats/feedback", s.handleLatsFeedbackGet)
	mux.HandleFunc("POST /api/lats/feedback", s.handleLatsFeedbackPost)
	mux.HandleFunc("GET /api/lats/reports", s.handleLatsReportsGet)
	mux.HandleFunc("POST /api/lats/search", s.handleLatsSearch)
}

func (s *Server) handleLatsStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.LatsStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleLatsNodesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	nodes, err := pg.ListLatsNodes(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) handleLatsNodesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		SearchID string      `json:"search_id"`
		Nodes    []lats.Node `json:"nodes"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, node := range req.Nodes {
		if node.ID == "" {
			writeErr(w, http.StatusBadRequest, "node has no id")
			return
		}
		if !lats.ValidKind(node.Kind) {
			writeErr(w, http.StatusBadRequest, "node "+node.ID+" has unsupported kind "+node.Kind)
			return
		}
	}
	n, err := pg.UpsertLatsNodes(req.Nodes, req.SearchID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleLatsFeedbackGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	feedback, err := pg.ListLatsFeedback(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"feedback": feedback})
}

func (s *Server) handleLatsFeedbackPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		SearchID string          `json:"search_id"`
		Feedback []lats.Feedback `json:"feedback"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, item := range req.Feedback {
		if item.ID == "" || item.NodeID == "" {
			writeErr(w, http.StatusBadRequest, "feedback requires id and node_id")
			return
		}
		if !lats.ValidOutcome(item.Outcome) {
			writeErr(w, http.StatusBadRequest, "feedback "+item.ID+" has unsupported outcome "+item.Outcome)
			return
		}
	}
	n, err := pg.UpsertLatsFeedback(req.Feedback, req.SearchID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleLatsReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListLatsReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleLatsSearch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		SearchID string          `json:"search_id"`
		Task     string          `json:"task"`
		Config   lats.Config     `json:"config"`
		Nodes    []lats.Node     `json:"nodes"`
		Feedback []lats.Feedback `json:"feedback"`
		Persist  bool            `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.SearchID == "" {
		req.SearchID = fmt.Sprintf("lats-%d", time.Now().UnixNano())
	}
	report, err := lats.Search(req.Config, req.Task, req.Nodes, req.Feedback)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	report.SearchID = req.SearchID
	if req.Persist {
		if _, err := pg.UpsertLatsNodes(req.Nodes, req.SearchID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, err := pg.UpsertLatsFeedback(req.Feedback, req.SearchID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertLatsReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) latsTools() []actool.CoreTool {
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"max_nodes":    map[string]any{"type": "integer"},
			"max_depth":    map[string]any{"type": "integer"},
			"exploration":  map[string]any{"type": "number"},
			"discount":     map[string]any{"type": "number"},
			"max_children": map[string]any{"type": "integer"},
		},
	}
	nodeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":         map[string]any{"type": "string"},
			"parent_id":  map[string]any{"type": "string"},
			"kind":       map[string]any{"type": "string", "enum": []string{"root", "reasoning", "action", "reflection"}},
			"thought":    map[string]any{"type": "string"},
			"action":     map[string]any{"type": "string"},
			"reflection": map[string]any{"type": "string"},
		},
		"required": []string{"id", "kind"},
	}
	feedbackSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":         map[string]any{"type": "string"},
			"node_id":    map[string]any{"type": "string"},
			"outcome":    map[string]any{"type": "string", "enum": []string{"success", "partial", "failure", "unknown"}},
			"score":      map[string]any{"type": "number"},
			"evidence":   map[string]any{"type": "string"},
			"reflection": map[string]any{"type": "string"},
		},
		"required": []string{"id", "node_id", "outcome", "score"},
	}
	searchSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"search_id": map[string]any{"type": "string"},
			"task":      map[string]any{"type": "string"},
			"config":    configSchema,
			"nodes":     map[string]any{"type": "array", "items": nodeSchema},
			"feedback":  map[string]any{"type": "array", "items": feedbackSchema},
			"persist":   map[string]any{"type": "boolean"},
		},
		"required": []string{"task", "nodes"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("lats_search", "Run a bounded shadow Monte Carlo tree search over supplied reasoning, action and reflection nodes.", searchSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				SearchID string          `json:"search_id"`
				Task     string          `json:"task"`
				Config   lats.Config     `json:"config"`
				Nodes    []lats.Node     `json:"nodes"`
				Feedback []lats.Feedback `json:"feedback"`
				Persist  bool            `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.SearchID == "" {
				req.SearchID = fmt.Sprintf("lats-%d", time.Now().UnixNano())
			}
			report, err := lats.Search(req.Config, req.Task, req.Nodes, req.Feedback)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.SearchID = req.SearchID
			if req.Persist {
				if _, err := pg.UpsertLatsNodes(req.Nodes, req.SearchID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := pg.UpsertLatsFeedback(req.Feedback, req.SearchID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertLatsReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("lats_nodes", "Read stored LATS tree nodes and their parent edges.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			nodes, err := pg.ListLatsNodes(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"nodes": nodes})
		}),
		roTool("lats_feedback", "Read LATS environment feedback and self-reflection records.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			feedback, err := pg.ListLatsFeedback(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"feedback": feedback})
		}),
		roTool("lats_reports", "Read shadow LATS search reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListLatsReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
