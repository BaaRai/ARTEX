package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/reportmodels"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type reportStoreAdapter struct {
	pg interface {
		ListReportModels() ([]reportmodels.Model, error)
		SaveReportDocument(*reportmodels.Document) error
		ListReportDocuments(int64, int) ([]reportmodels.Document, error)
		GetReportDocument(int64) (*reportmodels.Document, error)
	}
}

func (a reportStoreAdapter) ListModels() ([]reportmodels.Model, error) {
	return a.pg.ListReportModels()
}

func (a reportStoreAdapter) SaveDocument(doc *reportmodels.Document) error {
	return a.pg.SaveReportDocument(doc)
}

func (a reportStoreAdapter) ListDocuments(taskID int64, limit int) ([]reportmodels.Document, error) {
	return a.pg.ListReportDocuments(taskID, limit)
}

func (a reportStoreAdapter) GetDocument(id int64) (*reportmodels.Document, error) {
	return a.pg.GetReportDocument(id)
}

func (s *Server) initREPORTS() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	s.reports = reportmodels.New(reportStoreAdapter{pg: s.m.pg})
}

func (s *Server) reportsHostTools() []actool.CoreTool {
	if s.reports == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, len(s.reports.Tools()))
	for _, base := range s.reports.Tools() {
		out = append(out, actool.Build(actool.Spec{
			Name: base.Name(), Description: base.Description(), Prompt: base.Prompt(),
			Schema: base.InputSchema(),
			ReadOnly: func(in json.RawMessage) bool {
				return base.IsReadOnly(in)
			},
			Concurrent: func(in json.RawMessage) bool {
				return base.IsConcurrencySafe(in)
			},
			Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
				return base.CheckPermissions(ctx, in, pc)
			},
			Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
				ri := agent.RunInfoFrom(ctx)
				var payload map[string]any
				if err := json.Unmarshal(in, &payload); err == nil {
					if _, ok := payload["task_id"]; !ok && ri.TaskID != 0 {
						payload["task_id"] = ri.TaskID
						if adjusted, err := json.Marshal(payload); err == nil {
							in = adjusted
						}
					}
				}
				return base.Call(ctx, in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedREPORTSTools() {
	if s.reports == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range reportmodels.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[reports] seed tool %s: %v", meta.Name, err)
		}
	}
}

func (s *Server) pgReportModels(w http.ResponseWriter, _ *http.Request) {
	if s.reports == nil {
		writeErr(w, http.StatusServiceUnavailable, "reports engine is not ready")
		return
	}
	models, err := s.reports.Store.ListModels()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": models, "count": len(models)})
}

func (s *Server) pgReportGenerate(w http.ResponseWriter, r *http.Request) {
	if s.reports == nil {
		writeErr(w, http.StatusServiceUnavailable, "reports engine is not ready")
		return
	}
	var in reportmodels.Input
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid report request: "+err.Error())
		return
	}
	doc, err := s.reports.Generate(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, doc)
}

func (s *Server) pgReportDocuments(w http.ResponseWriter, r *http.Request) {
	if s.reports == nil {
		writeErr(w, http.StatusServiceUnavailable, "reports engine is not ready")
		return
	}
	taskID := int64(atoiDefault(r.URL.Query().Get("task"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	docs, err := s.reports.Store.ListDocuments(taskID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"documents": docs, "count": len(docs)})
}

func (s *Server) pgReportDocument(w http.ResponseWriter, r *http.Request) {
	if s.reports == nil {
		writeErr(w, http.StatusServiceUnavailable, "reports engine is not ready")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid report ID")
		return
	}
	doc, err := s.reports.Store.GetDocument(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, doc)
}
