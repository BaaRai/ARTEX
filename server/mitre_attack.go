package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mitreattack"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type mitreStoreAdapter struct{ pg *db.DB }

func (a mitreStoreAdapter) SaveMapping(m *mitreattack.Mapping) (int64, error) {
	return a.pg.SaveMITREMapping(m)
}

func (a mitreStoreAdapter) DeleteMapping(id, taskID int64) error {
	return a.pg.DeleteMITREMapping(id, taskID)
}

func (a mitreStoreAdapter) ListMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]mitreattack.Mapping, error) {
	return a.pg.ListMITREMappings(taskID, entityType, entityID, techniqueID)
}

func (s *Server) initMITRE() {
	engine, err := mitreattack.New(mitreStoreAdapter{pg: s.m.pg})
	if err != nil {
		log.Printf("[mitre-attack] catalog load failed: %v", err)
		return
	}
	s.mitre = engine
}

func (s *Server) mitreEngine(w http.ResponseWriter) *mitreattack.Engine {
	if s.mitre == nil {
		writeErr(w, 503, "MITRE ATT&CK catalog is not available")
		return nil
	}
	return s.mitre
}

func (s *Server) mitreHostTools() []actool.CoreTool {
	if s.mitre == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, 8)
	for _, base := range s.mitre.Tools() {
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
				return base.Call(mitreattack.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedMITRETools() {
	if s.mitre == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range mitreattack.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[mitre-attack] seed tool %s: %v", meta.Name, err)
		}
	}
}

func (s *Server) pgMITRECatalog(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{
		"domains": e.Catalog.DomainSummary(), "stats": e.Catalog.Stats,
	})
}

func (s *Server) pgMITRESearch(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, map[string]any{
		"objects": e.Catalog.Search(mitreattack.SearchQuery{
			Domain:     mitreattack.Domain(strings.ToLower(q.Get("domain"))),
			Kind:       mitreattack.Kind(strings.ToLower(q.Get("kind"))),
			Tactic:     q.Get("tactic"),
			Text:       q.Get("text"),
			ExternalID: q.Get("external_id"),
			Limit:      limit,
		}),
	})
}

func (s *Server) pgMITREObject(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	o, ok := e.Catalog.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "ATT&CK object not found")
		return
	}
	var related []mitreattack.Object
	seen := map[string]bool{}
	for _, rel := range e.Catalog.Related(o.ID, "") {
		other := rel.Source
		if other == o.ID {
			other = rel.Target
		}
		if seen[other] {
			continue
		}
		seen[other] = true
		if obj, ok := e.Catalog.Get(other); ok {
			related = append(related, obj)
		}
	}
	writeJSON(w, 200, map[string]any{"object": o, "related": related, "relationships": e.Catalog.Related(o.ID, "")})
}

func (s *Server) pgMITREMatrix(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	domain := mitreattack.Domain(strings.ToLower(r.URL.Query().Get("domain")))
	if domain == "" {
		domain = mitreattack.DomainICS
	}
	writeJSON(w, 200, e.Catalog.Matrix(domain))
}

func (s *Server) pgMITRECapabilities(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	caps := e.Catalog.Capabilities(mitreattack.Domain(strings.ToLower(q.Get("domain"))))
	if technique := q.Get("technique_id"); technique != "" {
		var filtered []mitreattack.Capability
		for _, cap := range caps {
			if strings.EqualFold(cap.TechniqueID, technique) {
				filtered = append(filtered, cap)
			}
		}
		caps = filtered
	}
	if limit > 0 && len(caps) > limit {
		caps = caps[:limit]
	}
	writeJSON(w, 200, map[string]any{"capabilities": caps})
}

func (s *Server) pgMITREListMappings(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	entityID, _ := strconv.ParseInt(q.Get("entity_id"), 10, 64)
	rows, err := s.m.pg.ListMITREMappings(qrtRequestTask(r), q.Get("entity_type"), entityID, q.Get("technique_id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"mappings": rows})
}

func (s *Server) pgMITRECreateMapping(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	var req struct {
		TaskID      int64   `json:"task_id"`
		EntityType  string  `json:"entity_type"`
		EntityID    int64   `json:"entity_id"`
		TechniqueID string  `json:"technique_id"`
		Source      string  `json:"source"`
		Confidence  float64 `json:"confidence"`
		Evidence    string  `json:"evidence"`
		Status      string  `json:"status"`
		Confirm     bool    `json:"confirm"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "confirm=true is required")
		return
	}
	mapping := &mitreattack.Mapping{
		TaskID: req.TaskID, EntityType: req.EntityType, EntityID: req.EntityID,
		TechniqueID: req.TechniqueID, Source: req.Source, Confidence: req.Confidence,
		Evidence: req.Evidence, Status: req.Status,
	}
	if err := mitreattack.NormalizeMapping(mapping); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	e.Catalog.EnrichMapping(mapping)
	if mapping.Domain == "" {
		writeErr(w, 400, "unknown technique_id")
		return
	}
	id, err := s.m.pg.SaveMITREMapping(mapping)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mapping.ID = id
	writeJSON(w, 200, map[string]any{"mapping": mapping})
}

func (s *Server) pgMITREDeleteMapping(w http.ResponseWriter, r *http.Request) {
	if s.mitreEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid mapping id")
		return
	}
	if r.URL.Query().Get("confirm") != "true" {
		writeErr(w, 400, "confirm=true is required")
		return
	}
	if err := s.m.pg.DeleteMITREMapping(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgMITRETaskMappings(w http.ResponseWriter, r *http.Request) *[]mitreattack.Mapping {
	rows, err := s.m.pg.ListMITREMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil
	}
	return &rows
}

func (s *Server) pgMITRECoverage(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	rows := s.pgMITRETaskMappings(w, r)
	if rows == nil {
		return
	}
	writeJSON(w, 200, e.Catalog.Coverage(*rows))
}

func (s *Server) pgMITRENavigator(w http.ResponseWriter, r *http.Request) {
	e := s.mitreEngine(w)
	if e == nil {
		return
	}
	rows := s.pgMITRETaskMappings(w, r)
	if rows == nil {
		return
	}
	q := r.URL.Query()
	writeJSON(w, 200, mitreattack.NavigatorLayer(
		e.Catalog, q.Get("name"), mitreattack.Domain(strings.ToLower(q.Get("domain"))), *rows,
	))
}
