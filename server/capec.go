package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/capec"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type capecStoreAdapter struct {
	pg interface {
		SaveCapecMapping(*capec.Mapping) (int64, error)
		DeleteCapecMapping(id, taskID int64) error
		ListCapecMappings(taskID int64, entityType string, entityID int64, patternID string) ([]capec.Mapping, error)
	}
}

func (a capecStoreAdapter) SaveMapping(m *capec.Mapping) (int64, error) {
	return a.pg.SaveCapecMapping(m)
}

func (a capecStoreAdapter) DeleteMapping(id, taskID int64) error {
	return a.pg.DeleteCapecMapping(id, taskID)
}

func (a capecStoreAdapter) ListMappings(taskID int64, entityType string, entityID int64, patternID string) ([]capec.Mapping, error) {
	return a.pg.ListCapecMappings(taskID, entityType, entityID, patternID)
}

func (s *Server) initCAPEC() {
	engine, err := capec.New(capecStoreAdapter{pg: s.m.pg})
	if err != nil {
		log.Printf("[capec] catalog load failed: %v", err)
		return
	}
	s.capec = engine
}

func (s *Server) capecEngine(w http.ResponseWriter) *capec.Engine {
	if s.capec == nil {
		writeErr(w, 503, "MITRE CAPEC catalog is not available")
		return nil
	}
	return s.capec
}

func (s *Server) capecHostTools() []actool.CoreTool {
	if s.capec == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, len(s.capec.Tools()))
	for _, base := range s.capec.Tools() {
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
				return base.Call(capec.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedCAPECTools() {
	if s.capec == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range capec.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[capec] seed tool %s: %v", meta.Name, err)
		}
	}
}

func capecKind(raw string) capec.Kind {
	return capec.Kind(strings.ToLower(strings.NewReplacer("_", "-", " ", "-").Replace(raw)))
}

func (s *Server) pgCAPECCatalog(w http.ResponseWriter, r *http.Request) {
	e := s.capecEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{
		"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
		"catalog_url": e.Catalog.CatalogURL, "source_sha256": e.Catalog.SourceSHA256,
		"stats": e.Catalog.Stats,
	})
}

func (s *Server) pgCAPECSearch(w http.ResponseWriter, r *http.Request) {
	e := s.capecEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, map[string]any{
		"objects": e.Catalog.Search(capec.SearchQuery{
			Text: q.Get("text"), Kind: capecKind(q.Get("kind")),
			Status: q.Get("status"), Abstraction: q.Get("abstraction"),
			Weakness: q.Get("weakness"), AttackID: q.Get("attack_id"),
			ExternalID: q.Get("external_id"), Limit: limit,
		}),
	})
}

func (s *Server) pgCAPECObject(w http.ResponseWriter, r *http.Request) {
	e := s.capecEngine(w)
	if e == nil {
		return
	}
	o, ok := e.Catalog.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "CAPEC object not found")
		return
	}
	writeJSON(w, 200, map[string]any{
		"object": o, "relationships": e.Catalog.Related(o.ID, r.URL.Query().Get("kind")),
	})
}

func (s *Server) pgCAPECByKind(w http.ResponseWriter, r *http.Request, kind capec.Kind, key string) {
	e := s.capecEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{key: e.Catalog.ByKind(kind, limit)})
}

func (s *Server) pgCAPECRelated(w http.ResponseWriter, r *http.Request) {
	e := s.capecEngine(w)
	if e == nil {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		id = r.PathValue("id")
	}
	writeJSON(w, 200, map[string]any{
		"relationships": e.Catalog.Related(id, r.URL.Query().Get("kind")),
	})
}

func (s *Server) pgCAPECCapabilities(w http.ResponseWriter, r *http.Request) {
	e := s.capecEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	caps := e.Catalog.Capabilities()
	if id := r.URL.Query().Get("pattern_id"); id != "" {
		filtered := make([]capec.Capability, 0)
		for _, item := range caps {
			if strings.EqualFold(item.PatternID, id) {
				filtered = append(filtered, item)
			}
		}
		caps = filtered
	}
	if limit > 0 && len(caps) > limit {
		caps = caps[:limit]
	}
	writeJSON(w, 200, map[string]any{"capabilities": caps})
}

func (s *Server) pgCAPECListMappings(w http.ResponseWriter, r *http.Request) {
	if s.capecEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	entityID, _ := strconv.ParseInt(q.Get("entity_id"), 10, 64)
	rows, err := s.m.pg.ListCapecMappings(qrtRequestTask(r), q.Get("entity_type"), entityID, q.Get("pattern_id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"mappings": rows})
}

func (s *Server) pgCAPECCreateMapping(w http.ResponseWriter, r *http.Request) {
	e := s.capecEngine(w)
	if e == nil {
		return
	}
	var req struct {
		TaskID     int64   `json:"task_id"`
		EntityType string  `json:"entity_type"`
		EntityID   int64   `json:"entity_id"`
		PatternID  string  `json:"pattern_id"`
		Source     string  `json:"source"`
		Confidence float64 `json:"confidence"`
		Evidence   string  `json:"evidence"`
		Status     string  `json:"status"`
		Confirm    bool    `json:"confirm"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "confirm=true is required")
		return
	}
	m := &capec.Mapping{
		TaskID: req.TaskID, EntityType: req.EntityType, EntityID: req.EntityID,
		PatternID: req.PatternID, Source: req.Source, Confidence: req.Confidence,
		Evidence: req.Evidence, Status: req.Status,
	}
	if m.TaskID <= 0 {
		m.TaskID = qrtRequestTask(r)
	}
	if err := capec.NormalizeMapping(m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !e.Catalog.EnrichMapping(m) {
		writeErr(w, 400, "unknown pattern_id")
		return
	}
	id, err := s.m.pg.SaveCapecMapping(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	writeJSON(w, 200, map[string]any{"mapping": m})
}

func (s *Server) pgCAPECDeleteMapping(w http.ResponseWriter, r *http.Request) {
	if s.capecEngine(w) == nil {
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
	if err := s.m.pg.DeleteCapecMapping(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgCAPECCoverage(w http.ResponseWriter, r *http.Request) {
	e := s.capecEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListCapecMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, e.Catalog.Coverage(rows))
}
