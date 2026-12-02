package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/engage"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type engageStoreAdapter struct {
	pg interface {
		SaveEngageMapping(*engage.Mapping) (int64, error)
		DeleteEngageMapping(id, taskID int64) error
		ListEngageMappings(taskID int64, entityType string, entityID int64, activityID string) ([]engage.Mapping, error)
		SaveEngageProfile(*engage.Profile) (int64, error)
		DeleteEngageProfile(id, taskID int64) error
		ListEngageProfiles(taskID, assetID int64) ([]engage.Profile, error)
	}
}

func (a engageStoreAdapter) SaveMapping(m *engage.Mapping) (int64, error) {
	return a.pg.SaveEngageMapping(m)
}

func (a engageStoreAdapter) DeleteMapping(id, taskID int64) error {
	return a.pg.DeleteEngageMapping(id, taskID)
}

func (a engageStoreAdapter) ListMappings(taskID int64, entityType string, entityID int64, activityID string) ([]engage.Mapping, error) {
	return a.pg.ListEngageMappings(taskID, entityType, entityID, activityID)
}

func (a engageStoreAdapter) SaveProfile(p *engage.Profile) (int64, error) {
	return a.pg.SaveEngageProfile(p)
}

func (a engageStoreAdapter) DeleteProfile(id, taskID int64) error {
	return a.pg.DeleteEngageProfile(id, taskID)
}

func (a engageStoreAdapter) ListProfiles(taskID, assetID int64) ([]engage.Profile, error) {
	return a.pg.ListEngageProfiles(taskID, assetID)
}

func (s *Server) initENGAGE() {
	engine, err := engage.New(engageStoreAdapter{pg: s.m.pg})
	if err != nil {
		log.Printf("[engage] catalog load failed: %v", err)
		return
	}
	s.engage = engine
}

func (s *Server) engageEngine(w http.ResponseWriter) *engage.Engine {
	if s.engage == nil {
		writeErr(w, 503, "MITRE Engage catalog is not available")
		return nil
	}
	return s.engage
}

func (s *Server) engageHostTools() []actool.CoreTool {
	if s.engage == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, len(s.engage.Tools()))
	for _, base := range s.engage.Tools() {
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
				return base.Call(engage.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedENGAGETools() {
	if s.engage == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range engage.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[engage] seed tool %s: %v", meta.Name, err)
		}
	}
}

func engageKind(raw string) engage.Kind {
	return engage.Kind(strings.ToLower(strings.NewReplacer("_", "-", " ", "-").Replace(raw)))
}

func (s *Server) pgENGAGECatalog(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{
		"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
		"homepage_url": e.Catalog.HomepageURL, "repository_url": e.Catalog.RepositoryURL,
		"last_updated": e.Catalog.LastUpdated, "stats": e.Catalog.Stats,
	})
}

func (s *Server) pgENGAGESearch(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, map[string]any{
		"objects": e.Catalog.Search(engage.SearchQuery{
			Text: q.Get("text"), Kind: engageKind(q.Get("kind")),
			Goal: q.Get("goal"), Approach: q.Get("approach"),
			AttackID: q.Get("attack_id"), EAVID: q.Get("eav_id"), Limit: limit,
		}),
	})
}

func (s *Server) pgENGAGEObject(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	o, ok := e.Catalog.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Engage object not found")
		return
	}
	related, relationships := e.Catalog.Related(o.ID)
	writeJSON(w, 200, map[string]any{"object": o, "related": related, "relationships": relationships})
}

func (s *Server) pgENGAGEByKind(w http.ResponseWriter, r *http.Request, kind engage.Kind, key string) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows := e.Catalog.ByKind(kind)
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	writeJSON(w, 200, map[string]any{key: rows})
}

func (s *Server) pgENGAGEAttackMappings(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	id := q.Get("id")
	if id == "" {
		id = q.Get("attack_id")
	}
	if id == "" {
		id = q.Get("eav_id")
	}
	if id == "" {
		id = q.Get("activity_id")
	}
	rows := e.Catalog.AttackMappingsFor(id)
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	writeJSON(w, 200, map[string]any{"mappings": rows})
}

func (s *Server) pgENGAGEMatrix(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, e.Catalog.Matrix())
}

func (s *Server) pgENGAGECapabilities(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	caps := e.Catalog.Capabilities()
	if id := q.Get("activity_id"); id != "" {
		filtered := make([]engage.Capability, 0)
		for _, cap := range caps {
			if strings.EqualFold(cap.ActivityID, id) {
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

func (s *Server) pgENGAGEListProfiles(w http.ResponseWriter, r *http.Request) {
	if s.engageEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	taskID, _ := strconv.ParseInt(q.Get("task"), 10, 64)
	assetID, _ := strconv.ParseInt(q.Get("asset_id"), 10, 64)
	rows, err := s.m.pg.ListEngageProfiles(taskID, assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profiles": rows})
}

func (s *Server) pgENGAGESaveProfile(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	var req struct {
		TaskID  int64    `json:"task_id"`
		AssetID int64    `json:"asset_id"`
		Name    string   `json:"name"`
		Objects []string `json:"objects"`
		Confirm bool     `json:"confirm"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "confirm=true is required")
		return
	}
	p := &engage.Profile{TaskID: req.TaskID, AssetID: req.AssetID, Name: req.Name, Objects: req.Objects}
	if p.TaskID <= 0 {
		p.TaskID = qrtRequestTask(r)
	}
	if err := engage.NormalizeProfile(p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, id := range p.Objects {
		if _, ok := e.Catalog.Get(id); !ok {
			writeErr(w, 400, "unknown Engage object: "+id)
			return
		}
	}
	id, err := s.m.pg.SaveEngageProfile(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p.ID = id
	writeJSON(w, 200, map[string]any{"profile": p})
}

func (s *Server) pgENGAGEDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if s.engageEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid profile id")
		return
	}
	if r.URL.Query().Get("confirm") != "true" {
		writeErr(w, 400, "confirm=true is required")
		return
	}
	if err := s.m.pg.DeleteEngageProfile(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgENGAGEListMappings(w http.ResponseWriter, r *http.Request) {
	if s.engageEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	entityID, _ := strconv.ParseInt(q.Get("entity_id"), 10, 64)
	rows, err := s.m.pg.ListEngageMappings(qrtRequestTask(r), q.Get("entity_type"), entityID, q.Get("activity_id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"mappings": rows})
}

func (s *Server) pgENGAGECreateMapping(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	var req struct {
		TaskID     int64   `json:"task_id"`
		EntityType string  `json:"entity_type"`
		EntityID   int64   `json:"entity_id"`
		ActivityID string  `json:"activity_id"`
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
	m := &engage.Mapping{
		TaskID: req.TaskID, EntityType: req.EntityType, EntityID: req.EntityID,
		ActivityID: req.ActivityID, Source: req.Source, Confidence: req.Confidence,
		Evidence: req.Evidence, Status: req.Status,
	}
	if m.TaskID <= 0 {
		m.TaskID = qrtRequestTask(r)
	}
	if err := engage.NormalizeMapping(m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	e.Catalog.EnrichMapping(m)
	if m.ActivityName == "" {
		writeErr(w, 400, "unknown activity_id")
		return
	}
	id, err := s.m.pg.SaveEngageMapping(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	writeJSON(w, 200, map[string]any{"mapping": m})
}

func (s *Server) pgENGAGEDeleteMapping(w http.ResponseWriter, r *http.Request) {
	if s.engageEngine(w) == nil {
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
	if err := s.m.pg.DeleteEngageMapping(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgENGAGECoverage(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListEngageMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, e.Catalog.Coverage(rows))
}

func (s *Server) pgENGAGELayer(w http.ResponseWriter, r *http.Request) {
	e := s.engageEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListEngageMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, engage.Layer(e.Catalog, r.URL.Query().Get("name"), rows))
}
