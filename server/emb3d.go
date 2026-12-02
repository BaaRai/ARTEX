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
	"github.com/Autumn-27/artex/emb3d"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type emb3dStoreAdapter struct{ pg *db.DB }

func (a emb3dStoreAdapter) SaveMapping(m *emb3d.Mapping) (int64, error) {
	return a.pg.SaveEMB3DMapping(m)
}

func (a emb3dStoreAdapter) DeleteMapping(id, taskID int64) error {
	return a.pg.DeleteEMB3DMapping(id, taskID)
}

func (a emb3dStoreAdapter) ListMappings(taskID int64, entityType string, entityID int64, objectID string) ([]emb3d.Mapping, error) {
	return a.pg.ListEMB3DMappings(taskID, entityType, entityID, objectID)
}

func (a emb3dStoreAdapter) SaveProfile(p *emb3d.Profile) (int64, error) {
	return a.pg.SaveEMB3DProfile(p)
}

func (a emb3dStoreAdapter) DeleteProfile(id, taskID int64) error {
	return a.pg.DeleteEMB3DProfile(id, taskID)
}

func (a emb3dStoreAdapter) ListProfiles(taskID int64, assetID int64) ([]emb3d.Profile, error) {
	return a.pg.ListEMB3DProfiles(taskID, assetID)
}

func (a emb3dStoreAdapter) GetProfile(id, taskID int64) (*emb3d.Profile, error) {
	return a.pg.GetEMB3DProfile(id, taskID)
}

func (s *Server) initEMB3D() {
	engine, err := emb3d.New(emb3dStoreAdapter{pg: s.m.pg})
	if err != nil {
		log.Printf("[emb3d] catalog load failed: %v", err)
		return
	}
	s.emb3d = engine
}

func (s *Server) emb3dEngine(w http.ResponseWriter) *emb3d.Engine {
	if s.emb3d == nil {
		writeErr(w, 503, "MITRE EMB3D catalog is not available")
		return nil
	}
	return s.emb3d
}

func (s *Server) emb3dHostTools() []actool.CoreTool {
	if s.emb3d == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, len(s.emb3d.Tools()))
	for _, base := range s.emb3d.Tools() {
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
				return base.Call(emb3d.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedEMB3DTools() {
	if s.emb3d == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range emb3d.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[emb3d] seed tool %s: %v", meta.Name, err)
		}
	}
}

func emb3dQueryIDs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
}

func (s *Server) pgEMB3DCatalog(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{
		"bundle_id": e.Catalog.BundleID, "stats": e.Catalog.Stats, "categories": e.Catalog.CategorySummary(),
	})
}

func (s *Server) pgEMB3DSearch(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, map[string]any{
		"objects": e.Catalog.Search(emb3d.SearchQuery{
			Text: q.Get("text"), Kind: emb3d.Kind(strings.ToLower(q.Get("kind"))),
			Category: q.Get("category"), Maturity: q.Get("maturity"),
			ExternalID: q.Get("external_id"), Limit: limit,
		}),
	})
}

func (s *Server) pgEMB3DObject(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	o, ok := e.Catalog.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "EMB3D object not found")
		return
	}
	relationships := e.Catalog.Related(o.ID, "")
	related := make([]emb3d.Object, 0)
	seen := map[string]bool{}
	for _, rel := range relationships {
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
	writeJSON(w, 200, map[string]any{"object": o, "related": related, "relationships": relationships})
}

func (s *Server) pgEMB3DThreats(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"threats": e.Catalog.ThreatsForProperties(emb3dQueryIDs(r.URL.Query().Get("properties")))})
}

func (s *Server) pgEMB3DMitigations(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"mitigations": e.Catalog.MitigationsForThreat(r.URL.Query().Get("threat_id"))})
}

func (s *Server) pgEMB3DAssess(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	var req struct {
		Properties []string `json:"properties"`
		ProfileID  int64    `json:"profile_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var profile *emb3d.Profile
	if req.ProfileID > 0 {
		p, err := s.m.pg.GetEMB3DProfile(req.ProfileID, qrtRequestTask(r))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if p == nil {
			writeErr(w, 404, "profile not found")
			return
		}
		req.Properties = p.Properties
		profile = p
	}
	writeJSON(w, 200, e.Catalog.Assess(req.Properties, profile))
}

func (s *Server) pgEMB3DCapabilities(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	caps := e.Catalog.Capabilities(q.Get("category"), q.Get("maturity"))
	if limit > 0 && len(caps) > limit {
		caps = caps[:limit]
	}
	writeJSON(w, 200, map[string]any{"capabilities": caps})
}

func (s *Server) pgEMB3DInfer(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	if assetID <= 0 {
		writeErr(w, 400, "asset_id is required")
		return
	}
	assets, err := s.m.pg.Assets().GetByIDsInScope(qrtRequestTask(r), []int64{assetID})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(assets) == 0 || assets[0] == nil {
		writeErr(w, 404, "asset not found")
		return
	}
	raw, err := json.Marshal(assets[0])
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var input emb3d.AssetInput
	if err := json.Unmarshal(raw, &input); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	inferred := e.Catalog.InferProperties(input)
	ids := make([]string, 0, len(inferred))
	for _, item := range inferred {
		ids = append(ids, item.ID)
	}
	writeJSON(w, 200, map[string]any{"asset_id": assetID, "properties": inferred, "suggested_ids": ids})
}

func (s *Server) pgEMB3DListProfiles(w http.ResponseWriter, r *http.Request) {
	if s.emb3dEngine(w) == nil {
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	rows, err := s.m.pg.ListEMB3DProfiles(qrtRequestTask(r), assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profiles": rows})
}

func (s *Server) pgEMB3DSaveProfile(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	var req struct {
		TaskID     int64    `json:"task_id"`
		AssetID    int64    `json:"asset_id"`
		Name       string   `json:"name"`
		Properties []string `json:"properties"`
		Confirm    bool     `json:"confirm"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "confirm=true is required")
		return
	}
	p := &emb3d.Profile{TaskID: req.TaskID, AssetID: req.AssetID, Name: req.Name, Properties: req.Properties}
	if p.TaskID <= 0 {
		p.TaskID = qrtRequestTask(r)
	}
	if err := emb3d.NormalizeProfile(p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, id := range p.Properties {
		if _, ok := e.Catalog.MustKind(id, emb3d.KindProperty); !ok {
			writeErr(w, 400, "unknown EMB3D property: "+id)
			return
		}
	}
	id, err := s.m.pg.SaveEMB3DProfile(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p.ID = id
	writeJSON(w, 200, map[string]any{"profile": p})
}

func (s *Server) pgEMB3DDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if s.emb3dEngine(w) == nil {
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
	if err := s.m.pg.DeleteEMB3DProfile(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgEMB3DListMappings(w http.ResponseWriter, r *http.Request) {
	if s.emb3dEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	entityID, _ := strconv.ParseInt(q.Get("entity_id"), 10, 64)
	rows, err := s.m.pg.ListEMB3DMappings(qrtRequestTask(r), q.Get("entity_type"), entityID, q.Get("object_id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"mappings": rows})
}

func (s *Server) pgEMB3DCreateMapping(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	var req struct {
		TaskID     int64   `json:"task_id"`
		EntityType string  `json:"entity_type"`
		EntityID   int64   `json:"entity_id"`
		ObjectID   string  `json:"object_id"`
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
	m := &emb3d.Mapping{
		TaskID: req.TaskID, EntityType: req.EntityType, EntityID: req.EntityID, ObjectID: req.ObjectID,
		Source: req.Source, Confidence: req.Confidence, Evidence: req.Evidence, Status: req.Status,
	}
	if m.TaskID <= 0 {
		m.TaskID = qrtRequestTask(r)
	}
	if err := emb3d.NormalizeMapping(m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	e.Catalog.EnrichMapping(m)
	if m.ObjectName == "" {
		writeErr(w, 400, "unknown object_id")
		return
	}
	id, err := s.m.pg.SaveEMB3DMapping(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	writeJSON(w, 200, map[string]any{"mapping": m})
}

func (s *Server) pgEMB3DDeleteMapping(w http.ResponseWriter, r *http.Request) {
	if s.emb3dEngine(w) == nil {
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
	if err := s.m.pg.DeleteEMB3DMapping(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgEMB3DCoverage(w http.ResponseWriter, r *http.Request) {
	e := s.emb3dEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListEMB3DMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, e.Catalog.Coverage(rows, emb3d.Kind(strings.ToLower(r.URL.Query().Get("kind")))))
}
