package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/atlas"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type atlasStoreAdapter struct {
	pg interface {
		SaveAtlasMapping(*atlas.Mapping) (int64, error)
		DeleteAtlasMapping(id, taskID int64) error
		ListAtlasMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]atlas.Mapping, error)
		SaveAtlasProfile(*atlas.Profile) (int64, error)
		DeleteAtlasProfile(id, taskID int64) error
		ListAtlasProfiles(taskID, assetID int64) ([]atlas.Profile, error)
	}
}

func (a atlasStoreAdapter) SaveMapping(m *atlas.Mapping) (int64, error) {
	return a.pg.SaveAtlasMapping(m)
}

func (a atlasStoreAdapter) DeleteMapping(id, taskID int64) error {
	return a.pg.DeleteAtlasMapping(id, taskID)
}

func (a atlasStoreAdapter) ListMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]atlas.Mapping, error) {
	return a.pg.ListAtlasMappings(taskID, entityType, entityID, techniqueID)
}

func (a atlasStoreAdapter) SaveProfile(p *atlas.Profile) (int64, error) {
	return a.pg.SaveAtlasProfile(p)
}

func (a atlasStoreAdapter) DeleteProfile(id, taskID int64) error {
	return a.pg.DeleteAtlasProfile(id, taskID)
}

func (a atlasStoreAdapter) ListProfiles(taskID, assetID int64) ([]atlas.Profile, error) {
	return a.pg.ListAtlasProfiles(taskID, assetID)
}

func (s *Server) initATLAS() {
	engine, err := atlas.New(atlasStoreAdapter{pg: s.m.pg})
	if err != nil {
		log.Printf("[atlas] catalog load failed: %v", err)
		return
	}
	s.atlas = engine
}

func (s *Server) atlasEngine(w http.ResponseWriter) *atlas.Engine {
	if s.atlas == nil {
		writeErr(w, 503, "MITRE ATLAS catalog is not available")
		return nil
	}
	return s.atlas
}

func (s *Server) atlasHostTools() []actool.CoreTool {
	if s.atlas == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, len(s.atlas.Tools()))
	for _, base := range s.atlas.Tools() {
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
				return base.Call(atlas.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedATLASTools() {
	if s.atlas == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range atlas.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[atlas] seed tool %s: %v", meta.Name, err)
		}
	}
}

func (s *Server) pgATLASCatalog(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{
		"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
		"bundle_url": e.Catalog.BundleURL, "stats": e.Catalog.Stats,
	})
}

func (s *Server) pgATLASSearch(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, map[string]any{
		"objects": e.Catalog.Search(atlas.SearchQuery{
			Text: q.Get("text"), Kind: atlas.Kind(strings.ToLower(q.Get("kind"))),
			Tactic: q.Get("tactic"), ExternalID: q.Get("external_id"),
			AttackID: q.Get("attack_id"), Limit: limit,
		}),
	})
}

func (s *Server) pgATLASObject(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	o, ok := e.Catalog.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "ATLAS object not found")
		return
	}
	relationships := e.Catalog.Related(o.ID, "")
	related := make([]atlas.Object, 0)
	seen := map[string]bool{}
	for _, rel := range relationships {
		other := rel.Source
		if strings.EqualFold(other, o.ID) {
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

func (s *Server) pgATLASTactics(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"tactics": e.Catalog.Tactics()})
}

func (s *Server) pgATLASTechniques(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	sub := true
	if raw := q.Get("subtechniques"); raw == "false" || raw == "0" {
		sub = false
	}
	out := make([]atlas.Object, 0)
	for _, o := range e.Catalog.ByKind(atlas.KindTechnique, 0) {
		if !sub && o.Subtechnique {
			continue
		}
		if tactic := q.Get("tactic"); tactic != "" && !atlas.MatchesTactic(o, tactic) {
			continue
		}
		out = append(out, o)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	writeJSON(w, 200, map[string]any{"techniques": out})
}

func (s *Server) pgATLASMitigations(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, map[string]any{"mitigations": e.Catalog.ByKind(atlas.KindMitigation, limit)})
}

func (s *Server) pgATLASCaseStudies(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{"case_studies": e.Catalog.ByKind(atlas.KindCaseStudy, limit)})
}

func (s *Server) pgATLASCapabilities(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	caps := e.Catalog.Capabilities()
	if id := q.Get("technique_id"); id != "" {
		filtered := make([]atlas.Capability, 0)
		for _, cap := range caps {
			if strings.EqualFold(cap.TechniqueID, id) {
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

func (s *Server) pgATLASListProfiles(w http.ResponseWriter, r *http.Request) {
	if s.atlasEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	taskID, _ := strconv.ParseInt(q.Get("task"), 10, 64)
	assetID, _ := strconv.ParseInt(q.Get("asset_id"), 10, 64)
	rows, err := s.m.pg.ListAtlasProfiles(taskID, assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profiles": rows})
}

func (s *Server) pgATLASSaveProfile(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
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
	p := &atlas.Profile{TaskID: req.TaskID, AssetID: req.AssetID, Name: req.Name, Objects: req.Objects}
	if p.TaskID <= 0 {
		p.TaskID = qrtRequestTask(r)
	}
	if err := atlas.NormalizeProfile(p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, id := range p.Objects {
		if _, ok := e.Catalog.Get(id); !ok {
			writeErr(w, 400, "unknown ATLAS object: "+id)
			return
		}
	}
	id, err := s.m.pg.SaveAtlasProfile(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p.ID = id
	writeJSON(w, 200, map[string]any{"profile": p})
}

func (s *Server) pgATLASDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if s.atlasEngine(w) == nil {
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
	if err := s.m.pg.DeleteAtlasProfile(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgATLASListMappings(w http.ResponseWriter, r *http.Request) {
	if s.atlasEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	entityID, _ := strconv.ParseInt(q.Get("entity_id"), 10, 64)
	rows, err := s.m.pg.ListAtlasMappings(qrtRequestTask(r), q.Get("entity_type"), entityID, q.Get("technique_id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"mappings": rows})
}

func (s *Server) pgATLASCreateMapping(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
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
	m := &atlas.Mapping{
		TaskID: req.TaskID, EntityType: req.EntityType, EntityID: req.EntityID,
		TechniqueID: req.TechniqueID, Source: req.Source, Confidence: req.Confidence,
		Evidence: req.Evidence, Status: req.Status,
	}
	if m.TaskID <= 0 {
		m.TaskID = qrtRequestTask(r)
	}
	if err := atlas.NormalizeMapping(m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	e.Catalog.EnrichMapping(m)
	if m.TechniqueName == "" {
		writeErr(w, 400, "unknown technique_id")
		return
	}
	id, err := s.m.pg.SaveAtlasMapping(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	writeJSON(w, 200, map[string]any{"mapping": m})
}

func (s *Server) pgATLASDeleteMapping(w http.ResponseWriter, r *http.Request) {
	if s.atlasEngine(w) == nil {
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
	if err := s.m.pg.DeleteAtlasMapping(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgATLASCoverage(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListAtlasMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, e.Catalog.Coverage(rows))
}

func (s *Server) pgATLASNavigator(w http.ResponseWriter, r *http.Request) {
	e := s.atlasEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListAtlasMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, atlas.NavigatorLayer(e.Catalog, r.URL.Query().Get("name"), rows))
}
