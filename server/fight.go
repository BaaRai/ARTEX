package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/fight"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type fightStoreAdapter struct {
	pg interface {
		SaveFightMapping(*fight.Mapping) (int64, error)
		DeleteFightMapping(id, taskID int64) error
		ListFightMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]fight.Mapping, error)
		SaveFightProfile(*fight.Profile) (int64, error)
		DeleteFightProfile(id, taskID int64) error
		ListFightProfiles(taskID, assetID int64) ([]fight.Profile, error)
	}
}

func (a fightStoreAdapter) SaveMapping(m *fight.Mapping) (int64, error) {
	return a.pg.SaveFightMapping(m)
}

func (a fightStoreAdapter) DeleteMapping(id, taskID int64) error {
	return a.pg.DeleteFightMapping(id, taskID)
}

func (a fightStoreAdapter) ListMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]fight.Mapping, error) {
	return a.pg.ListFightMappings(taskID, entityType, entityID, techniqueID)
}

func (a fightStoreAdapter) SaveProfile(p *fight.Profile) (int64, error) {
	return a.pg.SaveFightProfile(p)
}

func (a fightStoreAdapter) DeleteProfile(id, taskID int64) error {
	return a.pg.DeleteFightProfile(id, taskID)
}

func (a fightStoreAdapter) ListProfiles(taskID, assetID int64) ([]fight.Profile, error) {
	return a.pg.ListFightProfiles(taskID, assetID)
}

func (s *Server) initFIGHT() {
	engine, err := fight.New(fightStoreAdapter{pg: s.m.pg})
	if err != nil {
		log.Printf("[fight] catalog load failed: %v", err)
		return
	}
	s.fight = engine
}

func (s *Server) fightEngine(w http.ResponseWriter) *fight.Engine {
	if s.fight == nil {
		writeErr(w, 503, "MITRE FiGHT catalog is not available")
		return nil
	}
	return s.fight
}

func (s *Server) fightHostTools() []actool.CoreTool {
	if s.fight == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, len(s.fight.Tools()))
	for _, base := range s.fight.Tools() {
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
				return base.Call(fight.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedFIGHTTools() {
	if s.fight == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range fight.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[fight] seed tool %s: %v", meta.Name, err)
		}
	}
}

func (s *Server) pgFIGHTCatalog(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{
		"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
		"catalog_url": e.Catalog.CatalogURL, "stats": e.Catalog.Stats,
	})
}

func (s *Server) pgFIGHTSearch(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, map[string]any{
		"objects": e.Catalog.Search(fight.SearchQuery{
			Text: q.Get("text"), Kind: fight.Kind(strings.ToLower(strings.ReplaceAll(q.Get("kind"), "_", "-"))),
			Tactic: q.Get("tactic"), ExternalID: q.Get("external_id"), AttackID: q.Get("attack_id"),
			Status: q.Get("status"), TypeCode: q.Get("type_code"), Limit: limit,
		}),
	})
}

func (s *Server) pgFIGHTObject(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	o, ok := e.Catalog.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "FiGHT object not found")
		return
	}
	relationships := e.Catalog.Related(o.ID, "")
	related := make([]fight.Object, 0)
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

func (s *Server) pgFIGHTTactics(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"tactics": e.Catalog.Tactics()})
}

func (s *Server) pgFIGHTTechniques(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	sub := true
	if raw := q.Get("subtechniques"); raw == "false" || raw == "0" {
		sub = false
	}
	out := make([]fight.Object, 0)
	for _, o := range e.Catalog.ByKind(fight.KindTechnique, 0) {
		if !sub && o.Subtechnique {
			continue
		}
		if tactic := q.Get("tactic"); tactic != "" && !fight.MatchesTactic(o, tactic) {
			continue
		}
		if status := q.Get("status"); status != "" && !strings.EqualFold(o.Status, status) {
			continue
		}
		out = append(out, o)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	writeJSON(w, 200, map[string]any{"techniques": out})
}

func (s *Server) pgFIGHTMitigations(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{"mitigations": e.Catalog.ByKind(fight.KindMitigation, limit)})
}

func (s *Server) pgFIGHTDataSources(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{"data_sources": e.Catalog.ByKind(fight.KindDataSource, limit)})
}

func (s *Server) pgFIGHTGroups(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{"groups": e.Catalog.ByKind(fight.KindGroup, limit)})
}

func (s *Server) pgFIGHTCampaigns(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{"campaigns": e.Catalog.ByKind(fight.KindCampaign, limit)})
}

func (s *Server) pgFIGHTCaseStudies(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{"case_studies": e.Catalog.ByKind(fight.KindCaseStudy, limit)})
}

func (s *Server) pgFIGHTCapabilities(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	caps := e.Catalog.Capabilities()
	if id := q.Get("technique_id"); id != "" {
		filtered := make([]fight.Capability, 0)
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

func (s *Server) pgFIGHTListProfiles(w http.ResponseWriter, r *http.Request) {
	if s.fightEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	taskID, _ := strconv.ParseInt(q.Get("task"), 10, 64)
	assetID, _ := strconv.ParseInt(q.Get("asset_id"), 10, 64)
	rows, err := s.m.pg.ListFightProfiles(taskID, assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profiles": rows})
}

func (s *Server) pgFIGHTSaveProfile(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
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
	p := &fight.Profile{TaskID: req.TaskID, AssetID: req.AssetID, Name: req.Name, Objects: req.Objects}
	if p.TaskID <= 0 {
		p.TaskID = qrtRequestTask(r)
	}
	if err := fight.NormalizeProfile(p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, id := range p.Objects {
		if _, ok := e.Catalog.Get(id); !ok {
			writeErr(w, 400, "unknown FiGHT object: "+id)
			return
		}
	}
	id, err := s.m.pg.SaveFightProfile(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p.ID = id
	writeJSON(w, 200, map[string]any{"profile": p})
}

func (s *Server) pgFIGHTDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if s.fightEngine(w) == nil {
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
	if err := s.m.pg.DeleteFightProfile(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgFIGHTListMappings(w http.ResponseWriter, r *http.Request) {
	if s.fightEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	entityID, _ := strconv.ParseInt(q.Get("entity_id"), 10, 64)
	rows, err := s.m.pg.ListFightMappings(qrtRequestTask(r), q.Get("entity_type"), entityID, q.Get("technique_id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"mappings": rows})
}

func (s *Server) pgFIGHTCreateMapping(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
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
	m := &fight.Mapping{
		TaskID: req.TaskID, EntityType: req.EntityType, EntityID: req.EntityID,
		TechniqueID: req.TechniqueID, Source: req.Source, Confidence: req.Confidence,
		Evidence: req.Evidence, Status: req.Status,
	}
	if m.TaskID <= 0 {
		m.TaskID = qrtRequestTask(r)
	}
	if err := fight.NormalizeMapping(m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	e.Catalog.EnrichMapping(m)
	if m.TechniqueName == "" {
		writeErr(w, 400, "unknown technique_id")
		return
	}
	id, err := s.m.pg.SaveFightMapping(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	writeJSON(w, 200, map[string]any{"mapping": m})
}

func (s *Server) pgFIGHTDeleteMapping(w http.ResponseWriter, r *http.Request) {
	if s.fightEngine(w) == nil {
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
	if err := s.m.pg.DeleteFightMapping(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgFIGHTCoverage(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListFightMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, e.Catalog.Coverage(rows))
}

func (s *Server) pgFIGHTNavigator(w http.ResponseWriter, r *http.Request) {
	e := s.fightEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListFightMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, fight.NavigatorLayer(e.Catalog, r.URL.Query().Get("name"), rows))
}
