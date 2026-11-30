package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/d3fend"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type d3fendStoreAdapter struct{ pg *db.DB }

func (a d3fendStoreAdapter) SaveMapping(m *d3fend.Mapping) (int64, error) {
	return a.pg.SaveD3FENDMapping(m)
}

func (a d3fendStoreAdapter) DeleteMapping(id, taskID int64) error {
	return a.pg.DeleteD3FENDMapping(id, taskID)
}

func (a d3fendStoreAdapter) ListMappings(taskID int64, entityType string, entityID int64, objectID string) ([]d3fend.Mapping, error) {
	return a.pg.ListD3FENDMappings(taskID, entityType, entityID, objectID)
}

func (a d3fendStoreAdapter) SaveProfile(p *d3fend.Profile) (int64, error) {
	return a.pg.SaveD3FENDProfile(p)
}

func (a d3fendStoreAdapter) DeleteProfile(id, taskID int64) error {
	return a.pg.DeleteD3FENDProfile(id, taskID)
}

func (a d3fendStoreAdapter) ListProfiles(taskID int64, assetID int64) ([]d3fend.Profile, error) {
	return a.pg.ListD3FENDProfiles(taskID, assetID)
}

func (a d3fendStoreAdapter) GetProfile(id, taskID int64) (*d3fend.Profile, error) {
	return a.pg.GetD3FENDProfile(id, taskID)
}

func (s *Server) initD3FEND() {
	engine, err := d3fend.New(d3fendStoreAdapter{pg: s.m.pg})
	if err != nil {
		log.Printf("[d3fend] catalog load failed: %v", err)
		return
	}
	s.d3fend = engine
}

func (s *Server) d3fendEngine(w http.ResponseWriter) *d3fend.Engine {
	if s.d3fend == nil {
		writeErr(w, 503, "MITRE D3FEND catalog is not available")
		return nil
	}
	return s.d3fend
}

func (s *Server) d3fendHostTools() []actool.CoreTool {
	if s.d3fend == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, len(s.d3fend.Tools()))
	for _, base := range s.d3fend.Tools() {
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
				return base.Call(d3fend.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) seedD3FENDTools() {
	if s.d3fend == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range d3fend.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := s.m.pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[d3fend] seed tool %s: %v", meta.Name, err)
		}
	}
}

func d3fendQueryIDs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
}

func (s *Server) pgD3FENDCatalog(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{
		"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
		"stats": e.Catalog.Stats,
	})
}

func (s *Server) pgD3FENDSearch(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, 200, map[string]any{
		"objects": e.Catalog.Search(d3fend.SearchQuery{
			Text: q.Get("text"), Kind: d3fend.Kind(strings.ToLower(q.Get("kind"))),
			Tactic: q.Get("tactic"), ExternalID: q.Get("external_id"), Limit: limit,
		}),
	})
}

func (s *Server) pgD3FENDObject(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	o, ok := e.Catalog.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "D3FEND object not found")
		return
	}
	relationships := e.Catalog.Related(o.ID, "")
	related := make([]d3fend.Object, 0)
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

func (s *Server) pgD3FENDRelated(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	writeJSON(w, 200, map[string]any{
		"relationships": e.Catalog.Related(q.Get("id"), q.Get("predicate")),
	})
}

func (s *Server) pgD3FENDDescendants(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{
		"descendants": e.Catalog.Descendants(r.URL.Query().Get("id")),
	})
}

func (s *Server) pgD3FENDTactics(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"tactics": e.Catalog.Tactics()})
}

func (s *Server) pgD3FENDCountermeasures(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, map[string]any{
		"countermeasures": e.Catalog.CountermeasuresForAttack(r.URL.Query().Get("attack_id"), limit),
	})
}

func (s *Server) pgD3FENDAssess(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	var req struct {
		d3fend.AssessmentInput
		ProfileID int64 `json:"profile_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var profile *d3fend.Profile
	if req.ProfileID > 0 {
		p, err := s.m.pg.GetD3FENDProfile(req.ProfileID, qrtRequestTask(r))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if p == nil {
			writeErr(w, 404, "profile not found")
			return
		}
		profile = p
	}
	writeJSON(w, 200, e.Catalog.Assess(req.AssessmentInput, profile))
}

func (s *Server) pgD3FENDCapabilities(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	caps := e.Catalog.Capabilities(d3fend.Kind(strings.ToLower(q.Get("kind"))), limit)
	if limit > 0 && len(caps) > limit {
		caps = caps[:limit]
	}
	writeJSON(w, 200, map[string]any{"capabilities": caps})
}

func (s *Server) pgD3FENDListProfiles(w http.ResponseWriter, r *http.Request) {
	if s.d3fendEngine(w) == nil {
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	rows, err := s.m.pg.ListD3FENDProfiles(qrtRequestTask(r), assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profiles": rows})
}

func (s *Server) pgD3FENDSaveProfile(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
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
	p := &d3fend.Profile{TaskID: req.TaskID, AssetID: req.AssetID, Name: req.Name, Objects: req.Objects}
	if p.TaskID <= 0 {
		p.TaskID = qrtRequestTask(r)
	}
	if err := d3fend.NormalizeProfile(p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, id := range p.Objects {
		if _, ok := e.Catalog.Get(id); !ok {
			writeErr(w, 400, "unknown D3FEND object: "+id)
			return
		}
	}
	id, err := s.m.pg.SaveD3FENDProfile(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p.ID = id
	writeJSON(w, 200, map[string]any{"profile": p})
}

func (s *Server) pgD3FENDDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if s.d3fendEngine(w) == nil {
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
	if err := s.m.pg.DeleteD3FENDProfile(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgD3FENDListMappings(w http.ResponseWriter, r *http.Request) {
	if s.d3fendEngine(w) == nil {
		return
	}
	q := r.URL.Query()
	entityID, _ := strconv.ParseInt(q.Get("entity_id"), 10, 64)
	rows, err := s.m.pg.ListD3FENDMappings(qrtRequestTask(r), q.Get("entity_type"), entityID, q.Get("object_id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"mappings": rows})
}

func (s *Server) pgD3FENDCreateMapping(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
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
	m := &d3fend.Mapping{
		TaskID: req.TaskID, EntityType: req.EntityType, EntityID: req.EntityID, ObjectID: req.ObjectID,
		Source: req.Source, Confidence: req.Confidence, Evidence: req.Evidence, Status: req.Status,
	}
	if m.TaskID <= 0 {
		m.TaskID = qrtRequestTask(r)
	}
	if err := d3fend.NormalizeMapping(m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	e.Catalog.EnrichMapping(m)
	if m.ObjectName == "" {
		writeErr(w, 400, "unknown object_id")
		return
	}
	id, err := s.m.pg.SaveD3FENDMapping(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	writeJSON(w, 200, map[string]any{"mapping": m})
}

func (s *Server) pgD3FENDDeleteMapping(w http.ResponseWriter, r *http.Request) {
	if s.d3fendEngine(w) == nil {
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
	if err := s.m.pg.DeleteD3FENDMapping(id, qrtRequestTask(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) pgD3FENDCoverage(w http.ResponseWriter, r *http.Request) {
	e := s.d3fendEngine(w)
	if e == nil {
		return
	}
	rows, err := s.m.pg.ListD3FENDMappings(qrtRequestTask(r), "", 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, e.Catalog.Coverage(rows, d3fend.Kind(strings.ToLower(r.URL.Query().Get("kind")))))
}
