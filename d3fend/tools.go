package d3fend

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type Engine struct {
	Catalog *Catalog
	Store   Store
}

type taskIDKey struct{}

func WithTaskID(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, taskIDKey{}, id)
}

func taskIDFrom(ctx context.Context, fallback int64) int64 {
	if v, ok := ctx.Value(taskIDKey{}).(int64); ok && v > 0 {
		return v
	}
	return fallback
}

func New(store Store) (*Engine, error) {
	c, err := Load()
	if err != nil {
		return nil, err
	}
	return &Engine{Catalog: c, Store: store}, nil
}

func NewWithCatalog(c *Catalog, store Store) *Engine {
	return &Engine{Catalog: c, Store: store}
}

func d3fendTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Prompt: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return readOnly },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, raw)
		},
	})
}

func d3fendSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func d3fendStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}
func d3fendInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func d3fendNum(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}
func d3fendBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func d3fendIDs(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": map[string]any{"type": "string"}}
}

func d3fendJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolCatalog(), e.toolSearch(), e.toolObject(), e.toolRelated(), e.toolTactics(),
		e.toolCountermeasures(), e.toolAssess(), e.toolCapabilities(), e.toolSaveProfile(),
		e.toolProfiles(), e.toolDeleteProfile(), e.toolMap(), e.toolUnmap(), e.toolCoverage(),
		e.toolDescendants(),
	}
}

func (e *Engine) toolCatalog() actool.CoreTool {
	return d3fendTool("mitre_d3fend_catalog",
		"Summarize the embedded MITRE D3FEND 1.6.0 ontology: objects, inferred relations, mappings and categories.",
		d3fendSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			return d3fendJSON(map[string]any{
				"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
				"stats": e.Catalog.Stats,
			})
		})
}

func (e *Engine) toolSearch() actool.CoreTool {
	return d3fendTool("mitre_d3fend_search",
		"Search the embedded MITRE D3FEND catalog for tactics, techniques, artifacts and offensive techniques.",
		d3fendSchema(map[string]any{
			"text": d3fendStr("free text search"), "kind": d3fendStr("tactic, technique, artifact or offensive-technique"),
			"tactic": d3fendStr("optional D3FEND tactic"), "external_id": d3fendStr("D3FEND or ATT&CK id"),
			"limit": d3fendInt("maximum results (default 25, max 500)"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Text, Kind, Tactic, ExternalID string
				Limit                          int
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			return d3fendJSON(e.Catalog.Search(SearchQuery{
				Text: args.Text, Kind: Kind(stringsToLower(args.Kind)), Tactic: args.Tactic,
				ExternalID: args.ExternalID, Limit: args.Limit,
			}))
		})
}

func stringsToLower(value string) string {
	if value == "" {
		return ""
	}
	return stringsLower(value)
}

func stringsLower(value string) string {
	out := make([]byte, len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}

func (e *Engine) toolObject() actool.CoreTool {
	return d3fendTool("mitre_d3fend_object",
		"Get one D3FEND object by D3FEND id, ATT&CK id, label or ontology local name.",
		d3fendSchema(map[string]any{"id": d3fendStr("D3FEND id, ATT&CK id, label or local name")}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			o, ok := e.Catalog.Get(args.ID)
			if !ok {
				return actool.Errorf("D3FEND object not found: " + args.ID), nil
			}
			return d3fendJSON(map[string]any{"object": o, "relationships": e.Catalog.Related(o.ID, "")})
		})
}

func (e *Engine) toolRelated() actool.CoreTool {
	return d3fendTool("mitre_d3fend_related",
		"List ontology relationships around a D3FEND object, optionally filtered by predicate.",
		d3fendSchema(map[string]any{
			"id":        d3fendStr("D3FEND id, ATT&CK id, label or local name"),
			"predicate": d3fendStr("optional predicate such as enables, hardens or countermeasured-by"),
		}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID, Predicate string
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			return d3fendJSON(map[string]any{"relationships": e.Catalog.Related(args.ID, args.Predicate)})
		})
}

func (e *Engine) toolTactics() actool.CoreTool {
	return d3fendTool("mitre_d3fend_tactics",
		"List D3FEND defensive and offensive tactics.",
		d3fendSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			return d3fendJSON(map[string]any{"tactics": e.Catalog.Tactics()})
		})
}

func (e *Engine) toolDescendants() actool.CoreTool {
	return d3fendTool("mitre_d3fend_descendants",
		"List D3FEND subclasses below a tactic, technique or artifact.",
		d3fendSchema(map[string]any{"id": d3fendStr("parent D3FEND object id")}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			return d3fendJSON(map[string]any{"descendants": e.Catalog.Descendants(args.ID)})
		})
}

func (e *Engine) toolCountermeasures() actool.CoreTool {
	return d3fendTool("mitre_d3fend_countermeasures",
		"Resolve an ATT&CK technique id or offensive technique label into D3FEND defensive countermeasures.",
		d3fendSchema(map[string]any{
			"attack_id": d3fendStr("ATT&CK id or offensive technique label"),
			"limit":     d3fendInt("maximum results (default 50, max 500)"),
		}, "attack_id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				AttackID string `json:"attack_id"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			return d3fendJSON(map[string]any{"countermeasures": e.Catalog.CountermeasuresForAttack(args.AttackID, args.Limit)})
		})
}

func (e *Engine) toolAssess() actool.CoreTool {
	return d3fendTool("mitre_d3fend_assess",
		"Assess ATT&CK id, tactic, artifact, text evidence and selected objects into ranked D3FEND countermeasures.",
		d3fendSchema(map[string]any{
			"attack_id": d3fendStr("ATT&CK technique id"), "tactic": d3fendStr("D3FEND tactic"),
			"artifact": d3fendStr("artifact or technology evidence"), "text": d3fendStr("free-text evidence"),
			"objects": d3fendIDs("selected D3FEND object ids"), "profile_id": d3fendInt("saved profile id"),
			"limit": d3fendInt("maximum results (default 50, max 500)"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				AssessmentInput
				ProfileID int64 `json:"profile_id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			var profile *Profile
			if args.ProfileID > 0 && e.Store != nil {
				p, err := e.Store.GetProfile(args.ProfileID, taskIDFrom(ctx, 0))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if p == nil {
					return actool.Errorf("profile not found"), nil
				}
				profile = p
			}
			return d3fendJSON(e.Catalog.Assess(args.AssessmentInput, profile))
		})
}

func (e *Engine) toolCapabilities() actool.CoreTool {
	return d3fendTool("mitre_d3fend_capabilities",
		"List the D3FEND capability registry with safe evidence-mapping mode and guardrails.",
		d3fendSchema(map[string]any{
			"kind":  d3fendStr("tactic, technique, artifact or offensive-technique"),
			"limit": d3fendInt("maximum results (default 50, max 200)"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Kind  string
				Limit int
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("D3FEND catalog is not loaded"), nil
			}
			if args.Limit <= 0 || args.Limit > 200 {
				args.Limit = 50
			}
			return d3fendJSON(e.Catalog.Capabilities(Kind(stringsToLower(args.Kind)), args.Limit))
		})
}

func (e *Engine) toolSaveProfile() actool.CoreTool {
	return d3fendTool("mitre_d3fend_profile_save",
		"Save a D3FEND countermeasure profile for the current task or asset. Requires confirm=true.",
		d3fendSchema(map[string]any{
			"task_id":  d3fendInt("task id; defaults to the current run context"),
			"asset_id": d3fendInt("asset id; 0 for a task-level profile"),
			"name":     d3fendStr("profile name"), "objects": d3fendIDs("D3FEND object ids"),
			"confirm": d3fendBool("must be true to persist"),
		}, "objects"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID, AssetID int64
				Name            string
				Objects         []string
				Confirm         bool
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p := &Profile{TaskID: taskIDFrom(ctx, args.TaskID), AssetID: args.AssetID, Name: args.Name, Objects: args.Objects}
			if err := NormalizeProfile(p); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog != nil {
				for _, id := range p.Objects {
					if _, ok := e.Catalog.Get(id); !ok {
						return actool.Errorf("unknown D3FEND object: " + id), nil
					}
				}
			}
			if !args.Confirm {
				return d3fendJSON(map[string]any{"preview": true, "profile": p, "message": "set confirm=true to save this profile"})
			}
			if e.Store == nil {
				return actool.Errorf("D3FEND store is not configured"), nil
			}
			id, err := e.Store.SaveProfile(p)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p.ID = id
			return d3fendJSON(map[string]any{"profile": p})
		})
}

func (e *Engine) toolProfiles() actool.CoreTool {
	return d3fendTool("mitre_d3fend_profiles",
		"List saved D3FEND countermeasure profiles for the current task.",
		d3fendSchema(map[string]any{
			"task_id":  d3fendInt("task id; defaults to the current run context"),
			"asset_id": d3fendInt("optional asset id filter"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct{ TaskID, AssetID int64 }
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Store == nil {
				return d3fendJSON(map[string]any{"profiles": []Profile{}})
			}
			rows, err := e.Store.ListProfiles(taskIDFrom(ctx, args.TaskID), args.AssetID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return d3fendJSON(map[string]any{"profiles": rows})
		})
}

func (e *Engine) toolDeleteProfile() actool.CoreTool {
	return d3fendTool("mitre_d3fend_profile_delete",
		"Delete a saved D3FEND profile. Requires confirm=true.",
		d3fendSchema(map[string]any{
			"task_id":    d3fendInt("task id; defaults to the current run context"),
			"profile_id": d3fendInt("profile id"), "confirm": d3fendBool("must be true to delete"),
		}, "profile_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID, ProfileID int64
				Confirm           bool
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if args.ProfileID <= 0 {
				return actool.Errorf("profile_id is required"), nil
			}
			if !args.Confirm {
				return d3fendJSON(map[string]any{"preview": true, "profile_id": args.ProfileID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("D3FEND store is not configured"), nil
			}
			if err := e.Store.DeleteProfile(args.ProfileID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return d3fendJSON(map[string]any{"deleted": args.ProfileID})
		})
}

func (e *Engine) toolMap() actool.CoreTool {
	return d3fendTool("mitre_d3fend_map",
		"Map an ARTEX finding/fact/goal/intent/asset/task/traffic/qrt entity to a D3FEND object. Requires confirm=true.",
		d3fendSchema(map[string]any{
			"task_id":     d3fendInt("task id; defaults to the current run context"),
			"entity_type": d3fendStr("finding, fact, goal, intent, asset, task, traffic or qrt"),
			"entity_id":   d3fendInt("entity id"), "object_id": d3fendStr("D3FEND id, ATT&CK id or label"),
			"source": d3fendStr("manual, profile, planner or auto"), "confidence": d3fendNum("0..1"),
			"evidence": d3fendStr("why this object applies"),
			"status":   d3fendStr("observed, planned, mitigated, false-positive or accepted-risk"),
			"confirm":  d3fendBool("must be true to persist"),
		}, "entity_type", "entity_id", "object_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID, EntityID                               int64
				EntityType, ObjectID, Source, Evidence, Status string
				Confidence                                     float64
				Confirm                                        bool
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			m := &Mapping{
				TaskID: taskIDFrom(ctx, args.TaskID), EntityType: args.EntityType, EntityID: args.EntityID,
				ObjectID: args.ObjectID, Source: args.Source, Confidence: args.Confidence,
				Evidence: args.Evidence, Status: args.Status,
			}
			if err := NormalizeMapping(m); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog != nil {
				e.Catalog.EnrichMapping(m)
			}
			if m.ObjectName == "" {
				return actool.Errorf("unknown D3FEND object: " + m.ObjectID), nil
			}
			if !args.Confirm {
				return d3fendJSON(map[string]any{"preview": true, "mapping": m, "message": "set confirm=true to persist this mapping"})
			}
			if e.Store == nil {
				return actool.Errorf("D3FEND store is not configured"), nil
			}
			id, err := e.Store.SaveMapping(m)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			m.ID = id
			return d3fendJSON(map[string]any{"mapping": m})
		})
}

func (e *Engine) toolUnmap() actool.CoreTool {
	return d3fendTool("mitre_d3fend_unmap",
		"Delete a saved D3FEND mapping by id. Requires confirm=true.",
		d3fendSchema(map[string]any{
			"task_id":    d3fendInt("task id; defaults to the current run context"),
			"mapping_id": d3fendInt("mapping id"), "confirm": d3fendBool("must be true to delete"),
		}, "mapping_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID, MappingID int64
				Confirm           bool
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if args.MappingID <= 0 {
				return actool.Errorf("mapping_id is required"), nil
			}
			if !args.Confirm {
				return d3fendJSON(map[string]any{"preview": true, "mapping_id": args.MappingID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("D3FEND store is not configured"), nil
			}
			if err := e.Store.DeleteMapping(args.MappingID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return d3fendJSON(map[string]any{"deleted": args.MappingID})
		})
}

func (e *Engine) toolCoverage() actool.CoreTool {
	return d3fendTool("mitre_d3fend_coverage",
		"Summarize local D3FEND mappings for the current task.",
		d3fendSchema(map[string]any{
			"task_id": d3fendInt("task id; defaults to the current run context"),
			"kind":    d3fendStr("optional object kind filter"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID int64
				Kind   string
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Store == nil {
				return d3fendJSON(map[string]any{"rows": []CoverageRow{}, "total": 0})
			}
			rows, err := e.Store.ListMappings(taskIDFrom(ctx, args.TaskID), "", 0, "")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return d3fendJSON(map[string]any{"rows": []CoverageRow{}, "total": 0})
			}
			return d3fendJSON(e.Catalog.Coverage(rows, Kind(stringsToLower(args.Kind))))
		})
}

type ToolMeta struct {
	Name   string         `json:"name"`
	Desc   string         `json:"description"`
	Schema map[string]any `json:"schema"`
}

func ToolMetas() []ToolMeta {
	out := make([]ToolMeta, 0)
	for _, tool := range (&Engine{}).Tools() {
		out = append(out, ToolMeta{Name: tool.Name(), Desc: tool.Description(), Schema: tool.InputSchema()})
	}
	return out
}
