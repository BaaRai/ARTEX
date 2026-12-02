package emb3d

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

func emb3dTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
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

func emb3dSchema(props map[string]any, required ...string) map[string]any {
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

func emb3dStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}
func emb3dInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func emb3dNum(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}
func emb3dBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func emb3dIDs(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": map[string]any{"type": "string"}}
}

func emb3dJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolCatalog(), e.toolSearch(), e.toolObject(), e.toolThreats(), e.toolMitigations(),
		e.toolAssess(), e.toolCapabilities(), e.toolSaveProfile(), e.toolProfiles(),
		e.toolDeleteProfile(), e.toolMap(), e.toolUnmap(),
	}
}

func (e *Engine) toolCatalog() actool.CoreTool {
	return emb3dTool("mitre_emb3d_catalog",
		"Summarize the embedded MITRE EMB3D STIX catalog: properties, threats, mitigations, relationships and categories.",
		emb3dSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("EMB3D catalog is not loaded"), nil
			}
			return emb3dJSON(map[string]any{"bundle_id": e.Catalog.BundleID, "stats": e.Catalog.Stats, "categories": e.Catalog.CategorySummary()})
		})
}

func (e *Engine) toolSearch() actool.CoreTool {
	return emb3dTool("mitre_emb3d_search",
		"Search the embedded MITRE EMB3D catalog for device properties, threats and mitigations.",
		emb3dSchema(map[string]any{
			"text": emb3dStr("free text search"), "kind": emb3dStr("property, threat or mitigation"),
			"category": emb3dStr("Hardware, System Software, Application Software or Networking"),
			"maturity": emb3dStr("threat or mitigation maturity"), "external_id": emb3dStr("PID/TID/MID"),
			"limit": emb3dInt("maximum results (default 25, max 500)"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Text, Kind, Category, Maturity, ExternalID string
				Limit                                      int
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("EMB3D catalog is not loaded"), nil
			}
			return emb3dJSON(e.Catalog.Search(SearchQuery{
				Text: args.Text, Kind: Kind(args.Kind), Category: args.Category,
				Maturity: args.Maturity, ExternalID: args.ExternalID, Limit: args.Limit,
			}))
		})
}

func (e *Engine) toolObject() actool.CoreTool {
	return emb3dTool("mitre_emb3d_object",
		"Get one EMB3D property/threat/mitigation and its STIX relationships by PID/TID/MID.",
		emb3dSchema(map[string]any{"id": emb3dStr("PID, TID or MID")}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			o, ok := e.Catalog.Get(args.ID)
			if !ok {
				return actool.Errorf("EMB3D object not found: " + args.ID), nil
			}
			return emb3dJSON(map[string]any{"object": o, "relationships": e.Catalog.Related(o.ID, "")})
		})
}

func (e *Engine) toolThreats() actool.CoreTool {
	return emb3dTool("mitre_emb3d_threats",
		"Expand selected EMB3D device property IDs (including subproperties) into candidate threats.",
		emb3dSchema(map[string]any{"properties": emb3dIDs("PID list")}, "properties"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Properties []string `json:"properties"`
			}
			_ = json.Unmarshal(raw, &args)
			return emb3dJSON(map[string]any{"threats": e.Catalog.ThreatsForProperties(args.Properties)})
		})
}

func (e *Engine) toolMitigations() actool.CoreTool {
	return emb3dTool("mitre_emb3d_mitigations",
		"List EMB3D mitigations for a threat, ordered by mitigation tier and MID.",
		emb3dSchema(map[string]any{"threat_id": emb3dStr("TID")}, "threat_id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ThreatID string `json:"threat_id"`
			}
			_ = json.Unmarshal(raw, &args)
			return emb3dJSON(map[string]any{"mitigations": e.Catalog.MitigationsForThreat(args.ThreatID)})
		})
}

func (e *Engine) toolAssess() actool.CoreTool {
	return emb3dTool("mitre_emb3d_assess",
		"Assess a device property profile: selected properties, candidate threats, mitigations and summary counts.",
		emb3dSchema(map[string]any{
			"properties": emb3dIDs("PID list"), "profile_id": emb3dInt("saved profile id"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Properties []string `json:"properties"`
				ProfileID  int64    `json:"profile_id"`
			}
			_ = json.Unmarshal(raw, &args)
			var profile *Profile
			if args.ProfileID > 0 && e.Store != nil {
				p, err := e.Store.GetProfile(args.ProfileID, taskIDFrom(ctx, 0))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if p == nil {
					return actool.Errorf("profile not found"), nil
				}
				args.Properties = p.Properties
				profile = p
			}
			return emb3dJSON(e.Catalog.Assess(args.Properties, profile))
		})
}

func (e *Engine) toolCapabilities() actool.CoreTool {
	return emb3dTool("mitre_emb3d_capabilities",
		"List the EMB3D capability registry with safe evidence-mapping mode and guardrails.",
		emb3dSchema(map[string]any{
			"category": emb3dStr("optional threat category"), "maturity": emb3dStr("optional maturity"),
			"limit": emb3dInt("maximum results (default 50, max 200)"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Category, Maturity string
				Limit              int
			}
			_ = json.Unmarshal(raw, &args)
			if args.Limit <= 0 || args.Limit > 200 {
				args.Limit = 50
			}
			caps := e.Catalog.Capabilities(args.Category, args.Maturity)
			if len(caps) > args.Limit {
				caps = caps[:args.Limit]
			}
			return emb3dJSON(caps)
		})
}

func (e *Engine) toolSaveProfile() actool.CoreTool {
	return emb3dTool("mitre_emb3d_profile_save",
		"Save an EMB3D device property profile for the current task or asset. Requires confirm=true.",
		emb3dSchema(map[string]any{
			"task_id":    emb3dInt("task id; defaults to the current run context"),
			"asset_id":   emb3dInt("asset id; 0 for a task-level profile"),
			"name":       emb3dStr("profile name"),
			"properties": emb3dIDs("PID list"),
			"confirm":    emb3dBool("must be true to persist"),
		}, "properties"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID, AssetID int64
				Name            string
				Properties      []string
				Confirm         bool
			}
			_ = json.Unmarshal(raw, &args)
			p := &Profile{TaskID: taskIDFrom(ctx, args.TaskID), AssetID: args.AssetID, Name: args.Name, Properties: args.Properties}
			if err := NormalizeProfile(p); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			for _, id := range p.Properties {
				if _, ok := e.Catalog.MustKind(id, KindProperty); !ok {
					return actool.Errorf("unknown EMB3D property: " + id), nil
				}
			}
			if !args.Confirm {
				return emb3dJSON(map[string]any{"preview": true, "profile": p, "message": "set confirm=true to save this profile"})
			}
			if e.Store == nil {
				return actool.Errorf("EMB3D store is not configured"), nil
			}
			id, err := e.Store.SaveProfile(p)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p.ID = id
			return emb3dJSON(map[string]any{"profile": p})
		})
}

func (e *Engine) toolProfiles() actool.CoreTool {
	return emb3dTool("mitre_emb3d_profiles",
		"List saved EMB3D device property profiles for the current task.",
		emb3dSchema(map[string]any{
			"task_id":  emb3dInt("task id; defaults to the current run context"),
			"asset_id": emb3dInt("optional asset id filter"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct{ TaskID, AssetID int64 }
			_ = json.Unmarshal(raw, &args)
			if e.Store == nil {
				return emb3dJSON(map[string]any{"profiles": []Profile{}})
			}
			rows, err := e.Store.ListProfiles(taskIDFrom(ctx, args.TaskID), args.AssetID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return emb3dJSON(map[string]any{"profiles": rows})
		})
}

func (e *Engine) toolDeleteProfile() actool.CoreTool {
	return emb3dTool("mitre_emb3d_profile_delete",
		"Delete a saved EMB3D device property profile. Requires confirm=true.",
		emb3dSchema(map[string]any{
			"task_id":    emb3dInt("task id; defaults to the current run context"),
			"profile_id": emb3dInt("profile id"), "confirm": emb3dBool("must be true to delete"),
		}, "profile_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID, ProfileID int64
				Confirm           bool
			}
			_ = json.Unmarshal(raw, &args)
			if args.ProfileID <= 0 {
				return actool.Errorf("profile_id is required"), nil
			}
			if !args.Confirm {
				return emb3dJSON(map[string]any{"preview": true, "profile_id": args.ProfileID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("EMB3D store is not configured"), nil
			}
			if err := e.Store.DeleteProfile(args.ProfileID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return emb3dJSON(map[string]any{"deleted": args.ProfileID})
		})
}

func (e *Engine) toolMap() actool.CoreTool {
	return emb3dTool("mitre_emb3d_map",
		"Map an ARTEX finding/fact/goal/intent/asset/traffic/qrt entity to an EMB3D property, threat or mitigation. Requires confirm=true.",
		emb3dSchema(map[string]any{
			"task_id":     emb3dInt("task id; defaults to the current run context"),
			"entity_type": emb3dStr("finding, fact, goal, intent, asset, task, traffic or qrt"),
			"entity_id":   emb3dInt("entity id"), "object_id": emb3dStr("PID, TID or MID"),
			"source": emb3dStr("manual, profile, planner or auto"), "confidence": emb3dNum("0..1"),
			"evidence": emb3dStr("why this object applies"), "status": emb3dStr("observed, planned, mitigated, false-positive or accepted-risk"),
			"confirm": emb3dBool("must be true to persist"),
		}, "entity_type", "entity_id", "object_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID, EntityID                               int64
				EntityType, ObjectID, Source, Evidence, Status string
				Confidence                                     float64
				Confirm                                        bool
			}
			_ = json.Unmarshal(raw, &args)
			m := &Mapping{
				TaskID: taskIDFrom(ctx, args.TaskID), EntityType: args.EntityType, EntityID: args.EntityID,
				ObjectID: args.ObjectID, Source: args.Source, Confidence: args.Confidence,
				Evidence: args.Evidence, Status: args.Status,
			}
			if err := NormalizeMapping(m); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e.Catalog.EnrichMapping(m)
			if m.ObjectName == "" {
				return actool.Errorf("unknown EMB3D object: " + m.ObjectID), nil
			}
			if !args.Confirm {
				return emb3dJSON(map[string]any{"preview": true, "mapping": m, "message": "set confirm=true to persist this mapping"})
			}
			if e.Store == nil {
				return actool.Errorf("EMB3D store is not configured"), nil
			}
			id, err := e.Store.SaveMapping(m)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			m.ID = id
			return emb3dJSON(map[string]any{"mapping": m})
		})
}

func (e *Engine) toolUnmap() actool.CoreTool {
	return emb3dTool("mitre_emb3d_unmap",
		"Delete a saved EMB3D mapping by id. Requires confirm=true.",
		emb3dSchema(map[string]any{
			"task_id":    emb3dInt("task id; defaults to the current run context"),
			"mapping_id": emb3dInt("mapping id"), "confirm": emb3dBool("must be true to delete"),
		}, "mapping_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID, MappingID int64
				Confirm           bool
			}
			_ = json.Unmarshal(raw, &args)
			if args.MappingID <= 0 {
				return actool.Errorf("mapping_id is required"), nil
			}
			if !args.Confirm {
				return emb3dJSON(map[string]any{"preview": true, "mapping_id": args.MappingID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("EMB3D store is not configured"), nil
			}
			if err := e.Store.DeleteMapping(args.MappingID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return emb3dJSON(map[string]any{"deleted": args.MappingID})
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
