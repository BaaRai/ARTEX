package atlas

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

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

func NewWithCatalog(c *Catalog, store Store) *Engine { return &Engine{Catalog: c, Store: store} }

func atlasTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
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

func atlasSchema(props map[string]any, required ...string) map[string]any {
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

func atlasStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func atlasInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func atlasNum(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func atlasBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func atlasJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolCatalog(), e.toolSearch(), e.toolObject(), e.toolTactics(),
		e.toolTechniques(), e.toolMitigations(), e.toolCaseStudies(),
		e.toolCoverage(), e.toolNavigator(), e.toolCapabilities(),
		e.toolProfileSave(), e.toolProfiles(), e.toolProfileDelete(),
		e.toolMap(), e.toolUnmap(),
	}
}

func (e *Engine) toolCatalog() actool.CoreTool {
	return atlasTool("mitre_atlas_catalog",
		"List the embedded MITRE ATLAS catalog version, object kinds and counts.",
		atlasSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			return atlasJSON(map[string]any{
				"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
				"stats": e.Catalog.Stats,
			})
		})
}

func (e *Engine) toolSearch() actool.CoreTool {
	return atlasTool("mitre_atlas_search",
		"Search the embedded MITRE ATLAS catalog by text, object kind, tactic, ATLAS ID or MITRE ATT&CK ID.",
		atlasSchema(map[string]any{
			"text":        atlasStr("free text to match names, descriptions and IDs"),
			"kind":        atlasStr("technique, tactic, mitigation, case-study, entity, software, matrix or collection"),
			"tactic":      atlasStr("tactic shortname or AML.TA#### id"),
			"external_id": atlasStr("ATLAS ID, e.g. AML.T0000"),
			"attack_id":   atlasStr("MITRE ATT&CK ID, e.g. T1059"),
			"limit":       atlasInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				Text       string `json:"text"`
				Kind       string `json:"kind"`
				Tactic     string `json:"tactic"`
				ExternalID string `json:"external_id"`
				AttackID   string `json:"attack_id"`
				Limit      int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return atlasJSON(e.Catalog.Search(SearchQuery{
				Text: args.Text, Kind: Kind(strings.ToLower(args.Kind)), Tactic: args.Tactic,
				ExternalID: args.ExternalID, AttackID: args.AttackID, Limit: args.Limit,
			}))
		})
}

func (e *Engine) toolObject() actool.CoreTool {
	return atlasTool("mitre_atlas_object",
		"Get one MITRE ATLAS object by ATLAS ID or STIX ID, with its relationships.",
		atlasSchema(map[string]any{"id": atlasStr("ATLAS ID or STIX ID")}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			o, ok := e.Catalog.Get(args.ID)
			if !ok {
				return actool.Errorf("ATLAS object not found"), nil
			}
			return atlasJSON(map[string]any{
				"object": o, "relationships": e.Catalog.Related(o.ID, ""),
			})
		})
}

func (e *Engine) toolTactics() actool.CoreTool {
	return atlasTool("mitre_atlas_tactics",
		"List MITRE ATLAS tactics.",
		atlasSchema(map[string]any{"limit": atlasInt("maximum results")}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			return atlasJSON(e.Catalog.ByKind(KindTactic, args.Limit))
		})
}

func (e *Engine) toolTechniques() actool.CoreTool {
	return atlasTool("mitre_atlas_techniques",
		"List MITRE ATLAS techniques and sub-techniques, optionally filtered by tactic.",
		atlasSchema(map[string]any{
			"tactic":        atlasStr("tactic shortname or AML.TA#### id"),
			"subtechniques": atlasBool("include sub-techniques; defaults to true"),
			"limit":         atlasInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				Tactic        string `json:"tactic"`
				Subtechniques *bool  `json:"subtechniques"`
				Limit         int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			out := make([]Object, 0)
			for _, o := range e.Catalog.ByKind(KindTechnique, 0) {
				if args.Subtechniques != nil && !*args.Subtechniques && o.Subtechnique {
					continue
				}
				if args.Tactic != "" && !MatchesTactic(o, args.Tactic) {
					continue
				}
				out = append(out, o)
				if args.Limit > 0 && len(out) >= args.Limit {
					break
				}
			}
			return atlasJSON(out)
		})
}

func (e *Engine) toolMitigations() actool.CoreTool {
	return atlasTool("mitre_atlas_mitigations",
		"List MITRE ATLAS mitigations and the techniques they address.",
		atlasSchema(map[string]any{
			"technique_id": atlasStr("optional ATLAS technique id"),
			"limit":        atlasInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				TechniqueID string `json:"technique_id"`
				Limit       int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			out := e.Catalog.ByKind(KindMitigation, args.Limit)
			if args.TechniqueID != "" {
				filtered := make([]Object, 0)
				for _, o := range out {
					for _, technique := range e.Catalog.TechniquesForMitigation(o.ID) {
						if technique.ExternalID == args.TechniqueID {
							filtered = append(filtered, o)
							break
						}
					}
				}
				out = filtered
			}
			return atlasJSON(out)
		})
}

func (e *Engine) toolCaseStudies() actool.CoreTool {
	return atlasTool("mitre_atlas_case_studies",
		"List MITRE ATLAS case studies and their referenced techniques.",
		atlasSchema(map[string]any{
			"technique_id": atlasStr("optional ATLAS technique id"),
			"limit":        atlasInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				TechniqueID string `json:"technique_id"`
				Limit       int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			out := e.Catalog.ByKind(KindCaseStudy, args.Limit)
			if args.TechniqueID != "" {
				filtered := make([]Object, 0)
				for _, o := range out {
					for _, technique := range e.Catalog.TechniquesForCaseStudy(o.ID) {
						if technique.ExternalID == args.TechniqueID {
							filtered = append(filtered, o)
							break
						}
					}
				}
				out = filtered
			}
			return atlasJSON(out)
		})
}

func (e *Engine) toolCoverage() actool.CoreTool {
	return atlasTool("mitre_atlas_coverage",
		"Build an ATLAS coverage report from local ARTEX evidence mappings.",
		atlasSchema(map[string]any{
			"task_id": atlasInt("task id; defaults to the current run context"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				TaskID int64 `json:"task_id"`
			}
			_ = json.Unmarshal(raw, &args)
			mappings, err := e.mappings(taskIDFrom(ctx, args.TaskID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return atlasJSON(e.Catalog.Coverage(mappings))
		})
}

func (e *Engine) toolNavigator() actool.CoreTool {
	return atlasTool("mitre_atlas_navigator",
		"Generate an ATLAS Navigator layer from local ARTEX evidence mappings.",
		atlasSchema(map[string]any{
			"task_id": atlasInt("task id; defaults to the current run context"),
			"name":    atlasStr("layer name"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				TaskID int64  `json:"task_id"`
				Name   string `json:"name"`
			}
			_ = json.Unmarshal(raw, &args)
			mappings, err := e.mappings(taskIDFrom(ctx, args.TaskID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return atlasJSON(NavigatorLayer(e.Catalog, args.Name, mappings))
		})
}

func (e *Engine) toolCapabilities() actool.CoreTool {
	return atlasTool("mitre_atlas_capabilities",
		"List ATLAS techniques supported as catalogued/manual evidence-mapping capabilities with guardrails.",
		atlasSchema(map[string]any{
			"technique_id": atlasStr("optional ATLAS technique id"),
			"limit":        atlasInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATLAS catalog is not loaded"), nil
			}
			var args struct {
				TechniqueID string `json:"technique_id"`
				Limit       int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			caps := e.Catalog.Capabilities()
			if args.TechniqueID != "" {
				filtered := make([]Capability, 0)
				for _, cap := range caps {
					if strings.EqualFold(cap.TechniqueID, args.TechniqueID) {
						filtered = append(filtered, cap)
					}
				}
				caps = filtered
			}
			if args.Limit > 0 && len(caps) > args.Limit {
				caps = caps[:args.Limit]
			}
			return atlasJSON(caps)
		})
}

func (e *Engine) toolProfileSave() actool.CoreTool {
	return atlasTool("mitre_atlas_profile_save",
		"Save a named MITRE ATLAS object profile for the current task. Requires confirm=true.",
		atlasSchema(map[string]any{
			"task_id":  atlasInt("task id; defaults to the current run context"),
			"asset_id": atlasInt("asset id; defaults to 0"),
			"name":     atlasStr("profile name"),
			"objects":  map[string]any{"type": "array", "items": atlasStr("ATLAS ID")},
			"confirm":  atlasBool("must be true to persist the profile"),
		}, "name", "objects"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID  int64    `json:"task_id"`
				AssetID int64    `json:"asset_id"`
				Name    string   `json:"name"`
				Objects []string `json:"objects"`
				Confirm bool     `json:"confirm"`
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
						return actool.Errorf(fmt.Sprintf("unknown ATLAS object: %s", id)), nil
					}
				}
			}
			if !args.Confirm {
				return atlasJSON(map[string]any{"preview": true, "profile": p, "message": "set confirm=true to persist this profile"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			id, err := e.Store.SaveProfile(p)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p.ID = id
			return atlasJSON(map[string]any{"profile": p})
		})
}

func (e *Engine) toolProfiles() actool.CoreTool {
	return atlasTool("mitre_atlas_profiles",
		"List saved MITRE ATLAS object profiles for a task.",
		atlasSchema(map[string]any{
			"task_id":  atlasInt("task id; defaults to the current run context"),
			"asset_id": atlasInt("optional asset id"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID  int64 `json:"task_id"`
				AssetID int64 `json:"asset_id"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Store == nil {
				return atlasJSON([]Profile{})
			}
			rows, err := e.Store.ListProfiles(taskIDFrom(ctx, args.TaskID), args.AssetID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return atlasJSON(rows)
		})
}

func (e *Engine) toolProfileDelete() actool.CoreTool {
	return atlasTool("mitre_atlas_profile_delete",
		"Delete a saved MITRE ATLAS object profile by id. Requires confirm=true.",
		atlasSchema(map[string]any{
			"task_id":    atlasInt("task id; defaults to the current run context"),
			"profile_id": atlasInt("profile id"),
			"confirm":    atlasBool("must be true to delete"),
		}, "profile_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID    int64 `json:"task_id"`
				ProfileID int64 `json:"profile_id"`
				Confirm   bool  `json:"confirm"`
			}
			if err := json.Unmarshal(raw, &args); err != nil || args.ProfileID <= 0 {
				return actool.Errorf("profile_id is required"), nil
			}
			if !args.Confirm {
				return atlasJSON(map[string]any{"preview": true, "profile_id": args.ProfileID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			if err := e.Store.DeleteProfile(args.ProfileID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return atlasJSON(map[string]any{"deleted": args.ProfileID})
		})
}

func (e *Engine) toolMap() actool.CoreTool {
	return atlasTool("mitre_atlas_map",
		"Map an ARTEX finding/fact/goal/intent/asset/traffic/qrt entity to an MITRE ATLAS technique. Requires confirm=true.",
		atlasSchema(map[string]any{
			"task_id":      atlasInt("task id; defaults to the current run context"),
			"entity_type":  atlasStr("finding, fact, goal, intent, asset, task, traffic or qrt"),
			"entity_id":    atlasInt("entity id"),
			"technique_id": atlasStr("ATLAS technique id, e.g. AML.T0000"),
			"source":       atlasStr("manual, planner or auto"),
			"confidence":   atlasNum("confidence between 0 and 1"),
			"evidence":     atlasStr("why this technique applies"),
			"status":       atlasStr("observed, planned, mitigated or false-positive"),
			"confirm":      atlasBool("must be true to persist the mapping"),
		}, "entity_type", "entity_id", "technique_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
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
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mapping := &Mapping{
				TaskID: taskIDFrom(ctx, args.TaskID), EntityType: args.EntityType, EntityID: args.EntityID,
				TechniqueID: args.TechniqueID, Source: args.Source, Confidence: args.Confidence,
				Evidence: args.Evidence, Status: args.Status,
			}
			if err := NormalizeMapping(mapping); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog != nil {
				e.Catalog.EnrichMapping(mapping)
			}
			if !args.Confirm {
				return atlasJSON(map[string]any{"preview": true, "mapping": mapping, "message": "set confirm=true to persist this mapping"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			id, err := e.Store.SaveMapping(mapping)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mapping.ID = id
			return atlasJSON(map[string]any{"mapping": mapping})
		})
}

func (e *Engine) toolUnmap() actool.CoreTool {
	return atlasTool("mitre_atlas_unmap",
		"Delete a saved MITRE ATLAS mapping by id. Requires confirm=true.",
		atlasSchema(map[string]any{
			"task_id":    atlasInt("task id; defaults to the current run context"),
			"mapping_id": atlasInt("mapping id"),
			"confirm":    atlasBool("must be true to delete"),
		}, "mapping_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID    int64 `json:"task_id"`
				MappingID int64 `json:"mapping_id"`
				Confirm   bool  `json:"confirm"`
			}
			if err := json.Unmarshal(raw, &args); err != nil || args.MappingID <= 0 {
				return actool.Errorf("mapping_id is required"), nil
			}
			if !args.Confirm {
				return atlasJSON(map[string]any{"preview": true, "mapping_id": args.MappingID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			if err := e.Store.DeleteMapping(args.MappingID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return atlasJSON(map[string]any{"deleted": args.MappingID})
		})
}

func (e *Engine) mappings(taskID int64) ([]Mapping, error) {
	if e.Store == nil {
		return []Mapping{}, nil
	}
	return e.Store.ListMappings(taskID, "", 0, "")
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
