package engage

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

func engageTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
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

func engageSchema(props map[string]any, required ...string) map[string]any {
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

func engageStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}
func engageInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func engageNum(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}
func engageBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func engageJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolCatalog(), e.toolSearch(), e.toolObject(), e.toolGoals(),
		e.toolApproaches(), e.toolActivities(), e.toolVulnerabilities(),
		e.toolAttackMappings(), e.toolReferences(), e.toolMatrix(), e.toolCoverage(),
		e.toolLayer(), e.toolCapabilities(), e.toolProfileSave(), e.toolProfiles(),
		e.toolProfileDelete(), e.toolMap(), e.toolUnmap(),
	}
}

func (e *Engine) toolCatalog() actool.CoreTool {
	return engageTool("mitre_engage_catalog",
		"List the embedded MITRE Engage catalog version, provenance and data counts.",
		engageSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			return engageJSON(map[string]any{
				"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
				"homepage_url": e.Catalog.HomepageURL, "repository_url": e.Catalog.RepositoryURL,
				"last_updated": e.Catalog.LastUpdated, "stats": e.Catalog.Stats,
			})
		})
}

func (e *Engine) toolSearch() actool.CoreTool {
	return engageTool("mitre_engage_search",
		"Search the embedded MITRE Engage catalog by text, kind, goal, approach, ATT&CK ID or adversary vulnerability ID.",
		engageSchema(map[string]any{
			"text":      engageStr("free text to match names and descriptions"),
			"kind":      engageStr("goal, approach, activity, vulnerability, attack-technique, attack-tactic or reference"),
			"goal":      engageStr("goal ID, e.g. EGO0001"),
			"approach":  engageStr("approach ID, e.g. EAP0001"),
			"attack_id": engageStr("MITRE ATT&CK ID, e.g. T1003"),
			"eav_id":    engageStr("adversary vulnerability ID, e.g. EAV0001"),
			"limit":     engageInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Text     string `json:"text"`
				Kind     string `json:"kind"`
				Goal     string `json:"goal"`
				Approach string `json:"approach"`
				AttackID string `json:"attack_id"`
				EAVID    string `json:"eav_id"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			return engageJSON(e.Catalog.Search(SearchQuery{
				Text: args.Text, Kind: Kind(strings.ToLower(strings.ReplaceAll(args.Kind, "_", "-"))),
				Goal: args.Goal, Approach: args.Approach, AttackID: args.AttackID, EAVID: args.EAVID, Limit: args.Limit,
			}))
		})
}

func (e *Engine) toolObject() actool.CoreTool {
	return engageTool("mitre_engage_object",
		"Get one MITRE Engage object by ID, including relationships and linked ATT&CK data.",
		engageSchema(map[string]any{"id": engageStr("Engage ID, ATT&CK ID, EAV ID or reference ID")}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			o, ok := e.Catalog.Get(args.ID)
			if !ok {
				return actool.Errorf("Engage object not found"), nil
			}
			related, relationships := e.Catalog.Related(o.ID)
			return engageJSON(map[string]any{
				"object": o, "related": related, "relationships": relationships,
				"attack_mappings": e.Catalog.AttackMappingsFor(o.ID),
			})
		})
}

func (e *Engine) toolGoals() actool.CoreTool {
	return engageTool("mitre_engage_goals",
		"List MITRE Engage strategic and engagement goals.",
		engageSchema(map[string]any{"limit": engageInt("maximum results")}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			rows := e.Catalog.ByKind(KindGoal)
			if args.Limit > 0 && len(rows) > args.Limit {
				rows = rows[:args.Limit]
			}
			return engageJSON(rows)
		})
}

func (e *Engine) toolApproaches() actool.CoreTool {
	return engageTool("mitre_engage_approaches",
		"List MITRE Engage strategic and engagement approaches, optionally filtered by goal.",
		engageSchema(map[string]any{
			"goal":  engageStr("goal ID, e.g. EGO0001"),
			"limit": engageInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Goal  string `json:"goal"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			rows := make([]Object, 0)
			for _, o := range e.Catalog.ByKind(KindApproach) {
				if args.Goal == "" || containsFold(o.Goals, args.Goal) {
					rows = append(rows, o)
				}
			}
			if args.Limit > 0 && len(rows) > args.Limit {
				rows = rows[:args.Limit]
			}
			return engageJSON(rows)
		})
}

func (e *Engine) toolActivities() actool.CoreTool {
	return engageTool("mitre_engage_activities",
		"List MITRE Engage activities, optionally filtered by goal or approach.",
		engageSchema(map[string]any{
			"goal":     engageStr("goal ID, e.g. EGO0001"),
			"approach": engageStr("approach ID, e.g. EAP0001"),
			"limit":    engageInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Goal     string `json:"goal"`
				Approach string `json:"approach"`
				Limit    int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			rows := make([]Object, 0)
			for _, o := range e.Catalog.ByKind(KindActivity) {
				if args.Goal != "" && !containsFold(o.Goals, args.Goal) {
					continue
				}
				if args.Approach != "" && !containsFold(o.Approaches, args.Approach) {
					continue
				}
				rows = append(rows, o)
			}
			if args.Limit > 0 && len(rows) > args.Limit {
				rows = rows[:args.Limit]
			}
			return engageJSON(rows)
		})
}

func (e *Engine) toolVulnerabilities() actool.CoreTool {
	return engageTool("mitre_engage_vulnerabilities",
		"List MITRE Engage adversary vulnerabilities (EAV) and their descriptions.",
		engageSchema(map[string]any{"limit": engageInt("maximum results")}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			rows := e.Catalog.ByKind(KindVulnerability)
			if args.Limit > 0 && len(rows) > args.Limit {
				rows = rows[:args.Limit]
			}
			return engageJSON(rows)
		})
}

func (e *Engine) toolAttackMappings() actool.CoreTool {
	return engageTool("mitre_engage_attack_mappings",
		"List MITRE Engage mappings between ATT&CK techniques, adversary vulnerabilities and Engage activities.",
		engageSchema(map[string]any{
			"attack_id":   engageStr("ATT&CK technique ID"),
			"eav_id":      engageStr("adversary vulnerability ID"),
			"activity_id": engageStr("Engage activity ID"),
			"limit":       engageInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				AttackID   string `json:"attack_id"`
				EAVID      string `json:"eav_id"`
				ActivityID string `json:"activity_id"`
				Limit      int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			rows := e.Catalog.AttackMappingsFor(args.AttackID)
			if args.EAVID != "" || args.ActivityID != "" {
				filtered := make([]AttackMapping, 0)
				for _, row := range rows {
					if args.EAVID != "" && !equalFold(row.EAVID, args.EAVID) {
						continue
					}
					if args.ActivityID != "" && !equalFold(row.ActivityID, args.ActivityID) {
						continue
					}
					filtered = append(filtered, row)
				}
				rows = filtered
			}
			if args.AttackID == "" && args.EAVID == "" && args.ActivityID == "" {
				rows = e.Catalog.AttackMappings
			}
			if args.Limit > 0 && len(rows) > args.Limit {
				rows = rows[:args.Limit]
			}
			return engageJSON(rows)
		})
}

func (e *Engine) toolReferences() actool.CoreTool {
	return engageTool("mitre_engage_references",
		"List MITRE Engage references, optionally filtered by activity ID.",
		engageSchema(map[string]any{
			"activity_id": engageStr("Engage activity ID"),
			"limit":       engageInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ActivityID string `json:"activity_id"`
				Limit      int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			rows := make([]Object, 0)
			for _, o := range e.Catalog.ByKind(KindReference) {
				if args.ActivityID == "" || containsFold(o.Activities, args.ActivityID) {
					rows = append(rows, o)
				}
			}
			if args.Limit > 0 && len(rows) > args.Limit {
				rows = rows[:args.Limit]
			}
			return engageJSON(rows)
		})
}

func (e *Engine) toolMatrix() actool.CoreTool {
	return engageTool("mitre_engage_matrix",
		"Return the MITRE Engage goal/approach/activity matrix.",
		engageSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			return engageJSON(e.Catalog.Matrix())
		})
}

func (e *Engine) toolCoverage() actool.CoreTool {
	return engageTool("mitre_engage_coverage",
		"Report local MITRE Engage activity coverage from saved task mappings.",
		engageSchema(map[string]any{"task_id": engageInt("task id; defaults to the current run context")}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID int64 `json:"task_id"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			mappings, err := e.mappings(taskIDFrom(ctx, args.TaskID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return engageJSON(e.Catalog.Coverage(mappings))
		})
}

func (e *Engine) toolLayer() actool.CoreTool {
	return engageTool("mitre_engage_layer",
		"Generate an Engage matrix layer from saved task mappings.",
		engageSchema(map[string]any{
			"task_id": engageInt("task id; defaults to the current run context"),
			"name":    engageStr("layer name"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID int64  `json:"task_id"`
				Name   string `json:"name"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			mappings, err := e.mappings(taskIDFrom(ctx, args.TaskID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return engageJSON(Layer(e.Catalog, args.Name, mappings))
		})
}

func (e *Engine) toolCapabilities() actool.CoreTool {
	return engageTool("mitre_engage_capabilities",
		"List planning-only MITRE Engage capability descriptors with defensive guardrails.",
		engageSchema(map[string]any{
			"activity_id": engageStr("Engage activity ID"),
			"limit":       engageInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ActivityID string `json:"activity_id"`
				Limit      int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("Engage catalog is not loaded"), nil
			}
			caps := e.Catalog.Capabilities()
			if args.ActivityID != "" {
				filtered := make([]Capability, 0)
				for _, cap := range caps {
					if equalFold(cap.ActivityID, args.ActivityID) {
						filtered = append(filtered, cap)
					}
				}
				caps = filtered
			}
			if args.Limit > 0 && len(caps) > args.Limit {
				caps = caps[:args.Limit]
			}
			return engageJSON(caps)
		})
}

func (e *Engine) toolProfileSave() actool.CoreTool {
	return engageTool("mitre_engage_profile_save",
		"Save a named MITRE Engage object profile for the current task. Requires confirm=true.",
		engageSchema(map[string]any{
			"task_id":  engageInt("task id; defaults to the current run context"),
			"asset_id": engageInt("asset id; defaults to 0"),
			"name":     engageStr("profile name"),
			"objects":  map[string]any{"type": "array", "items": engageStr("Engage object ID")},
			"confirm":  engageBool("must be true to persist the profile"),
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
						return actool.Errorf(fmt.Sprintf("unknown Engage object: %s", id)), nil
					}
				}
			}
			if !args.Confirm {
				return engageJSON(map[string]any{"preview": true, "profile": p, "message": "set confirm=true to persist this profile"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			id, err := e.Store.SaveProfile(p)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p.ID = id
			return engageJSON(map[string]any{"profile": p})
		})
}

func (e *Engine) toolProfiles() actool.CoreTool {
	return engageTool("mitre_engage_profiles",
		"List saved MITRE Engage object profiles for a task.",
		engageSchema(map[string]any{
			"task_id":  engageInt("task id; defaults to the current run context"),
			"asset_id": engageInt("optional asset id"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID  int64 `json:"task_id"`
				AssetID int64 `json:"asset_id"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Store == nil {
				return engageJSON([]Profile{})
			}
			rows, err := e.Store.ListProfiles(taskIDFrom(ctx, args.TaskID), args.AssetID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return engageJSON(rows)
		})
}

func (e *Engine) toolProfileDelete() actool.CoreTool {
	return engageTool("mitre_engage_profile_delete",
		"Delete a saved MITRE Engage object profile by id. Requires confirm=true.",
		engageSchema(map[string]any{
			"task_id":    engageInt("task id; defaults to the current run context"),
			"profile_id": engageInt("profile id"),
			"confirm":    engageBool("must be true to delete"),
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
				return engageJSON(map[string]any{"preview": true, "profile_id": args.ProfileID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			if err := e.Store.DeleteProfile(args.ProfileID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return engageJSON(map[string]any{"deleted": args.ProfileID})
		})
}

func (e *Engine) toolMap() actool.CoreTool {
	return engageTool("mitre_engage_map",
		"Map an ARTEX finding/fact/goal/intent/asset/traffic/qrt entity to a MITRE Engage activity. Requires confirm=true.",
		engageSchema(map[string]any{
			"task_id":     engageInt("task id; defaults to the current run context"),
			"entity_type": engageStr("finding, fact, goal, intent, asset, task, traffic or qrt"),
			"entity_id":   engageInt("entity id"),
			"activity_id": engageStr("Engage activity ID, e.g. EAC0005"),
			"source":      engageStr("manual, planner or auto"),
			"confidence":  engageNum("confidence between 0 and 1"),
			"evidence":    engageStr("why this activity applies"),
			"status":      engageStr("observed, planned, mitigated or false-positive"),
			"confirm":     engageBool("must be true to persist the mapping"),
		}, "entity_type", "entity_id", "activity_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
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
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mapping := &Mapping{
				TaskID: taskIDFrom(ctx, args.TaskID), EntityType: args.EntityType, EntityID: args.EntityID,
				ActivityID: args.ActivityID, Source: args.Source, Confidence: args.Confidence,
				Evidence: args.Evidence, Status: args.Status,
			}
			if err := NormalizeMapping(mapping); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog != nil {
				e.Catalog.EnrichMapping(mapping)
			}
			if !args.Confirm {
				return engageJSON(map[string]any{"preview": true, "mapping": mapping, "message": "set confirm=true to persist this mapping"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			id, err := e.Store.SaveMapping(mapping)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mapping.ID = id
			return engageJSON(map[string]any{"mapping": mapping})
		})
}

func (e *Engine) toolUnmap() actool.CoreTool {
	return engageTool("mitre_engage_unmap",
		"Delete a saved MITRE Engage mapping by id. Requires confirm=true.",
		engageSchema(map[string]any{
			"task_id":    engageInt("task id; defaults to the current run context"),
			"mapping_id": engageInt("mapping id"),
			"confirm":    engageBool("must be true to delete"),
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
				return engageJSON(map[string]any{"preview": true, "mapping_id": args.MappingID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			if err := e.Store.DeleteMapping(args.MappingID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return engageJSON(map[string]any{"deleted": args.MappingID})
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
