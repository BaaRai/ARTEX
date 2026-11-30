package capec

import (
	"context"
	"encoding/json"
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
	if value, ok := ctx.Value(taskIDKey{}).(int64); ok && value > 0 {
		return value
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

func capecTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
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

func capecSchema(props map[string]any, required ...string) map[string]any {
	result := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, value := range required {
			req[i] = value
		}
		result["required"] = req
	}
	return result
}

func capecStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func capecInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func capecNum(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func capecBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func capecJSON(value any) (actool.Result, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(raw)), nil
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolCatalog(), e.toolSearch(), e.toolObject(), e.toolPatterns(),
		e.toolCategories(), e.toolViews(), e.toolRelated(), e.toolCoverage(),
		e.toolCapabilities(), e.toolMap(), e.toolUnmap(),
	}
}

func (e *Engine) toolCatalog() actool.CoreTool {
	return capecTool("mitre_capec_catalog",
		"List the embedded MITRE CAPEC catalog version, source and object counts.",
		capecSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			return capecJSON(map[string]any{
				"version": e.Catalog.Version, "source_url": e.Catalog.SourceURL,
				"catalog_url": e.Catalog.CatalogURL, "source_sha256": e.Catalog.SourceSHA256,
				"stats": e.Catalog.Stats,
			})
		})
}

func (e *Engine) toolSearch() actool.CoreTool {
	return capecTool("mitre_capec_search",
		"Search the embedded MITRE CAPEC catalog by text, kind, status, abstraction, CWE, ATT&CK ID or CAPEC ID.",
		capecSchema(map[string]any{
			"text":        capecStr("free text to match names, descriptions, mitigations and mappings"),
			"kind":        capecStr("pattern, category or view"),
			"status":      capecStr("Draft, Stable, Usable, Deprecated or Obsolete"),
			"abstraction": capecStr("Meta, Standard or Detailed"),
			"weakness":    capecStr("CWE ID, e.g. CWE-79"),
			"attack_id":   capecStr("ATT&CK technique ID, e.g. T1059"),
			"external_id": capecStr("CAPEC ID, e.g. CAPEC-66"),
			"limit":       capecInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			var args struct {
				Text        string `json:"text"`
				Kind        string `json:"kind"`
				Status      string `json:"status"`
				Abstraction string `json:"abstraction"`
				Weakness    string `json:"weakness"`
				AttackID    string `json:"attack_id"`
				ExternalID  string `json:"external_id"`
				Limit       int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return capecJSON(e.Catalog.Search(SearchQuery{
				Text: args.Text, Kind: Kind(strings.ToLower(args.Kind)), Status: args.Status,
				Abstraction: args.Abstraction, Weakness: args.Weakness, AttackID: args.AttackID,
				ExternalID: args.ExternalID, Limit: args.Limit,
			}))
		})
}

func (e *Engine) toolObject() actool.CoreTool {
	return capecTool("mitre_capec_object",
		"Get one MITRE CAPEC pattern, category or view by ID, with its relationships.",
		capecSchema(map[string]any{"id": capecStr("CAPEC ID, category ID, view ID or numeric source ID")}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			var args struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil || strings.TrimSpace(args.ID) == "" {
				return actool.Errorf("id is required"), nil
			}
			o, ok := e.Catalog.Get(args.ID)
			if !ok {
				return actool.Errorf("CAPEC object not found"), nil
			}
			return capecJSON(map[string]any{
				"object": o, "relationships": e.Catalog.Related(o.ID, ""),
			})
		})
}

func (e *Engine) toolPatterns() actool.CoreTool {
	return capecTool("mitre_capec_patterns",
		"List MITRE CAPEC attack patterns, optionally filtered by abstraction or status.",
		capecSchema(map[string]any{
			"abstraction": capecStr("Meta, Standard or Detailed"),
			"status":      capecStr("pattern status"),
			"limit":       capecInt("maximum results"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			var args struct {
				Abstraction string `json:"abstraction"`
				Status      string `json:"status"`
				Limit       int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			return capecJSON(e.Catalog.Search(SearchQuery{
				Kind: KindPattern, Abstraction: args.Abstraction, Status: args.Status, Limit: args.Limit,
			}))
		})
}

func (e *Engine) toolCategories() actool.CoreTool {
	return capecTool("mitre_capec_categories",
		"List MITRE CAPEC categories and their member patterns.",
		capecSchema(map[string]any{"limit": capecInt("maximum results")}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			var args struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			return capecJSON(e.Catalog.ByKind(KindCategory, args.Limit))
		})
}

func (e *Engine) toolViews() actool.CoreTool {
	return capecTool("mitre_capec_views",
		"List MITRE CAPEC hierarchical views such as Mechanisms of Attack and ICS Patterns.",
		capecSchema(map[string]any{"limit": capecInt("maximum results")}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			var args struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			return capecJSON(e.Catalog.ByKind(KindView, args.Limit))
		})
}

func (e *Engine) toolRelated() actool.CoreTool {
	return capecTool("mitre_capec_related",
		"List CAPEC relationships for a pattern, category or view.",
		capecSchema(map[string]any{
			"id": capecStr("CAPEC object ID"), "kind": capecStr("optional relationship kind"),
		}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			var args struct {
				ID   string `json:"id"`
				Kind string `json:"kind"`
			}
			if err := json.Unmarshal(raw, &args); err != nil || strings.TrimSpace(args.ID) == "" {
				return actool.Errorf("id is required"), nil
			}
			return capecJSON(e.Catalog.Related(args.ID, args.Kind))
		})
}

func (e *Engine) toolCoverage() actool.CoreTool {
	return capecTool("mitre_capec_coverage",
		"Report local evidence coverage for CAPEC patterns.",
		capecSchema(map[string]any{}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			return capecJSON(e.Catalog.Coverage(e.mappings(ctx)))
		})
}

func (e *Engine) toolCapabilities() actool.CoreTool {
	return capecTool("mitre_capec_capabilities",
		"List guarded, catalogued-only capabilities derived from CAPEC attack patterns.",
		capecSchema(map[string]any{"limit": capecInt("maximum results")}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("CAPEC catalog is not loaded"), nil
			}
			var args struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			all := e.Catalog.Capabilities()
			if args.Limit > 0 && len(all) > args.Limit {
				all = all[:args.Limit]
			}
			return capecJSON(all)
		})
}

func (e *Engine) toolMap() actool.CoreTool {
	return capecTool("mitre_capec_map",
		"Map local evidence to a CAPEC attack pattern. Requires confirm=true to write.",
		capecSchema(map[string]any{
			"task_id":     capecInt("optional task id override"),
			"entity_type": capecStr("finding, fact, goal, intent, asset, task, traffic or qrt"),
			"entity_id":   capecInt("local entity id"),
			"pattern_id":  capecStr("CAPEC pattern id, e.g. CAPEC-66"),
			"source":      capecStr("mapping source"),
			"confidence":  capecNum("confidence from 0 to 1"),
			"evidence":    capecStr("supporting evidence"),
			"status":      capecStr("observed, planned, mitigated or false-positive"),
			"confirm":     capecBool("must be true to persist"),
		}, "pattern_id"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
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
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			m := &Mapping{
				TaskID: taskIDFrom(ctx, args.TaskID), EntityType: args.EntityType,
				EntityID: args.EntityID, PatternID: args.PatternID, Source: args.Source,
				Confidence: args.Confidence, Evidence: args.Evidence, Status: args.Status,
			}
			if err := NormalizeMapping(m); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !e.Catalog.EnrichMapping(m) {
				return actool.Errorf("CAPEC pattern not found"), nil
			}
			if !args.Confirm {
				return capecJSON(map[string]any{"preview": true, "mapping": m, "message": "set confirm=true to persist"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			id, err := e.Store.SaveMapping(m)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			m.ID = id
			return capecJSON(map[string]any{"created": id, "mapping": m})
		})
}

func (e *Engine) toolUnmap() actool.CoreTool {
	return capecTool("mitre_capec_unmap",
		"Delete a local CAPEC evidence mapping. Requires confirm=true to write.",
		capecSchema(map[string]any{
			"task_id":    capecInt("optional task id override"),
			"mapping_id": capecInt("mapping id to delete"),
			"confirm":    capecBool("must be true to delete"),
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
				return capecJSON(map[string]any{"preview": true, "mapping_id": args.MappingID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			if err := e.Store.DeleteMapping(args.MappingID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return capecJSON(map[string]any{"deleted": args.MappingID})
		})
}

func (e *Engine) mappings(ctx context.Context) []Mapping {
	if e.Store == nil {
		return []Mapping{}
	}
	rows, err := e.Store.ListMappings(taskIDFrom(ctx, 0), "", 0, "")
	if err != nil {
		return []Mapping{}
	}
	return rows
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
