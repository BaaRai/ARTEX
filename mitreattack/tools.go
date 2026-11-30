package mitreattack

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

func attackTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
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

func attackSchema(props map[string]any, required ...string) map[string]any {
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

func attackStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func attackInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func attackNum(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func attackBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func attackJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolCatalog(), e.toolMatrix(), e.toolSearch(), e.toolTechnique(), e.toolCoverage(),
		e.toolNavigator(), e.toolCapabilities(), e.toolMap(), e.toolUnmap(),
	}
}

func (e *Engine) toolCatalog() actool.CoreTool {
	return attackTool("mitre_attack_catalog",
		"List the embedded MITRE ATT&CK catalog domains and object counts for Enterprise, Mobile and ICS.",
		attackSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Catalog == nil {
				return actool.Errorf("ATT&CK catalog is not loaded"), nil
			}
			return attackJSON(map[string]any{
				"domains": e.Catalog.DomainSummary(), "stats": e.Catalog.Stats,
			})
		})
}

func (e *Engine) toolMatrix() actool.CoreTool {
	return attackTool("mitre_attack_matrix",
		"Get the embedded MITRE ATT&CK matrix for enterprise, mobile or ICS in tactic order, with techniques and subtechniques.",
		attackSchema(map[string]any{
			"domain": attackStr("enterprise, mobile or ics; defaults to ics"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Domain string `json:"domain"`
			}
			_ = json.Unmarshal(raw, &args)
			if e.Catalog == nil {
				return actool.Errorf("ATT&CK catalog is not loaded"), nil
			}
			domain := Domain(strings.ToLower(args.Domain))
			if domain == "" {
				domain = DomainICS
			}
			return attackJSON(e.Catalog.Matrix(domain))
		})
}

func (e *Engine) toolSearch() actool.CoreTool {
	return attackTool("mitre_attack_search",
		"Search the embedded MITRE ATT&CK catalog by text, domain, object kind, tactic or external ID.",
		attackSchema(map[string]any{
			"text":        attackStr("free text search"),
			"domain":      attackStr("enterprise, mobile or ics"),
			"kind":        attackStr("technique, tactic, mitigation, group, software, campaign, data-source, data-component, analytic, detection-strategy or asset"),
			"tactic":      attackStr("tactic short name or TA id"),
			"external_id": attackStr("exact ATT&CK ID such as T1059 or TA0002"),
			"limit":       attackInt("maximum results (default 25, max 200)"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Text       string `json:"text"`
				Domain     string `json:"domain"`
				Kind       string `json:"kind"`
				Tactic     string `json:"tactic"`
				ExternalID string `json:"external_id"`
				Limit      int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("ATT&CK catalog is not loaded"), nil
			}
			if args.Limit <= 0 || args.Limit > 200 {
				args.Limit = 25
			}
			return attackJSON(e.Catalog.Search(SearchQuery{
				Domain: Domain(strings.ToLower(args.Domain)), Kind: Kind(strings.ToLower(args.Kind)),
				Tactic: args.Tactic, Text: args.Text, ExternalID: args.ExternalID, Limit: args.Limit,
			}))
		})
}

func (e *Engine) toolTechnique() actool.CoreTool {
	return attackTool("mitre_attack_technique",
		"Get one MITRE ATT&CK object and its catalogued relationships (mitigations, groups, software, data components).",
		attackSchema(map[string]any{"id": attackStr("STIX id or ATT&CK external ID")}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Catalog == nil {
				return actool.Errorf("ATT&CK catalog is not loaded"), nil
			}
			o, ok := e.Catalog.Get(args.ID)
			if !ok {
				return actool.Errorf("ATT&CK object not found: " + args.ID), nil
			}
			var related []Object
			seen := map[string]bool{}
			for _, rel := range e.Catalog.Related(o.ID, "") {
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
			return attackJSON(map[string]any{"object": o, "related": related})
		})
}

func (e *Engine) toolCoverage() actool.CoreTool {
	return attackTool("mitre_attack_coverage",
		"Report ATT&CK technique/tactic coverage from saved ARTEX mappings for the current task.",
		attackSchema(map[string]any{"task_id": attackInt("task id; defaults to the current run context")}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID int64 `json:"task_id"`
			}
			_ = json.Unmarshal(raw, &args)
			mappings, err := e.mappings(taskIDFrom(ctx, args.TaskID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return attackJSON(e.Catalog.Coverage(mappings))
		})
}

func (e *Engine) toolNavigator() actool.CoreTool {
	return attackTool("mitre_attack_navigator",
		"Generate an ATT&CK Navigator layer from saved mappings for the current task.",
		attackSchema(map[string]any{
			"task_id": attackInt("task id; defaults to the current run context"),
			"domain":  attackStr("optional domain: enterprise, mobile or ics"),
			"name":    attackStr("layer name"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID int64  `json:"task_id"`
				Domain string `json:"domain"`
				Name   string `json:"name"`
			}
			_ = json.Unmarshal(raw, &args)
			mappings, err := e.mappings(taskIDFrom(ctx, args.TaskID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return attackJSON(NavigatorLayer(e.Catalog, args.Name, Domain(strings.ToLower(args.Domain)), mappings))
		})
}

func (e *Engine) toolCapabilities() actool.CoreTool {
	return attackTool("mitre_attack_capabilities",
		"List the ATT&CK capability registry for all techniques, including safe evidence-mapping mode and guardrails.",
		attackSchema(map[string]any{
			"domain":       attackStr("optional domain: enterprise, mobile or ics"),
			"technique_id": attackStr("optional exact technique id"),
			"limit":        attackInt("maximum results (default 50, max 1000)"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Domain      string `json:"domain"`
				TechniqueID string `json:"technique_id"`
				Limit       int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			if args.Limit <= 0 || args.Limit > 1000 {
				args.Limit = 50
			}
			all := e.Catalog.Capabilities(Domain(strings.ToLower(args.Domain)))
			var out []Capability
			for _, cap := range all {
				if args.TechniqueID != "" && !strings.EqualFold(cap.TechniqueID, args.TechniqueID) {
					continue
				}
				out = append(out, cap)
				if len(out) >= args.Limit {
					break
				}
			}
			return attackJSON(out)
		})
}

func (e *Engine) toolMap() actool.CoreTool {
	return attackTool("mitre_attack_map",
		"Map an ARTEX finding/fact/goal/intent/asset/traffic/qrt entity to a MITRE ATT&CK technique. Requires confirm=true.",
		attackSchema(map[string]any{
			"task_id":      attackInt("task id; defaults to the current run context"),
			"entity_type":  attackStr("finding, fact, goal, intent, asset, task, traffic or qrt"),
			"entity_id":    attackInt("entity id"),
			"technique_id": attackStr("ATT&CK technique id, e.g. T1059.001"),
			"source":       attackStr("manual, planner or auto"),
			"confidence":   attackNum("confidence between 0 and 1"),
			"evidence":     attackStr("why this technique applies"),
			"status":       attackStr("observed, planned, mitigated or false-positive"),
			"confirm":      attackBool("must be true to persist the mapping"),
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
				TaskID: taskIDFrom(ctx, args.TaskID), EntityType: args.EntityType,
				EntityID: args.EntityID, TechniqueID: args.TechniqueID, Source: args.Source,
				Confidence: args.Confidence, Evidence: args.Evidence, Status: args.Status,
			}
			if err := NormalizeMapping(mapping); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e.Catalog.EnrichMapping(mapping)
			if !args.Confirm {
				return attackJSON(map[string]any{"preview": true, "mapping": mapping, "message": "set confirm=true to persist this mapping"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			id, err := e.Store.SaveMapping(mapping)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mapping.ID = id
			return attackJSON(map[string]any{"mapping": mapping})
		})
}

func (e *Engine) toolUnmap() actool.CoreTool {
	return attackTool("mitre_attack_unmap",
		"Delete a saved MITRE ATT&CK mapping by id. Requires confirm=true.",
		attackSchema(map[string]any{
			"task_id":    attackInt("task id; defaults to the current run context"),
			"mapping_id": attackInt("mapping id"),
			"confirm":    attackBool("must be true to delete"),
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
				return attackJSON(map[string]any{"preview": true, "mapping_id": args.MappingID, "message": "set confirm=true to delete"})
			}
			if e.Store == nil {
				return actool.Errorf("mapping store is not configured"), nil
			}
			if err := e.Store.DeleteMapping(args.MappingID, taskIDFrom(ctx, args.TaskID)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return attackJSON(map[string]any{"deleted": args.MappingID})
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
