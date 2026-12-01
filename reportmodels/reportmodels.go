package reportmodels

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type Model struct {
	Key          string   `json:"key"`
	Name         string   `json:"name"`
	Provider     string   `json:"provider"`
	Source       string   `json:"source"`
	SourceURL    string   `json:"source_url"`
	ReportType   string   `json:"report_type"`
	Industry     string   `json:"industry"`
	Description  string   `json:"description"`
	Sections     []string `json:"sections"`
	SampleReport string   `json:"sample_report"`
	Enabled      bool     `json:"enabled"`
}

type Finding struct {
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Impact      string   `json:"impact"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references"`
}

type Input struct {
	TaskID     int64     `json:"task_id"`
	ModelKey   string    `json:"model_key"`
	Title      string    `json:"title"`
	Objectives string    `json:"objectives"`
	Scope      []string  `json:"scope"`
	Findings   []Finding `json:"findings"`
}

type Document struct {
	ID        int64             `json:"id"`
	TaskID    int64             `json:"task_id"`
	ModelKey  string            `json:"model_key"`
	Title     string            `json:"title"`
	Status    string            `json:"status"`
	Scope     []string          `json:"scope"`
	Findings  []Finding         `json:"findings"`
	Metadata  map[string]string `json:"metadata"`
	Markdown  string            `json:"markdown"`
	CreatedAt string            `json:"created_at"`
}

type Store interface {
	ListModels() ([]Model, error)
	SaveDocument(doc *Document) error
	ListDocuments(taskID int64, limit int) ([]Document, error)
	GetDocument(id int64) (*Document, error)
}

type Engine struct {
	Store Store
}

func New(store Store) *Engine {
	return &Engine{Store: store}
}

func (e *Engine) Generate(in Input) (*Document, error) {
	if e.Store == nil {
		return nil, errors.New("reports store is not configured")
	}
	in = normalize(in)
	models, err := e.Store.ListModels()
	if err != nil {
		return nil, err
	}
	var model *Model
	for i := range models {
		if models[i].Key == in.ModelKey && models[i].Enabled {
			model = &models[i]
			break
		}
	}
	if model == nil {
		return nil, errors.New("unknown or disabled report model: " + in.ModelKey)
	}
	doc := &Document{
		TaskID:   in.TaskID,
		ModelKey: in.ModelKey,
		Title:    in.Title,
		Status:   "generated",
		Scope:    in.Scope,
		Findings: in.Findings,
		Metadata: map[string]string{
			"provider":      model.Provider,
			"source":        model.Source,
			"source_url":    model.SourceURL,
			"report_type":   model.ReportType,
			"industry":      model.Industry,
			"sample_report": model.SampleReport,
			"objectives":    in.Objectives,
		},
		Markdown: Render(*model, in),
	}
	if err := e.Store.SaveDocument(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func normalize(in Input) Input {
	in.ModelKey = clamp(strings.TrimSpace(in.ModelKey), 128)
	in.Title = clamp(strings.TrimSpace(in.Title), 240)
	if in.Title == "" {
		in.Title = "Security Assessment Report"
	}
	in.Objectives = clamp(strings.TrimSpace(in.Objectives), 8000)
	in.Scope = clampList(in.Scope, 200, 500)
	if len(in.Findings) > 200 {
		in.Findings = in.Findings[:200]
	}
	for i := range in.Findings {
		f := &in.Findings[i]
		f.Title = clamp(strings.TrimSpace(f.Title), 240)
		if f.Title == "" {
			f.Title = "Finding"
		}
		f.Severity = normalizeSeverity(f.Severity)
		f.Description = clamp(strings.TrimSpace(f.Description), 12000)
		f.Impact = clamp(strings.TrimSpace(f.Impact), 8000)
		f.Evidence = clamp(strings.TrimSpace(f.Evidence), 12000)
		f.Remediation = clamp(strings.TrimSpace(f.Remediation), 12000)
		f.References = clampList(f.References, 50, 1000)
	}
	return in
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "high", "medium", "low", "informational", "info", "none":
		if strings.EqualFold(value, "info") {
			return "informational"
		}
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "unrated"
	}
}

func clamp(value string, max int) string {
	if len(value) > max {
		return value[:max]
	}
	return value
}

func clampList(values []string, maxItems, maxLen int) []string {
	if len(values) > maxItems {
		values = values[:maxItems]
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = clamp(strings.TrimSpace(value), maxLen)
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

func reportTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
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

func reportSchema(props map[string]any, required ...string) map[string]any {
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

func reportStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func reportInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func reportArr(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": map[string]any{"type": "string"}}
}

func reportJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

type ToolMeta struct {
	Name   string         `json:"name"`
	Desc   string         `json:"description"`
	Schema map[string]any `json:"schema"`
}

func ToolMetas() []ToolMeta {
	out := []ToolMeta{}
	for _, tool := range New(nil).Tools() {
		out = append(out, ToolMeta{Name: tool.Name(), Desc: tool.Description(), Schema: tool.InputSchema()})
	}
	return out
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolCatalog(), e.toolGenerate(), e.toolList(), e.toolGet(),
	}
}

func (e *Engine) toolCatalog() actool.CoreTool {
	return reportTool("reports_catalog",
		"List professional pentest report models inspired by Bishop Fox and public consulting reports.",
		reportSchema(map[string]any{}), true,
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if e.Store == nil {
				return actool.Errorf("reports store is not configured"), nil
			}
			models, err := e.Store.ListModels()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return reportJSON(map[string]any{"models": models, "count": len(models)})
		})
}

func (e *Engine) toolGenerate() actool.CoreTool {
	return reportTool("reports_generate",
		"Generate and save a professional pentest report from a selected model, scope and findings.",
		reportSchema(map[string]any{
			"model_key":  reportStr("Report model key from reports_catalog"),
			"title":      reportStr("Report title"),
			"task_id":    reportInt("Optional ARTEX task ID"),
			"objectives": reportStr("Assessment objectives"),
			"scope":      reportArr("In-scope targets"),
			"findings": map[string]any{
				"type": "array", "description": "Findings to include",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"title":       reportStr("Finding title"),
						"severity":    map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "informational", "unrated"}},
						"description": reportStr("Technical description"),
						"impact":      reportStr("Business impact"),
						"evidence":    reportStr("Proof and evidence"),
						"remediation": reportStr("Remediation guidance"),
						"references":  reportArr("References"),
					},
				},
			},
		}, "model_key"), false,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var in Input
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			doc, err := e.Generate(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return reportJSON(doc)
		})
}

func (e *Engine) toolList() actool.CoreTool {
	return reportTool("reports_list",
		"List saved professional reports, optionally filtered by ARTEX task ID.",
		reportSchema(map[string]any{
			"task_id": reportInt("Optional ARTEX task ID"),
			"limit":   reportInt("Maximum number of reports"),
		}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var req struct {
				TaskID int64 `json:"task_id"`
				Limit  int   `json:"limit"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &req); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if e.Store == nil {
				return actool.Errorf("reports store is not configured"), nil
			}
			docs, err := e.Store.ListDocuments(req.TaskID, req.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return reportJSON(map[string]any{"documents": docs, "count": len(docs)})
		})
}

func (e *Engine) toolGet() actool.CoreTool {
	return reportTool("reports_get",
		"Read a saved professional report by ID.",
		reportSchema(map[string]any{"id": reportInt("Report document ID")}, "id"), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var req struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Store == nil {
				return actool.Errorf("reports store is not configured"), nil
			}
			doc, err := e.Store.GetDocument(req.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return reportJSON(doc)
		})
}
