package qaiqrt

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/qai"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type Engine struct {
	QAI        *qai.Engine
	Store      Store
	GraphSink  GraphSink
	IntentSink IntentSink
}

func New(q *qai.Engine, store Store) *Engine {
	return &Engine{QAI: q, Store: store}
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolBuild(),
		e.toolOptimize(),
		e.toolReport(),
		e.toolNextIntent(),
		e.toolHalflife(),
		e.toolCBOM(),
		e.toolDynamic(),
	}
}

func (e *Engine) Mirror(ctx context.Context, g *Graph) error {
	if g == nil || e.GraphSink == nil {
		return nil
	}
	for _, key := range sortedNodeKeys(g.Nodes) {
		n := g.Nodes[key]
		if n.ExplorationNodeID > 0 || n.Kind == NodeAlgorithm {
			continue
		}
		n.Payload["summary"] = n.Label
		n.Payload["qrt_key"] = n.Key
		n.Payload["qrt_kind"] = n.Kind
		n.Payload["qrt_score"] = n.Score
		n.Payload["qrt_pqc"] = n.PQC
		n.Payload["qrt_evidence"] = n.Evidence
		id, err := e.GraphSink.AddFact(ctx, g.TaskID, n, n.AssetIDs)
		if err != nil {
			return fmt.Errorf("mirror qrt node %s: %w", n.Key, err)
		}
		n.ExplorationNodeID = id
	}
	for _, edge := range g.Edges {
		from, okFrom := g.Nodes[edge.From]
		to, okTo := g.Nodes[edge.To]
		if !okFrom || !okTo || from.ExplorationNodeID <= 0 || to.ExplorationNodeID <= 0 {
			continue
		}
		if err := e.GraphSink.AddEdge(ctx, g.TaskID, from.ExplorationNodeID, to.ExplorationNodeID, edge.Rel); err != nil {
			return fmt.Errorf("mirror qrt edge %s->%s: %w", edge.From, edge.To, err)
		}
	}
	return nil
}

func (e *Engine) graph(taskID, id int64) (*Graph, error) {
	if e.Store == nil {
		return nil, fmt.Errorf("QRT store is not configured")
	}
	g, err := e.Store.LoadGraph(id, taskID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, fmt.Errorf("QRT graph %d not found", id)
	}
	return g, nil
}

func (e *Engine) run(taskID, id int64) (*RunResult, error) {
	if e.Store == nil {
		return nil, fmt.Errorf("QRT store is not configured")
	}
	r, err := e.Store.LoadRun(id, taskID)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("QRT run %d not found", id)
	}
	return r, nil
}

func qrtSchema(props map[string]any, required ...string) map[string]any {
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

func qrtStr(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func qrtInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func qrtNum(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func qrtBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func qrtIntArray(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": desc}
}

func qrtTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return readOnly },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func qrtJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

type taskIDKey struct{}

func WithTaskID(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, taskIDKey{}, id)
}

func taskIDFrom(ctx context.Context, explicit int64) int64 {
	if explicit > 0 {
		return explicit
	}
	if v, ok := ctx.Value(taskIDKey{}).(int64); ok {
		return v
	}
	return 0
}

func (e *Engine) toolBuild() actool.CoreTool {
	return qrtTool("qaiqrt_build",
		"Build a QUARTEX-QRT crypto dependency graph from captured certificates, TLS suites/ciphers, JWT signatures, keys and configuration snippets. Every node keeps evidence references; scoped assets are enforced.",
		qrtSchema(map[string]any{
			"task_id":         qrtInt("task id; defaults to the current run context"),
			"scope_asset_ids": qrtIntArray("authorized asset ids; observations outside this scope are ignored"),
			"observations": map[string]any{
				"type":        "array",
				"description": "captured crypto observations",
				"items":       map[string]any{"type": "object"},
			},
			"mirror": qrtBool("also write the graph as confirmed fact nodes into the attack exploration graph"),
		}, "task_id", "observations"), false,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID       int64         `json:"task_id"`
				Scope        []int64       `json:"scope_asset_ids"`
				Observations []Observation `json:"observations"`
				Mirror       bool          `json:"mirror"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if len(args.Observations) == 0 {
				return actool.Errorf("at least one observation is required"), nil
			}
			taskID := taskIDFrom(ctx, args.TaskID)
			g := BuildGraph(taskID, args.Observations, args.Scope)
			if e.Store != nil {
				id, err := e.Store.SaveGraph(g)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				g.ID = id
			}
			if args.Mirror {
				if err := e.Mirror(ctx, g); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if e.Store != nil {
					_, _ = e.Store.SaveGraph(g)
				}
			}
			return qrtJSON(map[string]any{
				"graph_id": g.ID, "task_id": g.TaskID, "summary": g.Summary,
				"nodes": len(g.Nodes), "edges": len(g.Edges),
			})
		})
}

func (e *Engine) toolOptimize() actool.CoreTool {
	return qrtTool("qaiqrt_optimize",
		"Solve a QRT QUBO (annealing) or QAOA (gate-based) prioritization over the crypto dependency graph. Falls back to a deterministic local QUBO solver when no QUARTEX backend is available.",
		qrtSchema(map[string]any{
			"task_id":        qrtInt("task id; defaults to the current run context"),
			"graph_id":       qrtInt("QRT graph id"),
			"mode":           qrtStr("qubo (default) or qaoa"),
			"vendor":         qrtStr("optional QUARTEX vendor id"),
			"backend":        qrtStr("optional backend override"),
			"shots":          qrtInt("sampling shots"),
			"budget":         qrtInt("maximum number of selected migrations"),
			"max_candidates": qrtInt("maximum candidates to consider"),
		}, "task_id", "graph_id"), false,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID        int64  `json:"task_id"`
				GraphID       int64  `json:"graph_id"`
				Mode          string `json:"mode"`
				Vendor        string `json:"vendor"`
				Backend       string `json:"backend"`
				Shots         int    `json:"shots"`
				Budget        int    `json:"budget"`
				MaxCandidates int    `json:"max_candidates"`
			}
			if err := json.Unmarshal(in, &args); err != nil || args.GraphID <= 0 {
				return actool.Errorf("graph_id is required"), nil
			}
			g, err := e.graph(taskIDFrom(ctx, args.TaskID), args.GraphID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			run, err := e.Optimize(ctx, g, OptimizeOptions{
				Mode: args.Mode, Vendor: args.Vendor, Backend: args.Backend,
				Shots: args.Shots, Budget: args.Budget, MaxCandidates: args.MaxCandidates,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Store != nil {
				id, err := e.Store.SaveRun(run)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				run.ID = id
			}
			return qrtJSON(map[string]any{
				"run_id": run.ID, "mode": run.Mode, "solver": run.Solver,
				"vendor": run.Vendor, "selected": run.Selected, "warning": run.Warning,
				"candidates": run.Candidates,
			})
		})
}

func (e *Engine) toolReport() actool.CoreTool {
	return qrtTool("qaiqrt_report",
		"Generate the NIST-aligned QUARTEX-QRT migration report for a graph and optional optimization run, including the evidence ledger and proposed planner intents.",
		qrtSchema(map[string]any{
			"task_id":  qrtInt("task id; defaults to the current run context"),
			"graph_id": qrtInt("QRT graph id"),
			"run_id":   qrtInt("optional QRT run id"),
		}, "task_id", "graph_id"), true,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID  int64 `json:"task_id"`
				GraphID int64 `json:"graph_id"`
				RunID   int64 `json:"run_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil || args.GraphID <= 0 {
				return actool.Errorf("graph_id is required"), nil
			}
			taskID := taskIDFrom(ctx, args.TaskID)
			g, err := e.graph(taskID, args.GraphID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var run *RunResult
			if args.RunID > 0 {
				run, err = e.run(taskID, args.RunID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			return actool.Text(MarkdownReport(g, run)), nil
		})
}

func (e *Engine) toolNextIntent() actool.CoreTool {
	return qrtTool("qaiqrt_next_intent",
		"Create the next planner intent from a selected QRT migration candidate. Requires explicit confirmation; still enforces asset interception and parent fact/finding lineage.",
		qrtSchema(map[string]any{
			"task_id":       qrtInt("task id; defaults to the current run context"),
			"run_id":        qrtInt("QRT run id"),
			"candidate_key": qrtStr("selected candidate key"),
			"asset_ids":     qrtIntArray("override scoped asset ids"),
			"parent_ids":    qrtIntArray("fact/finding exploration node ids"),
			"priority":      qrtInt("priority 1-10"),
			"confirm":       qrtBool("must be true to create the intent"),
		}, "task_id", "run_id", "candidate_key"), false,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID       int64   `json:"task_id"`
				RunID        int64   `json:"run_id"`
				CandidateKey string  `json:"candidate_key"`
				AssetIDs     []int64 `json:"asset_ids"`
				ParentIDs    []int64 `json:"parent_ids"`
				Priority     int     `json:"priority"`
				Confirm      bool    `json:"confirm"`
			}
			if err := json.Unmarshal(in, &args); err != nil || args.RunID <= 0 || strings.TrimSpace(args.CandidateKey) == "" {
				return actool.Errorf("run_id and candidate_key are required"), nil
			}
			taskID := taskIDFrom(ctx, args.TaskID)
			run, err := e.run(taskID, args.RunID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var found *Candidate
			for i := range run.Candidates {
				if run.Candidates[i].Key == args.CandidateKey {
					found = &run.Candidates[i]
					break
				}
			}
			if found == nil {
				return actool.Errorf("candidate not found in run"), nil
			}
			if !args.Confirm {
				return qrtJSON(map[string]any{
					"preview": true, "intent": found.Intent, "asset_ids": found.AssetIDs,
					"priority": found.Priority, "message": "set confirm=true to create this planner intent",
				})
			}
			if e.IntentSink == nil {
				return actool.Errorf("QRT intent creation is not available"), nil
			}
			assets := found.AssetIDs
			if len(args.AssetIDs) > 0 {
				assets = args.AssetIDs
			}
			priority := found.Priority
			if args.Priority > 0 {
				priority = args.Priority
			}
			id, err := e.IntentSink.Create(ctx, taskID, found.Intent, assets, args.ParentIDs, priority)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return qrtJSON(map[string]any{"intent_id": id, "summary": found.Intent, "priority": priority})
		})
}

func (e *Engine) toolHalflife() actool.CoreTool {
	return qrtTool("qaiqrt_halflife",
		"Compute the QUARTEX-QDT crypto decryption twin: per-primitive half-life, configurable CRQC scenarios, migration deadlines, retention-aware risk and NIST remediation mapping.",
		qrtSchema(map[string]any{
			"task_id":                 qrtInt("task id; defaults to the current run context"),
			"graph_id":                qrtInt("QRT graph id"),
			"qrt_run_id":              qrtInt("optional QRT optimization run id"),
			"horizons":                map[string]any{"type": "array", "description": "CRQC scenario years and confidence weights", "items": map[string]any{"type": "object"}},
			"default_retention_years": map[string]any{"type": "number", "description": "default data retention in years"},
			"retention":               map[string]any{"type": "object", "description": "retention in years by rule id or asset id"},
			"now_year":                qrtInt("reference year; defaults to current year"),
			"budget_months":           map[string]any{"type": "number", "description": "migration budget lead time in months"},
		}, "task_id", "graph_id"), false,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args QDTInput
			var ids struct {
				TaskID   int64 `json:"task_id"`
				GraphID  int64 `json:"graph_id"`
				QRTRunID int64 `json:"qrt_run_id"`
			}
			if err := json.Unmarshal(in, &ids); err != nil || ids.GraphID <= 0 {
				return actool.Errorf("graph_id is required"), nil
			}
			taskID := taskIDFrom(ctx, ids.TaskID)
			g, err := e.graph(taskID, ids.GraphID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var run *RunResult
			if ids.QRTRunID > 0 {
				run, err = e.run(taskID, ids.QRTRunID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			q := ComputeQDT(g, run, args)
			q.TaskID = taskID
			if e.Store != nil {
				qid, err := e.Store.SaveQDT(q)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				q.ID = qid
			}
			return qrtJSON(map[string]any{
				"qdt_run_id": q.ID, "task_id": q.TaskID, "graph_id": q.GraphID,
				"qrt_run_id": q.QRTRunID, "summary": q.Summary,
				"entries": q.Entries, "warning": q.Warning,
			})
		})
}

func (e *Engine) toolCBOM() actool.CoreTool {
	return qrtTool("qaiqrt_cbom",
		"Export a CycloneDX 1.6-compatible Cryptographic Bill of Materials (CBOM) from a QRT graph, with algorithm/protocol assets, crypto material, evidence occurrences, NIST mapping and optional QER exposure annotations.",
		qrtSchema(map[string]any{
			"task_id":    qrtInt("task id; defaults to the current run context"),
			"graph_id":   qrtInt("QRT graph id"),
			"qrt_run_id": qrtInt("optional QRT run id"),
			"qdt_run_id": qrtInt("optional QDT run id"),
		}, "task_id", "graph_id"), true,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID   int64 `json:"task_id"`
				GraphID  int64 `json:"graph_id"`
				QRTRunID int64 `json:"qrt_run_id"`
				QDTRunID int64 `json:"qdt_run_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil || args.GraphID <= 0 {
				return actool.Errorf("graph_id is required"), nil
			}
			taskID := taskIDFrom(ctx, args.TaskID)
			g, err := e.graph(taskID, args.GraphID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var run *RunResult
			if args.QRTRunID > 0 {
				run, err = e.run(taskID, args.QRTRunID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			var qdt *QDTRun
			if args.QDTRunID > 0 && e.Store != nil {
				qdt, err = e.Store.LoadQDT(args.QDTRunID, taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			b, err := json.Marshal(BuildCBOM(g, run, qdt))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(string(b)), nil
		})
}

func (e *Engine) toolDynamic() actool.CoreTool {
	return qrtTool("qaiqrt_dynamic",
		"Build a dynamic, multi-period migration schedule from a QRT graph using a time-indexed QUBO with per-period budgets, risk growth and precedence constraints. Returns the schedule plus a Markdown plan.",
		qrtSchema(map[string]any{
			"task_id":           qrtInt("task id; defaults to the current run context"),
			"graph_id":          qrtInt("QRT graph id"),
			"qrt_run_id":        qrtInt("optional QRT run id to reuse its candidates"),
			"qdt_run_id":        qrtInt("optional QDT run id for migration wave hints"),
			"periods":           qrtInt("number of rolling periods (default 4, max 12)"),
			"period_label":      qrtStr("label for each period, e.g. quarter or year"),
			"budget_per_period": qrtNum("soft migration cost budget per period"),
			"risk_growth":       qrtNum("risk growth per delayed period (default 0.12)"),
			"discount":          qrtNum("discount applied to later benefits (default 0)"),
			"penalty":           qrtNum("QUBO constraint penalty (default 12)"),
			"max_candidates":    qrtInt("maximum graph candidates when no QRT run is supplied"),
			"vendor":            qrtStr("optional QAI vendor override"),
			"backend":           qrtStr("optional QAI backend override"),
			"shots":             qrtInt("sampling shots"),
			"precedence":        qrtStr("JSON object mapping candidate key to candidate keys that must migrate earlier"),
		}, "task_id", "graph_id"), false,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID          int64           `json:"task_id"`
				GraphID         int64           `json:"graph_id"`
				QRTRunID        int64           `json:"qrt_run_id"`
				QDTRunID        int64           `json:"qdt_run_id"`
				Periods         int             `json:"periods"`
				PeriodLabel     string          `json:"period_label"`
				BudgetPerPeriod float64         `json:"budget_per_period"`
				RiskGrowth      float64         `json:"risk_growth"`
				Discount        float64         `json:"discount"`
				Penalty         float64         `json:"penalty"`
				MaxCandidates   int             `json:"max_candidates"`
				Vendor          string          `json:"vendor"`
				Backend         string          `json:"backend"`
				Shots           int             `json:"shots"`
				Precedence      json.RawMessage `json:"precedence"`
			}
			if err := json.Unmarshal(in, &args); err != nil || args.GraphID <= 0 {
				return actool.Errorf("graph_id is required"), nil
			}
			taskID := taskIDFrom(ctx, args.TaskID)
			g, err := e.graph(taskID, args.GraphID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var run *RunResult
			if args.QRTRunID > 0 {
				run, err = e.run(taskID, args.QRTRunID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			var qdt *QDTRun
			if args.QDTRunID > 0 && e.Store != nil {
				qdt, err = e.Store.LoadQDT(args.QDTRunID, taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			opts := DynamicOptions{
				Periods: args.Periods, PeriodLabel: args.PeriodLabel,
				BudgetPerPeriod: args.BudgetPerPeriod, RiskGrowth: args.RiskGrowth,
				Discount: args.Discount, Penalty: args.Penalty, MaxCandidates: args.MaxCandidates,
				Vendor: args.Vendor, Backend: args.Backend, Shots: args.Shots,
			}
			if len(args.Precedence) > 0 {
				_ = json.Unmarshal(args.Precedence, &opts.Precedence)
			}
			res, err := e.OptimizeDynamic(ctx, g, run, qdt, opts)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, err := json.Marshal(map[string]any{
				"run": res, "report": DynamicMarkdown(res),
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(string(b)), nil
		})
}

type ToolMeta struct {
	Name   string         `json:"name"`
	Desc   string         `json:"description"`
	Schema map[string]any `json:"schema"`
}

func ToolMetas() []ToolMeta {
	tools := (&Engine{}).Tools()
	out := make([]ToolMeta, 0, len(tools))
	for _, t := range tools {
		out = append(out, ToolMeta{Name: t.Name(), Desc: t.Description(), Schema: t.InputSchema()})
	}
	return out
}
