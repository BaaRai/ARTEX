package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/qaiqrt"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type qrtStoreAdapter struct{ pg *db.DB }

func (a qrtStoreAdapter) SaveGraph(g *qaiqrt.Graph) (int64, error) { return a.pg.SaveQRTGraph(g) }
func (a qrtStoreAdapter) LoadGraph(id, taskID int64) (*qaiqrt.Graph, error) {
	return a.pg.LoadQRTGraph(id, taskID)
}
func (a qrtStoreAdapter) ListGraphs(taskID int64) ([]qaiqrt.GraphSummary, error) {
	return a.pg.ListQRTGraphs(taskID)
}
func (a qrtStoreAdapter) SaveRun(r *qaiqrt.RunResult) (int64, error) { return a.pg.SaveQRTRun(r) }
func (a qrtStoreAdapter) LoadRun(id, taskID int64) (*qaiqrt.RunResult, error) {
	return a.pg.LoadQRTRun(id, taskID)
}
func (a qrtStoreAdapter) ListRuns(taskID int64) ([]qaiqrt.RunSummary, error) {
	return a.pg.ListQRTRuns(taskID)
}
func (a qrtStoreAdapter) SaveQDT(q *qaiqrt.QDTRun) (int64, error) { return a.pg.SaveQDT(q) }
func (a qrtStoreAdapter) LoadQDT(id, taskID int64) (*qaiqrt.QDTRun, error) {
	return a.pg.LoadQDT(id, taskID)
}
func (a qrtStoreAdapter) ListQDT(taskID int64) ([]qaiqrt.QDTSummary, error) {
	return a.pg.ListQDT(taskID)
}
func (a qrtStoreAdapter) SaveDynamicRun(r *qaiqrt.DynamicRun) (int64, error) {
	return a.pg.SaveDynamicRun(r)
}
func (a qrtStoreAdapter) LoadDynamicRun(id, taskID int64) (*qaiqrt.DynamicRun, error) {
	return a.pg.LoadDynamicRun(id, taskID)
}
func (a qrtStoreAdapter) ListDynamicRuns(taskID int64) ([]qaiqrt.DynamicSummary, error) {
	return a.pg.ListDynamicRuns(taskID)
}

type qrtGraphSinkAdapter struct{ s *Server }

func (a qrtGraphSinkAdapter) AddFact(ctx context.Context, taskID int64, node *qaiqrt.Node, assetIDs []int64) (int64, error) {
	return a.s.AddQRTFact(ctx, taskID, node, assetIDs)
}
func (a qrtGraphSinkAdapter) AddEdge(ctx context.Context, taskID int64, from, to int64, rel string) error {
	return a.s.AddQRTEdge(ctx, taskID, from, to, rel)
}

type qrtIntentSinkAdapter struct{ s *Server }

func (a qrtIntentSinkAdapter) Create(ctx context.Context, taskID int64, summary string, assetIDs, parentIDs []int64, priority int) (int64, error) {
	return a.s.CreateQRTIntent(ctx, taskID, summary, assetIDs, parentIDs, priority)
}

func (s *Server) initQRT() {
	s.qrt = qaiqrt.New(s.qai, qrtStoreAdapter{pg: s.m.pg})
	s.qrt.GraphSink = qrtGraphSinkAdapter{s: s}
	s.qrt.IntentSink = qrtIntentSinkAdapter{s: s}
}

func (s *Server) qrtHostTools() []actool.CoreTool {
	if s.qrt == nil {
		return nil
	}
	out := make([]actool.CoreTool, 0, 4)
	for _, t := range s.qrt.Tools() {
		base := t
		out = append(out, actool.Build(actool.Spec{
			Name: base.Name(), Description: base.Description(), Prompt: base.Prompt(),
			Schema:     base.InputSchema(),
			ReadOnly:   func(in json.RawMessage) bool { return base.IsReadOnly(in) },
			Concurrent: func(in json.RawMessage) bool { return base.IsConcurrencySafe(in) },
			Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
				return base.CheckPermissions(ctx, in, pc)
			},
			Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
				ri := agent.RunInfoFrom(ctx)
				return base.Call(qaiqrt.WithTaskID(ctx, ri.TaskID), in, tc)
			},
		}))
	}
	return out
}

func (s *Server) qrtEngine(w http.ResponseWriter) *qaiqrt.Engine {
	if s.qrt == nil {
		writeErr(w, 503, "QUARTEX-QRT engine is not available")
		return nil
	}
	return s.qrt
}

func (s *Server) qrtExplorationID(taskID int64) (int64, error) {
	var id int64
	err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&id)
	return id, err
}

func (s *Server) AddQRTFact(_ context.Context, taskID int64, node *qaiqrt.Node, assetIDs []int64) (int64, error) {
	if node == nil {
		return 0, errors.New("qrt node is nil")
	}
	expID, err := s.qrtExplorationID(taskID)
	if err != nil {
		return 0, fmt.Errorf("task %d has no exploration: %w", taskID, err)
	}
	payload := map[string]any{}
	for k, v := range node.Payload {
		payload[k] = v
	}
	payload["summary"] = node.Label
	payload["qrt_key"] = node.Key
	payload["qrt_kind"] = node.Kind
	payload["qrt_score"] = node.Score
	priority := int(node.Score / 10)
	if priority > 10 {
		priority = 10
	}
	return s.m.pg.Exploration(expID).AddNode(db.KindFact, payload, priority, "qrt", "qaiqrt", assetIDs)
}

func (s *Server) AddQRTEdge(_ context.Context, taskID int64, from, to int64, rel string) error {
	expID, err := s.qrtExplorationID(taskID)
	if err != nil {
		return fmt.Errorf("task %d has no exploration: %w", taskID, err)
	}
	return s.m.pg.Exploration(expID).Link(from, rel, to)
}

func (s *Server) CreateQRTIntent(_ context.Context, taskID int64, summary string, assetIDs, parentIDs []int64, priority int) (int64, error) {
	if taskID <= 0 {
		return 0, errors.New("task_id is required")
	}
	expID, err := s.qrtExplorationID(taskID)
	if err != nil {
		return 0, fmt.Errorf("task %d has no exploration: %w", taskID, err)
	}
	store := s.m.pg.Exploration(expID)
	for _, pid := range parentIDs {
		n, err := store.GetNodeWithSources(pid)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d does not exist in this task", pid)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d is a %q node; intents can only anchor on fact/finding nodes", pid, n.Kind)
		}
	}
	if len(assetIDs) > 0 {
		hits, err := s.m.pg.Assets().CheckAssetsIntercept(taskID, assetIDs)
		if err != nil {
			return 0, fmt.Errorf("asset interception check failed: %w", err)
		}
		if len(hits) > 0 {
			var b string
			for _, h := range hits {
				b += "\n - " + h.Describe()
			}
			return 0, errors.New("assets failed the test-scope check:" + b)
		}
	}
	if priority <= 0 {
		priority = 5
	}
	payload := map[string]any{"summary": summary, "qrt": true}
	if len(assetIDs) > 0 {
		payload["asset_ids"] = assetIDs
	}
	id, err := store.AddIntent(payload, priority, assetIDs, "qaiqrt")
	if err != nil {
		return 0, err
	}
	for _, parent := range parentIDs {
		_ = store.Link(parent, db.RelDerivedFrom, id)
	}
	if len(parentIDs) == 0 {
		if origin, _ := store.OriginFactID(); origin > 0 {
			_ = store.Link(origin, db.RelDerivedFrom, id)
		}
	}
	if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
		s.engine.Resume(t)
	}
	return id, nil
}

func (s *Server) pgQRTListGraphs(w http.ResponseWriter, r *http.Request) {
	e := s.qrtEngine(w)
	if e == nil {
		return
	}
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task"), 10, 64)
	rows, err := s.m.pg.ListQRTGraphs(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"graphs": rows})
}

func (s *Server) pgQRTBuild(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	var body struct {
		TaskID       int64                `json:"task_id"`
		Scope        []int64              `json:"scope_asset_ids"`
		Observations []qaiqrt.Observation `json:"observations"`
		Mirror       bool                 `json:"mirror"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if body.TaskID <= 0 || len(body.Observations) == 0 {
		writeErr(w, 400, "task_id and observations are required")
		return
	}
	g := qaiqrt.BuildGraph(body.TaskID, body.Observations, body.Scope)
	id, err := s.m.pg.SaveQRTGraph(g)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	g.ID = id
	if body.Mirror {
		if err := s.qrt.Mirror(r.Context(), g); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if _, err := s.m.pg.SaveQRTGraph(g); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"graph": g})
}

func (s *Server) pgQRTOptimize(w http.ResponseWriter, r *http.Request) {
	e := s.qrtEngine(w)
	if e == nil {
		return
	}
	var body struct {
		TaskID        int64  `json:"task_id"`
		GraphID       int64  `json:"graph_id"`
		Mode          string `json:"mode"`
		Vendor        string `json:"vendor"`
		Backend       string `json:"backend"`
		Shots         int    `json:"shots"`
		Budget        int    `json:"budget"`
		MaxCandidates int    `json:"max_candidates"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if body.TaskID <= 0 || body.GraphID <= 0 {
		writeErr(w, 400, "task_id and graph_id are required")
		return
	}
	g, err := s.m.pg.LoadQRTGraph(body.GraphID, body.TaskID)
	if err != nil || g == nil {
		writeErr(w, 404, "QRT graph not found")
		return
	}
	run, err := e.Optimize(r.Context(), g, qaiqrt.OptimizeOptions{
		Mode: body.Mode, Vendor: body.Vendor, Backend: body.Backend,
		Shots: body.Shots, Budget: body.Budget, MaxCandidates: body.MaxCandidates,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	id, err := s.m.pg.SaveQRTRun(run)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	run.ID = id
	writeJSON(w, 200, map[string]any{"run": run})
}

func (s *Server) pgQRTListRuns(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task"), 10, 64)
	rows, err := s.m.pg.ListQRTRuns(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": rows})
}

func qrtPathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func qrtRequestTask(r *http.Request) int64 {
	if raw := r.URL.Query().Get("task"); raw != "" {
		id, _ := strconv.ParseInt(raw, 10, 64)
		return id
	}
	return 0
}

func (s *Server) pgQRTGetRun(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid run id")
		return
	}
	run, err := s.m.pg.LoadQRTRun(id, qrtRequestTask(r))
	if err != nil || run == nil {
		writeErr(w, 404, "QRT run not found")
		return
	}
	writeJSON(w, 200, map[string]any{"run": run})
}

func (s *Server) pgQRTReport(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid run id")
		return
	}
	taskID := qrtRequestTask(r)
	run, err := s.m.pg.LoadQRTRun(id, taskID)
	if err != nil || run == nil {
		writeErr(w, 404, "QRT run not found")
		return
	}
	g, err := s.m.pg.LoadQRTGraph(run.GraphID, taskID)
	if err != nil || g == nil {
		writeErr(w, 404, "QRT graph not found")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(qaiqrt.MarkdownReport(g, run)))
}

func (s *Server) pgQDTList(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task"), 10, 64)
	rows, err := s.m.pg.ListQDT(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"qdt_runs": rows})
}

func (s *Server) pgQDTCompute(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	var body struct {
		qaiqrt.QDTInput
		TaskID   int64 `json:"task_id"`
		GraphID  int64 `json:"graph_id"`
		QRTRunID int64 `json:"qrt_run_id"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if body.TaskID <= 0 || body.GraphID <= 0 {
		writeErr(w, 400, "task_id and graph_id are required")
		return
	}
	g, err := s.m.pg.LoadQRTGraph(body.GraphID, body.TaskID)
	if err != nil || g == nil {
		writeErr(w, 404, "QRT graph not found")
		return
	}
	var run *qaiqrt.RunResult
	if body.QRTRunID > 0 {
		run, err = s.m.pg.LoadQRTRun(body.QRTRunID, body.TaskID)
		if err != nil || run == nil {
			writeErr(w, 404, "QRT run not found")
			return
		}
	}
	q := qaiqrt.ComputeQDT(g, run, body.QDTInput)
	q.TaskID = body.TaskID
	id, err := s.m.pg.SaveQDT(q)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	q.ID = id
	writeJSON(w, 200, map[string]any{"qdt_run": q})
}

func (s *Server) pgQDTGet(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid qdt run id")
		return
	}
	q, err := s.m.pg.LoadQDT(id, qrtRequestTask(r))
	if err != nil || q == nil {
		writeErr(w, 404, "QDT run not found")
		return
	}
	writeJSON(w, 200, map[string]any{"qdt_run": q})
}

func (s *Server) pgQDTReport(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid qdt run id")
		return
	}
	taskID := qrtRequestTask(r)
	q, err := s.m.pg.LoadQDT(id, taskID)
	if err != nil || q == nil {
		writeErr(w, 404, "QDT run not found")
		return
	}
	g, _ := s.m.pg.LoadQRTGraph(q.GraphID, taskID)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(qaiqrt.QDTMarkdown(q, g)))
}

func (s *Server) pgQRTCBOM(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid graph id")
		return
	}
	taskID := qrtRequestTask(r)
	g, err := s.m.pg.LoadQRTGraph(id, taskID)
	if err != nil || g == nil {
		writeErr(w, 404, "QRT graph not found")
		return
	}
	var run *qaiqrt.RunResult
	if raw := r.URL.Query().Get("run"); raw != "" {
		runID, _ := strconv.ParseInt(raw, 10, 64)
		run, err = s.m.pg.LoadQRTRun(runID, taskID)
		if err != nil || run == nil {
			writeErr(w, 404, "QRT run not found")
			return
		}
	}
	var qdt *qaiqrt.QDTRun
	if raw := r.URL.Query().Get("qdt"); raw != "" {
		qdtID, _ := strconv.ParseInt(raw, 10, 64)
		qdt, err = s.m.pg.LoadQDT(qdtID, taskID)
		if err != nil || qdt == nil {
			writeErr(w, 404, "QDT run not found")
			return
		}
	}
	b, err := json.MarshalIndent(qaiqrt.BuildCBOM(g, run, qdt), "", "  ")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(b)
}

func (s *Server) pgQRTIntent(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	var body struct {
		TaskID       int64   `json:"task_id"`
		RunID        int64   `json:"run_id"`
		CandidateKey string  `json:"candidate_key"`
		AssetIDs     []int64 `json:"asset_ids"`
		ParentIDs    []int64 `json:"parent_ids"`
		Priority     int     `json:"priority"`
		Confirm      bool    `json:"confirm"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if body.TaskID <= 0 || body.RunID <= 0 || body.CandidateKey == "" {
		writeErr(w, 400, "task_id, run_id and candidate_key are required")
		return
	}
	if !body.Confirm {
		writeErr(w, 400, "confirm=true is required to create a planner intent")
		return
	}
	run, err := s.m.pg.LoadQRTRun(body.RunID, body.TaskID)
	if err != nil || run == nil {
		writeErr(w, 404, "QRT run not found")
		return
	}
	var found *qaiqrt.Candidate
	for i := range run.Candidates {
		if run.Candidates[i].Key == body.CandidateKey {
			found = &run.Candidates[i]
			break
		}
	}
	if found == nil {
		writeErr(w, 404, "candidate not found")
		return
	}
	assets := found.AssetIDs
	if len(body.AssetIDs) > 0 {
		assets = body.AssetIDs
	}
	priority := found.Priority
	if body.Priority > 0 {
		priority = body.Priority
	}
	id, err := s.CreateQRTIntent(r.Context(), body.TaskID, found.Intent, assets, body.ParentIDs, priority)
	if err != nil {
		writeErr(w, 403, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"intent_id": id, "summary": found.Intent, "priority": priority})
}

func (s *Server) pgQRTDynamicList(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	runs, err := s.m.pg.ListDynamicRuns(qrtRequestTask(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"dynamic_runs": runs})
}

func (s *Server) pgQRTDynamicCreate(w http.ResponseWriter, r *http.Request) {
	engine := s.qrtEngine(w)
	if engine == nil {
		return
	}
	var req struct {
		GraphID         int64               `json:"graph_id"`
		QRTRunID        int64               `json:"qrt_run_id"`
		QDTRunID        int64               `json:"qdt_run_id"`
		Periods         int                 `json:"periods"`
		PeriodLabel     string              `json:"period_label"`
		BudgetPerPeriod float64             `json:"budget_per_period"`
		RiskGrowth      float64             `json:"risk_growth"`
		Discount        float64             `json:"discount"`
		Penalty         float64             `json:"penalty"`
		MaxCandidates   int                 `json:"max_candidates"`
		Mode            string              `json:"mode"`
		Vendor          string              `json:"vendor"`
		Backend         string              `json:"backend"`
		Shots           int                 `json:"shots"`
		Precedence      map[string][]string `json:"precedence"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.GraphID <= 0 {
		writeErr(w, 400, "graph_id is required")
		return
	}
	taskID := qrtRequestTask(r)
	g, err := s.m.pg.LoadQRTGraph(req.GraphID, taskID)
	if err != nil || g == nil {
		writeErr(w, 404, "QRT graph not found")
		return
	}
	var run *qaiqrt.RunResult
	if req.QRTRunID > 0 {
		run, err = s.m.pg.LoadQRTRun(req.QRTRunID, taskID)
		if err != nil || run == nil {
			writeErr(w, 404, "QRT run not found")
			return
		}
	}
	var qdt *qaiqrt.QDTRun
	if req.QDTRunID > 0 {
		qdt, err = s.m.pg.LoadQDT(req.QDTRunID, taskID)
		if err != nil || qdt == nil {
			writeErr(w, 404, "QDT run not found")
			return
		}
	}
	planned, err := engine.OptimizeDynamic(r.Context(), g, run, qdt, qaiqrt.DynamicOptions{
		Periods: req.Periods, PeriodLabel: req.PeriodLabel,
		BudgetPerPeriod: req.BudgetPerPeriod, RiskGrowth: req.RiskGrowth,
		Discount: req.Discount, Penalty: req.Penalty, MaxCandidates: req.MaxCandidates,
		Mode: req.Mode, Vendor: req.Vendor, Backend: req.Backend, Shots: req.Shots,
		Precedence: req.Precedence,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"dynamic_run": planned})
}

func (s *Server) pgQRTDynamicGet(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid dynamic run id")
		return
	}
	run, err := s.m.pg.LoadDynamicRun(id, qrtRequestTask(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "dynamic run not found")
		return
	}
	writeJSON(w, 200, map[string]any{"dynamic_run": run})
}

func (s *Server) pgQRTDynamicReport(w http.ResponseWriter, r *http.Request) {
	if s.qrtEngine(w) == nil {
		return
	}
	id, ok := qrtPathID(r)
	if !ok {
		writeErr(w, 400, "invalid dynamic run id")
		return
	}
	run, err := s.m.pg.LoadDynamicRun(id, qrtRequestTask(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "dynamic run not found")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(qaiqrt.DynamicMarkdown(run)))
}

func (s *Server) seedQRTTools() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "mainagent", "planner"})
	for _, meta := range qaiqrt.ToolMetas() {
		schema, _ := json.Marshal(meta.Schema)
		if err := pg.SeedTool(meta.Name, meta.Desc, schema, agents); err != nil {
			log.Printf("[qqrt] seed tool %s: %v", meta.Name, err)
		}
	}
}
