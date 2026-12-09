package qaiqrt

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/qai"
)

func TestSolveQUBOSimulatedAnnealingFindsGlobalMinimum(t *testing.T) {
	// Variable 0 looks best greedily (-5), but choosing 0+1 or 0+2 incurs +20
	// penalty, whereas choosing {1, 2} gives (-4) + (-4) = -8 (global minimum).
	q := map[string]float64{
		"0,0": -5,
		"1,1": -4,
		"2,2": -4,
		"0,1": 20,
		"0,2": 20,
	}
	bits, energy := SolveQUBOSimulatedAnnealing(q, 3, SAOptions{Seed: 7})
	if len(bits) != 3 {
		t.Fatalf("len(bits) = %d", len(bits))
	}
	if bits[0] != 0 || bits[1] != 1 || bits[2] != 1 {
		t.Fatalf("bits = %v, want [0 1 1] (energy=%v)", bits, energy)
	}
	if energy != -8 {
		t.Fatalf("energy = %v, want -8", energy)
	}
}

func TestOptimizeModeSAUsesSimulatedAnnealing(t *testing.T) {
	g := BuildGraph(4, []Observation{
		{
			Kind:     ObservationTLS,
			Text:     "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256; TLS 1.2",
			AssetIDs: []int64{10},
		},
		{
			Kind:     ObservationJWT,
			Text:     `{"alg":"RS256","typ":"JWT"}`,
			AssetIDs: []int64{20},
		},
	}, nil)
	e := New(nil, nil)
	run, err := e.Optimize(context.Background(), g, OptimizeOptions{
		Mode:   "sa",
		Budget: 2,
	})
	if err != nil {
		t.Fatalf("Optimize(sa): %v", err)
	}
	if run.Solver != "local-sa-qubo" || run.Backend != "simulated-annealing" {
		t.Fatalf("unexpected solver/backend: %q / %q", run.Solver, run.Backend)
	}
	if len(run.Selected) == 0 || len(run.Selected) > 2 {
		t.Fatalf("selected = %v", run.Selected)
	}
	if _, ok := run.Score["qubo_energy"]; !ok {
		t.Fatalf("expected qubo_energy in score: %+v", run.Score)
	}
}

func TestOptimizeDynamicModeSARespectsPrecedence(t *testing.T) {
	g := BuildGraph(15, []Observation{
		{Kind: ObservationTLS, Text: "TLS_RSA_WITH_AES_128_CBC_SHA", AssetIDs: []int64{1}},
		{Kind: ObservationJWT, Text: `{"alg":"RS256","typ":"JWT"}`, AssetIDs: []int64{2}},
	}, nil)
	cands := BuildCandidates(g, 10)
	if len(cands) < 2 {
		t.Fatalf("expected at least 2 candidates, got %d", len(cands))
	}
	e := New(nil, nil)
	run, err := e.OptimizeDynamic(context.Background(), g, &RunResult{Candidates: cands}, nil, DynamicOptions{
		Mode:            "sa",
		Periods:         3,
		BudgetPerPeriod: 30,
		Precedence:      map[string][]string{cands[0].Key: {cands[1].Key}},
	})
	if err != nil {
		t.Fatalf("OptimizeDynamic(sa): %v", err)
	}
	if run.Solver != "local-sa-dynamic" || run.Backend != "simulated-annealing" {
		t.Fatalf("unexpected solver/backend: %q / %q", run.Solver, run.Backend)
	}
	p0, ok0 := planPeriodByKey(DynamicPlan{Periods: run.Periods}, cands[0].Key)
	p1, ok1 := planPeriodByKey(DynamicPlan{Periods: run.Periods}, cands[1].Key)
	if !ok0 || !ok1 || p1 > p0 {
		t.Fatalf("precedence violated: p0=%d (%v), p1=%d (%v)", p0, ok0, p1, ok1)
	}
	if _, ok := run.Score["qubo_energy"]; !ok {
		t.Fatalf("expected qubo_energy in score: %+v", run.Score)
	}
}

func TestBuildQAOAFromQUBOAndSimulateLocally(t *testing.T) {
	g := BuildGraph(21, []Observation{
		{Kind: ObservationTLS, Text: "TLS_RSA_WITH_AES_128_CBC_SHA", AssetIDs: []int64{1}},
		{Kind: ObservationJWT, Text: `{"alg":"RS256","typ":"JWT"}`, AssetIDs: []int64{1}},
	}, nil)
	cands := BuildCandidates(g, 4)
	qubo := BuildQUBO(cands, 12)
	prog := BuildQAOAFromQUBO(qubo, 0, 0)
	if !strings.Contains(prog, "OPENQASM 3.0") || !strings.Contains(prog, "rz(") || !strings.Contains(prog, "rx(") || !strings.Contains(prog, "cx q[") {
		t.Fatalf("expected QUBO-encoded QAOA gates, got:\n%s", prog)
	}

	eng := qai.NewEngine(nil)
	if err := eng.SetProviders([]qai.ProviderConfig{{
		Name: "Local Aer", Vendor: "qiskit-aer", BaseURL: "local://in-process", Enabled: true, Active: true,
	}}); err != nil {
		t.Fatal(err)
	}
	qrt := New(eng, nil)
	run, err := qrt.Optimize(context.Background(), g, OptimizeOptions{Mode: "qaoa", Shots: 100})
	if err != nil {
		t.Fatalf("Optimize(qaoa): %v", err)
	}
	if run.Solver != "qai-qaoa" || len(run.Selected) == 0 {
		t.Fatalf("expected local simulator QAOA result, got solver=%q selected=%v warning=%q", run.Solver, run.Selected, run.Warning)
	}
}
