package qaiqrt

import (
	"strings"
	"testing"
)

func TestBuildGraphFromCapturedEvidence(t *testing.T) {
	g := BuildGraph(7, []Observation{
		{
			Kind:       ObservationTLS,
			Text:       "TLS_RSA_WITH_AES_128_CBC_SHA; TLS 1.2",
			Target:     "example.test:443",
			Source:     "tls-scan",
			TrafficIDs: []string{"traffic-1"},
			Public:     true,
			LongLived:  true,
		},
		{
			Kind:   ObservationJWT,
			Text:   `{"alg":"RS256","typ":"JWT"}`,
			Source: "captured jwt",
		},
	}, nil)
	if g.TaskID != 7 {
		t.Fatalf("task id = %d", g.TaskID)
	}
	if g.Summary.Algorithms < 3 {
		t.Fatalf("expected at least 3 algorithm nodes, got %d (%+v)", g.Summary.Algorithms, g.Summary)
	}
	if g.Summary.Critical == 0 {
		t.Fatalf("expected a critical algorithm node: %+v", g.Summary)
	}
	if len(g.Edges) == 0 {
		t.Fatal("expected graph edges")
	}
	var found bool
	for _, e := range g.Edges {
		if e.Rel == RelUses {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a uses edge")
	}
}

func TestBuildCandidatesAndQUBO(t *testing.T) {
	g := BuildGraph(1, []Observation{{
		Kind:      ObservationCertificate,
		Text:      "Signature Algorithm: sha256WithRSAEncryption\nPublic-Key: (2048 bit)",
		AssetIDs:  []int64{11},
		LongLived: true,
	}}, []int64{11})
	cands := BuildCandidates(g, 10)
	if len(cands) == 0 {
		t.Fatal("expected candidates")
	}
	q := BuildQUBO(cands, 12)
	Q, ok := q["Q"].(map[string]float64)
	if !ok {
		t.Fatalf("Q has type %T", q["Q"])
	}
	if _, ok := Q["0,0"]; !ok {
		t.Fatalf("missing diagonal term: %+v", Q)
	}
	if Q["0,0"] >= 0 {
		t.Fatalf("expected negative diagonal for beneficial migration, got %v", Q["0,0"])
	}
}

func TestOptimizeFallsBackToLocalSolver(t *testing.T) {
	g := BuildGraph(3, []Observation{{
		Kind:   ObservationTLS,
		Text:   "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		Target: "api.test",
		Public: true,
	}}, nil)
	e := New(nil, nil)
	run, err := e.Optimize(t.Context(), g, OptimizeOptions{Mode: "qubo", MaxCandidates: 5})
	if err != nil {
		t.Fatal(err)
	}
	if run.Solver != "local-greedy-qubo" {
		t.Fatalf("solver = %q", run.Solver)
	}
	if len(run.Selected) == 0 {
		t.Fatal("expected at least one selected candidate")
	}
	if run.Warning == "" {
		t.Fatal("expected fallback warning")
	}
}

func TestMarkdownReportIncludesNISTAndEvidence(t *testing.T) {
	g := BuildGraph(9, []Observation{{
		Kind:       ObservationConfig,
		Text:       "ssl_protocols TLSv1.2\nssl_ciphers TLS_RSA_WITH_AES_128_CBC_SHA",
		TrafficIDs: []string{"capture-42"},
	}}, nil)
	e := New(nil, nil)
	run, err := e.Optimize(t.Context(), g, OptimizeOptions{Mode: "qubo"})
	if err != nil {
		t.Fatal(err)
	}
	md := MarkdownReport(g, run)
	for _, want := range []string{"# QUARTEX-QRT Crypto Migration Report", "NIST", "Evidence ledger", "capture-42"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q:\n%s", want, md)
		}
	}
}

func TestBuildQAOA(t *testing.T) {
	prog := BuildQAOA(4, 0)
	if !strings.Contains(prog, "OPENQASM 3.0") || !strings.Contains(prog, "qubit[4] q") {
		t.Fatalf("unexpected program:\n%s", prog)
	}
}
