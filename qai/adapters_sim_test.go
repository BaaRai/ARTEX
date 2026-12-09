package qai

import (
	"context"
	"strings"
	"testing"
)

func TestBuildVendorPayloads(t *testing.T) {
	cfg := ProviderConfig{
		Name:    "test-provider",
		Project: "proj-1",
		Backend: "sim_backend",
		Options: map[string]string{
			"instance":    "ibm-q/open/main",
			"s3_bucket":   "amazon-braket-test",
			"provider_id": "ionq",
		},
	}
	circuitReq := Request{Kind: JobCircuit, Program: defaultBellQASM3, Shots: 200}
	quboReq := Request{Kind: JobQUBO, Program: `{"Q":{"0,0":-5,"0,1":12},"variables":2}`, Shots: 150}

	ibm := BuildVendorPayload("ibm-quantum", cfg, circuitReq)
	if ibm["program_id"] != "sampler" || ibm["instance"] != "ibm-q/open/main" {
		t.Fatalf("unexpected ibm payload: %+v", ibm)
	}
	if _, ok := ibm["params"].(map[string]any)["pubs"]; !ok {
		t.Fatalf("ibm payload missing pubs: %+v", ibm)
	}

	aws := BuildVendorPayload("aws-braket", cfg, circuitReq)
	if !strings.Contains(aws["action"].(string), "braket.ir.openqasm.program") {
		t.Fatalf("aws payload missing braket action: %+v", aws)
	}

	az := BuildVendorPayload("azure-quantum", cfg, circuitReq)
	if az["inputDataFormat"] != "qasm.v3" || az["providerId"] != "ionq" {
		t.Fatalf("azure payload mismatch: %+v", az)
	}

	dw := BuildVendorPayload("dwave", cfg, quboReq)
	data, _ := dw["data"].(map[string]any)
	if dw["type"] != "qubo" || data["format"] != "qp" {
		t.Fatalf("dwave payload mismatch: %+v", dw)
	}

	ionq := BuildVendorPayload("ionq", cfg, circuitReq)
	if inp, _ := ionq["input"].(map[string]any); inp["format"] != "qasm3" {
		t.Fatalf("ionq payload mismatch: %+v", ionq)
	}

	ggl := BuildVendorPayload("google-quantum", cfg, circuitReq)
	if _, ok := ggl["run_context"]; !ok {
		t.Fatalf("google payload missing run_context: %+v", ggl)
	}

	rig := BuildVendorPayload("rigetti", cfg, circuitReq)
	if rig["quantum_processor_id"] != "sim_backend" {
		t.Fatalf("rigetti payload mismatch: %+v", rig)
	}

	qt := BuildVendorPayload("quantinuum", cfg, circuitReq)
	if qt["machine"] != "sim_backend" || qt["count"] != 200 {
		t.Fatalf("quantinuum payload mismatch: %+v", qt)
	}

	fj := BuildVendorPayload("fujitsu", cfg, quboReq)
	if fj["number_of_runs"] != 150 {
		t.Fatalf("fujitsu payload mismatch: %+v", fj)
	}

	cust := BuildVendorPayload("custom", cfg, circuitReq)
	if cust["kind"] != "circuit" {
		t.Fatalf("custom payload mismatch: %+v", cust)
	}
}

func TestLocalSimulatorBellAndQUBO(t *testing.T) {
	cfg := ProviderConfig{Name: "Local Aer", Vendor: "qiskit-aer", BaseURL: "local://in-process", Enabled: true}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("local://in-process validation failed: %v", err)
	}

	job, res, err := RunLocalSimulator(cfg, Request{Kind: JobCircuit, Program: defaultBellQASM3, Shots: 200})
	if err != nil {
		t.Fatalf("RunLocalSimulator(circuit): %v", err)
	}
	if job.State != StateCompleted || res.State != StateCompleted {
		t.Fatalf("unexpected states: job=%s res=%s", job.State, res.State)
	}
	total := 0
	for k, c := range res.Counts {
		if k != "00" && k != "11" {
			t.Fatalf("Bell state produced unexpected bitstring %q (counts=%v)", k, res.Counts)
		}
		total += c
	}
	if total != 200 {
		t.Fatalf("total counts = %d, want 200", total)
	}

	_, qres, err := RunLocalSimulator(cfg, Request{
		Kind:    JobQUBO,
		Program: `{"Q":{"0,0":-5,"1,1":-4,"2,2":-4,"0,1":20,"0,2":20},"variables":3}`,
		Shots:   100,
	})
	if err != nil {
		t.Fatalf("RunLocalSimulator(qubo): %v", err)
	}
	if qres.Values["bitstring"] != "011" {
		t.Fatalf("expected optimal QUBO bitstring 011, got %v", qres.Values["bitstring"])
	}

	rnd, err := LocalRandom(32)
	if err != nil || len(rnd) != 32 {
		t.Fatalf("LocalRandom failed: len=%d err=%v", len(rnd), err)
	}
}

func TestNormalizeCountsProbabilityHistogram(t *testing.T) {
	res := resultFrom(map[string]any{
		"status":    "completed",
		"histogram": map[string]any{"00": 0.5, "11": 0.5},
	})
	if res.Counts["00"] != 500 || res.Counts["11"] != 500 {
		t.Fatalf("expected scaled histogram counts, got %+v", res.Counts)
	}
}

func TestSDKCatalogAndTestPresets(t *testing.T) {
	sdks := SDKCatalog()
	if len(sdks) < 8 {
		t.Fatalf("expected at least 8 SDK entries, got %d", len(sdks))
	}
	presets := TestPresets()
	wantIDs := []string{"pqc", "ml-kem", "ml-dsa", "hybrid", "x25519mlkem768", "hndl"}
	if len(presets) != len(wantIDs) {
		t.Fatalf("got %d presets, want %d", len(presets), len(wantIDs))
	}
	for _, id := range wantIDs {
		out, err := RunTestPreset(context.Background(), id, nil)
		if err != nil {
			t.Fatalf("RunTestPreset(%s): %v", id, err)
		}
		if !out.Passed || len(out.PQC.Issues) == 0 || out.CircuitResult == nil {
			t.Fatalf("preset %s failed: %+v", id, out)
		}
	}
}
