package qai

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeTLSPQCRealTLS13Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
		},
	}
	srv.StartTLS()
	defer srv.Close()

	res := ProbeTLSPQC(context.Background(), srv.Listener.Addr().String(), true)
	if !res.Reachable {
		t.Fatalf("expected reachable TLS server, got error=%q (%+v)", res.Error, res)
	}
	if res.TLSVersion != "TLS 1.3" {
		t.Fatalf("TLSVersion = %q, want TLS 1.3", res.TLSVersion)
	}
	if res.KeyExchangeGroup != "X25519MLKEM768" || !res.HybridPQC || !res.PostQuantumReady {
		t.Fatalf("expected X25519MLKEM768 hybrid PQC negotiation, got %+v", res)
	}
	if res.CertAlgorithm == "" {
		t.Fatalf("expected leaf cert algorithm, got %+v", res)
	}
}

func TestCloudVendorFixturesIBMBraketDWave(t *testing.T) {
	t.Run("ibm-quantum", func(t *testing.T) {
		var gotVersion string
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/runtime/jobs":
				gotVersion = r.Header.Get("IBM-API-Version")
				_ = json.NewDecoder(r.Body).Decode(&gotBody)
				_, _ = w.Write([]byte(`{"id":"ibm-job-1"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/runtime/jobs/ibm-job-1":
				_, _ = w.Write([]byte(`{"status":"COMPLETED","results":[{"data":{"meas":{"samples":["0x0","0x3","0x3"]}}}]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cfg := ProviderConfig{Name: "IBM", Vendor: "ibm-quantum", BaseURL: srv.URL, APIKey: "ibm-tok", Backend: "ibm_torino", Enabled: true}
		client, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		adapter, _ := NewAdapter("ibm-quantum")
		job, _, err := adapter.Submit(context.Background(), client, cfg, Request{Kind: JobCircuit, Program: defaultBellQASM3, Shots: 100})
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}
		if gotVersion != "2024-09-01" || gotBody["program_id"] != "sampler" {
			t.Fatalf("IBM headers/body mismatch: version=%q body=%+v", gotVersion, gotBody)
		}
		res, err := adapter.Poll(context.Background(), client, cfg, job)
		if err != nil {
			t.Fatalf("Poll: %v", err)
		}
		if res.Counts["00"] != 1 || res.Counts["11"] != 2 {
			t.Fatalf("unexpected IBM Sampler V2 counts: %+v", res.Counts)
		}
	})

	t.Run("aws-braket", func(t *testing.T) {
		var gotAuth string
		var gotBody map[string]any
		arn := "arn:aws:braket:us-east-1:123456:quantum-task/abc"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/quantumTasks":
				gotAuth = r.Header.Get("Authorization")
				_ = json.NewDecoder(r.Body).Decode(&gotBody)
				_, _ = w.Write([]byte(`{"quantumTaskArn":"` + arn + `"}`))
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/quantumTasks/"):
				_, _ = w.Write([]byte(`{"status":"COMPLETED","measurementProbabilities":{"00":0.4,"11":0.6}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cfg := ProviderConfig{
			Name:    "Braket",
			Vendor:  "aws-braket",
			BaseURL: srv.URL,
			Backend: "arn:aws:braket:::device/quantum-simulator/amazon/sv1",
			Options: map[string]string{"access_key_id": "AKIA", "secret_access_key": "SECRET", "s3_bucket": "braket-bucket"},
			Enabled: true,
		}
		client, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		adapter, _ := NewAdapter("aws-braket")
		job, _, err := adapter.Submit(context.Background(), client, cfg, Request{Kind: JobCircuit, Program: defaultBellQASM3, Shots: 100})
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}
		if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256") || job.ExternalID != arn || gotBody["outputS3Bucket"] != "braket-bucket" {
			t.Fatalf("Braket mismatch: auth=%q ext=%q body=%+v", gotAuth, job.ExternalID, gotBody)
		}
		res, err := adapter.Poll(context.Background(), client, cfg, job)
		if err != nil {
			t.Fatalf("Poll: %v", err)
		}
		if res.Counts["00"] != 400 || res.Counts["11"] != 600 {
			t.Fatalf("unexpected Braket measurementProbabilities: %+v", res.Counts)
		}
	})

	t.Run("dwave", func(t *testing.T) {
		var gotXAuth string
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/problems"):
				gotXAuth = r.Header.Get("X-Auth-Token")
				_ = json.NewDecoder(r.Body).Decode(&gotBody)
				_, _ = w.Write([]byte(`{"id":"dw-1"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/problems/dw-1":
				_, _ = w.Write([]byte(`{"status":"COMPLETED","answer":{"solutions":[[0,1,1],[1,0,0]],"energies":[-8.0,-5.0],"num_occurrences":[80,20]}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cfg := ProviderConfig{Name: "DWave", Vendor: "dwave", BaseURL: srv.URL, APIKey: "DEV-123", Backend: "Advantage_system6.4", Enabled: true}
		client, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		adapter, _ := NewAdapter("dwave")
		job, _, err := adapter.Submit(context.Background(), client, cfg, Request{Kind: JobQUBO, Program: `{"Q":{"0,0":-5,"1,1":-4,"2,2":-4,"0,1":20,"0,2":20},"variables":3}`, Shots: 100})
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}
		if gotXAuth != "DEV-123" || gotBody["type"] != "qubo" {
			t.Fatalf("D-Wave header/body mismatch: xauth=%q body=%+v", gotXAuth, gotBody)
		}
		res, err := adapter.Poll(context.Background(), client, cfg, job)
		if err != nil {
			t.Fatalf("Poll: %v", err)
		}
		if res.Counts["011"] != 80 || res.Counts["100"] != 20 || res.Values["bitstring"] != "011" {
			t.Fatalf("unexpected D-Wave parsed answer: %+v", res)
		}
	})
}

func TestSDKVenvPathOverride(t *testing.T) {
	customVenv := filepath.Join(t.TempDir(), "custom-qai-venv")
	t.Setenv("ARTEX_QAI_VENV", customVenv)
	statuses := DetectSDKStatus(context.Background())
	if len(statuses) == 0 || statuses[0].VenvPath != customVenv {
		t.Fatalf("expected VenvPath %q, got %+v", customVenv, statuses)
	}
	if _, err := os.Stat(customVenv); !os.IsNotExist(err) {
		t.Fatalf("DetectSDKStatus should not eagerly create venv before InstallSDK")
	}
}
