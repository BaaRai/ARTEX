package qai

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type memStore struct {
	providers []ProviderConfig
	jobs      []Job
}

func (m *memStore) ListQAIProviders() ([]ProviderConfig, error) {
	return append([]ProviderConfig(nil), m.providers...), nil
}
func (m *memStore) CreateQAIJob(j *Job) error {
	j.ID = int64(len(m.jobs) + 1)
	m.jobs = append(m.jobs, *j)
	return nil
}
func (m *memStore) UpdateQAIJob(j *Job) error {
	for i := range m.jobs {
		if m.jobs[i].ID == j.ID {
			m.jobs[i] = *j
			return nil
		}
	}
	return fmt.Errorf("job %d not found", j.ID)
}
func (m *memStore) ListQAIJobs(limit int) ([]Job, error) {
	if limit <= 0 || limit > len(m.jobs) {
		limit = len(m.jobs)
	}
	out := append([]Job(nil), m.jobs...)
	for i, j := range out {
		if j.ID > 0 && int(j.ID) <= len(m.jobs) {
			out[i] = m.jobs[j.ID-1]
		}
	}
	return out[:limit], nil
}
func (m *memStore) GetQAIJob(id int64) (*Job, error) {
	if id > 0 && int(id) <= len(m.jobs) {
		j := m.jobs[id-1]
		return &j, nil
	}
	return nil, fmt.Errorf("job %d not found", id)
}

func TestVendorCatalogue(t *testing.T) {
	vendors := Vendors()
	if len(vendors) < 20 {
		t.Fatalf("catalogue has only %d vendors", len(vendors))
	}
	seen := map[VendorID]bool{}
	for _, v := range vendors {
		if seen[v.ID] {
			t.Fatalf("duplicate vendor %s", v.ID)
		}
		seen[v.ID] = true
		if len(v.Capabilities) == 0 {
			t.Errorf("vendor %s has no capabilities", v.ID)
		}
		if _, ok := protocols[v.ID]; !ok {
			t.Errorf("vendor %s has no adapter protocol", v.ID)
		}
		if got, ok := VendorByID(v.ID); !ok || got.Name != v.Name {
			t.Errorf("VendorByID(%s) mismatch", v.ID)
		}
	}
	for raw, want := range map[string]VendorID{
		"IBM-Quantum": "ibm-quantum", "qiskit": "ibm-quantum", "AWS": "aws-braket",
		"leap": "dwave", "CUDAq": "nvidia-quantum", "not-a-vendor": "not-a-vendor",
	} {
		got, _ := ParseVendor(raw)
		if got != want {
			t.Errorf("ParseVendor(%q) = %q, want %q", raw, got, want)
		}
	}
	if _, err := ValidateVendorID("unknown"); err == nil {
		t.Fatal("ValidateVendorID accepted an unknown vendor")
	}
}

func TestProviderConfigValidationAndEnv(t *testing.T) {
	c := ProviderConfig{Name: "local", Vendor: "qiskit-aer", BaseURL: "http://127.0.0.1:9000"}
	if err := c.Validate(); err != nil {
		t.Fatalf("keyless simulator rejected: %v", err)
	}
	c.BaseURL = ""
	if err := c.Validate(); err == nil {
		t.Fatal("empty base URL accepted")
	}
	c = ProviderConfig{Name: "ibm", Vendor: "ibm-quantum", BaseURL: "https://api.example.com"}
	if err := c.Validate(); err == nil {
		t.Fatal("missing bearer credential accepted")
	}
	c.APIKey = "abcdefgh1234"
	if err := c.Validate(); err != nil {
		t.Fatalf("valid bearer config rejected: %v", err)
	}
	if hint := Hint(c.APIKey); hint == c.APIKey || !strings.Contains(hint, "…") {
		t.Fatalf("Hint leaked or mangled credential: %q", hint)
	}

	t.Setenv("ARTEX_QAI_PROVIDERS", "")
	t.Setenv("ARTEX_QAI_VENDOR", "ibm")
	t.Setenv("ARTEX_QAI_NAME", "env ibm")
	t.Setenv("ARTEX_QAI_API_KEY", "tok")
	got, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if len(got) != 1 || got[0].Vendor != "ibm-quantum" || got[0].Name != "env ibm" {
		t.Fatalf("unexpected env providers: %+v", got)
	}
}

func TestJobParsing(t *testing.T) {
	if k, err := ParseJobKind(" QUBO "); err != nil || k != JobQUBO {
		t.Fatalf("ParseJobKind = %q, %v", k, err)
	}
	if _, err := ParseJobKind("teleport"); err == nil {
		t.Fatal("unknown job kind accepted")
	}
	if s, err := ParseJobState("Completed"); err != nil || s != StateCompleted || !s.Terminal() {
		t.Fatalf("ParseJobState = %q, %v", s, err)
	}
	r := Result{State: StateCompleted, Counts: map[string]int{"0": 7}}
	if got := UnmarshalResult(MarshalResult(r)); got.State != StateCompleted || got.Counts["0"] != 7 {
		t.Fatalf("result round trip failed: %+v", got)
	}
}

func TestAdapterSubmitPollNormalization(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/jobs":
			_, _ = w.Write([]byte(`{"id":"ext-42"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/jobs/ext-42":
			_, _ = w.Write([]byte(`{"status":"COMPLETED","counts":{"00":60,"11":40},"text":"done"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := ProviderConfig{Name: "test", Vendor: "custom", BaseURL: srv.URL, APIKey: "secret"}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewAdapter("custom")
	if err != nil {
		t.Fatal(err)
	}
	job, syncResult, err := adapter.Submit(context.Background(), client, cfg, Request{Kind: JobCircuit, Program: "OPENQASM 3;", Shots: 10})
	if err != nil || syncResult != nil || job.ExternalID != "ext-42" {
		t.Fatalf("Submit = %+v, %+v, %v", job, syncResult, err)
	}
	if gotAuth != "Bearer secret" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	res, err := adapter.Poll(context.Background(), client, cfg, job)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateCompleted || res.Text != "done" || res.Counts["11"] != 40 {
		t.Fatalf("normalized result = %+v", res)
	}
}

func TestResultFromOpenAIStyle(t *testing.T) {
	res := resultFrom(map[string]any{
		"choices": []any{map[string]any{"message": map[string]any{"content": "quantum answer"}}},
	})
	if res.Text != "quantum answer" || res.State != StateCompleted {
		t.Fatalf("OpenAI-style result = %+v", res)
	}
}

func TestEngineSelectionAndJobPersistence(t *testing.T) {
	store := &memStore{providers: []ProviderConfig{
		{ID: 1, Name: "annealer", Vendor: "dwave", BaseURL: "https://dwave.example", APIKey: "k", Options: map[string]string{}, Enabled: true, Priority: 10},
		{ID: 2, Name: "gate", Vendor: "ionq", BaseURL: "https://ionq.example", APIKey: "k", Options: map[string]string{}, Enabled: true, Priority: 5},
	}}
	e := NewEngine(store)
	if err := e.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg, _, _, err := e.Select("", CapAnnealing)
	if err != nil || cfg.Name != "annealer" {
		t.Fatalf("capability selection = %+v, %v", cfg, err)
	}
	if _, _, _, err := e.Select("ionq", CapAnnealing); err == nil {
		t.Fatal("IonQ was selected for annealing")
	}
	redacted := e.Providers()
	for _, p := range redacted {
		if p.APIKey != "" {
			t.Fatalf("Providers leaked credential for %s", p.Name)
		}
	}
	j := &Job{Vendor: "dwave", Kind: JobQUBO, State: StateQueued, Request: []byte(`{}`)}
	if err := e.saveJob(j); err != nil || j.ID <= 0 {
		t.Fatalf("saveJob = %+v, %v", j, err)
	}
	got, err := e.GetJob(j.ID)
	if err != nil || got.State != StateQueued {
		t.Fatalf("GetJob = %+v, %v", got, err)
	}
}

func TestPQCAnalysis(t *testing.T) {
	summary := SummarizePQC("TLS_RSA_WITH_AES_128_CBC_SHA, ECDSA p-256, MD5")
	if len(summary.Issues) < 3 || summary.Counts["critical"] == 0 {
		t.Fatalf("PQC summary = %+v", summary)
	}
	if len(PQCChecklist()) < 5 {
		t.Fatal("PQC checklist too short")
	}
}

func TestToolMetadata(t *testing.T) {
	metas := ToolMetas()
	want := map[string]bool{"qai_vendors": false, "qai_pqc_assess": false, "qai_optimize": false, "qai_circuit": false, "qai_qrng": false, "qai_infer": false}
	for _, m := range metas {
		if _, ok := want[m.Name]; !ok {
			t.Fatalf("unexpected tool %s", m.Name)
		}
		want[m.Name] = true
		if m.Desc == "" || len(m.Schema) == 0 {
			t.Errorf("tool %s has no description/schema", m.Name)
		}
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("missing tool %s", name)
		}
	}
}

func TestClientStatusParsing(t *testing.T) {
	if got := ParseStatus(fmt.Errorf("status 429: slow down")); got != 429 {
		t.Fatalf("ParseStatus = %d", got)
	}
	if got := ParseStatus(fmt.Errorf("transport: boom")); got != 0 {
		t.Fatalf("ParseStatus = %d", got)
	}
}
