package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The intel panel is one GET; these tests pin the shape and the degradation
// rules (missing pack → available=false, missing audit trail → empty lists,
// 503 without a database).

func newIntelServer(t *testing.T) (*Server, *Manager) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no engine starts in tests
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	return s, m
}

func intelDo(t *testing.T, s *Server, m *Manager) (int, intelOverview, string) {
	t.Helper()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/intel/overview", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var out intelOverview
	if rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode overview: %v", err)
		}
	}
	return rec.Code, out, rec.Body.String()
}

func TestIntelOverviewShape(t *testing.T) {
	s, m := newIntelServer(t)

	// A hints pack in the manager's data dir + an audit trail beside it.
	scripts := filepath.Join(m.dir, "scripts")
	if err := os.MkdirAll(scripts, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := `{"generated_at":"` + freshToday() + `","kev":{"catalogVersion":"2026.12.31","dateReleased":"2026-12-31T16:00:17.7836Z","count":1883},"attack_pack":{"generated_at":"2027-01-01","entries":706},"hints":[{"cveID":"CVE-2026-50751","vendorProduct":"PAN-OS","name":"auth bypass","dateAdded":"2026-12-01","requiredAction":"apply updates","target":"192.168.0.0/24"}]}`
	if err := os.WriteFile(filepath.Join(scripts, "target_cve_hints.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	audit := filepath.Join(m.dir, "audit_logs")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(audit, "gate_events.jsonl"), []byte(`{"ts":"20270101-060110","verdict":"PASSED","blocked":0}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(audit, "approvals.jsonl"), []byte(`{"ts":"20270101-070000","run":"20270101-060110","decision":"APPROVE","by":"tester"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, body := intelDo(t, s, m)
	if code != 200 {
		t.Fatalf("code %d, body %s", code, body)
	}
	if !out.Freshness.Available || out.Freshness.KEV.CatalogVersion != "2026.12.31" || len(out.Freshness.Hints) != 1 {
		t.Fatalf("freshness degraded: %+v", out.Freshness)
	}
	if out.Freshness.Stale {
		t.Fatalf("fresh pack reported stale: %+v", out.Freshness)
	}
	if len(out.Freshness.Sources) != 3 {
		t.Fatalf("want 3 embedded knowledge sources, got %d", len(out.Freshness.Sources))
	}
	if len(out.Deployment.GateEvents) != 1 || len(out.Deployment.Approvals) != 1 {
		t.Fatalf("audit trail not read: %+v", out.Deployment)
	}
	if out.Deployment.Version == "" {
		t.Fatal("deployment version missing")
	}
	// No deploy_state.json in this fixture: the panel must say so, not show a
	// blank stage as if the record existed.
	if out.Deployment.DeployState.Available {
		t.Fatalf("deploy state claimed available without a file: %+v", out.Deployment.DeployState)
	}
	if len(out.Deployment.DeployState.Problems) == 0 {
		t.Fatalf("missing-state problem not reported: %+v", out.Deployment.DeployState)
	}
}

func TestIntelDeployStateRecord(t *testing.T) {
	s, m := newIntelServer(t)
	audit := filepath.Join(m.dir, "audit_logs")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(audit, "gate_events.jsonl"), []byte(`{"ts":"1","verdict":"PASSED","blocked":0}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	state := `{
	  "run_id":"20270101-090000","current_stage":"deploying","updated_at":"2027-01-01T09:00:00Z",
	  "source_commit":"abc123","report_sha256":"deadbeef","target_image_digest":"",
	  "previous_image_digest":"sha256:prev","approval_id":"A1","rollback_status":"",
	  "stage_started_at":"2027-01-01T09:00:00Z",
	  "health_checks":{"artex":{"status":"healthy","at":"2027-01-01T09:00:00Z"}},
	  "stage_history":[{"from":"auditing","to":"deploying","at":"2027-01-01T09:00:00Z"}],
	  "note":""}`
	if err := os.WriteFile(filepath.Join(audit, "deploy_state.json"), []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, body := intelDo(t, s, m)
	if code != 200 {
		t.Fatalf("code %d, body %s", code, body)
	}
	ds := out.Deployment.DeployState
	if !ds.Available || ds.RunID != "20270101-090000" || ds.CurrentStage != "deploying" {
		t.Fatalf("state not read: %+v", ds)
	}
	if !ds.Unsettled {
		t.Fatal("deploying is an unsettled stage (§十.1 must block on it)")
	}
	if ds.HealthChecks["artex"].Status != "healthy" {
		t.Fatalf("health checks not forwarded: %+v", ds.HealthChecks)
	}
	if len(ds.StageHistory) != 1 || ds.StageHistory[0].To != "deploying" {
		t.Fatalf("stage history not forwarded: %+v", ds.StageHistory)
	}
	// §八: a deploying run with no target digest is not deployable evidence.
	found := false
	for _, p := range ds.Problems {
		if strings.Contains(p, "target image digest") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing-digest problem not reported: %+v", ds.Problems)
	}
}

func TestIntelDeployStateCorrupt(t *testing.T) {
	s, m := newIntelServer(t)
	audit := filepath.Join(m.dir, "audit_logs")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(audit, "gate_events.jsonl"), []byte(`{"ts":"1","verdict":"PASSED","blocked":0}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A truncated write (§七.2's failure mode) must not 500 the endpoint.
	if err := os.WriteFile(filepath.Join(audit, "deploy_state.json"), []byte(`{"run_id":"x",`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := intelDo(t, s, m)
	if code != 200 {
		t.Fatalf("corrupt state file broke the endpoint: %d", code)
	}
	ds := out.Deployment.DeployState
	if ds.CurrentStage != "" || len(ds.Problems) == 0 {
		t.Fatalf("corrupt state not reported: %+v", ds)
	}
}

func TestIntelOverviewDegradesWithoutPack(t *testing.T) {
	s, m := newIntelServer(t)
	// Empty data dir: no pack, no audit trail. The endpoint must still be 200.
	code, out, _ := intelDo(t, s, m)
	if code != 200 {
		t.Fatalf("code %d", code)
	}
	if out.Freshness.Available {
		t.Fatalf("freshness available without pack: %+v", out.Freshness)
	}
	if len(out.Freshness.Hints) != 0 || len(out.Deployment.GateEvents) != 0 || len(out.Deployment.Approvals) != 0 {
		t.Fatalf("degraded sections not empty: %+v", out)
	}
	if len(out.Fingerprints) != 0 {
		t.Fatalf("fingerprints not empty: %+v", out.Fingerprints)
	}
}

func TestIntelFingerprintFactParsing(t *testing.T) {
	// Unit-level: the payload written by FingerprintTarget parses into the DTO.
	raw := `{"subtype":"target_fingerprint","fingerprint":{"url":"https://acme.example","final_url":"https://acme.example/","status":200,"content_type":"text/html","title":"Acme","server":"nginx","canonical_host":"www.acme.example","probe_paths":{"/admin":403},"probe_exists":{"/admin":true},"warnings":["vhost drift"]},"warnings":["vhost drift"]}`
	var fact intelFingerprintFact
	if err := json.Unmarshal([]byte(raw), &fact); err != nil {
		t.Fatal(err)
	}
	if fact.Fingerprint.URL != "https://acme.example" || fact.Fingerprint.Status != 200 || fact.Fingerprint.CanonicalHost != "www.acme.example" {
		t.Fatalf("fingerprint parse: %+v", fact.Fingerprint)
	}
	if len(fact.Warnings) != 1 || fact.Warnings[0] != "vhost drift" {
		t.Fatalf("warnings: %+v", fact.Warnings)
	}
	if !fact.Fingerprint.ProbeExists["/admin"] || fact.Fingerprint.ProbePaths["/admin"] != 403 {
		t.Fatalf("probes: %+v", fact.Fingerprint)
	}
}
