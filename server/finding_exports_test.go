package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

func TestFindingExportConfigValidation(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "")
	for _, raw := range []string{
		`null`,
		`{"url":"file:///tmp/report"}`,
		`{"url":"http://127.0.0.1"}`,
		`{"url":"http://169.254.169.254"}`,
		`{"url":"https://example.test","method":"GET"}`,
		`{"url":"https://example.test","headers":{"Authorization":"test\r\nX-Other: injected"}}`,
		`{"url":"https://example.test","headers":{"Host":"example.test"}}`,
		`{"url":"https://example.test","headers":{"Content-Length":"0"}}`,
		`{"url":"https://example.test","headers":{"X-Test":12}}`,
		`{"url":"https://example.test","headers":"__masked__"}`,
		`{"url":"https://example.test","headers":{"Authorization":"__masked__"}}`,
		`{"url":"https://example.test","headers":{"Authorization":"Bearer __masked__:…SECRET"}}`,
		`{"url":"https://example.test","body_template":"{{"}`,
		`{"URL":"https://example.test","Headers":{"Authorization":"Bearer TEST_ONLY"}}`,
		`{"url":"https://example.test","Headers":{"Authorization":"Bearer TEST_ONLY"}}`,
		`{"url":"https://example.test","Method":"POST"}`,
		`{"url":"https://example.test","Body_Template":"{}"}`,
		`{"url":"https://example.test","unknown":"value"}`,
		`{"url":"https://example.test","URL":"https://other.example.test"}`,
	} {
		if _, err := decodeFindingExportConfig(json.RawMessage(raw)); err == nil {
			t.Errorf("accepted invalid config: %s", raw)
		}
	}
	cfg, err := decodeFindingExportConfig(json.RawMessage(`{"url":"http://10.0.0.10/api/findings","headers":{"Authorization":"Bearer TEST_ONLY"}}`))
	if err != nil || cfg.Method != http.MethodPost {
		t.Fatalf("intranet endpoint/default method: %+v %v", cfg, err)
	}
}

func TestFindingExportServiceMasksLegacyKeys(t *testing.T) {
	for _, raw := range []string{
		`{"URL":"https://example.test/TEST_URL_SECRET","Headers":{"Authorization":"Bearer TEST_HEADER_SECRET"}}`,
		`{"url":"https://example.test/TEST_URL_SECRET","headers":{"Authorization":"Bearer TEST_HEADER_SECRET"},"extra":"TEST_EXTRA_SECRET"}`,
	} {
		stored := &db.FindingExportService{ID: 1, Name: "legacy", Config: json.RawMessage(raw)}
		service, err := maskedFindingExportService(stored)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if json.Unmarshal(service.Config, &cfg) != nil || len(cfg) != 4 || cfg["method"] != "POST" || cfg["headers"] != notify.MaskedPrefix || cfg["url"] != notify.MaskedValue("https://example.test/TEST_URL_SECRET") {
			t.Fatalf("legacy config was not canonicalized and masked: %s", service.Config)
		}
		if strings.Contains(string(service.Config), "TEST_HEADER_SECRET") || strings.Contains(string(service.Config), "TEST_EXTRA_SECRET") || string(stored.Config) != raw {
			t.Fatal("masking exposed a secret or modified the stored configuration")
		}
	}
}

func TestFindingExportLegacyServiceManagement(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	s, finding, request := trafficEvidenceServer(t)
	calls := 0
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "PUT" || r.Header.Get("Authorization") != "Bearer TEST_HEADER_SECRET" {
			t.Error("legacy export lost its method or credentials")
		}
		w.WriteHeader(204)
	}))
	defer receiver.Close()
	const template = `{"legacy":true,"findings":{{json .Findings}}}`
	legacyConfig, _ := json.Marshal(map[string]any{
		"URL": receiver.URL, "Method": "PUT", "Headers": map[string]string{"Authorization": "Bearer TEST_HEADER_SECRET"},
		"Body_Template": template, "extra": "TEST_EXTRA_SECRET",
	})
	healthyInput, _ := json.Marshal(map[string]any{"name": "healthy", "config": findingExportConfig{URL: receiver.URL}})
	healthyResponse := request("POST", "/api/finding-export-services", string(healthyInput))
	var healthy db.FindingExportService
	if healthyResponse.Code != 200 || json.Unmarshal(healthyResponse.Body.Bytes(), &healthy) != nil || healthy.ID <= 0 {
		t.Fatalf("could not create a healthy service: %d", healthyResponse.Code)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteFindingExportService(context.Background(), healthy.ID) })
	for _, mode := range []string{"masked", "replacement"} {
		t.Run(mode, func(t *testing.T) {
			id, err := s.m.pg.SaveFindingExportService(t.Context(), &db.FindingExportService{Name: mode, Config: legacyConfig})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.m.pg.DeleteFindingExportService(context.Background(), id) })
			w := request("GET", "/api/finding-export-services", "")
			var services []db.FindingExportService
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &services) != nil || strings.Contains(w.Body.String(), receiver.URL) || strings.Contains(w.Body.String(), "TEST_HEADER_SECRET") || strings.Contains(w.Body.String(), "TEST_EXTRA_SECRET") {
				t.Fatalf("legacy row broke the list or leaked credentials: %d %s", w.Code, w.Body.String())
			}
			var masked json.RawMessage
			var foundHealthy bool
			for _, service := range services {
				if service.ID == id {
					masked = service.Config
				}
				if service.ID == healthy.ID {
					foundHealthy = true
				}
			}
			if masked == nil || !foundHealthy {
				t.Fatal("a legacy or healthy service disappeared from the list")
			}
			path := fmt.Sprintf("/api/finding-export-services/%d", id)
			if w := request("PUT", path, `{"name":"unsafe change","config":{"url":"https://other.example.test","headers":"__masked__"}}`); w.Code != 400 {
				t.Fatalf("legacy destination changed with retained credentials: %d", w.Code)
			}
			w = request("POST", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d", finding.FindingID), fmt.Sprintf(`{"service_id":%d}`, id))
			if w.Code != 200 {
				t.Fatalf("legacy service could not export: %d %s", w.Code, w.Body.String())
			}
			stored, err := s.m.pg.FindingExportServiceByID(t.Context(), id)
			if err != nil || string(stored.Config) != string(legacyConfig) {
				t.Fatalf("reading or rejecting an update rewrote the old configuration: %v", err)
			}
			update := fmt.Sprintf(`{"name":"renamed","config":%s}`, masked)
			wantURL, wantAuth := receiver.URL, "Bearer TEST_HEADER_SECRET"
			if mode == "replacement" {
				wantURL, wantAuth = receiver.URL+"/replacement", "Bearer REPLACEMENT"
				config, _ := json.Marshal(findingExportConfig{URL: wantURL, Method: "PUT", Headers: map[string]string{"Authorization": wantAuth}, BodyTemplate: template})
				update = fmt.Sprintf(`{"name":"repaired","config":%s}`, config)
			}
			if w := request("PUT", path, update); w.Code != 200 {
				t.Fatalf("could not update a legacy service: %d %s", w.Code, w.Body.String())
			}
			stored, err = s.m.pg.FindingExportServiceByID(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := decodeFindingExportConfig(stored.Config)
			if err != nil || cfg.URL != wantURL || cfg.Method != "PUT" || cfg.Headers["Authorization"] != wantAuth || cfg.BodyTemplate != template {
				t.Fatalf("legacy update lost the configured values: %v", err)
			}
		})
	}
	if calls != 2 {
		t.Fatalf("legacy exports sent %d requests, want 2", calls)
	}
}

func TestFindingExportTemplates(t *testing.T) {
	findings := []FindingDTO{{FindingID: "42", Name: "quoted \"title\" 漏洞", Report: "# Full report\n\nDetailed evidence", Evidence: "proof"}}
	body, err := renderFindingExport(findingExportConfig{}, findings, "")
	var decoded struct {
		Source   string       `json:"source"`
		Count    int          `json:"count"`
		Findings []FindingDTO `json:"findings"`
	}
	if err != nil || json.Unmarshal(body, &decoded) != nil || decoded.Source != "artex" || decoded.Count != 1 || len(decoded.Findings) != 1 || decoded.Findings[0].Report != findings[0].Report {
		t.Fatalf("full default report: %s %v", body, err)
	}
	cfg := findingExportConfig{BodyTemplate: `{"source":"dast","test_title":"example.test","findings":[{{range .Findings}}{"title":{{json .Name}},"description":{{json .Report}},"poc":{{json .Evidence}}}{{end}}]}`}
	body, err = renderFindingExport(cfg, findings, "")
	var custom struct {
		Findings []struct{ Title, Description, PoC string }
	}
	if err != nil || json.Unmarshal(body, &custom) != nil || custom.Findings[0].Title != findings[0].Name || custom.Findings[0].Description != findings[0].Report {
		t.Fatalf("custom JSON mapping: %s %v", body, err)
	}
	for _, raw := range []string{`not JSON`, `{{.Missing}}`, `{{range .Findings}}{{.Unknown}}{{end}}`, `{{`} {
		if _, err := renderFindingExport(findingExportConfig{BodyTemplate: raw}, findings, ""); err == nil {
			t.Errorf("accepted invalid template %q", raw)
		}
	}
}

func TestFindingExportTemplateSizeLimit(t *testing.T) {
	// Each finding is small; the template expands it past the output limit.
	findings := make([]FindingDTO, 257)
	for i := range findings {
		findings[i].Name = strings.Repeat("x", 64<<10)
	}
	cfg := findingExportConfig{BodyTemplate: `"{{range .Findings}}{{.Name}}{{end}}"`}
	if body, err := renderFindingExport(cfg, findings, ""); !errors.Is(err, errFindingExportTooLarge) || body != nil {
		t.Fatalf("oversized template: bytes=%d err=%v", len(body), err)
	}
	findings = findings[:1]
	findings[0].Name = strings.Repeat("x", maxFindingExportBodyBytes-2)
	if body, err := renderFindingExport(cfg, findings, ""); err != nil || len(body) != maxFindingExportBodyBytes {
		t.Fatalf("template at limit: bytes=%d err=%v", len(body), err)
	}
}

func TestFindingExportSelection(t *testing.T) {
	_, ids, err := findingExportSelection(url.Values{"scope": {"selected"}, "ids": {"42,42, 7"}})
	if err != nil || fmt.Sprint(ids) != "[42 7]" {
		t.Fatalf("selection deduplication: %v %v", ids, err)
	}
	for _, q := range []url.Values{
		{"scope": {"selected"}},
		{"scope": {"selected"}, "ids": {"0"}},
		{"scope": {"selected"}, "ids": {"1,bad"}},
		{"scope": {"invalid"}},
	} {
		if _, _, err := findingExportSelection(q); err == nil {
			t.Errorf("accepted invalid selection %v", q)
		}
	}
	for _, scope := range []string{"", "filtered", "all"} {
		if _, _, err := findingExportSelection(url.Values{"scope": {scope}}); err != nil {
			t.Errorf("valid scope %q: %v", scope, err)
		}
	}
}

func TestFindingExportDelivery(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	for _, status := range []int{201, 204, 302, 400, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			calls := 0
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				body, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPut || r.Header.Get("Authorization") != "Bearer TEST_ONLY" || r.Header.Get("Content-Type") != "application/json" || string(body) != `{"findings":[]}` || r.URL.Path != "/receive" {
					t.Error("export request did not preserve method, headers, body or endpoint")
				}
				w.Header().Set("Location", "/unexpected-redirect")
				w.WriteHeader(status)
				if status != 204 {
					_, _ = w.Write([]byte("TEST_RESPONSE_SECRET"))
				}
			}))
			defer receiver.Close()
			cfg := findingExportConfig{URL: receiver.URL + "/receive?token=TEST_URL_SECRET", Method: http.MethodPut, Headers: map[string]string{"Authorization": "Bearer TEST_ONLY"}}
			got, err := sendFindingExport(context.Background(), cfg, []byte(`{"findings":[]}`))
			if got != status || (err == nil) != (status < 300) || calls != 1 {
				t.Fatalf("status=%d err=%v calls=%d", got, err, calls)
			}
			if err != nil && strings.Contains(err.Error(), "SECRET") {
				t.Fatal("delivery error leaked a secret")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := sendFindingExport(ctx, findingExportConfig{URL: "https://example.test/TEST_URL_SECRET", Method: "POST"}, nil)
	if err == nil || strings.Contains(err.Error(), "TEST_URL_SECRET") {
		t.Fatalf("cancelled delivery/redaction: %v", err)
	}
}

func TestFindingExportServicesAndReports(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	s, finding, request := trafficEvidenceServer(t)
	const report = "# Full report\n\nDetailed reproduction and remediation."
	if _, err := s.m.pg.Exec(`UPDATE findings SET report=$2 WHERE id=$1`, finding.FindingID, report); err != nil {
		t.Fatal(err)
	}
	calls := 0
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body struct {
			Count    int
			Findings []FindingDTO
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Count != 1 || len(body.Findings) != 1 || body.Findings[0].Report != report || body.Findings[0].FindingID != fmt.Sprint(finding.FindingID) || r.Header.Get("Authorization") != "Bearer TEST_ONLY" {
			t.Error("received an incomplete report or incorrect credentials")
		}
		w.WriteHeader(201)
	}))
	defer receiver.Close()
	// Metadata-only exports must work without a writable temporary directory.
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	var serviceIDs []int64
	t.Cleanup(func() {
		for _, id := range serviceIDs {
			_, _ = s.m.pg.Exec(`DELETE FROM finding_export_services WHERE id=$1`, id)
		}
	})
	for _, name := range []string{"Test service A", "Test service B"} {
		input, _ := json.Marshal(map[string]any{"name": name, "config": map[string]any{"url": receiver.URL, "headers": map[string]string{"Authorization": "Bearer TEST_ONLY"}}})
		w := request("POST", "/api/finding-export-services", string(input))
		var saved db.FindingExportService
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &saved) != nil || saved.ID <= 0 || strings.Contains(w.Body.String(), "Bearer TEST_ONLY") || strings.Contains(w.Body.String(), receiver.URL) {
			t.Fatalf("save/mask: %d %s", w.Code, w.Body.String())
		}
		serviceIDs = append(serviceIDs, saved.ID)
		stored, err := s.m.pg.FindingExportServiceByID(t.Context(), saved.ID)
		if err != nil {
			t.Fatal(err)
		}
		var canonical map[string]any
		if json.Unmarshal(stored.Config, &canonical) != nil || len(canonical) != 4 || canonical["method"] != "POST" || canonical["body_template"] != "" {
			t.Fatalf("saved configuration is not canonical: %s", stored.Config)
		}
		var atRest string
		if err := s.m.pg.QueryRow(`SELECT config::text FROM finding_export_services WHERE id=$1`, saved.ID).Scan(&atRest); err != nil || !strings.Contains(atRest, "__artex_enc") || strings.Contains(atRest, "TEST_ONLY") {
			t.Fatalf("config not encrypted: %v", err)
		}
		update := fmt.Sprintf(`{"name":"Renamed test service","config":%s}`, saved.Config)
		if w := request("PUT", fmt.Sprintf("/api/finding-export-services/%d", saved.ID), update); w.Code != 200 {
			t.Fatalf("masked save: %d %s", w.Code, w.Body.String())
		}
		var cfg map[string]any
		_ = json.Unmarshal(saved.Config, &cfg)
		cfg["url"] = "https://example.test/other"
		changed, _ := json.Marshal(map[string]any{"name": name, "config": cfg})
		if w := request("PUT", fmt.Sprintf("/api/finding-export-services/%d", saved.ID), string(changed)); w.Code != 400 {
			t.Fatal("destination changed while retaining masked credentials")
		}
		for _, config := range []map[string]any{
			{"URL": "https://other.example.test/receive", "headers": notify.MaskedPrefix},
			{"url": cfg["url"], "Headers": map[string]string{"Authorization": "Bearer REPLACEMENT"}},
			{"url": cfg["url"], "extra": notify.MaskedPrefix},
			{"url": cfg["url"], "headers": map[string]string{"Authorization": notify.MaskedPrefix}},
			{"url": cfg["url"], "headers": map[string]string{"Authorization": "Bearer " + notify.MaskedValue("TEST_HEADER_SECRET")}},
		} {
			input, _ := json.Marshal(map[string]any{"name": name, "config": config})
			for _, method := range []string{"POST", "PUT"} {
				path := "/api/finding-export-services"
				if method == "PUT" {
					path += fmt.Sprintf("/%d", saved.ID)
				}
				if w := request(method, path, string(input)); w.Code != 400 || strings.Contains(w.Body.String(), "Bearer") {
					t.Fatalf("accepted invalid config or leaked credentials: %s %d %s", method, w.Code, w.Body.String())
				}
			}
		}
		after, err := s.m.pg.FindingExportServiceByID(t.Context(), saved.ID)
		if err != nil || string(after.Config) != string(stored.Config) {
			t.Fatalf("rejected updates changed stored credentials: %v", err)
		}
	}
	w := request("GET", "/api/finding-export-services", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "TEST_ONLY") || strings.Contains(w.Body.String(), receiver.URL) {
		t.Fatalf("list leaked credentials: %d", w.Code)
	}
	for _, format := range []string{"json", "csv", "md-single"} {
		w := request("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=%s", finding.FindingID, format), "")
		if w.Code != 200 {
			t.Fatalf("metadata-only %s export required a temp dir: %d %s", format, w.Code, w.Body.String())
		}
	}
	for _, scope := range []string{fmt.Sprintf("scope=selected&ids=%d,%d", finding.FindingID, finding.FindingID), "scope=filtered&q=__no_such_finding__"} {
		w := request("POST", "/api/exploration/findings/export?"+scope, fmt.Sprintf(`{"service_id":%d}`, serviceIDs[0]))
		want := 200
		if strings.Contains(scope, "filtered") {
			want = 400
		}
		if w.Code != want {
			t.Fatalf("export: %d %s", w.Code, w.Body.String())
		}
	}
	if calls != 1 {
		t.Fatalf("sent %d requests, expected one", calls)
	}
	f, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil || f.Status != db.FindingPending || f.ReportState != db.FindingReportNone {
		t.Fatalf("export changed workflow state: %+v %v", f, err)
	}
	for _, path := range []string{"/api/finding-export-services", "/api/exploration/findings/export"} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(`{}`)))
		if w.Code != 401 {
			t.Errorf("unauthenticated %s: %d", path, w.Code)
		}
	}
	for _, id := range serviceIDs {
		path := fmt.Sprintf("/api/finding-export-services/%d", id)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("DELETE", path, nil))
		if w.Code != 401 {
			t.Fatalf("unauthenticated delete: %d", w.Code)
		}
		if w := request("DELETE", path, ""); w.Code != 200 {
			t.Fatalf("delete: %d %s", w.Code, w.Body.String())
		}
		if w := request("DELETE", path, ""); w.Code != 404 {
			t.Fatalf("delete missing service: %d", w.Code)
		}
		if w := request("POST", "/api/exploration/findings/export?scope=all", fmt.Sprintf(`{"service_id":%d}`, id)); w.Code != 404 {
			t.Fatalf("deleted service can still be used: %d", w.Code)
		}
	}
	for _, id := range []string{"bad", "0", "-1"} {
		if w := request("DELETE", "/api/finding-export-services/"+id, ""); w.Code != 400 {
			t.Fatalf("delete invalid id %s: %d", id, w.Code)
		}
	}
}
