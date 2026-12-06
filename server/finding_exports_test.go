package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		`{"url":"https://example.test","body_template":"{{"}`,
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
	}
	w := request("GET", "/api/finding-export-services", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "TEST_ONLY") || strings.Contains(w.Body.String(), receiver.URL) {
		t.Fatalf("list leaked credentials: %d", w.Code)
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
}
