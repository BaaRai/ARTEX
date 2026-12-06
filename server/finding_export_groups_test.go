package server

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"
	"time"
)

func TestFindingExportAssetGroups(t *testing.T) {
	a := FindingAssetDTO{ID: "10", Type: "service", Label: "../../example.test"}
	b := FindingAssetDTO{ID: "20", Type: "service", Label: a.Label}
	findings := []FindingDTO{
		{FindingID: "1", Report: "complete report", Assets: []FindingAssetDTO{b, a, a}},
		{FindingID: "2", Assets: []FindingAssetDTO{a}},
		{FindingID: "3"},
	}
	groups := groupFindingExports(findings)
	if len(groups) != 3 || groups[0].Asset.ID != "10" || groups[1].Asset.ID != "20" || groups[2].Asset != nil {
		t.Fatalf("assets must retain distinct IDs and sort deterministically: %+v", groups)
	}
	if groups[0].Count != 2 || groups[1].Count != 1 || groups[2].Count != 1 || groups[1].Findings[0].Report != findings[0].Report {
		t.Fatalf("multi-asset/duplicate/unassigned grouping lost findings: %+v", groups)
	}
	body, err := renderFindingExport(findingExportConfig{}, findings, "asset")
	var payload struct {
		Count    int
		Groups   []findingExportGroup
		Findings []FindingDTO
	}
	if err != nil || json.Unmarshal(body, &payload) != nil || payload.Count != 3 || len(payload.Groups) != 3 || payload.Findings != nil {
		t.Fatalf("grouped envelope must count distinct findings: %s %v", body, err)
	}
	body, err = renderFindingExport(findingExportConfig{BodyTemplate: `{"groups":{{json .Groups}},"total":{{.Count}},"group_by":{{json .GroupBy}}}`}, findings, "asset")
	if err != nil || !json.Valid(body) || !bytes.Contains(body, []byte(`"group_by":"asset"`)) {
		t.Fatalf("custom group template: %s %v", body, err)
	}
	if empty, err := json.Marshal(groupFindingExports(nil)); err != nil || string(empty) != "[]" {
		t.Fatalf("empty groups must be an array: %s %v", empty, err)
	}
	rows := []*db.DBFinding{{ID: 1}, {ID: 2}, {ID: 3}}
	var archive bytes.Buffer
	if err := writeFindingsEvidenceZip(&archive, rows, t.TempDir(), time.Unix(0, 0), findingExportReportGroups(groups, rows)); err != nil {
		t.Fatal(err)
	}
	files, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
	if err != nil || len(files.File) != 4 {
		t.Fatalf("ZIP lost a grouped finding: %v", err)
	}
	for _, file := range files.File {
		if path.IsAbs(file.Name) || path.Clean(file.Name) != file.Name || strings.HasPrefix(file.Name, "../") || strings.Count(file.Name, "/") != 1 {
			t.Fatalf("unsafe or missing asset directory: %s", file.Name)
		}
	}
}

func TestFindingExportGroupingValidation(t *testing.T) {
	for _, raw := range []string{"", "none", "asset"} {
		if _, err := findingExportGrouping(url.Values{"group_by": {raw}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, method := range []string{"GET", "POST"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/api/exploration/findings/export?group_by=unknown", strings.NewReader(`{"service_id":1}`))
		if method == "GET" {
			(&Server{}).findingsExport(w, r)
		} else {
			(&Server{}).exportFindingsToService(w, r)
		}
		if w.Code != 400 {
			t.Fatalf("invalid group_by reached storage: %s %d", method, w.Code)
		}
	}
}

func TestFindingExportDTOLeavesZIPHeadersIntact(t *testing.T) {
	finding := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{
		ReqHead: "POST / HTTP/1.1\r\nAuthorization: TEST_ONLY", RespHead: "HTTP/1.1 200 OK",
	}}}}
	dtos := (&Server{}).findingExportDTOs([]*db.DBFinding{finding})
	if dtos[0].TrafficBindings[0].Snapshot.ReqHead != "" || dtos[0].TrafficBindings[0].Snapshot.RespHead != "" {
		t.Fatal("JSON export retained captured headers")
	}
	if finding.TrafficBindings[0].Snapshot.ReqHead == "" || finding.TrafficBindings[0].Snapshot.RespHead == "" {
		t.Fatal("JSON conversion removed the headers needed by ZIP export")
	}
}

func TestFindingExportGroupedFormatsAndDelivery(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	s, finding, request := trafficEvidenceServer(t)
	var assets []int64
	for _, asset := range []struct{ kind, domain, ip string }{
		{"subdomain", "grouping.example.test", ""}, {"ip", "", "192.0.2.5"},
	} {
		var id int64
		if err := s.m.pg.QueryRow(`INSERT INTO assets(type, domain, ip) VALUES($1,$2,$3) RETURNING id`, asset.kind, asset.domain, asset.ip).Scan(&id); err != nil {
			t.Fatal(err)
		}
		assets = append(assets, id)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Assets().DeleteByIDs(assets) })
	idsJSON, _ := json.Marshal(assets)
	if _, err := s.m.pg.Exec(`UPDATE findings SET asset_ids=$2, report='complete linked report' WHERE id=$1`, finding.FindingID, string(idsJSON)); err != nil {
		t.Fatal(err)
	}
	f, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := s.m.pg.AddFinding(*f.TaskID, 0, "TEST", "Unassigned example", "low", "unassigned summary", "", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	query := fmt.Sprintf("?scope=selected&ids=%d,%d&group_by=asset", finding.FindingID, otherID)
	for _, format := range []string{"json", "csv", "md-single", "md-zip"} {
		w := request("GET", "/api/exploration/findings/export"+query+"&format="+format, "")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", format, w.Code, w.Body.String())
		}
		switch format {
		case "json":
			var groups []findingExportGroup
			if json.Unmarshal(w.Body.Bytes(), &groups) != nil || len(groups) != 3 || groups[2].Asset != nil {
				t.Fatal("incorrect grouped JSON")
			}
		case "csv":
			rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
			if err != nil || len(rows) != 4 || rows[0][0] != "Asset ID" || rows[3][2] != "Unassigned" {
				t.Fatalf("grouped CSV: %v %v", rows, err)
			}
		case "md-single":
			if strings.Count(w.Body.String(), "# Asset:") != 3 || strings.Count(w.Body.String(), "complete linked report") != 2 {
				t.Fatal("Markdown omitted an asset/report")
			}
		case "md-zip":
			archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
			if err != nil || len(archive.File) != 3 {
				t.Fatalf("grouped ZIP: %v", err)
			}
			for _, file := range archive.File {
				if !strings.HasPrefix(file.Name, "asset_") || strings.Count(file.Name, "/") != 1 {
					t.Fatalf("incorrect asset directory: %s", file.Name)
				}
			}
		}
	}
	w := request("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d,%d&format=json", finding.FindingID, otherID), "")
	var flat []FindingDTO
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &flat) != nil || len(flat) != 2 {
		t.Fatal("flat export changed")
	}
	// A filtered export must still respect the active asset selection.
	w = request("GET", fmt.Sprintf("/api/exploration/findings/export?scope=filtered&asset_scope=a:%d&group_by=asset&format=json", assets[0]), "")
	var filtered []findingExportGroup
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &filtered) != nil || len(filtered) != 2 || strings.Contains(w.Body.String(), "Unassigned example") {
		t.Fatalf("asset filter was lost: %d %s", w.Code, w.Body.String())
	}
	calls := 0
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var payload struct {
			Count  int
			Groups []findingExportGroup
		}
		if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.Count != 2 || len(payload.Groups) != 3 {
			t.Error("incorrect grouped API delivery")
		}
		w.WriteHeader(201)
	}))
	defer receiver.Close()
	config, _ := json.Marshal(findingExportConfig{URL: receiver.URL})
	serviceID, err := s.m.pg.SaveFindingExportService(t.Context(), &db.FindingExportService{Name: "Grouped test service", Config: config})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM finding_export_services WHERE id=$1`, serviceID) })
	w = request("POST", "/api/exploration/findings/export"+query, fmt.Sprintf(`{"service_id":%d}`, serviceID))
	if w.Code != 200 || calls != 1 {
		t.Fatalf("grouped send: %d %s calls=%d", w.Code, w.Body.String(), calls)
	}
}
