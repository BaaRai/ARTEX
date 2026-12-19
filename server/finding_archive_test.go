package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestFindingArchiveValidation(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, action := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
	}{
		{"archive", s.archiveFinding},
		{"restore", s.restoreFinding},
	} {
		for _, id := range []string{"", "0", "-1", "abc"} {
			t.Run(action.name+"/"+id, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/"+id+"/"+action.name, strings.NewReader(""))
				req.SetPathValue("id", id)
				rec := httptest.NewRecorder()
				action.call(rec, req)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body.String())
				}
			})
		}
	}
}

func TestFindingArchiveFilterFromQuery(t *testing.T) {
	cases := map[string]bool{
		"":     false,
		"0":    false,
		"true": false,
		"1":    true,
	}
	for raw, want := range cases {
		got := findingFilterFromQuery(url.Values{"archived": {raw}}).ArchivedOnly
		if got != want {
			t.Fatalf("archived=%q: got %v, want %v", raw, got, want)
		}
	}
}

func TestTaskReportExcludesArchivedFindings(t *testing.T) {
	s, initial, request := trafficEvidenceServer(t)
	task := s.m.ResolveTask("")
	if task == nil {
		t.Fatal("missing active task")
	}
	reportPath := "/api/report?task=" + url.QueryEscape(task.ID)
	rec := request("GET", reportPath, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Evidence API") {
		t.Fatalf("report before archive: %d %s", rec.Code, rec.Body.String())
	}
	rec = request("POST", fmt.Sprintf("/api/exploration/findings/%d/archive", initial.FindingID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("archive: %d %s", rec.Code, rec.Body.String())
	}
	rec = request("GET", reportPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("report after archive: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Evidence API") {
		t.Fatalf("report still includes an archived finding: %s", rec.Body.String())
	}
	rec = request("POST", fmt.Sprintf("/api/exploration/findings/%d/restore", initial.FindingID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body.String())
	}
	rec = request("GET", reportPath, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Evidence API") {
		t.Fatalf("report after restore: %d %s", rec.Code, rec.Body.String())
	}
}

func TestFindingArchiveHTTPLifecycle(t *testing.T) {
	_, initial, request := trafficEvidenceServer(t)
	id := initial.FindingID
	idStr := strconv.FormatInt(id, 10)

	detailPath := fmt.Sprintf("/api/exploration/findings/%d", id)
	var before struct {
		Archived bool   `json:"archived"`
		Summary  string `json:"summary"`
		Evidence string `json:"evidence"`
	}
	rec := request("GET", detailPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("detail before archive: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &before); err != nil {
		t.Fatal(err)
	}
	if before.Archived {
		t.Fatalf("fresh finding should not be archived: %s", rec.Body.String())
	}

	rec = request("POST", detailPath+"/archive", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("archive: %d %s", rec.Code, rec.Body.String())
	}
	var archivedResp struct {
		Archived bool  `json:"archived"`
		ID       int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &archivedResp); err != nil {
		t.Fatal(err)
	}
	if !archivedResp.Archived || archivedResp.ID != id {
		t.Fatalf("archive response: %s", rec.Body.String())
	}

	rec = request("GET", detailPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("detail after archive: %d %s", rec.Code, rec.Body.String())
	}
	var after struct {
		Archived bool   `json:"archived"`
		Summary  string `json:"summary"`
		Evidence string `json:"evidence"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &after); err != nil {
		t.Fatal(err)
	}
	if !after.Archived || after.Summary != before.Summary || after.Evidence != before.Evidence {
		t.Fatalf("archived detail changed content: before=%+v after=%+v", before, after)
	}

	checkList := func(query string, want bool, wantArchived bool) {
		t.Helper()
		rec := request("GET", "/api/exploration/findings?page=1&limit=200"+query, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("list%s: %d %s", query, rec.Code, rec.Body.String())
		}
		var page struct {
			Items []struct {
				FindingID string `json:"finding_id"`
				Archived  bool   `json:"archived"`
			} `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, item := range page.Items {
			if item.FindingID != idStr {
				continue
			}
			found = true
			if wantArchived && !item.Archived {
				t.Fatalf("list%s: item %d missing archived=true: %s", query, id, rec.Body.String())
			}
		}
		if found != want {
			t.Fatalf("list%s: item present=%v, want %v", query, found, want)
		}
	}
	checkList("", false, false)
	checkList("&archived=1", true, true)

	rec = request("POST", "/api/exploration/findings/9223372036854775807/archive", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("archive missing: %d %s", rec.Code, rec.Body.String())
	}

	rec = request("POST", detailPath+"/restore", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body.String())
	}
	var restoredResp struct {
		Archived bool  `json:"archived"`
		ID       int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &restoredResp); err != nil {
		t.Fatal(err)
	}
	if restoredResp.Archived || restoredResp.ID != id {
		t.Fatalf("restore response: %s", rec.Body.String())
	}
	checkList("", true, false)
	checkList("&archived=1", false, false)

	rec = request("GET", detailPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("detail after restore: %d %s", rec.Code, rec.Body.String())
	}
	var restored struct {
		Archived bool `json:"archived"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &restored); err != nil {
		t.Fatal(err)
	}
	if restored.Archived {
		t.Fatalf("finding still archived after restore: %s", rec.Body.String())
	}
}
