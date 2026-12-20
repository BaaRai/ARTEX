package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// Bulk approval revalidates every id server-side: an egress-granting pending row
// is approved, a non-egress kind and an unknown id are reported and untouched
// (G7).
func TestBulkScopeApprovalRevalidatesRows(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("bulk scope approval", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	as := s.m.Assets()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := as.AddAgentScope(taskID, "root_domain", "bulk-approval.example", "agent found it", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(taskID, "keyword", "portal", "agent found it", "agent"); err != nil {
		t.Fatal(err)
	}
	// The upsert does not return row ids: read them back by their key.
	rows, err := as.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var grantID, keywordID int64
	for _, row := range rows {
		switch {
		case row.Domain == "bulk-approval.example":
			grantID = row.ID
		case row.Kind == "keyword":
			keywordID = row.ID
		}
	}
	if grantID == 0 || keywordID == 0 {
		t.Fatalf("fixture rows missing: %+v", rows)
	}

	body := fmt.Sprintf(`{"ids":[%d,%d,999999999]}`, grantID, keywordID)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/scope/approve", strings.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskScopeApproveBulk(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Approved int              `json:"approved"`
		IDs      []int64          `json:"ids"`
		Failed   []map[string]any `json:"failed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Approved != 1 || len(out.IDs) != 1 || out.IDs[0] != grantID {
		t.Fatalf("approved = %+v", out)
	}
	if len(out.Failed) != 2 {
		t.Fatalf("failed = %+v, want the keyword row and the unknown id", out.Failed)
	}
	rows, err = as.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var grantApproved, keywordApproved bool
	for _, row := range rows {
		switch row.ID {
		case grantID:
			grantApproved = row.ApprovedByOperator
		case keywordID:
			keywordApproved = row.ApprovedByOperator
		}
	}
	if !grantApproved || keywordApproved {
		t.Fatalf("rows after approval: grant=%v keyword=%v", grantApproved, keywordApproved)
	}
}

// Approving a root_domain row that stores a hostname must not silently approve
// its apex instead: the selected row would stay pending while the response
// claimed it was approved, and egress would widen to the whole apex.
func TestBulkScopeApprovalRefusesApexNormalization(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("bulk scope normalize", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	as := s.m.Assets()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := as.AddAutoScope(taskID, "root_domain", "api.example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var selected int64
	for _, row := range rows {
		if row.Domain == "api.example.com" {
			selected = row.ID
		}
	}
	if selected == 0 {
		t.Fatalf("fixture row missing: %+v", rows)
	}

	body := fmt.Sprintf(`{"ids":[%d]}`, selected)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/scope/approve", strings.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskScopeApproveBulk(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Approved int              `json:"approved"`
		IDs      []int64          `json:"ids"`
		Failed   []map[string]any `json:"failed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Approved != 0 || len(out.IDs) != 0 || len(out.Failed) != 1 {
		t.Fatalf("approved = %+v, want the row refused with one failure", out)
	}
	rows, err = as.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID == selected && row.ApprovedByOperator {
			t.Fatal("the selected row was reported unapprovable yet approved anyway")
		}
	}
}
