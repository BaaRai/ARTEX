package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestReassessmentHintBoundedAndSpecific(t *testing.T) {
	long := "https://api.example.test/" + strings.Repeat("a", 400)
	plan := &db.ReassessmentPlan{
		TaskID: 7, Mode: db.TaskModeGoal, Reason: "operator",
		RequestedAt: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC),
		Items: []db.ReassessmentItem{
			{AssetID: 11, Surface: long, Type: "endpoint", Action: db.ReassessmentTargetAsset, Reason: "new_endpoint+important_auth"},
			{AssetID: 12, Surface: "https://api.example.test/admin", Type: "endpoint", RiskArea: "authn_authz", Action: db.ReassessmentReopenCell, PreviousState: db.FrontierStateVulnerable, Reason: "important_admin+previous_vulnerable"},
		},
	}
	hint := reassessmentHint(plan)
	for _, want := range []string{"REASSESSMENT REQUESTED", "reason=operator", "[asset #11]", "new_endpoint+important_auth", "reopened coverage cell", "previous_state=vulnerable", "2026-12-26T10:00:00Z"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint missing %q: %s", want, hint)
		}
	}
	if strings.Contains(hint, strings.Repeat("a", 300)) {
		t.Fatal("hint did not truncate a long surface")
	}
	if got := reassessmentHint(&db.ReassessmentPlan{}); got != "" {
		t.Fatalf("empty plan hint = %q, want empty", got)
	}
}

func TestReassessmentHintBoundedAtMaxPlan(t *testing.T) {
	plan := &db.ReassessmentPlan{TaskID: 1, Mode: db.TaskModeCoverage, Reason: strings.Repeat("r", 500), RequestedAt: time.Now().UTC()}
	for i := 0; i < db.MaxReassessmentLimit; i++ {
		plan.Items = append(plan.Items, db.ReassessmentItem{
			AssetID: int64(i + 1), Type: "endpoint", Surface: "https://api.example.test/" + strings.Repeat("s", 300),
			RiskArea: strings.Repeat("k", 120), Actor: strings.Repeat("a", 300), Vector: strings.Repeat("v", 120),
			Action: db.ReassessmentReopenCell, Reason: strings.Repeat("w", 300), PreviousState: db.FrontierStateVulnerable,
		})
	}
	hint := reassessmentHint(plan)
	if n := len([]rune(hint)); n > maxReassessmentHintRunes+200 {
		t.Fatalf("hint length = %d, want bounded near %d", n, maxReassessmentHintRunes)
	}
	if !strings.Contains(hint, "omitted to fit the planner hint budget") {
		t.Fatalf("bounded hint did not report omitted items")
	}
}

func TestTaskReassessmentAPIPG(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	created, err := s.m.CreateTaskWithOptions("reassessment API", "re-check target endpoints", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, created.ID)
	root := fmt.Sprintf("reassess-api-%d-%d.test", taskID, time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_, _ = s.m.DeleteTask(created.ID, DeleteTaskOptions{})
	})
	as := s.m.Assets()
	if _, err := as.AddOperatorScope(taskID, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	endpoint := "https://api." + root + "/auth/login"
	if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: endpoint, Method: "POST", TaskID: taskID}); err != nil {
		t.Fatal(err)
	}

	resp := request("GET", "/api/tasks/"+created.ID+"/reassessment", "")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET empty plan status = %d: %s", resp.Code, resp.Body.String())
	}
	var empty db.ReassessmentPlan
	if err := json.Unmarshal(resp.Body.Bytes(), &empty); err != nil || !empty.RequestedAt.IsZero() || len(empty.Items) != 0 {
		t.Fatalf("empty plan response = %s (%v)", resp.Body.String(), err)
	}
	if strings.Contains(resp.Body.String(), "requested_at") {
		t.Fatalf("empty plan should omit requested_at: %s", resp.Body.String())
	}
	if resp := request("POST", "/api/tasks/"+created.ID+"/reassessment", `{"limit":51}`); resp.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit status = %d, want 400: %s", resp.Code, resp.Body.String())
	}
	if resp := request("POST", "/api/tasks/"+created.ID+"/reassessment", `{"reason":"`+strings.Repeat("x", db.MaxReassessmentReason+1)+`"}`); resp.Code != http.StatusBadRequest {
		t.Fatalf("long reason status = %d, want 400: %s", resp.Code, resp.Body.String())
	}
	for _, body := range []string{`{"limit":1} junk`, `{"limit":1} {"limit":2}`, `{"reason":"` + strings.Repeat("x", 64<<10) + `"}`} {
		resp := request("POST", "/api/tasks/"+created.ID+"/reassessment", body)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("trailing JSON %q status = %d, want 400: %s", body, resp.Code, resp.Body.String())
		}
		var count int
		if err := s.m.PG().QueryRow(`SELECT COUNT(*) FROM settings WHERE key=$1`, "reassessment.plan."+fmt.Sprint(taskID)).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("trailing JSON %q persisted %d plan row(s) for this task", body, count)
		}
	}
	resp = request("POST", "/api/tasks/"+created.ID+"/reassessment", `{"reason":"operator review","limit":5}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("POST reassessment status = %d: %s", resp.Code, resp.Body.String())
	}
	var plan db.ReassessmentPlan
	if err := json.Unmarshal(resp.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.RequestedAt.IsZero() || plan.Reason != "operator review" || len(plan.Items) == 0 || plan.HintID <= 0 || plan.GoalID <= 0 {
		t.Fatalf("plan response = %+v", plan)
	}
	goalNode, err := created.Store.GetNode(plan.GoalID)
	if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal || goalNode.State != "open" {
		t.Fatalf("reassessment goal node = %+v err=%v", goalNode, err)
	}
	found := false
	for _, item := range plan.Items {
		if strings.EqualFold(item.Surface, endpoint) {
			found = true
		}
	}
	if !found {
		t.Fatalf("plan missing new endpoint %q: %+v", endpoint, plan.Items)
	}
	node, err := created.Store.GetNode(plan.HintID)
	if err != nil || node == nil || node.Kind != db.KindHint || node.Origin != db.ReassessmentHintOrigin {
		t.Fatalf("hint node = %+v err=%v", node, err)
	}
	if !strings.Contains(string(node.Payload), "REASSESSMENT REQUESTED") || !strings.Contains(string(node.Payload), endpoint) {
		t.Fatalf("hint payload mismatch: %s", node.Payload)
	}
	resp = request("GET", "/api/tasks/"+created.ID+"/reassessment", "")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET saved plan status = %d: %s", resp.Code, resp.Body.String())
	}
	var saved db.ReassessmentPlan
	if err := json.Unmarshal(resp.Body.Bytes(), &saved); err != nil || saved.RequestedAt.IsZero() || len(saved.Items) != len(plan.Items) {
		t.Fatalf("saved plan = %s (%v)", resp.Body.String(), err)
	}
}

func TestTaskReassessmentRetryCompletesHandoffPG(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	created, err := s.m.CreateTaskWithOptions("reassessment retry", "re-check target endpoints", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, created.ID)
	root := fmt.Sprintf("reassess-retry-%d-%d.test", taskID, time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1 OR domain LIKE $2 OR url LIKE $2`, root, "%."+root+"%")
		_, _ = s.m.DeleteTask(created.ID, DeleteTaskOptions{})
	})
	as := s.m.Assets()
	if _, err := as.AddOperatorScope(taskID, "root_domain", root, "test scope"); err != nil {
		t.Fatal(err)
	}
	endpoint := "https://api." + root + "/auth/login"
	if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: endpoint, Method: "POST", TaskID: taskID}); err != nil {
		t.Fatal(err)
	}
	plan, err := as.RequestReassessment(taskID, "pending handoff", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Items) == 0 || plan.HintID != 0 {
		t.Fatalf("initial plan = %+v", plan)
	}
	resp := request("POST", "/api/tasks/"+created.ID+"/reassessment", `{"reason":"new reason that must not replace pending plan","limit":1}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("retry status = %d: %s", resp.Code, resp.Body.String())
	}
	var delivered db.ReassessmentPlan
	if err := json.Unmarshal(resp.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	if delivered.HintID <= 0 || delivered.GoalID <= 0 || !delivered.RequestedAt.Equal(plan.RequestedAt) || len(delivered.Items) != len(plan.Items) {
		t.Fatalf("retry rebuilt the plan instead of delivering handoff: before=%+v after=%+v", plan, delivered)
	}
	if delivered.Reason != "pending handoff" {
		t.Fatalf("retry reason = %q, want pending handoff", delivered.Reason)
	}
	node, err := created.Store.GetNode(delivered.HintID)
	if err != nil || node == nil || node.Kind != db.KindHint {
		t.Fatalf("retry hint node = %+v err=%v", node, err)
	}
}
