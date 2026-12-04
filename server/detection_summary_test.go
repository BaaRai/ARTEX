package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/intercept"
)

// seedDetectionRun stores a completed run with one validated rule whose title, body and summary carry the canary.
// It uses plain SQL on purpose: the test is about what leaves the server, not about the engine.
func seedDetectionRun(t *testing.T, a *ticketAPI, canary string) {
	t.Helper()
	pg := a.s.m.pg
	var run int64
	if err := pg.QueryRow(`INSERT INTO finding_detections(finding_id, path, status, outcome, snapshot, summary, finished_at)
		VALUES($1, 'engine', 'completed', 'validated', '{}', $2, now()) RETURNING id`, a.finding, "summary "+canary).Scan(&run); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO detection_rules(detection_id, finding_id, stage, format, title, body, validation, positive_hits, baseline_hits)
		VALUES($1, $2, 'attempt', 'sigma', $3, $4, 'validated', 3, 0)`, run, a.finding, "title "+canary, "body "+canary); err != nil {
		t.Fatal(err)
	}
}

// TestDetectionSummaryStaysOutOfAgentFacingOutput is the detection counterpart of the ticket id test (issue #87,
// rule 5): the summary, the rule tables and the rule text reach the HTTP lists and nothing an agent or a prompt reads.
func TestDetectionSummaryStaysOutOfAgentFacingOutput(t *testing.T) {
	a := newTicketAPI(t)
	pg := a.s.m.pg
	ctx := context.Background()
	const canary = "DETLEAK-7f31c2a9"
	seedDetectionRun(t, a, canary)

	// Not vacuous: the HTTP list, the detail and the patch answer carry the summary.
	var page struct {
		Items []struct {
			FindingID        string `json:"finding_id"`
			DetectionSummary *struct {
				Status       string `json:"status"`
				Outcome      string `json:"outcome"`
				RulesTotal   int    `json:"rules_total"`
				Validated    int    `json:"validated"`
				TelemetryGap int    `json:"telemetry_gap"`
			} `json:"detection_summary"`
		} `json:"items"`
	}
	w := a.do("GET", fmt.Sprintf("/api/exploration/findings?page=1&limit=50&task_id=%d", a.taskID), "", "", "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, it := range page.Items {
		if it.FindingID == strconv.FormatInt(a.finding, 10) {
			seen = true
			if s := it.DetectionSummary; s == nil || s.Status != "completed" || s.Outcome != "validated" || s.RulesTotal != 1 || s.Validated != 1 || s.TelemetryGap != 0 {
				t.Fatalf("list summary: %+v", it.DetectionSummary)
			}
		}
	}
	if !seen {
		t.Fatalf("the finding is not in the list: %s", w.Body)
	}
	for name, resp := range map[string]string{
		"detail": a.do("GET", a.path(), "", "", "").Body.String(),
		"patch":  a.patch(`{"status":"confirmed"}`).Body.String(),
		"task":   a.do("GET", "/api/exploration/findings?task="+strconv.FormatInt(a.taskID, 10), "", "", "").Body.String(),
	} {
		if !strings.Contains(resp, `"detection_summary"`) || !strings.Contains(resp, `"rules_total":1`) {
			t.Errorf("%s answer lacks the summary: %s", name, resp)
		}
		if strings.Contains(resp, canary) {
			t.Errorf("%s answer carries rule text: %s", name, resp)
		}
	}

	check := func(name, content string) {
		t.Helper()
		if content == "" {
			t.Fatalf("%s: empty output, the check would be vacuous", name)
		}
		low := strings.ToLower(content)
		if strings.Contains(content, canary) || strings.Contains(low, "detection_summary") || strings.Contains(low, "rules_total") ||
			strings.Contains(low, "detectionsummary") || strings.Contains(low, "detection_rules") {
			t.Fatalf("%s exposes detection state: %s", name, content)
		}
	}
	taskID := strconv.FormatInt(a.taskID, 10)
	list := workflowCall(t, ctx, a.s.toolListTaskFindings(), map[string]any{"task_id": taskID}, false)
	if !strings.Contains(list, strconv.FormatInt(a.finding, 10)) {
		t.Fatalf("list_task_findings does not list the fixture finding: %s", list)
	}
	check("list_task_findings", list)
	check("get_task_node_detail", workflowCall(t, ctx, a.s.toolGetTaskNodeDetail(), map[string]any{"task_id": taskID, "id": a.nodeID}, false))
	check("get_task_graph", workflowCall(t, ctx, a.s.toolGetTaskGraph(), map[string]any{"task_id": taskID}, false))
	check("get_finding_traffic", workflowCall(t, ctx, a.s.toolGetFindingTraffic(), map[string]any{"finding_id": a.finding}, false))

	mention, err := loadChatMention(pg, chatMentionRef{Kind: "finding", ID: a.finding})
	if err != nil || mention == nil {
		t.Fatal(mention, err)
	}
	blob, err := json.Marshal(mention)
	if err != nil {
		t.Fatal(err)
	}
	check("chat mention payload", string(blob))
	pageM, err := pg.SearchChatMentionsPage(ctx, "finding", strconv.FormatInt(a.finding, 10), "")
	if err != nil {
		t.Fatal(err)
	}
	blob, err = json.Marshal(pageM)
	if err != nil {
		t.Fatal(err)
	}
	check("chat mention search", string(blob))

	// Retest snapshot, as the retester agent reads it.
	r, _, _, err := pg.CreateFindingRetest(ctx, a.finding, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM finding_retests WHERE id=$1`, r.ID)
		pg.Exec(`DELETE FROM conversations WHERE id=$1`, *r.ConversationID)
	})
	var detail string
	if err := pg.QueryRow(`SELECT COALESCE(string_agg(detail||summary,' '),'') FROM conversation_activities WHERE conversation_id=$1`, *r.ConversationID).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	check("retest initial message", detail+r.InitialMessage())
	var contextTool actool.CoreTool
	for _, tool := range a.s.findingRetestTools() {
		if tool.Name() == "get_finding_retest_context" {
			contextTool = tool
		}
	}
	if contextTool == nil {
		t.Fatal("get_finding_retest_context is not defined")
	}
	out := workflowCall(t, intercept.WithConvID(ctx, *r.ConversationID), contextTool, map[string]any{}, false)
	if !strings.Contains(out, `"vulnclass"`) {
		t.Fatalf("retest context lost the finding: %s", out)
	}
	check("get_finding_retest_context", out)
}

// TestDetectionReadEndpoints covers the active list, the task coverage and the list filter over HTTP, and that all
// of them need the same authentication as the rest of the API.
func TestDetectionReadEndpoints(t *testing.T) {
	a := newTicketAPI(t)
	seedDetectionRun(t, a, "x")

	w := a.do("GET", "/api/exploration/findings/detections/active", "", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"detections":[`) {
		t.Fatalf("active: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), fmt.Sprintf(`"finding_id":%d`, a.finding)) {
		t.Fatalf("a completed run is listed as active: %s", w.Body)
	}
	if _, err := a.s.m.pg.Exec(`INSERT INTO finding_detections(finding_id, path, status, snapshot) VALUES($1,'engine','running','{}')`, a.finding); err != nil {
		t.Fatal(err)
	}
	w = a.do("GET", "/api/exploration/findings/detections/active", "", "", "")
	if !strings.Contains(w.Body.String(), fmt.Sprintf(`"finding_id":%d`, a.finding)) {
		t.Fatalf("a running run is not listed: %s", w.Body)
	}

	w = a.do("GET", fmt.Sprintf("/api/tasks/%d/detection-coverage", a.taskID), "", "", "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var cov struct {
		FindingsTotal  int `json:"findings_total"`
		WithDetection  int `json:"with_detection"`
		Running        int `json:"running"`
		RulesTotal     int `json:"rules_total"`
		WithValidated  int `json:"with_validated"`
		ValidatedRules int `json:"validated_rules"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &cov); err != nil {
		t.Fatal(err)
	}
	// The latest run is the running one without rules: it supersedes the completed run.
	if cov.FindingsTotal != 1 || cov.WithDetection != 1 || cov.Running != 1 || cov.RulesTotal != 0 || cov.WithValidated != 0 {
		t.Fatalf("coverage: %+v", cov)
	}
	if w := a.do("GET", "/api/tasks/999999999/detection-coverage", "", "", ""); w.Code != 404 {
		t.Fatalf("unknown task: %d", w.Code)
	}

	for _, p := range []string{"/api/exploration/findings/detections/active", fmt.Sprintf("/api/tasks/%d/detection-coverage", a.taskID)} {
		if w := a.do("GET", p, "", "", "not-a-token"); w.Code != 401 {
			t.Errorf("%s with a bad token: %d", p, w.Code)
		}
	}
	w = a.do("GET", fmt.Sprintf("/api/exploration/findings?page=1&limit=50&task_id=%d&detection=running", a.taskID), "", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"total":1`) {
		t.Fatalf("running filter: %d %s", w.Code, w.Body)
	}
	w = a.do("GET", fmt.Sprintf("/api/exploration/findings?page=1&limit=50&task_id=%d&detection=none", a.taskID), "", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"total":0`) {
		t.Fatalf("none filter: %d %s", w.Code, w.Body)
	}
}

// TestDetectionFilterWorksInEveryFindingsView runs the detection filter through the list, the groups, the asset
// tree and the filtered export: each builds its own SQL around the shared filter.
func TestDetectionFilterWorksInEveryFindingsView(t *testing.T) {
	a := newTicketAPI(t)
	pg := a.s.m.pg
	var run int64
	if err := pg.QueryRow(`INSERT INTO finding_detections(finding_id, path, status, outcome, snapshot, finished_at)
		VALUES($1, 'engine', 'completed', 'telemetry_gap', '{}', now()) RETURNING id`, a.finding).Scan(&run); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO detection_rules(detection_id, finding_id, stage, format, title, body, validation)
		VALUES($1, $2, 'attempt', 'sigma', 't', 'b', 'telemetry_gap')`, run, a.finding); err != nil {
		t.Fatal(err)
	}
	task := strconv.FormatInt(a.taskID, 10)
	get := func(path string) (int, string) {
		w := a.do("GET", path, "", "", "")
		return w.Code, w.Body.String()
	}
	for _, tc := range []struct {
		filter string
		want   int // the fixture task has one finding
	}{{"gap", 1}, {"none", 0}, {"validated", 0}} {
		q := "detection=" + tc.filter + "&task_id=" + task
		if code, body := get("/api/exploration/findings?page=1&limit=20&" + q); code != 200 || !strings.Contains(body, fmt.Sprintf(`"total":%d`, tc.want)) {
			t.Errorf("list %s: %d %s", tc.filter, code, body)
		}
		if code, body := get("/api/exploration/findings/groups?page=1&limit=20&" + q); code != 200 || !strings.Contains(body, fmt.Sprintf(`"finding_total":%d`, tc.want)) {
			t.Errorf("groups %s: %d %s", tc.filter, code, body)
		}
		if code, body := get("/api/exploration/findings/asset-tree?" + q); code != 200 || !strings.Contains(body, fmt.Sprintf(`"finding_total":%d`, tc.want)) {
			t.Errorf("asset tree %s: %d %s", tc.filter, code, body)
		}
		code, body := get("/api/exploration/findings/export?format=csv&scope=filtered&" + q)
		if code != 200 {
			t.Errorf("export %s: %d %s", tc.filter, code, body)
		}
		if has := strings.Contains(body, fmt.Sprintf("%d", a.finding)); tc.want == 1 && !has {
			t.Errorf("export %s lacks the finding: %s", tc.filter, body)
		}
	}
}
