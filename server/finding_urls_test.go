package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Pure: FindingDTO carries affected_urls and omits it when empty; the node
// payload and FindingMeta override paths both populate it.
func TestFindingDTOAffectedURLs(t *testing.T) {
	want := []string{"https://app.example.test/api/orders/42"}
	d := findingFromDB(&db.DBFinding{ID: 1, AffectedURLs: want}, nil)
	if !slices.Equal(d.AffectedURLs, want) {
		t.Fatalf("findingFromDB lost affected_urls: %+v", d)
	}
	raw, _ := json.Marshal(d)
	if !strings.Contains(string(raw), `"affected_urls":["https://app.example.test/api/orders/42"]`) {
		t.Fatalf("JSON missing affected_urls: %s", raw)
	}
	raw, _ = json.Marshal(findingFromDB(&db.DBFinding{ID: 2}, nil))
	if strings.Contains(string(raw), "affected_urls") {
		t.Fatalf("empty affected_urls should be omitted: %s", raw)
	}

	node := &db.Node{
		ID:      5,
		Kind:    db.KindFinding,
		Payload: json.RawMessage(`{"vulnclass":"sqli","summary":"from node","affected_urls":["https://node.example.test/p"]}`),
	}
	if nd := findingDTO(node); !slices.Equal(nd.AffectedURLs, []string{"https://node.example.test/p"}) {
		t.Fatalf("findingDTO affected_urls = %#v", nd.AffectedURLs)
	}
	meta := map[int64]db.FindingMeta{
		5: {ID: 9, Status: db.FindingPending, AffectedURLs: []string{"https://db.example.test/q"}},
	}
	ds := findingDTOsForOwner("1", "task", []*db.Node{node}, meta, nil)
	if len(ds) != 1 || !slices.Equal(ds[0].AffectedURLs, []string{"https://db.example.test/q"}) {
		t.Fatalf("findingDTOsForOwner affected_urls = %#v", ds)
	}
}

func TestFindingFilterFromQueryAffectedURL(t *testing.T) {
	f := findingFilterFromQuery(url.Values{"affected_url": {" https://app.example.test/api/orders/42 "}})
	if f.AffectedURL != "https://app.example.test/api/orders/42" {
		t.Fatalf("affected_url filter = %q", f.AffectedURL)
	}
	if got := findingFilterFromQuery(url.Values{}).AffectedURL; got != "" {
		t.Fatalf("missing affected_url filter = %q", got)
	}
}

// PG: the list API carries affected_urls, the affected_url filter narrows both
// the global and task views, and PATCH replaces/clears the list on the row and
// the exploration node payload.
func TestFindingsAPIAndPatchAffectedURLs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	marker := fmt.Sprintf("__affected_urls_%d__", time.Now().UnixNano())
	task, err := m.CreateTask("affected urls api", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	var findingID int64
	defer func() {
		if findingID > 0 {
			_, _ = m.pg.DeleteFinding(findingID)
		}
		_, _ = m.pg.Exec(`DELETE FROM findings WHERE vulnclass=$1`, marker)
		_ = m.pg.DeleteTask(taskID)
	}()
	want := []string{"https://app.example.test/api/orders/42", "https://app.example.test/admin"}
	rec, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskID, VulnClass: marker, Severity: "high", Summary: "affected urls api", Worker: "test",
		AffectedURLs: want,
	})
	if err != nil {
		t.Fatal(err)
	}
	findingID = rec.FindingID
	s := &Server{m: m}

	list := func(query string) (int, []FindingDTO, int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/exploration/findings?"+query, nil)
		w := httptest.NewRecorder()
		s.findings(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("findings status=%d body=%s", w.Code, w.Body.String())
		}
		var page struct {
			Items []FindingDTO `json:"items"`
			Total int          `json:"total"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return w.Code, page.Items, page.Total
	}

	hitQuery := "vulnclass=" + url.QueryEscape(marker) + "&page=1&limit=10&affected_url=" + url.QueryEscape(want[0])
	_, items, total := list(hitQuery)
	if total != 1 || len(items) != 1 || items[0].FindingID != strconv.FormatInt(rec.FindingID, 10) || !slices.Equal(items[0].AffectedURLs, want) {
		t.Fatalf("filtered list: total=%d items=%+v", total, items)
	}
	_, items, total = list("vulnclass=" + url.QueryEscape(marker) + "&page=1&limit=10&affected_url=" + url.QueryEscape("https://app.example.test/missing"))
	if total != 0 || len(items) != 0 {
		t.Fatalf("miss filter: total=%d items=%+v", total, items)
	}

	taskReq := httptest.NewRequest(http.MethodGet, "/api/exploration/findings?task="+task.ID, nil)
	taskRec := httptest.NewRecorder()
	s.findings(taskRec, taskReq)
	if taskRec.Code != http.StatusOK {
		t.Fatalf("task findings status=%d body=%s", taskRec.Code, taskRec.Body.String())
	}
	var taskFindings []FindingDTO
	if err := json.Unmarshal(taskRec.Body.Bytes(), &taskFindings); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range taskFindings {
		if f.FindingID == strconv.FormatInt(rec.FindingID, 10) {
			found = true
			if !slices.Equal(f.AffectedURLs, want) {
				t.Fatalf("task findings affected_urls = %#v, want %#v", f.AffectedURLs, want)
			}
		}
	}
	if !found {
		t.Fatalf("finding %d missing from task findings list: %+v", rec.FindingID, taskFindings)
	}

	patch := func(body string) (int, FindingDTO) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/"+strconv.FormatInt(rec.FindingID, 10), strings.NewReader(body))
		req.SetPathValue("id", strconv.FormatInt(rec.FindingID, 10))
		w := httptest.NewRecorder()
		s.patchFinding(w, req)
		var dto FindingDTO
		if w.Code == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code, dto
	}
	updated := []string{"https://app.example.test/v2/orders/7"}
	if code, dto := patch(`{"affected_urls":["https://app.example.test/v2/orders/7"]}`); code != http.StatusOK || !slices.Equal(dto.AffectedURLs, updated) {
		t.Fatalf("patch affected_urls: code=%d dto=%+v", code, dto)
	}
	var payload []byte
	if err := m.pg.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, rec.NodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"affected_urls": ["https://app.example.test/v2/orders/7"]`) && !strings.Contains(string(payload), `"affected_urls":["https://app.example.test/v2/orders/7"]`) {
		t.Fatalf("node payload not synced: %s", payload)
	}
	if code, _ := patch(`{"affected_urls":["not-a-url"]}`); code != http.StatusBadRequest {
		t.Fatalf("invalid patch code=%d, want 400", code)
	}
	if f, err := m.pg.GetFinding(rec.FindingID); err != nil || f == nil || !slices.Equal(f.AffectedURLs, updated) {
		t.Fatalf("invalid patch changed stored urls: %+v err=%v", f, err)
	}
	if code, dto := patch(`{"affected_urls":[]}`); code != http.StatusOK || len(dto.AffectedURLs) != 0 {
		t.Fatalf("clear patch: code=%d dto=%+v", code, dto)
	}
	if code, _ := patch(`{}`); code != http.StatusBadRequest {
		t.Fatalf("empty patch code=%d, want 400", code)
	}
}

// PG: the export endpoint rejects exports over the affected-URL byte budget
// before staging findings, and does not return a file attachment.
func TestFindingsExportRejectsOverLimitAffectedURLs(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	if _, err := s.m.pg.Exec(`UPDATE findings SET affected_urls = ARRAY(SELECT 'https://app.example.test/' || repeat('a', 1900) || g::text FROM generate_series(1, 5000) g) WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	w := req("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=json", f.FindingID), "")
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized export status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "finding export too large") || w.Header().Get("Content-Disposition") != "" {
		t.Fatalf("oversized export headers=%v body=%s", w.Header(), w.Body.String())
	}
}

// PG: update_finding_report saves report and affected_urls in one transaction.
// If the exploration-node payload sync fails, neither the report nor
// affected_urls changes, so a new report cannot be left behind with stale
// verification.
func TestUpdateFindingReportAffectedURLsAtomicWithReport(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	if msg, isErr := updateReport(t, s, f.NodeID, ""); isErr {
		t.Fatalf("initial report failed: %s", msg)
	}
	beforeStatus, beforePOE, beforeNote, beforeReport := storedVerification(t, s, f.FindingID)
	if beforeReport != "# report" {
		t.Fatalf("initial report = %q, want # report", beforeReport)
	}

	if _, err := s.m.pg.Exec(`CREATE OR REPLACE FUNCTION artex_test_fail_affected_urls_sync() RETURNS trigger AS $$
BEGIN
	IF NEW.id = TG_ARGV[0]::bigint AND (NEW.payload->'affected_urls') IS DISTINCT FROM (OLD.payload->'affected_urls') THEN
		RAISE EXCEPTION 'forced affected_urls node sync failure';
	END IF;
	RETURN NEW;
END;
$$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	triggerName := fmt.Sprintf("artex_test_fail_affected_urls_%d", f.FindingID)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON exploration_nodes`, triggerName))
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS artex_test_fail_affected_urls_sync()`)
	})
	if _, err := s.m.pg.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE ON exploration_nodes FOR EACH ROW EXECUTE FUNCTION artex_test_fail_affected_urls_sync('%d')`, triggerName, f.NodeID)); err != nil {
		t.Fatal(err)
	}

	msg, isErr := updateReportText(t, s, f.NodeID, "# changed report", `,"poe_level":3,"evidence_quotes":["x"],"affected_urls":["https://app.example.test/v2/orders/7"]`)
	if !isErr || !strings.Contains(msg, "forced affected_urls node sync failure") {
		t.Fatalf("forced node sync failure: isErr=%v msg=%q", isErr, msg)
	}
	afterStatus, afterPOE, afterNote, afterReport := storedVerification(t, s, f.FindingID)
	if afterReport != beforeReport || afterReport == "# changed report" || afterStatus != beforeStatus || afterPOE != beforePOE || afterNote != beforeNote {
		t.Fatalf("failed affected_urls write changed finding: before=(%s,%d,%q,%q) after=(%s,%d,%q,%q)", beforeStatus, beforePOE, beforeNote, beforeReport, afterStatus, afterPOE, afterNote, afterReport)
	}
	got, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || got == nil || len(got.AffectedURLs) != 0 {
		t.Fatalf("failed affected_urls write changed stored urls: %+v err=%v", got, err)
	}
	var payload []byte
	if err := s.m.pg.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, f.NodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "v2/orders/7") {
		t.Fatalf("failed affected_urls write changed node payload: %s", payload)
	}
}

// PG: update_finding_report with affected_urls still runs verification
// reassessment with the combined save.
func TestUpdateFindingReportAffectedURLsReassessesVerification(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	want := []string{"https://app.example.test/api/orders/42"}
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"],"affected_urls":["https://app.example.test/api/orders/42"]`)
	if isErr || !strings.Contains(msg, "verification: verified") {
		t.Fatalf("update with affected_urls: isErr=%v msg=%q", isErr, msg)
	}
	status, poe, _, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 {
		t.Fatalf("stored verification: status=%s poe=%d, want verified/3", status, poe)
	}
	got, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || got == nil || !slices.Equal(got.AffectedURLs, want) {
		t.Fatalf("stored affected_urls: got=%+v err=%v want=%#v", got, err, want)
	}
}

// PG: the schema upgrade adds affected_urls to both finding tools without
// overwriting custom schemas, descriptions, bindings or enabled flags, and is
// idempotent.
func TestSeedFindingAffectedURLsSchema(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	// Register Close before the row restores below: t.Cleanup runs in reverse
	// order, so the rows are restored while the pool is still open.
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m}
	// Seed the system tools through the server startup path so the test also
	// runs alone on a fresh database.
	wireTools(m.pg, nil)
	s.seedOrchestrationTools()
	keys := []string{"report_finding", "update_finding_report"}
	for _, key := range keys {
		old, err := m.pg.GetTool(key)
		if err != nil || old == nil {
			t.Fatalf("missing tool %s: %v", key, err)
		}
		key := key
		t.Cleanup(func() {
			bindings, _ := json.Marshal(old.Agents)
			if err := m.pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled); err != nil {
				t.Errorf("restore tool %s: %v", key, err)
			}
		})
		custom := json.RawMessage(`{"type":"object","properties":{"evidence":{"type":"string","description":"user evidence instructions"}},"required":["evidence"]}`)
		if err := m.pg.UpdateTool(key, "user description", custom, json.RawMessage(`["worker"]`), false); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // idempotent
		s.seedFindingAffectedURLsSchema()
	}
	for _, key := range keys {
		tool, err := m.pg.GetTool(key)
		if err != nil || tool == nil {
			t.Fatalf("GetTool(%s): %v", key, err)
		}
		var schema struct {
			Properties map[string]map[string]any `json:"properties"`
			Required   []string                  `json:"required"`
		}
		if err := json.Unmarshal(tool.Schema, &schema); err != nil {
			t.Fatal(err)
		}
		prop := schema.Properties["affected_urls"]
		if prop["type"] != "array" {
			t.Fatalf("%s upgrade did not add affected_urls: %s", key, tool.Schema)
		}
		items, _ := prop["items"].(map[string]any)
		if items["type"] != "string" {
			t.Fatalf("%s affected_urls items type = %v, want string", key, items["type"])
		}
		if tool.Enabled || tool.Description != "user description" || len(schema.Required) != 1 || schema.Required[0] != "evidence" || schema.Properties["evidence"]["description"] != "user evidence instructions" {
			t.Fatalf("%s custom configuration overwritten: %+v %s", key, tool, tool.Schema)
		}
	}
}

// PG: update_finding_report replaces affected_urls on the stored finding and on
// the exploration node payload, keeps the list when the field is omitted, and
// clears both when it is passed as [].
func TestUpdateFindingReportAffectedURLs(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	storedURLs := func() []string {
		t.Helper()
		got, err := s.m.pg.GetFinding(f.FindingID)
		if err != nil || got == nil {
			t.Fatalf("GetFinding: %v %+v", err, got)
		}
		return got.AffectedURLs
	}
	payloadURLs := func() ([]string, bool) {
		t.Helper()
		var raw []byte
		if err := s.m.pg.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, f.NodeID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var node map[string]json.RawMessage
		if err := json.Unmarshal(raw, &node); err != nil {
			t.Fatal(err)
		}
		v, ok := node["affected_urls"]
		if !ok {
			return nil, false
		}
		var urls []string
		if err := json.Unmarshal(v, &urls); err != nil {
			t.Fatal(err)
		}
		return urls, true
	}

	want := []string{"https://app.example.test/api/orders/42", "https://app.example.test/admin"}
	msg, isErr := updateReport(t, s, f.NodeID, `,"affected_urls":["https://app.example.test/api/orders/42","https://app.example.test/admin"]`)
	if isErr {
		t.Fatalf("update with affected_urls failed: %s", msg)
	}
	if got := storedURLs(); !slices.Equal(got, want) {
		t.Fatalf("stored affected_urls = %#v, want %#v", got, want)
	}
	if got, ok := payloadURLs(); !ok || !slices.Equal(got, want) {
		t.Fatalf("node payload affected_urls = %#v ok=%v, want %#v", got, ok, want)
	}

	// Omitting affected_urls keeps the stored list and the node payload.
	if msg, isErr := updateReport(t, s, f.NodeID, ""); isErr {
		t.Fatalf("update without affected_urls failed: %s", msg)
	}
	if got := storedURLs(); !slices.Equal(got, want) {
		t.Fatalf("omitted affected_urls changed stored list: %#v", got)
	}
	if got, ok := payloadURLs(); !ok || !slices.Equal(got, want) {
		t.Fatalf("omitted affected_urls changed node payload: %#v ok=%v", got, ok)
	}

	// An invalid list is rejected and changes neither the stored list nor the node payload.
	if msg, isErr := updateReport(t, s, f.NodeID, `,"affected_urls":["not-a-url"]`); !isErr {
		t.Fatalf("invalid affected_urls accepted: %s", msg)
	}
	if got := storedURLs(); !slices.Equal(got, want) {
		t.Fatalf("invalid affected_urls changed stored list: %#v", got)
	}
	if got, ok := payloadURLs(); !ok || !slices.Equal(got, want) {
		t.Fatalf("invalid affected_urls changed node payload: %#v ok=%v", got, ok)
	}

	// Passing [] clears the stored list and leaves an empty array on the node payload.
	if msg, isErr := updateReport(t, s, f.NodeID, `,"affected_urls":[]`); isErr {
		t.Fatalf("clear affected_urls failed: %s", msg)
	}
	if got := storedURLs(); len(got) != 0 {
		t.Fatalf("cleared stored affected_urls = %#v", got)
	}
	if got, ok := payloadURLs(); !ok || got == nil || len(got) != 0 {
		t.Fatalf("cleared node payload affected_urls = %#v ok=%v, want present empty array", got, ok)
	}
}
