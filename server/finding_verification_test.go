package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const verificationBody = "HTTP/1.1 200 OK\nuser   admin:\tx7\nend of dump"

func TestNormalizeEvidenceText(t *testing.T) {
	cases := map[string]string{
		"  a\t\tb\r\n c  ": "a b c",
		"Admin  User":      "Admin User", // case is kept
		"":                 "",
	}
	for in, want := range cases {
		if got := normalizeEvidenceText(in); got != want {
			t.Fatalf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShortQuoteCapsAtSixtyRunes(t *testing.T) {
	long := strings.Repeat("é", 100)
	if got := []rune(shortQuote(long)); len(got) != verificationNoteQuoteLen {
		t.Fatalf("shortQuote kept %d runes, want %d", len(got), verificationNoteQuoteLen)
	}
}

// verificationFixture returns a server with one finding whose traffic "a" is
// bound with the given role and whose response body is verificationBody.
func verificationFixture(t *testing.T, role string) (*Server, *db.RecordedFinding, func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	s, f, req := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, findingTaskID(t, s, f.FindingID), "a", []byte(verificationBody))
	if role != "" {
		base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
		w := req("POST", base, fmt.Sprintf(`{"traffic_refs":[{"traffic_id":"a","role":%q}]}`, role))
		if w.Code != 200 {
			t.Fatalf("bind: %d %s", w.Code, w.Body)
		}
	}
	return s, f, req
}

// updateReport calls update_finding_report with the node id, as the agent does.
// The call carries the finding's owning task, which is what scopes the write.
func updateReport(t *testing.T, s *Server, nodeID int64, extra string) (string, bool) {
	t.Helper()
	ctx := findingTaskContext(t, s, nodeID)
	in := fmt.Sprintf(`{"finding_id":%d,"report":"# report","evidence_version":null%s}`, nodeID, extra)
	res, err := s.toolUpdateFindingReport().Call(ctx, json.RawMessage(in), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

// findingTaskContext returns a tool ctx attributed to the task that owns the
// finding behind nodeID, i.e. the context a reporter run for that task carries.
func findingTaskContext(t *testing.T, s *Server, nodeID int64) context.Context {
	t.Helper()
	ctx := context.Background()
	id, err := s.m.pg.FindingIDByNodeID(nodeID)
	if err != nil {
		t.Fatalf("resolve finding for node %d: %v", nodeID, err)
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("load finding %d: %v %+v", id, err, f)
	}
	return agent.WithRunInfo(ctx, agent.RunInfo{TaskID: *f.TaskID})
}

func storedVerification(t *testing.T, s *Server, findingID int64) (status string, poe int, note, report string) {
	t.Helper()
	if err := s.m.pg.QueryRow(`SELECT verification_status, poe_level, verification_note, report FROM findings WHERE id=$1`, findingID).
		Scan(&status, &poe, &note, &report); err != nil {
		t.Fatal(err)
	}
	return
}

func verificationFindingStore(t *testing.T, s *Server, findingID int64) *db.ExplorationStore {
	t.Helper()
	var explorationID int64
	if err := s.m.pg.QueryRow(`SELECT t.exploration_id FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$1`, findingID).Scan(&explorationID); err != nil {
		t.Fatal(err)
	}
	return s.m.pg.Exploration(explorationID)
}

func recordDNSLogCallback(t *testing.T, store *db.ExplorationStore, allocationID string) int64 {
	t.Helper()
	taskID, err := store.TaskID()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(db.OOBCallbackActivityMetadata{
		Source: db.OOBCallbackSourceTarget, OOBCallback: true, TaskID: taskID, AllocationID: allocationID,
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.AppendActivity(db.Activity{
		Worker:   db.OOBCallbackToolDNSLog,
		Kind:     db.ActivityKindOOBCallback,
		Tool:     db.OOBCallbackToolDNSLog,
		Summary:  "sensitive-callback-summary",
		Detail:   "sensitive-callback-payload",
		Metadata: metadata,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func recordLateDNSLogCallback(t *testing.T, store *db.ExplorationStore, allocationID string) int64 {
	t.Helper()
	taskID, err := store.TaskID()
	if err != nil {
		t.Fatal(err)
	}
	metadata, _ := json.Marshal(db.OOBCallbackActivityMetadata{
		Source: db.OOBCallbackSourceTarget, OOBCallback: true, TaskID: taskID, AllocationID: allocationID,
	})
	actID, _, committed, err := store.RecordDNSLogOOBTx(t.Context(), taskID, db.Activity{
		Worker: db.OOBCallbackToolDNSLog, Kind: db.ActivityKindOOBCallback, Tool: db.OOBCallbackToolDNSLog,
		Summary: "OOB DNSLog callback observed", Detail: "sensitive-late-callback-payload", Metadata: metadata,
	}, map[string]any{"source": db.OOBCallbackSourceTarget, "allocation_id": allocationID}, 0, true,
		func(_ db.Activity, _ int64, _ bool, txCommit func() error) (bool, error) { return true, txCommit() })
	if err != nil || !committed || actID <= 0 {
		t.Fatalf("record late callback: id=%d committed=%v err=%v", actID, committed, err)
	}
	return actID
}

func oobEvidence(activityID int64, allocationID string) string {
	return fmt.Sprintf(`,"verification_evidence":{"kind":"oob_callback","activity_id":%d,"allocation_id":%q}`, activityID, allocationID)
}

func TestVerificationNoBindingPOE4Unverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":4,"evidence_quotes":["x7"]`)
	if isErr || !strings.Contains(msg, "verification: unverified - no proof traffic bound") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 4 || note != "no proof traffic bound" || report == "" {
		t.Fatalf("stored: status=%s poe=%d note=%q report=%q", status, poe, note, report)
	}
}

func TestVerificationProofPOE3MissingQuoteUnverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["secret=999"]`)
	if isErr || !strings.Contains(msg, "warning:") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.HasPrefix(note, "quote not found in bound evidence: secret=999") || report == "" {
		t.Fatalf("stored: status=%s note=%q report=%q", status, note, report)
	}
}

func TestVerificationProofPOE3ExactQuoteVerified(t *testing.T) {
	s, f, _ := verificationFixture(t, "verification")
	// The quote differs from the body only in whitespace runs: it must still match.
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("stored: status=%s poe=%d note=%q", status, poe, note)
	}
}

func TestVerificationShortQuoteUnverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	// "x7" is present in the body but below verificationMinQuoteRunes: it must not count.
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["x7"]`)
	if isErr || !strings.Contains(msg, "verification: unverified - evidence quote too short") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || note != "evidence quote too short" {
		t.Fatalf("stored: status=%s note=%q", status, note)
	}
}

func TestVerificationOldStyleCallUnverifiedWithoutError(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, "")
	if isErr || !strings.Contains(msg, "verification: unverified") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, _, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 0 || report == "" {
		t.Fatalf("stored: status=%s poe=%d report=%q", status, poe, report)
	}
}

func TestVerificationUnreadableStoreNotAssessedReportSaved(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	// Remove the blobs behind the bound snapshot: the evidence store cannot open the body.
	if err := os.RemoveAll(filepath.Join(s.m.dir, "evidence")); err != nil {
		t.Fatal(err)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: not_assessed") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationNotAssessed || !strings.HasPrefix(note, "evidence body unreadable") || report == "" {
		t.Fatalf("stored: status=%s note=%q report=%q", status, note, report)
	}
}

func TestVerificationRejectsOutOfRangePOE(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":9`)
	if !isErr || !strings.Contains(msg, "invalid poe_level 9") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	if _, _, _, report := storedVerification(t, s, f.FindingID); report != "" {
		t.Fatal("report must not be written when the input is rejected")
	}
}

func TestVerificationColumnsExistWithHonestDefaults(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_name='findings' AND column_name IN ('poe_level','verification_status','verification_note')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("expected 3 verification columns, found %d", n)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 0 || note != "" {
		t.Fatalf("new row: status=%s poe=%d note=%q", status, poe, note)
	}
}

// reportCall invokes update_finding_report with the given ctx, asserting only the
// transport (not the tool's IsError, which the caller decides).
func reportCall(t *testing.T, s *Server, ctx context.Context, nodeID int64, report, extra string) (string, bool) {
	t.Helper()
	in := fmt.Sprintf(`{"finding_id":%d,"report":%q%s}`, nodeID, report, extra)
	res, err := s.toolUpdateFindingReport().Call(ctx, json.RawMessage(in), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

// TestUpdateFindingReportScopedToOwningTask is the GHSA-ph8r regression: the
// node-id write path used to be task-agnostic, so any agent holding the tool
// could overwrite another task's report and verification. The caller's task
// (RunInfo for task runs, SourceTasks for triggered chat runs) must own the
// finding; inherited findings stay read-only; an unknown caller fails closed.
func TestUpdateFindingReportScopedToOwningTask(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	stored, err := pg.GetFinding(f.FindingID)
	if err != nil || stored == nil || stored.TaskID == nil {
		t.Fatalf("load finding: %v %+v", err, stored)
	}
	ownerID := *stored.TaskID

	// The owning task may write its own finding.
	ownCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: ownerID})
	msg, isErr := reportCall(t, s, ownCtx, f.NodeID, "## owner report", "")
	if isErr {
		t.Fatalf("owner update refused: %q", msg)
	}
	if _, _, _, report := storedVerification(t, s, f.FindingID); report != "## owner report" {
		t.Fatalf("owner report not stored: %q", report)
	}
	// Seed a distinctive verification state; no foreign write may disturb it.
	if err := pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, "existing proof"); err != nil {
		t.Fatal(err)
	}
	assertUntouched := func(when string) {
		t.Helper()
		status, poe, note, report := storedVerification(t, s, f.FindingID)
		if status != db.VerificationVerified || poe != 3 || note != "existing proof" || report != "## owner report" {
			t.Fatalf("%s changed the finding: status=%s poe=%d note=%q report=%q", when, status, poe, note, report)
		}
	}

	// An unrelated task cannot overwrite the report or verification.
	foreign, err := s.m.CreateTaskWithOptions("foreign scope", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	foreignID, _ := strconv.ParseInt(foreign.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(foreignID) })
	foreignCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: foreignID})
	msg, isErr = reportCall(t, s, foreignCtx, f.NodeID, "## foreign report", `,"poe_level":4,"evidence_quotes":["x7"]`)
	if !isErr || !strings.Contains(msg, "belongs to another task") {
		t.Fatalf("foreign task write not refused: err=%v %q", isErr, msg)
	}
	assertUntouched("foreign task write")

	// A task that inherited the finding reads it but cannot write it.
	child, err := s.m.CreateTaskWithOptions("inherited scope", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{ownerID}})
	if err != nil {
		t.Fatal(err)
	}
	childID, _ := strconv.ParseInt(child.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(childID) })
	childCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: childID})
	msg, isErr = reportCall(t, s, childCtx, f.NodeID, "## inherited report", "")
	if !isErr || !strings.Contains(msg, "read-only") {
		t.Fatalf("inherited write not refused: err=%v %q", isErr, msg)
	}
	assertUntouched("inherited task write")

	// With no task context at all (a manual chat), the write fails closed.
	msg, isErr = reportCall(t, s, context.Background(), f.NodeID, "## chat report", "")
	if !isErr || !strings.Contains(msg, "requires a task context") {
		t.Fatalf("unknown task write not refused: err=%v %q", isErr, msg)
	}
	assertUntouched("unknown task write")

	// A triggered chat run carries its source task as a server-owned ctx value,
	// so the reporter path is allowed for the owning task and refused for others.
	triggeredOwn := agent.WithSourceTasks(context.Background(), []int64{ownerID})
	if msg, isErr = reportCall(t, s, triggeredOwn, f.NodeID, "## triggered owner report", ""); isErr {
		t.Fatalf("triggered owner update refused: %q", msg)
	}
	triggeredForeign := agent.WithSourceTasks(context.Background(), []int64{foreignID})
	if msg, isErr = reportCall(t, s, triggeredForeign, f.NodeID, "## triggered foreign report", ""); !isErr || !strings.Contains(msg, "belongs to another task") {
		t.Fatalf("triggered foreign update not refused: err=%v %q", isErr, msg)
	}
}

func TestVerificationProofPOE3BrotliQuoteVerified(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	compressed := brotliBody(t, []byte(verificationBody))
	if _, err := s.m.traffic.DB().Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES('br1',1,'evidence.local','GET','/','http://evidence.local/',200,'text/plain',0,?,'',?)`,
		len(compressed), strconv.FormatInt(findingTaskID(t, s, f.FindingID), 10),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(
		`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES('br1','GET / HTTP/1.1','HTTP/1.1 200 OK' || char(10) || 'Content-Encoding: br' || char(10),?,?)`,
		[]byte{}, compressed,
	); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	if w := req("POST", base, `{"traffic_refs":[{"traffic_id":"br1","role":"proof"}]}`); w.Code != 200 {
		t.Fatalf("bind br1: %d %s", w.Code, w.Body)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin: x7 end of dump"]`)
	if isErr || !strings.Contains(msg, "verification: verified") {
		t.Fatalf("unexpected brotli verification result: err=%v %q", isErr, msg)
	}
	status, poe, _, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 {
		t.Fatalf("stored: status=%s poe=%d, want verified/3", status, poe)
	}
}

func TestFindingVerificationSchemaUpgradeAddsOptionalTypedEvidence(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	old, err := s.m.pg.GetTool("update_finding_report")
	if err != nil || old == nil {
		t.Fatal("missing update_finding_report", err)
	}
	t.Cleanup(func() {
		bindings, _ := json.Marshal(old.Agents)
		_ = s.m.pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
	})
	custom := json.RawMessage(`{"type":"object","properties":{"report":{"type":"string","description":"user report"},"poe_level":{"type":"integer","description":"user poe customization"}},"required":["report"]}`)
	if err := s.m.pg.UpdateTool(old.Key, old.Description, custom, json.RawMessage(`["reporter"]`), old.Enabled); err != nil {
		t.Fatal(err)
	}
	s.seedFindingVerificationSchema()
	upgraded, err := s.m.pg.GetTool("update_finding_report")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(upgraded.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties["verification_evidence"]) == 0 || len(schema.Properties["evidence_quotes"]) == 0 {
		t.Fatalf("verification properties not upgraded: %s", upgraded.Schema)
	}
	if !strings.Contains(string(schema.Properties["poe_level"]), "user poe customization") {
		t.Fatalf("custom poe_level overwritten: %s", schema.Properties["poe_level"])
	}
	if len(schema.Required) != 1 || schema.Required[0] != "report" {
		t.Fatalf("typed evidence became required: %v", schema.Required)
	}
}

func TestVerificationTypedHTTPResponseExactQuoteVerified(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	extra := `,"poe_level":3,"evidence_quotes":["user admin:  x7"],"verification_evidence":{"kind":"http_response"}`
	msg, isErr := updateReport(t, s, f.NodeID, extra)
	if isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("stored: status=%s poe=%d note=%q", status, poe, note)
	}
}

func TestVerificationOOBCallbackRecordedEventVerified(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	const allocationID = "allocation-sensitive-token"
	activityID := recordDNSLogCallback(t, verificationFindingStore(t, s, f.FindingID), allocationID)
	for _, test := range []struct {
		name  string
		extra string
	}{
		{name: "without PoE or quotes", extra: oobEvidence(activityID, allocationID)},
		// The callback verifies the event, while the server must not adopt PoE
		// L4 or proof impact from model declarations.
		{name: "declarations do not set impact", extra: `,"poe_level":4,"evidence_quotes":["model claims impact"]` + oobEvidence(activityID, allocationID)},
	} {
		t.Run(test.name, func(t *testing.T) {
			msg, isErr := updateReport(t, s, f.NodeID, test.extra)
			if isErr || !strings.Contains(msg, fmt.Sprintf("verification: verified (recorded OOB callback activity %d)", activityID)) {
				t.Fatalf("unexpected result: err=%v %q", isErr, msg)
			}
			for _, secret := range []string{allocationID, "sensitive-callback-summary", "sensitive-callback-payload"} {
				if strings.Contains(msg, secret) {
					t.Fatalf("tool result exposed recorded evidence %q: %q", secret, msg)
				}
			}
			status, poe, note, report := storedVerification(t, s, f.FindingID)
			if status != db.VerificationVerified || poe != 0 || note != "" || report == "" {
				t.Fatalf("stored: status=%s poe=%d note=%q report=%q", status, poe, note, report)
			}
		})
	}
}

func TestVerificationOOBLateRecordedEventVerified(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	allocationID := "late-allocation-sensitive-token"
	activityID := recordLateDNSLogCallback(t, verificationFindingStore(t, s, f.FindingID), allocationID)
	msg, isErr := updateReport(t, s, f.NodeID, oobEvidence(activityID, allocationID))
	if isErr || !strings.Contains(msg, fmt.Sprintf("verification: verified (recorded OOB callback activity %d)", activityID)) {
		t.Fatalf("unexpected late verification result: err=%v %q", isErr, msg)
	}
	if strings.Contains(msg, allocationID) || strings.Contains(msg, "sensitive-late-callback-payload") {
		t.Fatalf("late callback result exposed sensitive evidence: %q", msg)
	}
	status, poe, _, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 0 {
		t.Fatalf("late callback stored status=%s poe=%d", status, poe)
	}
}

func TestVerificationOOBCallbackRejectsInvalidReferences(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	store := verificationFindingStore(t, s, f.FindingID)
	const allocationID = "allocation-one"
	activityID := recordDNSLogCallback(t, store, allocationID)

	other, err := s.m.CreateTask("unrelated verification task", "local evidence", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := strconv.ParseInt(other.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, otherID)
		_ = s.m.pg.DeleteTask(otherID)
	})
	otherActivityID := recordDNSLogCallback(t, other.Store, allocationID)

	taskID, err := store.TaskID()
	if err != nil {
		t.Fatal(err)
	}
	ordinaryMetadata, _ := json.Marshal(db.OOBCallbackActivityMetadata{
		Source: db.OOBCallbackSourceTarget, OOBCallback: true, TaskID: taskID, AllocationID: allocationID,
	})
	ordinaryActivityID, err := store.AppendActivity(db.Activity{Kind: "tool_result", Detail: "model declares callback observed", Metadata: ordinaryMetadata})
	if err != nil {
		t.Fatal(err)
	}
	unlinkedActivityID, err := store.AppendActivity(db.Activity{Worker: db.OOBCallbackToolDNSLog, Tool: db.OOBCallbackToolDNSLog, Kind: db.ActivityKindOOBCallback, Metadata: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	wrongTaskMetadata, _ := json.Marshal(db.OOBCallbackActivityMetadata{
		Source: db.OOBCallbackSourceTarget, OOBCallback: true, TaskID: otherID, AllocationID: allocationID,
	})
	wrongTaskMetadataID, err := store.AppendActivity(db.Activity{Worker: db.OOBCallbackToolDNSLog, Tool: db.OOBCallbackToolDNSLog, Kind: db.ActivityKindOOBCallback, Metadata: wrongTaskMetadata})
	if err != nil {
		t.Fatal(err)
	}
	forgedRefID, err := store.AppendActivity(db.Activity{Worker: db.OOBCallbackToolDNSLog, Tool: db.OOBCallbackToolDNSLog, Kind: db.ActivityKindOOBCallbackReview, Metadata: json.RawMessage(fmt.Sprintf(`{"source":"target_response","oob_callback":true,"task_id":%d,"allocation_id":%q,"late_callback":true,"review_status":"pending","recorded_event_ref":"dnslog-oob:activity:999999","finding_verification_ref":"dnslog-oob:activity:999999"}`, taskID, allocationID))})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		evidence string
		note     string
	}{
		{name: "wrong task", evidence: oobEvidence(otherActivityID, allocationID), note: "not found in the finding task or authorized linked scope"},
		{name: "wrong allocation", evidence: oobEvidence(activityID, "allocation-two"), note: "does not match allocation_id"},
		{name: "unknown activity", evidence: oobEvidence(1<<60, allocationID), note: "not found in the finding task or authorized linked scope"},
		{name: "absent activity", evidence: `,"verification_evidence":{"kind":"oob_callback","allocation_id":"allocation-one"}`, note: "requires positive activity_id"},
		{name: "absent allocation", evidence: fmt.Sprintf(`,"verification_evidence":{"kind":"oob_callback","activity_id":%d}`, activityID), note: "non-empty allocation_id"},
		{name: "incompatible activity kind", evidence: oobEvidence(ordinaryActivityID, allocationID), note: "not an observed DNSLog OOB callback"},
		{name: "recorded linkage absent", evidence: oobEvidence(unlinkedActivityID, allocationID), note: "no verifiable DNSLog allocation linkage"},
		{name: "forged task metadata", evidence: oobEvidence(wrongTaskMetadataID, allocationID), note: "does not match its owning task"},
		{name: "forged late reference", evidence: oobEvidence(forgedRefID, allocationID), note: "no valid server-recorded event reference"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			msg, isErr := updateReport(t, s, f.NodeID, test.evidence)
			if isErr || !strings.Contains(msg, "verification: unverified") || !strings.Contains(msg, test.note) {
				t.Fatalf("unexpected result: err=%v %q; want note %q", isErr, msg, test.note)
			}
			status, poe, note, report := storedVerification(t, s, f.FindingID)
			if status != db.VerificationUnverified || poe != 0 || !strings.Contains(note, test.note) || report == "" {
				t.Fatalf("stored: status=%s poe=%d note=%q report=%q", status, poe, note, report)
			}
		})
	}
}

func TestVerificationResponseOnlyDeclarationsDoNotVerifyOtherKinds(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	legacyProof := `,"poe_level":4,"evidence_quotes":["user admin:  x7"]`
	for _, test := range []struct {
		name     string
		evidence string
		note     string
	}{
		{name: "OOB unknown activity", evidence: legacyProof + oobEvidence(1<<60, "declared-allocation"), note: "not found in the finding task"},
		{name: "OOB response quote alone", evidence: legacyProof + `,"verification_evidence":{"kind":"oob_callback"}`, note: "requires positive activity_id"},
		{name: "unsupported kind", evidence: legacyProof + `,"verification_evidence":{"kind":"command_output"}`, note: "unsupported verification evidence kind"},
		{name: "HTTP activity reference", evidence: legacyProof + `,"verification_evidence":{"kind":"http_response","activity_id":123}`, note: "does not accept activity_id"},
	} {
		t.Run(test.name, func(t *testing.T) {
			msg, isErr := updateReport(t, s, f.NodeID, test.evidence)
			if isErr || !strings.Contains(msg, "verification: unverified") || !strings.Contains(msg, test.note) {
				t.Fatalf("unexpected result: err=%v %q; want note %q", isErr, msg, test.note)
			}
			status, _, _, report := storedVerification(t, s, f.FindingID)
			if status != db.VerificationUnverified || report == "" {
				t.Fatalf("stored: status=%s report=%q", status, report)
			}
		})
	}
}
