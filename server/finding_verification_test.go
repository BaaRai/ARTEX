package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/oob"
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

func TestOOBTargetMatchesAssetsUsesStrongestAvailableIdentity(t *testing.T) {
	service := []*db.Asset{{Type: "service", URL: "https://app.example.test/base"}}
	endpoint := []*db.Asset{{Type: "endpoint", URL: "https://app.example.test/first?id=1"}}
	for _, test := range []struct {
		name   string
		target string
		assets []*db.Asset
		want   bool
	}{
		{name: "service accepts same origin another path", target: "https://app.example.test:443/hook", assets: service, want: true},
		{name: "service rejects another port", target: "https://app.example.test:8443/hook", assets: service},
		{name: "endpoint accepts exact normalized URL", target: "https://app.example.test:443/first?id=1", assets: endpoint, want: true},
		{name: "endpoint rejects another path on same host", target: "https://app.example.test/second?id=1", assets: endpoint},
		{name: "endpoint rejects host-only attribution", target: "app.example.test", assets: endpoint},
		{name: "domain normalizes case and trailing dot", target: "HTTPS://APP.EXAMPLE.TEST./hook", assets: []*db.Asset{{Type: "subdomain", Domain: "app.example.test"}}, want: true},
		{name: "bare IPv6 keeps its final hextet", target: "2001:db8::1", assets: []*db.Asset{{Type: "ip", IP: "2001:0db8:0:0:0:0:0:1"}}, want: true},
		{name: "bare IPv6 does not borrow another address", target: "2001:db8::1", assets: []*db.Asset{{Type: "ip", IP: "2001:db8::2"}}},
		{name: "URL IPv6 matches bare asset IP", target: "http://[2001:db8::1]/hook", assets: []*db.Asset{{Type: "ip", IP: "2001:0db8:0:0:0:0:0:1"}}, want: true},
		{name: "expanded URL IPv6 matches canonical asset IP", target: "http://[2001:0db8:0:0:0:0:0:1]/hook", assets: []*db.Asset{{Type: "ip", IP: "2001:db8::1"}}, want: true},
		{name: "expanded bracketed IPv6 authority matches canonical asset IP", target: "[2001:0db8:0:0:0:0:0:1]:8080/hook", assets: []*db.Asset{{Type: "ip", IP: "2001:db8::1"}}, want: true},
		{name: "URL IPv6 rejects another bare asset IP", target: "http://[2001:db8::1]/hook", assets: []*db.Asset{{Type: "ip", IP: "2001:db8::2"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := oobTargetMatchesAssets(test.target, test.assets); got != test.want {
				t.Fatalf("oobTargetMatchesAssets(%q) = %v, want %v", test.target, got, test.want)
			}
		})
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

type oobCallbackTestAttribution struct {
	intentID     int64
	target       string
	payloadClass string
}

func recordDNSLogCallback(t *testing.T, store *db.ExplorationStore, allocationID string, attrs ...oobCallbackTestAttribution) int64 {
	t.Helper()
	taskID, err := store.TaskID()
	if err != nil {
		t.Fatal(err)
	}
	var attr oobCallbackTestAttribution
	if len(attrs) > 0 {
		attr = attrs[0]
	}
	metadata, err := json.Marshal(db.OOBCallbackActivityMetadata{
		Source: db.OOBCallbackSourceTarget, OOBCallback: true, TaskID: taskID, AllocationID: allocationID,
		IntentID: attr.intentID, Target: attr.target, PayloadClass: attr.payloadClass,
	})
	if err != nil {
		t.Fatal(err)
	}
	var nodeID *int64
	if attr.intentID > 0 {
		nodeID = &attr.intentID
	}
	id, err := store.AppendActivity(db.Activity{
		Worker:   db.OOBCallbackToolDNSLog,
		Kind:     db.ActivityKindOOBCallback,
		Tool:     db.OOBCallbackToolDNSLog,
		NodeID:   nodeID,
		Summary:  "sensitive-callback-summary",
		Detail:   "sensitive-callback-payload",
		Metadata: metadata,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func recordLateDNSLogCallback(t *testing.T, store *db.ExplorationStore, allocationID string, attrs ...oobCallbackTestAttribution) int64 {
	t.Helper()
	taskID, err := store.TaskID()
	if err != nil {
		t.Fatal(err)
	}
	var attr oobCallbackTestAttribution
	if len(attrs) > 0 {
		attr = attrs[0]
	}
	metadata, _ := json.Marshal(db.OOBCallbackActivityMetadata{
		Source: db.OOBCallbackSourceTarget, OOBCallback: true, TaskID: taskID, AllocationID: allocationID,
		IntentID: attr.intentID, Target: attr.target, PayloadClass: attr.payloadClass,
	})
	var nodeID *int64
	if attr.intentID > 0 {
		nodeID = &attr.intentID
	}
	actID, _, committed, err := store.RecordDNSLogOOBTx(t.Context(), taskID, db.Activity{
		Worker: db.OOBCallbackToolDNSLog, Kind: db.ActivityKindOOBCallback, Tool: db.OOBCallbackToolDNSLog, NodeID: nodeID,
		Summary: "OOB DNSLog callback observed", Detail: "sensitive-late-callback-payload", Metadata: metadata,
	}, map[string]any{"source": db.OOBCallbackSourceTarget, "allocation_id": allocationID}, attr.intentID, true,
		func(_ db.Activity, _ int64, _ bool, txCommit func() error) (bool, error) { return true, txCommit() })
	if err != nil || !committed || actID <= 0 {
		t.Fatalf("record late callback: id=%d committed=%v err=%v", actID, committed, err)
	}
	return actID
}

func oobEvidence(activityID int64, allocationID string) string {
	return fmt.Sprintf(`,"verification_evidence":{"kind":"oob_callback","activity_id":%d,"allocation_id":%q}`, activityID, allocationID)
}

// correlateOOBFinding gives an existing fixture the same server-owned graph
// and asset relationships report_finding creates for an OOB finding.
func correlateOOBFinding(t *testing.T, s *Server, finding *db.RecordedFinding, vulnClass, target string) (intentID, assetID int64) {
	t.Helper()
	taskID := findingTaskID(t, s, finding.FindingID)
	store := verificationFindingStore(t, s, finding.FindingID)
	host := normalizedOOBTargetHost(target)
	if host == "" {
		t.Fatalf("invalid test target %q", target)
	}
	assetID, err := s.m.pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err = store.AddNode(db.KindIntent, map[string]any{"summary": "exercise blind OOB vulnerability"}, 1, "done", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(intentID, db.RelYields, finding.NodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET vulnclass=$2, asset_ids=jsonb_build_array($3::bigint) WHERE id=$1`, finding.FindingID, vulnClass, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, finding.NodeID, assetID); err != nil {
		t.Fatal(err)
	}
	return intentID, assetID
}

func recordBuiltInOOBCallback(t *testing.T, s *Server, taskID, intentID int64, target, class string) (*oob.Store, oob.Interaction) {
	t.Helper()
	store, err := oob.NewStoreWithSecret("https://callbacks.example.test", []byte("finding-verification-test"))
	if err != nil {
		t.Fatal(err)
	}
	s.m.oob = &oobLink{store: store}
	taskKey := strconv.FormatInt(taskID, 10)
	probe, err := store.Allocate(taskKey, intentID, class)
	if err != nil {
		t.Fatal(err)
	}
	if !store.IndexOutgoing(taskKey, "origin-exchange-1", "GET", "https://"+target+"/hook", target+":443", "/hook", nil, []byte(probe.Token)) {
		t.Fatal("built-in OOB origin did not correlate")
	}
	interaction, ok := store.RecordCallback(probe.Token, "GET", "/oob/"+probe.Token+"/hit", "203.0.113.44:1234")
	if !ok {
		t.Fatal("built-in OOB callback was not recorded")
	}
	if interaction.ID == "" || interaction.TaskID != taskKey || interaction.IntentID != intentID ||
		interaction.ProbeLabel != class || interaction.OriginHost != target+":443" || interaction.OriginExchangeID != "origin-exchange-1" {
		t.Fatalf("unexpected built-in OOB interaction: %+v", interaction)
	}
	return store, interaction
}

func builtInOOBEvidence(interaction oob.Interaction) string {
	return fmt.Sprintf(`,"verification_evidence":{"kind":"oob_callback","activity_id":%q,"allocation_id":%q}`, interaction.ID, interaction.Token)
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
	intentID, _ := correlateOOBFinding(t, s, f, "Server-Side Request Forgery", "https://app.oob-active.example.test/hook")
	const allocationID = "allocation-sensitive-token"
	attr := oobCallbackTestAttribution{intentID: intentID, target: "https://app.oob-active.example.test/hook", payloadClass: "ssrf"}
	activityID := recordDNSLogCallback(t, verificationFindingStore(t, s, f.FindingID), allocationID, attr)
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

func TestVerificationBuiltInOOBRecordedInteractionVerifiedPG(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	taskID := findingTaskID(t, s, f.FindingID)
	intentID, _ := correlateOOBFinding(t, s, f, "ssrf", "app.builtin-oob.example.test")
	_, interaction := recordBuiltInOOBCallback(t, s, taskID, intentID, "app.builtin-oob.example.test", "ssrf")
	store := verificationFindingStore(t, s, f.FindingID)
	var nodesBefore int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, store.ID()).Scan(&nodesBefore); err != nil {
		t.Fatal(err)
	}

	msg, isErr := updateReport(t, s, f.NodeID, builtInOOBEvidence(interaction))
	if isErr || !strings.Contains(msg, "verification: verified (recorded built-in OOB callback interaction "+interaction.ID+")") {
		t.Fatalf("unexpected built-in OOB result: err=%v %q", isErr, msg)
	}
	if strings.Contains(msg, interaction.Token) {
		t.Fatalf("built-in OOB result exposed allocation token: %q", msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 0 || note != "" {
		t.Fatalf("built-in OOB stored status=%s poe=%d note=%q", status, poe, note)
	}
	var activityID, boundFindingID int64
	var metadataRaw []byte
	if err := s.m.pg.QueryRow(`SELECT id,metadata,COALESCE(verification_finding_id,0) FROM activity
		WHERE exploration_id=$1 AND worker=$2 AND tool=$2 AND tool_use_id LIKE 'builtin-oob:v1:%'`,
		store.ID(), db.OOBCallbackToolBuiltin).Scan(&activityID, &metadataRaw, &boundFindingID); err != nil {
		t.Fatal(err)
	}
	if boundFindingID != f.FindingID || activityID <= 0 {
		t.Fatalf("built-in OOB activity %d bound to %d, want %d", activityID, boundFindingID, f.FindingID)
	}
	var metadata db.OOBCallbackActivityMetadata
	if err := json.Unmarshal(metadataRaw, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.TaskID != taskID || metadata.AllocationID != interaction.Token || metadata.IntentID != intentID ||
		metadata.PayloadClass != "ssrf" || metadata.Target != interaction.OriginHost ||
		metadata.InteractionID != interaction.ID || metadata.OriginExchangeID != interaction.OriginExchangeID ||
		metadata.OriginMethod != interaction.OriginMethod || metadata.OriginTemplate != interaction.OriginTemplate {
		t.Fatalf("built-in OOB projection lost actual interaction fields: %+v", metadata)
	}
	var nodesAfter int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, store.ID()).Scan(&nodesAfter); err != nil {
		t.Fatal(err)
	}
	if nodesAfter != nodesBefore {
		t.Fatalf("built-in OOB verification created graph nodes: %d -> %d", nodesBefore, nodesAfter)
	}

	// Repeating the same evidence reuses both projection and claim.
	msg, isErr = updateReport(t, s, f.NodeID, builtInOOBEvidence(interaction))
	if isErr || !strings.Contains(msg, "verification: verified") {
		t.Fatalf("built-in OOB idempotent retry failed: err=%v %q", isErr, msg)
	}
	var projectionCount int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND tool=$2 AND tool_use_id LIKE 'builtin-oob:v1:%'`,
		store.ID(), db.OOBCallbackToolBuiltin).Scan(&projectionCount); err != nil {
		t.Fatal(err)
	}
	if projectionCount != 1 {
		t.Fatalf("built-in OOB retry produced %d projections, want 1", projectionCount)
	}
}

func TestVerificationBuiltInOOBConcurrentFindingsShareOneProjectionAndClaimPG(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	taskID := findingTaskID(t, s, f.FindingID)
	intentID, assetID := correlateOOBFinding(t, s, f, "ssrf", "app.builtin-concurrent.example.test")
	store := verificationFindingStore(t, s, f.FindingID)
	other, err := store.RecordFinding(t.Context(), db.RecordFindingInput{
		TaskID: taskID, IntentID: intentID, AssetIDs: []int64{assetID}, VulnClass: "ssrf",
		Name: "concurrent built-in OOB claimant", Severity: "high", Summary: "must not double-claim callback", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, interaction := recordBuiltInOOBCallback(t, s, taskID, intentID, "app.builtin-concurrent.example.test", "ssrf")

	start := make(chan struct{})
	ready := make(chan struct{}, 2)
	assessed := make(chan struct{}, 2)
	claim := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, finding := range []*db.RecordedFinding{f, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			<-start
			assessment := s.assessOOBCallbackVerification(finding.FindingID, &findingVerificationEvidence{
				Kind: verificationEvidenceOOBCallback, ActivityRef: interaction.ID, AllocationID: interaction.Token,
			})
			if assessment.status != db.VerificationVerified {
				results <- fmt.Errorf("assessment %d: %s", finding.FindingID, assessment.note)
				return
			}
			assessed <- struct{}{}
			<-claim
			results <- s.m.pg.VerifyFindingWithRecordedOOBCallback(t.Context(), finding.FindingID, assessment.oobActivityID, assessment.oobExpectation)
		}()
	}
	<-ready
	<-ready
	close(start)
	// Keep both successful assessments live so neither can claim before the
	// other's assessment; exactly one of the resulting claims may then win.
	<-assessed
	<-assessed
	close(claim)
	wg.Wait()
	close(results)
	var successful, conflicts int
	for err := range results {
		switch {
		case err == nil:
			successful++
		case errors.Is(err, db.ErrOOBCallbackAlreadyBound):
			conflicts++
		default:
			t.Errorf("concurrent built-in OOB claim = %v, want one success and one binding conflict", err)
		}
	}
	if successful != 1 || conflicts != 1 {
		t.Fatalf("concurrent claims: successes=%d conflicts=%d, want one each", successful, conflicts)
	}
	var projections int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND tool=$2 AND tool_use_id LIKE 'builtin-oob:v1:%'`,
		store.ID(), db.OOBCallbackToolBuiltin).Scan(&projections); err != nil {
		t.Fatal(err)
	}
	if projections != 1 {
		t.Fatalf("concurrent assessments produced %d projections, want exactly one", projections)
	}
}

func TestVerificationBuiltInOOBRejectsDifferentClassPG(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	taskID := findingTaskID(t, s, f.FindingID)
	intentID, assetID := correlateOOBFinding(t, s, f, "ssrf", "app.builtin-class.example.test")
	_, interaction := recordBuiltInOOBCallback(t, s, taskID, intentID, "app.builtin-class.example.test", "ssrf")
	store := verificationFindingStore(t, s, f.FindingID)
	other, err := store.RecordFinding(t.Context(), db.RecordFindingInput{
		TaskID: taskID, IntentID: intentID, AssetIDs: []int64{assetID}, VulnClass: "xxe",
		Name: "different built-in OOB class", Severity: "high", Summary: "must not borrow callback", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, isErr := updateReport(t, s, other.NodeID, builtInOOBEvidence(interaction))
	if isErr || !strings.Contains(msg, "verification: unverified") || !strings.Contains(msg, "vulnerability class does not match") {
		t.Fatalf("different class borrowed built-in OOB evidence: err=%v %q", isErr, msg)
	}
	var boundFindingID int64
	if err := s.m.pg.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity
		WHERE exploration_id=$1 AND tool=$2 AND tool_use_id LIKE 'builtin-oob:v1:%'`, store.ID(), db.OOBCallbackToolBuiltin).Scan(&boundFindingID); err != nil {
		t.Fatal(err)
	}
	if boundFindingID != 0 {
		t.Fatalf("rejected built-in OOB callback became bound to %d", boundFindingID)
	}
}

func TestVerificationBuiltInOOBSourceMutationInvalidatesClaimPG(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	taskID := findingTaskID(t, s, f.FindingID)
	intentID, _ := correlateOOBFinding(t, s, f, "ssrf", "app.builtin-race.example.test")
	store, interaction := recordBuiltInOOBCallback(t, s, taskID, intentID, "app.builtin-race.example.test", "ssrf")
	assessment := s.assessOOBCallbackVerification(f.FindingID, &findingVerificationEvidence{
		Kind: verificationEvidenceOOBCallback, ActivityRef: interaction.ID, AllocationID: interaction.Token,
	})
	if assessment.status != db.VerificationVerified {
		t.Fatalf("initial built-in OOB assessment = %+v", assessment)
	}
	// A second emitting exchange makes the previously exact origin ambiguous.
	if !store.IndexOutgoing(strconv.FormatInt(taskID, 10), "origin-exchange-2", "POST",
		"https://other.example.test/hook", "other.example.test:443", "/hook", nil, []byte(interaction.Token)) {
		t.Fatal("second built-in OOB origin did not mark ambiguity")
	}
	err := s.m.pg.VerifyFindingWithRecordedOOBCallback(t.Context(), f.FindingID, assessment.oobActivityID, assessment.oobExpectation)
	if !errors.Is(err, db.ErrOOBCallbackCorrelationChanged) {
		t.Fatalf("claim after built-in origin mutation = %v, want ErrOOBCallbackCorrelationChanged", err)
	}
	var boundFindingID int64
	if err := s.m.pg.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity WHERE id=$1`, assessment.oobActivityID).Scan(&boundFindingID); err != nil {
		t.Fatal(err)
	}
	if boundFindingID != 0 {
		t.Fatalf("ambiguous built-in OOB callback became bound to %d", boundFindingID)
	}
}

func TestNormalizedOOBVulnerabilityClassCommandInjectionAliases(t *testing.T) {
	for _, test := range []struct {
		class string
		want  string
	}{
		{class: "rce", want: "rce"},
		{class: "Remote Code Execution", want: "rce"},
		{class: "code execution", want: "rce"},
		{class: "command_injection", want: "rce"},
		{class: "Command Injection", want: "rce"},
		{class: "cmdi", want: "rce"},
		{class: "os_exec", want: "rce"},
		{class: "OS command injection", want: "rce"},
		{class: "code_injection", want: "codeinjection"},
		{class: "injection", want: "injection"},
		{class: "sql_injection", want: "sqli"},
		{class: "deserialization", want: "deserialization"},
	} {
		t.Run(test.class, func(t *testing.T) {
			if got := normalizedOOBVulnerabilityClass(test.class); got != test.want {
				t.Fatalf("normalizedOOBVulnerabilityClass(%q) = %q, want %q", test.class, got, test.want)
			}
		})
	}
}

func TestVerificationOOBCallbackCommandInjectionAliasAndClassBoundary(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	store := verificationFindingStore(t, s, f.FindingID)
	intentID, assetID := correlateOOBFinding(t, s, f, "OS command injection", "cmd.oob-alias.example.test")
	const allocationID = "command-injection-allocation"
	activityID := recordDNSLogCallback(t, store, allocationID, oobCallbackTestAttribution{
		intentID: intentID, target: "https://cmd.oob-alias.example.test/run", payloadClass: "rce",
	})

	// A nearby but distinct class cannot borrow the callback merely because the
	// allocation says rce; a rejected attempt must leave the proof unclaimed.
	forged, err := store.RecordFinding(t.Context(), db.RecordFindingInput{
		TaskID: findingTaskID(t, s, f.FindingID), IntentID: intentID, AssetIDs: []int64{assetID}, VulnClass: "code_injection",
		Name: "forged OOB class", Severity: "high", Summary: "different vulnerability class", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, isErr := updateReport(t, s, forged.NodeID, oobEvidence(activityID, allocationID))
	if isErr || !strings.Contains(msg, "verification: unverified") || !strings.Contains(msg, "vulnerability class does not match") {
		t.Fatalf("unexpected different-class result: err=%v %q", isErr, msg)
	}
	var boundFindingID int64
	if err := s.m.pg.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity WHERE id=$1`, activityID).Scan(&boundFindingID); err != nil {
		t.Fatal(err)
	}
	if boundFindingID != 0 {
		t.Fatalf("different-class attempt consumed callback for finding %d", boundFindingID)
	}

	msg, isErr = updateReport(t, s, f.NodeID, oobEvidence(activityID, allocationID))
	if isErr || !strings.Contains(msg, "verification: verified") {
		t.Fatalf("command-injection finding rejected DNSLog rce attribution: err=%v %q", isErr, msg)
	}
	if status, _, _, _ := storedVerification(t, s, f.FindingID); status != db.VerificationVerified {
		t.Fatalf("command-injection finding stored status %q", status)
	}
}

func TestVerificationOOBClaimRechecksCorrelationAfterAssessmentPG(t *testing.T) {
	for _, change := range []string{"class", "intent", "asset"} {
		t.Run(change, func(t *testing.T) {
			s, f, _ := verificationFixture(t, "")
			allocationID := "allocation-correlation-race-" + change
			intentID, assetID := correlateOOBFinding(t, s, f, "ssrf", "app.oob-race-"+change+".example.test")
			attr := oobCallbackTestAttribution{
				intentID: intentID, target: "https://app.oob-race-" + change + ".example.test/hook", payloadClass: "ssrf",
			}
			activityID := recordDNSLogCallback(t, verificationFindingStore(t, s, f.FindingID), allocationID, attr)
			assessment := s.assessOOBCallbackVerification(f.FindingID, &findingVerificationEvidence{
				Kind: verificationEvidenceOOBCallback, ActivityID: activityID, AllocationID: allocationID,
			})
			if assessment.status != db.VerificationVerified || assessment.oobActivityID != activityID {
				t.Fatalf("initial assessment = %+v, want verified callback", assessment)
			}

			// Simulate the mutable correlation changing after assessment but before
			// the durable callback claim. The claim must not consume stale evidence.
			var err error
			switch change {
			case "class":
				updatedClass := "xxe"
				_, _, _, err = s.m.pg.PatchFinding(t.Context(), f.FindingID, db.FindingPatch{VulnClass: &updatedClass})
			case "intent":
				_, err = s.m.pg.Exec(`DELETE FROM exploration_edges WHERE src_id=$1 AND rel=$2 AND dst_id=$3`, intentID, db.RelYields, f.NodeID)
			case "asset":
				_, err = s.m.pg.Exec(`UPDATE assets SET domain=$2 WHERE id=$1`, assetID, "unrelated.example.test")
			}
			if err != nil {
				t.Fatalf("change %s correlation: %v", change, err)
			}

			claimErr := s.m.pg.VerifyFindingWithRecordedOOBCallback(t.Context(), f.FindingID, assessment.oobActivityID, assessment.oobExpectation)
			if !errors.Is(claimErr, db.ErrOOBCallbackCorrelationChanged) {
				t.Errorf("claim after %s correlation changed = %v, want ErrOOBCallbackCorrelationChanged", change, claimErr)
			}
			var boundFindingID int64
			if err := s.m.pg.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity WHERE id=$1`, activityID).Scan(&boundFindingID); err != nil {
				t.Fatal(err)
			}
			if boundFindingID != 0 {
				t.Errorf("callback was bound to finding %d after %s correlation changed", boundFindingID, change)
			}
			status, _, _, _ := storedVerification(t, s, f.FindingID)
			if status == db.VerificationVerified {
				t.Errorf("finding remained verified after rejected %s correlation change", change)
			}
		})
	}
}

func TestVerificationOOBClaimSerializesConcurrentClassUpdatePG(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	const allocationID = "allocation-concurrent-class-race"
	intentID, _ := correlateOOBFinding(t, s, f, "ssrf", "app.oob-class-race.example.test")
	activityID := recordDNSLogCallback(t, verificationFindingStore(t, s, f.FindingID), allocationID, oobCallbackTestAttribution{
		intentID: intentID, target: "app.oob-class-race.example.test", payloadClass: "ssrf",
	})
	assessment := s.assessOOBCallbackVerification(f.FindingID, &findingVerificationEvidence{
		Kind: verificationEvidenceOOBCallback, ActivityID: activityID, AllocationID: allocationID,
	})
	if assessment.status != db.VerificationVerified {
		t.Fatalf("initial assessment = %+v, want verified callback", assessment)
	}
	classTx, err := s.m.pg.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer classTx.Rollback()
	if _, err := classTx.Exec(`UPDATE findings SET vulnclass='xxe' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	claimed := make(chan error, 1)
	go func() {
		claimed <- s.m.pg.VerifyFindingWithRecordedOOBCallback(t.Context(), f.FindingID, activityID, assessment.oobExpectation)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-claimed:
			t.Fatalf("claim did not wait for the uncommitted class edit: %v", err)
		default:
		}
		var waiting int
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM pg_stat_activity
			WHERE pid<>pg_backend_pid() AND state='active' AND wait_event_type='Lock'
			AND query LIKE '%a.verification_finding_id%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("claim never waited for the class row lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := classTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-claimed; !errors.Is(err, db.ErrOOBCallbackCorrelationChanged) {
		t.Fatalf("claim after concurrent class commit = %v, want ErrOOBCallbackCorrelationChanged", err)
	}
	var boundFindingID int64
	if err := s.m.pg.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity WHERE id=$1`, activityID).Scan(&boundFindingID); err != nil {
		t.Fatal(err)
	}
	if boundFindingID != 0 {
		t.Fatalf("class-raced callback became bound to finding %d", boundFindingID)
	}
}

func TestVerificationOOBClaimSerializesConcurrentProducingIntentInsertionPG(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	const allocationID = "allocation-correlation-phantom"
	intentID, _ := correlateOOBFinding(t, s, f, "ssrf", "app.oob-phantom.example.test")
	store := verificationFindingStore(t, s, f.FindingID)
	activityID := recordDNSLogCallback(t, store, allocationID, oobCallbackTestAttribution{
		intentID: intentID, target: "app.oob-phantom.example.test", payloadClass: "ssrf",
	})
	assessment := s.assessOOBCallbackVerification(f.FindingID, &findingVerificationEvidence{
		Kind: verificationEvidenceOOBCallback, ActivityID: activityID, AllocationID: allocationID,
	})
	if assessment.status != db.VerificationVerified {
		t.Fatalf("initial assessment = %+v, want verified callback", assessment)
	}
	secondIntentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "concurrent second producer"}, 1, "done", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	linkTx, err := s.m.pg.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer linkTx.Rollback()
	if _, err := linkTx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
		SELECT exploration_id,$2,$3,$4 FROM exploration_nodes WHERE id=$1`, secondIntentID, secondIntentID, db.RelYields, f.NodeID); err != nil {
		t.Fatal(err)
	}

	claimed := make(chan error, 1)
	go func() {
		claimed <- s.m.pg.VerifyFindingWithRecordedOOBCallback(t.Context(), f.FindingID, activityID, assessment.oobExpectation)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-claimed:
			t.Fatalf("claim did not serialize with the uncommitted producing-intent edge: %v", err)
		default:
		}
		var waiting int
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM pg_stat_activity
			WHERE pid<>pg_backend_pid() AND state='active' AND wait_event_type='Lock'
			AND query LIKE '%a.verification_finding_id%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("claim never reached the destination-node lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := linkTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-claimed; !errors.Is(err, db.ErrOOBCallbackCorrelationChanged) {
		t.Fatalf("claim after concurrent producing-intent commit = %v, want ErrOOBCallbackCorrelationChanged", err)
	}
}

func TestVerificationOOBLateRecordedEventVerified(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	intentID, _ := correlateOOBFinding(t, s, f, "ssrf", "app.oob-late.example.test")
	allocationID := "late-allocation-sensitive-token"
	attr := oobCallbackTestAttribution{intentID: intentID, target: "https://app.oob-late.example.test/hook", payloadClass: "server-side request forgery"}
	store := verificationFindingStore(t, s, f.FindingID)
	activityID := recordLateDNSLogCallback(t, store, allocationID, attr)
	graphCounts := func() (nodes, edges int) {
		t.Helper()
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, store.ID()).Scan(&nodes); err != nil {
			t.Fatal(err)
		}
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1`, store.ID()).Scan(&edges); err != nil {
			t.Fatal(err)
		}
		return nodes, edges
	}
	nodesBefore, edgesBefore := graphCounts()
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
	nodesAfter, edgesAfter := graphCounts()
	if nodesAfter != nodesBefore || edgesAfter != edgesBefore {
		t.Fatalf("late verification changed graph: nodes %d->%d edges %d->%d", nodesBefore, nodesAfter, edgesBefore, edgesAfter)
	}
	var boundFindingID int64
	if err := s.m.pg.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity WHERE id=$1`, activityID).Scan(&boundFindingID); err != nil {
		t.Fatal(err)
	}
	if boundFindingID != f.FindingID {
		t.Fatalf("late callback bound to finding %d, want %d", boundFindingID, f.FindingID)
	}
}

func TestVerificationOOBCallbackRejectsInvalidReferences(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	store := verificationFindingStore(t, s, f.FindingID)
	intentID, _ := correlateOOBFinding(t, s, f, "ssrf", "app.oob-invalid.example.test")
	attr := oobCallbackTestAttribution{intentID: intentID, target: "app.oob-invalid.example.test", payloadClass: "ssrf"}
	const allocationID = "allocation-one"
	activityID := recordDNSLogCallback(t, store, allocationID, attr)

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

func TestVerificationOOBCallbackRejectsCrossFindingCorrelationAndReuse(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	store := verificationFindingStore(t, s, f.FindingID)
	taskID := findingTaskID(t, s, f.FindingID)
	const (
		allocationID = "correlated-allocation"
		targetA      = "app.correlation-a.example.test"
		targetB      = "app.correlation-b.example.test"
	)
	intentA, assetA := correlateOOBFinding(t, s, f, "ssrf", targetA)
	attr := oobCallbackTestAttribution{intentID: intentA, target: targetA, payloadClass: "ssrf"}
	activityID := recordDNSLogCallback(t, store, allocationID, attr)
	intentB, err := store.AddNode(db.KindIntent, map[string]any{"summary": "unrelated blind probe"}, 1, "done", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	assetB, err := s.m.pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: targetB, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	newFinding := func(intentID, assetID int64, vulnClass string) *db.RecordedFinding {
		t.Helper()
		out, err := store.RecordFinding(t.Context(), db.RecordFindingInput{
			TaskID: taskID, IntentID: intentID, AssetIDs: []int64{assetID}, VulnClass: vulnClass,
			Name: "OOB negative control", Severity: "high", Summary: "same-task negative control", Worker: "test",
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	for _, test := range []struct {
		name     string
		intentID int64
		assetID  int64
		class    string
		note     string
	}{
		{name: "different intent", intentID: intentB, assetID: assetA, class: "ssrf", note: "does not match the finding's producing intent"},
		{name: "different target", intentID: intentA, assetID: assetB, class: "ssrf", note: "target does not match the finding's affected assets"},
		{name: "different vulnerability class", intentID: intentA, assetID: assetA, class: "xxe", note: "vulnerability class does not match the finding"},
	} {
		t.Run(test.name, func(t *testing.T) {
			other := newFinding(test.intentID, test.assetID, test.class)
			msg, isErr := updateReport(t, s, other.NodeID, oobEvidence(activityID, allocationID))
			if isErr || !strings.Contains(msg, "verification: unverified") || !strings.Contains(msg, test.note) {
				t.Fatalf("unexpected result: err=%v %q; want note %q", isErr, msg, test.note)
			}
			var boundFindingID int64
			if err := s.m.pg.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity WHERE id=$1`, activityID).Scan(&boundFindingID); err != nil {
				t.Fatal(err)
			}
			if boundFindingID != 0 {
				t.Fatalf("rejected callback became bound to finding %d", boundFindingID)
			}
		})
	}

	msg, isErr := updateReport(t, s, f.NodeID, oobEvidence(activityID, allocationID))
	if isErr || !strings.Contains(msg, "verification: verified") {
		t.Fatalf("correlated finding did not verify: err=%v %q", isErr, msg)
	}
	var boundFindingID int64
	if err := s.m.pg.QueryRow(`SELECT COALESCE(verification_finding_id,0) FROM activity WHERE id=$1`, activityID).Scan(&boundFindingID); err != nil {
		t.Fatal(err)
	}
	if boundFindingID != f.FindingID {
		t.Fatalf("callback bound to finding %d, want %d", boundFindingID, f.FindingID)
	}

	t.Run("different finding cannot replay identical callback", func(t *testing.T) {
		other := newFinding(intentA, assetA, "server-side request forgery")
		msg, isErr := updateReport(t, s, other.NodeID, oobEvidence(activityID, allocationID))
		if isErr || !strings.Contains(msg, "verification: unverified") || !strings.Contains(msg, db.ErrOOBCallbackAlreadyBound.Error()) {
			t.Fatalf("unexpected replay result: err=%v %q", isErr, msg)
		}
		status, _, _, _ := storedVerification(t, s, other.FindingID)
		if status != db.VerificationUnverified {
			t.Fatalf("replayed callback left status %q", status)
		}
	})
	// The recorded binding lets its owning finding retry even after another
	// finding attempted to consume the same reference.
	msg, isErr = updateReport(t, s, f.NodeID, oobEvidence(activityID, allocationID))
	if isErr || !strings.Contains(msg, "verification: verified") {
		t.Fatalf("owning finding could not retry its binding: err=%v %q", isErr, msg)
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
