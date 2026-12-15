package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func assertionFixture() (assertionEvidence, map[string]db.FindingTrafficBinding) {
	ev := newAssertionEvidence()
	snaps := map[string]db.TrafficEvidenceSnapshot{
		"ctrl": {
			ID: "ctrl", SourceTrafficID: "ctrl", Status: 403,
			ReqHead:  "GET /tenant/b HTTP/1.1\nAuthorization: Bearer actor-b\n",
			RespHead: "HTTP/1.1 403 Forbidden\nContent-Type: application/json\n",
		},
		"proof": {
			ID: "proof", SourceTrafficID: "proof", Status: 200,
			ReqHead:  "GET /tenant/b HTTP/1.1\nAuthorization: Bearer actor-a\n",
			RespHead: "HTTP/1.1 200 OK\nContent-Type: application/json\n",
		},
		"repro": {
			ID: "repro", SourceTrafficID: "repro", Status: 200,
			ReqHead:  "GET /tenant/b HTTP/1.1\nAuthorization: Bearer actor-a\n",
			RespHead: "HTTP/1.1 200 OK\nContent-Type: application/json\n",
		},
	}
	bodies := map[string]string{
		"ctrl":  `{"tenant_id":"denied","message":"access refused for actor-b"}`,
		"proof": `{"tenant_id":"tenant-b","secret":"s3cr3t-value"}`,
		"repro": `{"tenant_id":"tenant-b","secret":"s3cr3t-value"}`,
	}
	bindings := make(map[string]db.FindingTrafficBinding)
	for id, snap := range snaps {
		ev.snapshots[id] = snap
		ev.snapshots[snap.SourceTrafficID] = snap
		ev.bodies[id] = boundBody{text: normalizeEvidenceText(bodies[id])}
		ev.bodies[snap.SourceTrafficID] = ev.bodies[id]
		bindings[id] = db.FindingTrafficBinding{ID: 1, Role: id, Snapshot: snap}
	}
	return ev, bindings
}

func assertion(role, kind, trafficID, spec string) db.FindingAssertion {
	return db.FindingAssertion{ID: int64(len(role) + len(kind) + len(trafficID) + len(spec)), Role: role, Kind: kind, TrafficID: trafficID, Spec: json.RawMessage(spec)}
}

func TestAssertionsRequireAllThreeRoles(t *testing.T) {
	ev, _ := assertionFixture()
	cases := map[string][]db.FindingAssertion{
		"proof only": {
			assertion("proof", "http_status", "proof", `{"expected":200}`),
		},
		"no control": {
			assertion("proof", "http_status", "proof", `{"expected":200}`),
			assertion("verification", "http_status", "repro", `{"expected":200}`),
		},
		"no reproduction": {
			assertion("baseline", "http_status", "ctrl", `{"expected":403}`),
			assertion("proof", "http_status", "proof", `{"expected":200}`),
		},
	}
	for name, assertions := range cases {
		t.Run(name, func(t *testing.T) {
			status, note, _, _ := evaluateFindingAssertions(assertions, ev)
			if status != db.VerificationUnverified || !strings.Contains(note, "no passing") {
				t.Fatalf("status=%s note=%q", status, note)
			}
		})
	}
}

func TestAssertionsThreeRunsPassAndDerivePOE(t *testing.T) {
	ev, _ := assertionFixture()
	assertions := []db.FindingAssertion{
		assertion("baseline", "http_status", "ctrl", `{"expected":403}`),
		assertion("baseline", "not_match", "ctrl", `{"kind":"body_quote","spec":{"quote":"s3cr3t-value"}}`),
		assertion("proof", "json_path", "proof", `{"path":"$.tenant_id","expected":"tenant-b"}`),
		assertion("verification", "json_path", "repro", `{"path":"$.tenant_id","expected":"tenant-b"}`),
	}
	status, note, poe, outcomes := evaluateFindingAssertions(assertions, ev)
	if status != db.VerificationVerified || note != "" || poe != 4 {
		t.Fatalf("status=%s note=%q poe=%d", status, note, poe)
	}
	if len(outcomes) != len(assertions) {
		t.Fatalf("outcomes=%d want %d", len(outcomes), len(assertions))
	}
	for id, out := range outcomes {
		if !out.Pass {
			t.Fatalf("assertion %d did not pass: %s", id, out.Detail)
		}
	}
}

func TestAssertionsNegativeControlUnexpectedlyMatchesFails(t *testing.T) {
	ev, _ := assertionFixture()
	assertions := []db.FindingAssertion{
		// The control body contains no secret; this not_match therefore passes.
		assertion("baseline", "not_match", "ctrl", `{"kind":"body_quote","spec":{"quote":"s3cr3t-value"}}`),
		// A bogus control that claims the secret is absent from the proof body
		// must fail, because the positive assertion matches there.
		assertion("baseline", "not_match", "proof", `{"kind":"body_quote","spec":{"quote":"s3cr3t-value"}}`),
		assertion("proof", "body_quote", "proof", `{"quote":"s3cr3t-value"}`),
		assertion("verification", "body_quote", "repro", `{"quote":"s3cr3t-value"}`),
	}
	status, note, _, outcomes := evaluateFindingAssertions(assertions, ev)
	if status != db.VerificationUnverified || !strings.Contains(note, "negative control matched") {
		t.Fatalf("status=%s note=%q", status, note)
	}
	// The first control passed, the second failed; both outcomes are persisted.
	passes, fails := 0, 0
	for _, out := range outcomes {
		if out.Pass {
			passes++
		} else {
			fails++
		}
	}
	if passes != 3 || fails != 1 {
		t.Fatalf("pass=%d fail=%d, want 3/1", passes, fails)
	}
}

func TestDiffIdentityAssertion(t *testing.T) {
	ev, _ := assertionFixture()
	a := assertion("proof", "diff_identity_assert", "proof",
		`{"baseline_traffic_id":"ctrl","comparison_traffic_id":"proof","expect_credentials":"different","expect_status":200,"expect_body_equal":false}`)
	out, strength := evaluateAssertion(a, ev, 0)
	if !out.Pass || strength != 3 {
		t.Fatalf("diff identity: %+v strength=%d", out, strength)
	}
	a.Spec = json.RawMessage(`{"baseline_traffic_id":"ctrl","comparison_traffic_id":"ctrl","expect_credentials":"different"}`)
	out, _ = evaluateAssertion(a, ev, 0)
	if out.Pass || !strings.Contains(out.Detail, "two different traffic ids") {
		t.Fatalf("same principal diff should fail: %+v", out)
	}
}

func TestDNSLogHitAssertionFailsClosedWithoutReceipt(t *testing.T) {
	ev, _ := assertionFixture()
	a := assertion("verification", "dnslog_hit", "", `{"correlation_id":"abc","unique-id":"x"}`)
	a.Spec = json.RawMessage(`{"correlation_id":"abc","unique_id":"x"}`)
	out, _ := evaluateAssertion(a, ev, 0)
	if out.Pass || !strings.Contains(out.Detail, "no recorded DNSLog receipt") {
		t.Fatalf("nil receipt store must fail: %+v", out)
	}
	called := false
	ev.dnslogHit = func(correlationID, uniqueID string) bool {
		called = correlationID == "abc" && uniqueID == "x"
		return called
	}
	out, strength := evaluateAssertion(a, ev, 0)
	if !out.Pass || !called || strength != 3 {
		t.Fatalf("receipt lookup: %+v called=%v strength=%d", out, called, strength)
	}
}

func TestUnknownAssertionKindIsNotAssessed(t *testing.T) {
	ev, _ := assertionFixture()
	assertions := []db.FindingAssertion{
		assertion("baseline", "http_status", "ctrl", `{"expected":403}`),
		assertion("proof", "made_up", "proof", `{}`),
		assertion("verification", "http_status", "repro", `{"expected":200}`),
	}
	status, note, _, outcomes := evaluateFindingAssertions(assertions, ev)
	if status != db.VerificationNotAssessed || !strings.Contains(note, "unknown assertion kind") {
		t.Fatalf("status=%s note=%q", status, note)
	}
	for _, out := range outcomes {
		if strings.HasPrefix(out.Detail, "evaluator error:") == false && out.Detail == "" {
			t.Fatal("expected details for every outcome")
		}
	}
}

func TestSupportingAssertionsDoNotDowngradeVerified(t *testing.T) {
	ev, _ := assertionFixture()
	assertions := []db.FindingAssertion{
		{ID: 1, Role: "baseline", Kind: "http_status", TrafficID: "ctrl", Spec: json.RawMessage(`{"expected":403}`)},
		{ID: 2, Role: "proof", Kind: "body_quote", TrafficID: "proof", Spec: json.RawMessage(`{"quote":"s3cr3t-value"}`)},
		{ID: 3, Role: "verification", Kind: "body_quote", TrafficID: "repro", Spec: json.RawMessage(`{"quote":"s3cr3t-value"}`)},
		// Optional evidence: both a plain miss and an evaluator error must be
		// recorded without blocking the required roles.
		{ID: 4, Role: "supporting", Kind: "body_quote", TrafficID: "proof", Spec: json.RawMessage(`{"quote":"not in the body"}`)},
		{ID: 5, Role: "supporting", Kind: "made_up", TrafficID: "proof", Spec: json.RawMessage(`{}`)},
	}
	status, note, poe, outcomes := evaluateFindingAssertions(assertions, ev)
	if status != db.VerificationVerified || note != "" || poe != 3 {
		t.Fatalf("status=%s note=%q poe=%d, want verified/empty/3", status, note, poe)
	}
	if outcomes[4].Pass || outcomes[5].Pass {
		t.Fatalf("supporting outcomes should record failures: %+v", outcomes)
	}
	if !strings.Contains(outcomes[5].Detail, "unknown assertion kind") {
		t.Fatalf("supporting evaluator error not recorded: %q", outcomes[5].Detail)
	}
}

// TestAssertionAPIRecompute exercises the stored path end to end: bind three
// exchanges, post assertions, and confirm the verdict follows the spec rather
// than the agent's old POE claim. Replacing the spec must immediately downgrade.
func TestAssertionAPIRecompute(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, findingTaskID(t, s, f.FindingID), "a1-ctrl", []byte("HTTP/1.1 403 Forbidden\nno secret here"))
	seedServerEvidenceFlow(t, s, findingTaskID(t, s, f.FindingID), "a1-proof", []byte("HTTP/1.1 200 OK\nsecret=s3cr3t-value"))
	seedServerEvidenceFlow(t, s, findingTaskID(t, s, f.FindingID), "a1-repro", []byte("HTTP/1.1 200 OK\nsecret=s3cr3t-value"))
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 4, "legacy claim"); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	w := req("POST", base, `{"traffic_refs":[{"traffic_id":"a1-ctrl","role":"baseline","note":"control"},{"traffic_id":"a1-proof","role":"proof","note":"positive"},{"traffic_id":"a1-repro","role":"verification","note":"reproduction"}]}`)
	if w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	spec := `{"assertions":[
		{"role":"baseline","kind":"not_match","traffic_id":"a1-ctrl","spec":{"kind":"body_quote","spec":{"quote":"s3cr3t-value"}}},
		{"role":"proof","kind":"body_quote","traffic_id":"a1-proof","spec":{"quote":"s3cr3t-value"}},
		{"role":"verification","kind":"body_quote","traffic_id":"a1-repro","spec":{"quote":"s3cr3t-value"}}
	]}`
	assertURL := fmt.Sprintf("/api/exploration/findings/%d/assertions", f.FindingID)
	w = req("POST", assertURL, spec)
	if w.Code != 200 {
		t.Fatalf("post assertions: %d %s", w.Code, w.Body)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("after assertions: status=%s poe=%d note=%q", status, poe, note)
	}
	assertions, err := s.m.pg.ListFindingAssertions(t.Context(), f.FindingID)
	if err != nil || len(assertions) != 3 {
		t.Fatalf("stored assertions: %d %v", len(assertions), err)
	}
	for _, a := range assertions {
		if a.Result != "pass" {
			t.Fatalf("assertion %d result=%q detail=%q", a.ID, a.Result, a.Detail)
		}
	}

	// Dropping the reproduction role must downgrade on the same request.
	w = req("POST", assertURL, `{"assertions":[
		{"role":"baseline","kind":"not_match","traffic_id":"a1-ctrl","spec":{"kind":"body_quote","spec":{"quote":"s3cr3t-value"}}},
		{"role":"proof","kind":"body_quote","traffic_id":"a1-proof","spec":{"quote":"s3cr3t-value"}}
	]}`)
	if w.Code != 200 {
		t.Fatalf("replace assertions: %d %s", w.Code, w.Body)
	}
	status, _, note, _ = storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "no passing verification assertion") {
		t.Fatalf("after dropping verification: status=%s note=%q", status, note)
	}

	// Removing the last assertion from an already-unverified finding keeps its
	// existing failure reason rather than overwriting it.
	w = req("POST", assertURL, `{"assertions":[]}`)
	if w.Code != 200 {
		t.Fatalf("delete assertions: %d %s", w.Code, w.Body)
	}
	status, _, note, _ = storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "no passing verification assertion") {
		t.Fatalf("after deleting all assertions from unverified: status=%s note=%q", status, note)
	}
	assertions, err = s.m.pg.ListFindingAssertions(t.Context(), f.FindingID)
	if err != nil || len(assertions) != 0 {
		t.Fatalf("assertions after delete: %d %v", len(assertions), err)
	}

	// Re-establish a verified assertion-backed finding and remove the last
	// assertion: the verdict must be downgraded in the same transaction.
	w = req("POST", assertURL, spec)
	if w.Code != 200 {
		t.Fatalf("restore assertions: %d %s", w.Code, w.Body)
	}
	status, _, _, _ = storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified {
		t.Fatalf("after restoring assertions: status=%s", status)
	}
	w = req("POST", assertURL, `{"assertions":[]}`)
	if w.Code != 200 {
		t.Fatalf("delete assertions from verified: %d %s", w.Code, w.Body)
	}
	status, _, note, _ = storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "assertion spec removed") {
		t.Fatalf("after deleting all assertions from verified: status=%s note=%q", status, note)
	}
}

func TestJSONPathAndHeaderParsing(t *testing.T) {
	if got := parseResponseHeaders("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Test: yes\n"); got.Get("Content-Type") != "application/json" || got.Get("X-Test") != "yes" {
		t.Fatalf("headers = %v", got)
	}
	segments, ok := parseJSONPath("$.data.items[0].name")
	if !ok || strings.Join(segments, "/") != "data/items/0/name" {
		t.Fatalf("segments = %v ok=%v", segments, ok)
	}
	v, ok := jsonPathValue([]byte(`{"data":{"items":[{"name":"alice"}]}}`), "$.data.items[0].name")
	if !ok || string(v) != `"alice"` {
		t.Fatalf("json path = %s ok=%v", v, ok)
	}
}
