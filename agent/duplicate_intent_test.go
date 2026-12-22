package agent

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func testIntentNode(id int64, state, summary string, assets []int64) *db.Node {
	payload := map[string]any{"summary": summary}
	if len(assets) > 0 {
		payload["asset_ids"] = assets
	}
	raw, _ := json.Marshal(payload)
	return &db.Node{ID: id, Kind: db.KindIntent, State: state, Payload: raw}
}

func TestFindDuplicateIntent(t *testing.T) {
	running := testIntentNode(126, "running", "Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7})
	other := testIntentNode(140, "open", "Enumerate subdomains of example.com", []int64{7})
	done := testIntentNode(150, "done", "Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7})
	existing := []*db.Node{running, other, done}

	// Same direction (digits collapse in the fingerprint) on the same asset.
	dup := findDuplicateIntent("Exploit kernel LPE CVE-2026-99478 PoC on host 10.0.0.5", []int64{7}, nil, existing, nil)
	if dup == nil || dup.ID != 126 {
		t.Fatalf("expected duplicate of intent #126, got %+v", dup)
	}

	// Different direction on the same asset is fine.
	if dup := findDuplicateIntent("Fuzz the login form for SQL injection", []int64{7}, nil, existing, nil); dup != nil {
		t.Fatalf("different direction refused as duplicate of #%d", dup.ID)
	}

	// Same fingerprint but a different asset is a different target
	// (normalizeDirection collapses the host digits): allowed.
	if dup := findDuplicateIntent("Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.6", []int64{9}, nil, existing, nil); dup != nil {
		t.Fatalf("different asset refused as duplicate of #%d", dup.ID)
	}

	// A finished intent does not block re-dispatch.
	if dup := findDuplicateIntent("Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7}, nil, []*db.Node{done}, nil); dup != nil {
		t.Fatalf("finished intent refused as duplicate of #%d", dup.ID)
	}

	// Paused work is resumable, so it still counts as in-flight.
	paused := testIntentNode(160, "paused", "Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7})
	if dup := findDuplicateIntent("Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7}, nil, []*db.Node{paused}, nil); dup == nil || dup.ID != 160 {
		t.Fatalf("paused intent not treated as duplicate, got %+v", dup)
	}

	// Same direction derived from the same parent fact, with no assets on
	// either side, is the same line of work.
	parentsOf := map[int64][]int64{170: {42}}
	noAsset := testIntentNode(170, "open", "Test the upload chain for RCE", nil)
	if dup := findDuplicateIntent("Test the upload chain for RCE", nil, []int64{42}, []*db.Node{noAsset}, parentsOf); dup == nil || dup.ID != 170 {
		t.Fatalf("shared parent lineage not treated as duplicate, got %+v", dup)
	}

	// Shared lineage but each side binds its own distinct asset: the origin is
	// a parent of every top-level intent, so this is different work.
	withAsset := testIntentNode(171, "open", "Test the upload chain for RCE", []int64{5})
	if dup := findDuplicateIntent("Test the upload chain for RCE", []int64{6}, []int64{42}, []*db.Node{withAsset}, map[int64][]int64{171: {42}}); dup != nil {
		t.Fatalf("shared origin with distinct assets refused as duplicate of #%d", dup.ID)
	}

	// Same fingerprint with no assets on either side and no shared lineage
	// is the same direction restated.
	if dup := findDuplicateIntent("Test the upload chain for RCE", nil, nil, []*db.Node{noAsset}, nil); dup == nil || dup.ID != 170 {
		t.Fatalf("asset-less restatement not treated as duplicate, got %+v", dup)
	}

	// Same fingerprint but only the new side binds an asset: no overlap to
	// prove it is the same target, so do not refuse.
	if dup := findDuplicateIntent("Test the upload chain for RCE", []int64{7}, nil, []*db.Node{noAsset}, nil); dup != nil {
		t.Fatalf("one-sided asset refused as duplicate of #%d", dup.ID)
	}

	if dup := findDuplicateIntent("", []int64{7}, nil, existing, nil); dup != nil {
		t.Fatalf("empty summary matched #%d", dup.ID)
	}
}

func TestFindDuplicateIntentNearWording(t *testing.T) {
	existing := []*db.Node{
		testIntentNode(200, "open", "Enumerate subdomains of example.com", []int64{7}),
		testIntentNode(201, "open", "Fuzz login form for SQL injection", []int64{8}),
	}
	// Rephrased same direction on the same asset: near duplicate.
	if dup := findDuplicateIntent("Enumerate subdomains for example.com", []int64{7}, nil, existing, nil); dup == nil || dup.ID != 200 {
		t.Fatalf("rephrased direction not treated as near duplicate, got %+v", dup)
	}
	// High token overlap but a different vulnerability class: not a duplicate.
	if dup := findDuplicateIntent("Fuzz login form for XSS", []int64{8}, nil, existing, nil); dup != nil {
		t.Fatalf("different vulnerability class refused as duplicate of #%d", dup.ID)
	}
	// Equal-length classes sit exactly at the similarity threshold, so the
	// class check, not the threshold, must keep them apart.
	equalLength := []*db.Node{testIntentNode(202, "open", "Fuzz login form for SQLi", []int64{8})}
	if dup := findDuplicateIntent("Fuzz login form for XSS", []int64{8}, nil, equalLength, nil); dup != nil {
		t.Fatalf("equal-length different class refused as duplicate of #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Fuzz login form for SQLi", []int64{8}, nil, equalLength, nil); dup == nil || dup.ID != 202 {
		t.Fatalf("same class should stay a near duplicate, got %+v", dup)
	}
	// Near-duplicate wording on a different host is a different target.
	if dup := findDuplicateIntent("Enumerate subdomains of other.com", nil, nil, existing, nil); dup != nil {
		t.Fatalf("near duplicate on another host refused as duplicate of #%d", dup.ID)
	}
	// Near duplicate but only the new side binds an asset: no overlap to prove
	// the same target, so do not refuse.
	if dup := findDuplicateIntent("Enumerate subdomains for example.com", []int64{9}, nil, existing, nil); dup != nil {
		t.Fatalf("near duplicate with a different asset refused as duplicate of #%d", dup.ID)
	}
	// The same authorization check as a different actor is different work.
	actorExisting := []*db.Node{testIntentNode(203, "open", "Check authorization on https://app.test/api/users as alice", []int64{7})}
	if dup := findDuplicateIntent("Check authorization on https://app.test/api/users as bob", []int64{7}, nil, actorExisting, nil); dup != nil {
		t.Fatalf("different actor refused as duplicate of #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Check authorization on https://app.test/api/users as alice", []int64{7}, nil, actorExisting, nil); dup == nil || dup.ID != 203 {
		t.Fatalf("same actor should stay a duplicate, got %+v", dup)
	}
	// Routes on a non-default port are distinct work.
	portExisting := []*db.Node{testIntentNode(204, "open", "Inspect https://app.test:8443/admin for authorization weaknesses", []int64{7})}
	if dup := findDuplicateIntent("Inspect https://app.test:8443/users for authorization weaknesses", []int64{7}, nil, portExisting, nil); dup != nil {
		t.Fatalf("different port route refused as duplicate of #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Inspect https://app.test:8443/admin for authorization weaknesses", []int64{7}, nil, portExisting, nil); dup == nil || dup.ID != 204 {
		t.Fatalf("same port route should stay a duplicate, got %+v", dup)
	}
	// The root route is an explicit route, distinct from a deeper one.
	rootExisting := []*db.Node{testIntentNode(205, "open", "Inspect https://app.test/ for authorization weaknesses", []int64{7})}
	if dup := findDuplicateIntent("Inspect https://app.test/admin for authorization weaknesses", []int64{7}, nil, rootExisting, nil); dup != nil {
		t.Fatalf("root route and /admin refused as duplicate of #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Inspect https://app.test/ for authorization weaknesses", []int64{7}, nil, rootExisting, nil); dup == nil || dup.ID != 205 {
		t.Fatalf("same root route should stay a duplicate, got %+v", dup)
	}
	// Different query-parameter targets on one path are distinct work.
	paramExisting := []*db.Node{testIntentNode(206, "open", "Inspect https://app.test/search?name=alice for injection weaknesses", []int64{7})}
	if dup := findDuplicateIntent("Inspect https://app.test/search?email=alice for injection weaknesses", []int64{7}, nil, paramExisting, nil); dup != nil {
		t.Fatalf("different query parameter refused as duplicate of #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Inspect https://app.test/search?name=alice for injection weaknesses", []int64{7}, nil, paramExisting, nil); dup == nil || dup.ID != 206 {
		t.Fatalf("same query parameter should stay a duplicate, got %+v", dup)
	}
	// A shared parameter does not make the complete sets the same.
	if dup := findDuplicateIntent("Inspect https://app.test/search?page=1&email=alice for injection weaknesses", []int64{7}, nil,
		[]*db.Node{testIntentNode(207, "open", "Inspect https://app.test/search?page=1&name=alice for injection weaknesses", []int64{7})}, nil); dup != nil {
		t.Fatalf("partially shared query parameters refused as duplicate of #%d", dup.ID)
	}
	// Partially overlapping route sets are different work; identical sets stay
	// eligible for deduplication.
	routeExisting := []*db.Node{testIntentNode(209, "open", "Inspect https://app.test/login and https://app.test/users for authorization weaknesses", []int64{7})}
	if dup := findDuplicateIntent("Inspect https://app.test/login and https://app.test/admin for authorization weaknesses", []int64{7}, nil, routeExisting, nil); dup != nil {
		t.Fatalf("partially overlapping routes refused as duplicate of #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Inspect https://app.test/users and https://app.test/login for authorization weaknesses", []int64{7}, nil, routeExisting, nil); dup == nil || dup.ID != 209 {
		t.Fatalf("identical route sets should stay a duplicate, got %+v", dup)
	}
	// Different services on one host are distinct work even when the wording is
	// a near match.
	svcExisting := []*db.Node{testIntentNode(208, "open", "Inspect https://app.test:8443/admin for authorization weaknesses", []int64{7})}
	if dup := findDuplicateIntent("Inspect https://app.test:9443/admin for authorization issues", []int64{7}, nil, svcExisting, nil); dup != nil {
		t.Fatalf("different service refused as duplicate of #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Inspect https://app.test:8443/admin for authorization issues", []int64{7}, nil, svcExisting, nil); dup == nil || dup.ID != 208 {
		t.Fatalf("same service restatement should stay a duplicate, got %+v", dup)
	}
	// A shared endpoint does not make complete endpoint sets the same.
	if dup := findDuplicateIntent("Inspect https://app.test:8443/admin and https://app.test:9443/admin for authorization weaknesses", []int64{7}, nil,
		[]*db.Node{testIntentNode(210, "open", "Inspect https://app.test:8443/admin for authorization weaknesses", []int64{7})}, nil); dup != nil {
		t.Fatalf("partially shared endpoints refused as duplicate of #%d", dup.ID)
	}
	// Paths and query-parameter names are case-sensitive: /Admin and ?Name are
	// different targets from /admin and ?name.
	caseExisting := []*db.Node{testIntentNode(211, "open", "Inspect https://app.test/Admin?Name=alice for authorization weaknesses", []int64{7})}
	if dup := findDuplicateIntent("Inspect https://app.test/admin?name=alice for authorization weaknesses", []int64{7}, nil, caseExisting, nil); dup != nil {
		t.Fatalf("differently cased route and parameter refused as duplicate of #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Inspect https://app.test/Admin?Name=alice for authorization weaknesses", []int64{7}, nil, caseExisting, nil); dup == nil || dup.ID != 211 {
		t.Fatalf("identical case-sensitive route should stay a duplicate, got %+v", dup)
	}
	// CSRF and SSRF are different classes, and a CSRF restatement stays a
	// duplicate even though the class is not one the chain rules use.
	csrfExisting := []*db.Node{testIntentNode(212, "open", "Fuzz login form for CSRF", []int64{8})}
	if dup := findDuplicateIntent("Fuzz login form for SSRF", []int64{8}, nil, csrfExisting, nil); dup != nil {
		t.Fatalf("SSRF refused as duplicate of CSRF #%d", dup.ID)
	}
	if dup := findDuplicateIntent("Fuzz login form for CSRF", []int64{8}, nil, csrfExisting, nil); dup == nil || dup.ID != 212 {
		t.Fatalf("CSRF restatement should stay a duplicate, got %+v", dup)
	}
}

// TestAddIntentBatchDeduplicatesWithinBatch checks that one batch shares one
// in-flight read and that an item cannot duplicate an earlier item of the same
// batch.
func TestAddIntentBatchDeduplicatesWithinBatch(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("batch duplicate intent", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")

	res := callGuardTool(t, tools.addIntent(), `{"intents":[
		{"summary":"Enumerate subdomains of example.com"},
		{"summary":"Enumerate subdomains for example.com"},
		{"summary":"Enumerate subdomains of other.com"}]}`)
	if res.IsError {
		t.Fatalf("batch add failed: %s", res.Flatten())
	}
	var out struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("batch result is not JSON: %s (%v)", res.Flatten(), err)
	}
	if len(out.IDs) != 3 || out.IDs[0] == 0 || out.IDs[2] == 0 {
		t.Fatalf("distinct directions must be created, got %+v", out)
	}
	if out.IDs[1] != 0 || !strings.Contains(out.Errors["1"], "duplicates in-flight intent") {
		t.Fatalf("second item must be refused as a duplicate of the first, got %+v", out)
	}
}

// TestAddIntentRejectsDuplicateInFlight exercises the server-side refusal
// end to end through the add_intent tool (Postgres-backed; skipped when
// no database is available).
func TestAddIntentRejectsDuplicateInFlight(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("duplicate intent", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assets := d.Assets()
	first, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "dup-one.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	second, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "dup-two.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer assets.DeleteByIDs([]int64{first, second})

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	created := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"Exploit kernel LPE CVE-2026-99477 PoC","asset_ids":[%d]}`, first))
	if created.IsError {
		t.Fatal(created.Flatten())
	}
	createdID, err := strconv.ParseInt(strings.TrimPrefix(created.Flatten(), "intent created: "), 10, 64)
	if err != nil {
		t.Fatal(created.Flatten(), err)
	}

	dup := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"Exploit kernel LPE CVE-2026-99478 PoC","asset_ids":[%d]}`, first))
	if !dup.IsError || !strings.Contains(dup.Flatten(), "duplicates in-flight intent") ||
		!strings.Contains(dup.Flatten(), strconv.FormatInt(createdID, 10)) {
		t.Fatalf("near-identical add_intent was not refused as a duplicate: %s", dup.Flatten())
	}

	other := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"Fuzz the login form for SQL injection","asset_ids":[%d]}`, first))
	if other.IsError {
		t.Fatalf("different direction refused: %s", other.Flatten())
	}

	otherAsset := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"Exploit kernel LPE CVE-2026-99477 PoC","asset_ids":[%d]}`, second))
	if otherAsset.IsError {
		t.Fatalf("same direction on a different asset refused: %s", otherAsset.Flatten())
	}
}

func TestFindDuplicateIntentRound4Associations(t *testing.T) {
	mkNode := func(id int64, summary string) *db.Node {
		raw, _ := json.Marshal(map[string]any{"summary": summary, "asset_ids": []int64{1}})
		return &db.Node{ID: id, State: "open", Payload: raw}
	}
	cases := []struct {
		name    string
		first   string
		second  string
		wantDup bool
	}{
		{
			"swapped method/route pairs are distinct",
			"Inspect GET /login and POST /admin for authorization weaknesses",
			"Inspect POST /login and GET /admin for authorization weaknesses",
			false,
		},
		{
			"reordered identical method/route pairs deduplicate",
			"Inspect GET /login and POST /admin for authorization weaknesses",
			"Inspect POST /admin and GET /login for authorization weaknesses",
			true,
		},
		{
			"swapped query params on URLs are distinct",
			"Inspect https://app.test/login?name=alice and https://app.test/admin?email=alice for injection weaknesses",
			"Inspect https://app.test/login?email=alice and https://app.test/admin?name=alice for injection weaknesses",
			false,
		},
		{
			"mixed explicit and schemeless URLs stay distinct",
			"Inspect https://app.test/login and api.test/admin for authorization weaknesses",
			"Inspect https://app.test/login and admin.test/admin for authorization weaknesses",
			false,
		},
		{
			"identical mixed explicit and schemeless URLs deduplicate",
			"Inspect https://app.test/login and api.test/admin for authorization weaknesses",
			"Inspect api.test/admin and https://app.test/login for authorization weaknesses",
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := findDuplicateIntent(tc.second, []int64{1}, nil, []*db.Node{mkNode(10, tc.first)}, nil)
			if (got != nil) != tc.wantDup {
				t.Fatalf("dup=%v, want %v (first=%q second=%q)", got != nil, tc.wantDup, tc.first, tc.second)
			}
		})
	}
}
